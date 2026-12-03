from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.services.tool_lifecycle import (
    ToolLifecycleCoordinator,
    VerificationWorkflow,
)
from github_tool_agent.config.settings import InspectionSettings
from github_tool_agent.domain.shared.errors import RecordedUpstreamError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.clock.system import SystemClock
from github_tool_agent.infrastructure.ids.uuid_generator import UuidIdentifierGenerator
from github_tool_agent.infrastructure.inspection.engine import StaticRepositoryInspector
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionSessionModel,
    Base,
    RepositorySnapshotModel,
    SourceArtifactModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
    SqlAlchemyInspectionRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)


def _seed_source(factory, tmp_path: Path, suffix: str) -> tuple[str, str, str]:
    now = Timestamp(datetime.now(UTC))
    acquisition_id = f"acq_{suffix * 32}"
    snapshot_id = f"snap_{suffix * 32}"
    source_id = f"src_{suffix * 32}"
    commit = suffix * 40
    repository_url = f"https://github.com/owner/repo-{suffix}"
    with factory() as session:
        session.add(
            AcquisitionSessionModel(
                id=acquisition_id,
                requested_repository_url=repository_url,
                requester_identity="test",
                requested_at=now.value,
                stage="ACQUIRED",
                started_at=now.value,
                correlation_id=f"cor_{suffix * 32}",
                revision=1,
            )
        )
        session.add(
            RepositorySnapshotModel(
                id=snapshot_id,
                acquisition_id=acquisition_id,
                provider_repository_id=int(suffix),
                owner="owner",
                repository_name=f"repo-{suffix}",
                canonical_url=repository_url,
                requested_reference=None,
                reference_type="default",
                resolved_commit_sha=commit,
                tree_sha=("a" if suffix != "a" else "b") * 40,
                default_branch="main",
                visibility="public",
                archived=False,
                disabled=False,
                fork=False,
                reported_size_kb=1,
                commit_timestamp=now.value,
                metadata_fetched_at=now.value,
                license_identifier="MIT",
                primary_language="Python",
                snapshot_metadata={},
            )
        )
        session.add(
            SourceArtifactModel(
                id=source_id,
                snapshot_id=snapshot_id,
                archive_digest="sha256:" + suffix * 64,
                archive_size=1,
                content_digest="sha256:" + ("c" if suffix == "1" else "d") * 64,
                digest_algorithm="sha256-canonical-tree",
                digest_version=1,
                file_count=1,
                directory_count=0,
                symlink_count=0,
                total_extracted_bytes=1,
                inventory_summary={
                    "file_count": 1,
                    "directory_count": 0,
                    "symlink_count": 0,
                    "total_bytes": 1,
                    "largest_file": 1,
                    "deepest_path": 1,
                    "extension_distribution": {".py": 1},
                    "executable_file_count": 0,
                    "format_version": 1,
                },
                relative_source_path=f"source-{suffix}",
                relative_provenance_path=f"provenance-{suffix}",
                relative_inventory_path=f"inventory-{suffix}",
                created_at=now.value,
                integrity_status="VERIFIED",
                revision=1,
            )
        )
        session.commit()
        source = tmp_path / f"source-{suffix}"
        source.mkdir()
        (source / "main.py").write_text("print('ok')", encoding="utf-8")
        report = StaticRepositoryInspector(InspectionSettings()).inspect(source_id, source)
        SqlAlchemyInspectionRepository(session).add(report)
        session.commit()
    return source_id, repository_url, commit


def test_coordinator_uses_real_provenance_for_two_distinct_sources(tmp_path: Path) -> None:
    engine = create_database_engine(f"sqlite:///{tmp_path / 'lifecycle.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    first = _seed_source(factory, tmp_path, "1")
    second = _seed_source(factory, tmp_path, "2")
    requested_tool_ids: list[str] = []

    def request_build(command):
        requested_tool_ids.append(command.tool_id)
        return SimpleNamespace(job_id=f"bld_{len(requested_tool_ids):032d}")

    plan = SimpleNamespace(
        strategy=SimpleNamespace(value="PYTHON_WHEEL"),
        approval_required=True,
        steps=(),
    )
    coordinator = ToolLifecycleCoordinator(
        uow_factory=lambda: SqlAlchemyUnitOfWork(factory),
        request_build=request_build,
        build_operations=SimpleNamespace(plan=lambda _job_id: plan),
        execute_build=None,
        verification=None,
        register_tool=None,
        catalog=None,
        sandbox_runner=None,
        clock=SystemClock(),
        ids=UuidIdentifierGenerator(),
    )

    coordinator.preview(first[0], "test", canonical_name="first")
    coordinator.preview(second[0], "test", canonical_name="second")

    with SqlAlchemyUnitOfWork(factory) as uow:
        tools = list(uow.registered_tools.list_by_status())
    assert len(tools) == 2
    assert len(set(requested_tool_ids)) == 2
    assert {(str(tool.repository_url), str(tool.commit_sha)) for tool in tools} == {
        (first[1], first[2]),
        (second[1], second[2]),
    }
    assert all(str(tool.repository_url) != "https://github.com/unknown/unknown" for tool in tools)
    engine.dispose()


def test_verification_load_repairs_inspection_and_snapshot_linkage() -> None:
    inspection = SimpleNamespace(report_id="ir_latest")
    source = SimpleNamespace(snapshot_id="snap_latest")
    job = SimpleNamespace(
        source_artifact_id="src_latest",
        inspection_report_id="ir_missing",
        repository_snapshot_id=None,
        plan_id=None,
    )
    saved: list[object] = []

    class Uow:
        build_jobs = SimpleNamespace(
            get_by_id=lambda _job_id: job,
            save=lambda item: saved.append(item),
        )
        build_plans = SimpleNamespace(get_by_id=lambda _plan_id: None)
        build_artifacts = SimpleNamespace(list_by_job=lambda _job_id: ())
        inspections = SimpleNamespace(
            get_by_id=lambda _report_id: None,
            get_latest_by_source=lambda _source_id: inspection,
        )
        source_artifacts = SimpleNamespace(get_by_id=lambda _source_id: source)
        build_cache = SimpleNamespace(list_all=lambda: ())

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def commit(self):
            return None

    workflow = object.__new__(VerificationWorkflow)
    workflow.uow_factory = Uow

    loaded_job, _, _, loaded_inspection, _ = workflow._load("bld_test")

    assert loaded_inspection is inspection
    assert loaded_job.inspection_report_id == "ir_latest"
    assert loaded_job.repository_snapshot_id == "snap_latest"
    assert saved == [job]


def test_build_and_verify_preserves_recorded_sandbox_policy_failure(monkeypatch) -> None:
    failure = SimpleNamespace(
        job_id="bld_" + "1" * 32,
        failure_code="SANDBOX_POLICY_BLOCKED",
    )
    failed_job = SimpleNamespace(
        failure_code="SANDBOX_POLICY_BLOCKED",
        failure_message="Docker policy rejected the requested sandbox image.",
    )
    coordinator = ToolLifecycleCoordinator(
        uow_factory=lambda: None,
        request_build=lambda _command: failure,
        build_operations=SimpleNamespace(
            plan=lambda _job_id: None,
            get=lambda _job_id: failed_job,
        ),
        execute_build=None,
        verification=None,
        register_tool=None,
        catalog=None,
        sandbox_runner=None,
        clock=SystemClock(),
        ids=UuidIdentifierGenerator(),
    )
    monkeypatch.setattr(
        ToolLifecycleCoordinator,
        "_tool_for_source",
        lambda _self, _source_id, canonical_name=None: "tool_" + "2" * 32,
    )

    with pytest.raises(RecordedUpstreamError) as captured:
        coordinator.build_and_verify(
            "src_" + "3" * 32,
            canonical_name="blocked-tool",
            owner_id="test",
            actor="test",
        )

    assert captured.value.code == "SANDBOX_POLICY_BLOCKED"
    assert captured.value.safe_message == "Docker policy rejected the requested sandbox image."


def test_coordinator_public_verify_register_and_run_delegate_to_shared_services() -> None:
    calls: list[tuple[str, tuple[object, ...]]] = []
    verification_summary = SimpleNamespace(passed=True)
    registered = SimpleNamespace(
        tool_id="cat_test",
        canonical_name="demo",
        tool_version_id="ctv_test",
        version_number=1,
        status="REGISTERED_INACTIVE",
    )
    execution = SimpleNamespace(exit_code=0)
    coordinator = ToolLifecycleCoordinator(
        uow_factory=lambda: None,
        request_build=None,
        build_operations=None,
        execute_build=None,
        verification=SimpleNamespace(
            run=lambda *args: calls.append(("verify", args)) or verification_summary
        ),
        register_tool=lambda request: calls.append(("register", (request,))) or registered,
        catalog=SimpleNamespace(latest_version=lambda _tool_id: registered),
        sandbox_runner=SimpleNamespace(run=lambda *args: calls.append(("run", args)) or execution),
        clock=SystemClock(),
        ids=UuidIdentifierGenerator(),
    )

    verified = coordinator.verify_build("bld_test", "owner", "GENERAL_CLI")
    catalog = coordinator.register_verified(
        "ver_test", "vrpt_test", "demo", "owner", "register-key"
    )
    ran = coordinator.run_tool("cat_test", ("--help",), "owner")

    assert verified is verification_summary
    assert catalog.tool_id == "cat_test"
    assert catalog.status == "REGISTERED_INACTIVE"
    assert ran is execution
    assert [name for name, _args in calls] == ["verify", "register", "run"]
