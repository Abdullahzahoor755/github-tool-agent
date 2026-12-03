from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionCommand
from github_tool_agent.application.services.tool_registration import RegisterVerifiedToolRequest
from github_tool_agent.bootstrap.container import Container
from github_tool_agent.domain.acquisition.source_models import (
    ReferenceType,
    RepositorySnapshot,
    SourceArtifact,
    SourceInventorySummary,
)
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import ArtifactKind, BuildArtifact, BuildJob
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    ContentDigest,
    CorrelationId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import ValidationOutcome, VerificationReport
from github_tool_agent.infrastructure.inspection.engine import StaticRepositoryInspector
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.verification_execution_store import (
    SqlAlchemyVerificationExecutionStore,
)
from tests.phase4.test_runtime_validation import context as verification_context


@dataclass(frozen=True, slots=True)
class PersistedRegistrationFixture:
    registration_input: RegisterVerifiedToolRequest
    fixture_key: str
    repository_snapshot_id: str
    source_artifact_id: str
    inspection_id: str
    source_digest: str
    tool_id: str
    build_job_id: str
    build_artifact_id: str
    build_artifact_digest: str
    verification_session_id: str
    verification_execution_status: VerificationState
    verification_cleanup_status: str
    verification_revision: int
    verification_plan_id: str
    verification_plan_digest: str
    verification_report_id: str
    verification_report_outcome: ValidationOutcome
    verification_report_evidence_digest: str
    verification_execution_final_status: VerificationState
    tool_version_id: str | None = None
    tool_version_number: int | None = None
    tool_version_state: str | None = None
    registration_result_id: str | None = None
    registered_at: Timestamp | None = None


@dataclass(frozen=True, slots=True)
class SecondRegistrationFixture:
    registration_input: RegisterVerifiedToolRequest
    build_job_id: str
    build_artifact_id: str
    build_artifact_digest: str
    verification_session_id: str
    verification_report_id: str
    verification_plan_id: str
    verification_plan_digest: str


def persist_second_verified_chain(
    *,
    container: Container,
    first: PersistedRegistrationFixture,
    chain_discriminator: str = "second",
    request_id: str = "req_two",
) -> SecondRegistrationFixture:
    """Persist a distinct successful build and verification chain for version two."""
    now = Timestamp(datetime(2026, 1, 2, tzinfo=UTC))
    suffix = chain_discriminator
    build_id = "bld_" + sha256(f"build:{first.fixture_key}:{suffix}".encode()).hexdigest()[:32]
    artifact_id = (
        "bar_" + sha256(f"artifact:{first.fixture_key}:{suffix}".encode()).hexdigest()[:32]
    )
    artifact_digest = (
        "sha256:" + sha256(f"artifact:{first.fixture_key}:{suffix}".encode()).hexdigest()
    )
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.build_jobs.add(
            BuildJob(
                build_id,
                first.tool_id,
                first.source_artifact_id,
                first.inspection_id,
                "b" * 40,
                first.source_digest,
                BuildState.SUCCEEDED,
                1,
                f"build-{first.fixture_key}-{suffix}",
                f"fingerprint-{first.fixture_key}-{suffix}",
                "fixture",
                CorrelationId("cor_" + "2" * 32),
                now,
                now,
                repository_snapshot_id=first.repository_snapshot_id,
            )
        )
        uow.commit()
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.build_artifacts.add(
            BuildArtifact(
                artifact_id,
                build_id,
                "output/tool-v2.whl",
                ArtifactKind.PYTHON_WHEEL,
                artifact_digest,
                1,
                "application/zip",
                True,
                now,
                provenance=(("source_digest", first.source_digest),),
            )
        )
        uow.commit()
    base = verification_context()
    session_id = (
        "vfs_" + sha256(f"verification:{first.fixture_key}:{suffix}".encode()).hexdigest()[:32]
    )
    report_id = "vrp_" + first.fixture_key + "_" + chain_discriminator
    plan = replace(
        base.plan,
        plan_id="vplan_" + sha256(f"plan:{first.fixture_key}:{suffix}".encode()).hexdigest()[:24],
        tool_id=first.tool_id,
        build_job_id=build_id,
        build_artifact_digests=(artifact_digest,),
    )
    session = replace(
        base.session,
        session_id=session_id,
        tool_id=first.tool_id,
        repository_snapshot_id=first.repository_snapshot_id,
        source_artifact_id=first.source_artifact_id,
        inspection_report_id=first.inspection_id,
        build_job_id=build_id,
        build_artifact_ids=(artifact_id,),
    )
    staging = replace(
        base.environment.staging_evidence,
        session_id=session_id,
        build_job_id=build_id,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        observed_digest=artifact_digest,
        build_plan_digest=plan.digest,
    )
    environment = replace(
        base.environment,
        verification_session_id=session_id,
        build_artifact_id=artifact_id,
        staging_evidence=staging,
        verification_plan_id=plan.plan_id,
        verification_plan_digest=plan.digest,
    )
    execution = replace(
        base,
        session=session,
        environment=environment,
        plan=plan,
        artifact_digest=artifact_digest,
    )
    executions = SqlAlchemyVerificationExecutionStore(container.session_factory)
    executions.register_context(execution)
    assert executions.claim(session_id, session.revision)
    executions.record_cleanup(session_id, "SUCCEEDED", None)
    report = VerificationReport(
        report_id,
        1,
        session_id,
        environment.sandbox_session_id,
        environment.workspace_id,
        environment.reservation_id,
        artifact_id,
        artifact_digest,
        plan.plan_id,
        plan.digest,
        plan.pack_id,
        plan.pack_version,
        (),
        ValidationOutcome.VERIFIED,
        (),
        now,
        now,
        "SUCCEEDED",
    )
    executions.finalize(report)
    return SecondRegistrationFixture(
        RegisterVerifiedToolRequest(session_id, report_id, "A Tool", "owner-a", request_id),
        build_id,
        artifact_id,
        artifact_digest,
        session_id,
        report_id,
        plan.plan_id,
        plan.digest,
    )


def persist_handler_ready_registration_fixture(
    *,
    container: Container,
    fixture_key: str,
    pack_id: str | None = None,
    pack_version: str | None = None,
) -> PersistedRegistrationFixture:
    """Persist source and inspection prerequisites; build/verification follow later."""
    if not fixture_key:
        raise ValueError("fixture_key is required")
    now = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
    acquisition = container.initialize_acquisition(
        InitializeAcquisitionCommand(
            "https://github.com/owner/safe-tool", "fixture", correlation_id="cor_" + "1" * 32
        )
    )
    snapshot_id = "snap_" + (fixture_key * 32)[:32]
    source_id = "src_" + (fixture_key * 32)[:32]
    digest = "sha256:" + sha256(fixture_key.encode()).hexdigest()
    tool_id = "tool_" + sha256(f"tool:{fixture_key}".encode()).hexdigest()[:32]
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.registered_tools.add(
            RegisteredTool(
                ToolId(tool_id),
                ToolName("A Tool"),
                "fixture tool",
                RepositoryUrl("https://github.com/owner/safe-tool"),
                RepositoryOwner("owner"),
                RepositoryName("safe-tool"),
                CommitSha("a" * 40),
                "python",
                LicenseIdentifier("MIT"),
                ContentDigest(digest),
                now,
                now,
                CorrelationId("cor_" + "1" * 32),
                status=ToolLifecycleStatus.APPROVED_FOR_BUILD,
            )
        )
        uow.commit()
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        snapshot = RepositorySnapshot(
            snapshot_id,
            AcquisitionId(acquisition.acquisition_id),
            1,
            RepositoryOwner("owner"),
            RepositoryName("safe-tool"),
            RepositoryUrl("https://github.com/owner/safe-tool"),
            "main",
            ReferenceType.BRANCH,
            CommitSha("a" * 40),
            CommitSha("b" * 40),
            "main",
            "public",
            False,
            False,
            False,
            1,
            now,
            now,
        )
        uow.repository_snapshots.add(snapshot)
        uow.commit()
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        artifact = SourceArtifact(
            source_id,
            snapshot_id,
            ContentDigest(digest),
            1,
            ContentDigest(digest),
            "sha256-canonical-tree",
            1,
            SourceInventorySummary(1, 0, 0, 1, 1, 1, {".py": 1}, 0),
            "source",
            "provenance",
            "inventory",
            now,
        )
        uow.source_artifacts.add(artifact)
        uow.commit()
    source_directory = Path(container.settings.data_directory) / "fixture-source"
    source_directory.mkdir(parents=True, exist_ok=True)
    (source_directory / "main.py").write_text("print('safe tool')")
    report = StaticRepositoryInspector(container.settings.inspection).inspect(
        source_id, source_directory
    )
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.inspections.add(report)
        uow.commit()
    build_id = "bld_" + sha256(f"build:{fixture_key}".encode()).hexdigest()[:32]
    artifact_id = "bar_" + sha256(f"artifact:{fixture_key}".encode()).hexdigest()[:32]
    artifact_digest = "sha256:" + sha256(f"artifact:{fixture_key}".encode()).hexdigest()
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.build_jobs.add(
            BuildJob(
                build_id,
                tool_id,
                source_id,
                report.report_id,
                "a" * 40,
                digest,
                BuildState.SUCCEEDED,
                1,
                f"build-{fixture_key}",
                f"fingerprint-{fixture_key}",
                "fixture",
                CorrelationId("cor_" + "1" * 32),
                now,
                now,
                repository_snapshot_id=snapshot_id,
            )
        )
        uow.commit()
    with SqlAlchemyUnitOfWork(container.session_factory) as uow:
        uow.build_artifacts.add(
            BuildArtifact(
                artifact_id,
                build_id,
                "output/tool.whl",
                ArtifactKind.PYTHON_WHEEL,
                artifact_digest,
                1,
                "application/zip",
                True,
                now,
                provenance=(("source_digest", digest),),
            )
        )
        uow.commit()
    execution = verification_context()
    if pack_id is not None or pack_version is not None:
        resolved_pack_id = pack_id or execution.plan.pack_id
        resolved_pack_version = pack_version or execution.plan.pack_version
        execution = replace(
            execution,
            plan=replace(
                execution.plan,
                pack_id=resolved_pack_id,
                pack_version=resolved_pack_version,
            ),
            environment=replace(
                execution.environment,
                pack_id=resolved_pack_id,
                pack_version=resolved_pack_version,
                verification_plan_digest=replace(
                    execution.plan,
                    pack_id=resolved_pack_id,
                    pack_version=resolved_pack_version,
                ).digest,
            ),
        )
    session = replace(
        execution.session,
        session_id="vfs_" + sha256(f"verification:{fixture_key}".encode()).hexdigest()[:32],
        tool_id=tool_id,
        repository_snapshot_id=snapshot_id,
        source_artifact_id=source_id,
        inspection_report_id=report.report_id,
        build_job_id=build_id,
        build_artifact_ids=(artifact_id,),
    )
    environment = replace(execution.environment, build_artifact_id=artifact_id)
    execution = replace(
        execution, session=session, environment=environment, artifact_digest=artifact_digest
    )
    executions = SqlAlchemyVerificationExecutionStore(container.session_factory)
    executions.register_context(execution)
    claimed = executions.claim(execution.session.session_id, execution.session.revision)
    if not claimed:
        raise RuntimeError("fixture verification execution claim failed")
    executions.record_cleanup(execution.session.session_id, "SUCCEEDED", None)
    resolved = executions.resolve(execution.session.session_id)
    if resolved is None:
        raise RuntimeError("fixture verification execution was not persisted")
    report_id = "vrp_" + fixture_key
    finalized_report = VerificationReport(
        report_id,
        1,
        resolved.session.session_id,
        resolved.environment.sandbox_session_id,
        resolved.environment.workspace_id,
        resolved.environment.reservation_id,
        resolved.environment.build_artifact_id,
        resolved.artifact_digest,
        resolved.plan.plan_id,
        resolved.plan.digest,
        resolved.plan.pack_id,
        resolved.plan.pack_version,
        (),
        ValidationOutcome.VERIFIED,
        (),
        now,
        now,
        "SUCCEEDED",
    )
    executions.finalize(finalized_report)
    persisted_report = executions.existing_report(resolved.session.session_id)
    if persisted_report is None:
        raise RuntimeError("fixture verification report was not persisted")
    final_execution = executions.resolve(resolved.session.session_id)
    if final_execution is None:
        raise RuntimeError("fixture finalized execution was not persisted")
    return PersistedRegistrationFixture(
        RegisterVerifiedToolRequest(
            execution.session.session_id,
            f"vrp_{fixture_key}",
            "A Tool",
            "owner-a",
            f"req_{fixture_key}",
        ),
        fixture_key,
        snapshot_id,
        source_id,
        report.report_id,
        digest,
        tool_id,
        build_id,
        artifact_id,
        artifact_digest,
        execution.session.session_id,
        resolved.session.state,
        "SUCCEEDED",
        resolved.session.revision,
        resolved.plan.plan_id,
        resolved.plan.digest,
        persisted_report.report_id,
        persisted_report.outcome,
        persisted_report.evidence_digest,
        final_execution.session.state,
    )
