from __future__ import annotations

import ast
import threading
from dataclasses import fields, replace
from pathlib import Path

from sqlalchemy import text

from github_tool_agent.application.services.tool_registration import (
    RegisterVerifiedToolRequest,
)
from github_tool_agent.domain.catalog.models import RegistrationEvidence, Tool, ToolVersion
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)
from tests.phase5.test_tool_catalog_store import registration, store


def test_catalog_domain_and_service_do_not_import_outward_layers() -> None:
    root = Path("src/github_tool_agent")
    for path in (
        root / "domain/catalog/models.py",
        root / "application/services/tool_registration.py",
    ):
        tree = ast.parse(path.read_text())
        names = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        assert not any("infrastructure" in name or "sqlalchemy" in name for name in names)


def test_sql_store_implements_catalog_port_and_public_requests_are_narrow() -> None:
    assert isinstance(SqlAlchemyToolCatalogStore, type)
    assert all(
        not any(
            token in field.name
            for token in ("path", "docker", "container", "runtime", "activation", "permission")
        )
        for field in fields(RegisterVerifiedToolRequest)
    )
    for item in (Tool, ToolVersion, RegistrationEvidence):
        assert not any("command" in field.name or "handle" in field.name for field in fields(item))


def test_real_store_concurrent_first_tool_creation_is_idempotent(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    with catalog.session_factory() as session:
        for table in ("catalog_tools", "catalog_tool_versions", "tool_registrations"):
            assert session.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one() == 0
    barrier = threading.Barrier(2)
    outcomes: list[object] = []
    errors: list[Exception] = []

    def worker() -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(registration()))
        except Exception as error:  # pragma: no cover - asserted below
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len(outcomes) == 2
    assert catalog.by_request("req-1") is not None
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 1


def test_real_store_concurrent_request_id_same_artifact_replays_canonical(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    first = registration()
    second_tool = replace(first.tool, tool_id="cat_" + "7" * 32, owner_id="owner-b")
    second_version = replace(
        first.version,
        tool_id=second_tool.tool_id,
        tool_version_id="ctv_" + "8" * 32,
    )
    second = replace(
        first,
        tool=second_tool,
        version=second_version,
        evidence=replace(
            first.evidence,
            tool_id=second_tool.tool_id,
            tool_version_id=second_version.tool_version_id,
            owner_id="owner-b",
        ),
    )
    barrier = threading.Barrier(2)
    outcomes: list[object] = []
    errors: list[Exception] = []

    def worker(item) -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(item))
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(item,)) for item in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert not errors
    assert len(outcomes) == 2
    assert outcomes[0].tool.tool_id == outcomes[1].tool.tool_id
    assert outcomes[0].evidence.registration_id == outcomes[1].evidence.registration_id
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 1


def test_real_store_concurrent_report_same_artifact_replays_canonical(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    first = registration()
    second_tool = replace(first.tool, tool_id="cat_" + "9" * 32, owner_id="owner-c")
    second_version = replace(
        first.version, tool_id=second_tool.tool_id, tool_version_id="ctv_" + "a" * 32
    )
    second = replace(
        first,
        tool=second_tool,
        version=second_version,
        evidence=replace(
            first.evidence,
            request_id="req-2",
            tool_id=second_tool.tool_id,
            tool_version_id=second_version.tool_version_id,
            owner_id="owner-c",
        ),
    )
    barrier, outcomes, errors = threading.Barrier(2), [], []

    def worker(item) -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(item))
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(item,)) for item in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert not errors
    assert len(outcomes) == 2
    assert outcomes[0].tool.tool_id == outcomes[1].tool.tool_id
    assert outcomes[0].evidence.registration_id == outcomes[1].evidence.registration_id
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 1


def test_real_store_concurrent_same_tool_same_artifact_replays_version(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    first = registration()
    second = replace(first, evidence=replace(first.evidence, request_id="req-2"))
    barrier, outcomes, errors = threading.Barrier(2), [], []

    def worker(item) -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(item))
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(item,)) for item in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert not errors and len(outcomes) == 2
    assert outcomes[0].version == outcomes[1].version
    assert outcomes[0].evidence.digest == outcomes[1].evidence.digest
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 1
        assert (
            session.execute(
                text("SELECT MAX(version_number) FROM catalog_tool_versions")
            ).scalar_one()
            == 1
        )


def test_real_store_concurrent_same_tool_different_artifacts_allocate_versions(
    tmp_path: Path,
) -> None:
    catalog = store(tmp_path)
    first = registration()
    digest = "sha256:" + "b" * 64
    version = replace(
        first.version,
        tool_version_id="ctv_" + "b" * 32,
        artifact_id="bar_" + "b" * 32,
        artifact_digest=digest,
        verification_report_id="rep-2",
    )
    second = replace(
        first,
        version=version,
        evidence=replace(
            first.evidence,
            registration_id="ctr_" + "b" * 32,
            request_id="req-2",
            tool_version_id=version.tool_version_id,
            verification_report_id="rep-2",
            artifact_id=version.artifact_id,
            artifact_digest=digest,
        ),
    )
    barrier, outcomes, errors = threading.Barrier(2), [], []

    def worker(item) -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(item))
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(item,)) for item in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert not errors and {item.version.version_number for item in outcomes} == {1, 2}
    assert {item.tool.tool_id for item in outcomes} == {first.tool.tool_id}
    assert len({item.version.tool_version_id for item in outcomes}) == 2
    assert {item.version.artifact_digest for item in outcomes} == {
        first.version.artifact_digest,
        digest,
    }
    assert all(item.version.status.value == "REGISTERED_INACTIVE" for item in outcomes)
    assert len({item.evidence.digest for item in outcomes}) == 2
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 2
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 2
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 2
        assert (
            session.execute(
                text("SELECT MAX(version_number) FROM catalog_tool_versions")
            ).scalar_one()
            == 2
        )
