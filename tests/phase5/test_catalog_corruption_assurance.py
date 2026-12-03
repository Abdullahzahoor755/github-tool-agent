from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.ports.tool_catalog import CatalogRegistration
from github_tool_agent.application.services.tool_registration import (
    RegisterVerifiedToolHandler,
    RegisterVerifiedToolRequest,
)
from github_tool_agent.domain.inspection.models import Recommendation
from github_tool_agent.domain.shared.errors import CatalogIntegrityViolation
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import ValidationOutcome
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)
from tests.phase4.test_runtime_validation import context
from tests.phase5.test_tool_registration_service import Executions, report


@pytest.fixture
def catalog(tmp_path: Path) -> Iterator[SqlAlchemyToolCatalogStore]:
    url = f"sqlite:///{tmp_path / 'catalog-corruption.db'}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    engine = create_database_engine(url)
    yield SqlAlchemyToolCatalogStore(sessionmaker(engine, expire_on_commit=False))
    engine.dispose()


def _register_via_handler(catalog: SqlAlchemyToolCatalogStore, key: str) -> CatalogRegistration:
    value = context()
    value.session.state = VerificationState.VERIFIED
    value.session.tool_id = "tool_" + "1" * 32
    digest = "sha256:" + key * 64
    value = replace(value, artifact_digest=digest)
    verified_report = replace(
        report(value),
        report_id=f"rep-{key}",
        artifact_digest=digest,
        outcome=ValidationOutcome.VERIFIED,
    )

    class ProvenanceUnitOfWork(SqlAlchemyUnitOfWork):
        def __enter__(self):
            uow = super().__enter__()
            artifact = SimpleNamespace(
                artifact_id=verified_report.artifact_id,
                digest=digest,
                job_id=value.session.build_job_id,
            )
            build = SimpleNamespace(
                state=SimpleNamespace(value="SUCCEEDED"),
                source_artifact_id=value.session.source_artifact_id,
                repository_snapshot_id=value.session.repository_snapshot_id,
                job_id=value.session.build_job_id,
            )
            source = SimpleNamespace(
                snapshot_id=value.session.repository_snapshot_id,
                integrity_status=SimpleNamespace(value="VERIFIED"),
                content_digest=digest,
                artifact_id=value.session.source_artifact_id,
            )
            inspection = SimpleNamespace(
                source_artifact_id=value.session.source_artifact_id,
                recommendation=Recommendation.APPROVED_FOR_SANDBOX_BUILD,
            )
            registered = SimpleNamespace(
                status=ToolLifecycleStatus.APPROVED_FOR_BUILD, content_digest=digest
            )
            uow.build_artifacts = SimpleNamespace(get_by_id=lambda _id: artifact)
            uow.build_jobs = SimpleNamespace(get_by_id=lambda _id: build)
            uow.source_artifacts = SimpleNamespace(get_by_id=lambda _id: source)
            uow.repository_snapshots = SimpleNamespace(get_by_id=lambda _id: object())
            uow.inspections = SimpleNamespace(get_by_id=lambda _id: inspection)
            uow.registered_tools = SimpleNamespace(get_by_id=lambda _id: registered)
            return uow

    handler = RegisterVerifiedToolHandler(
        Executions(value, verified_report),
        catalog,
        lambda: ProvenanceUnitOfWork(catalog.session_factory),
        SimpleNamespace(now=lambda: verified_report.completed_at),
        None,
    )
    result = handler(
        RegisterVerifiedToolRequest(
            value.session.session_id, verified_report.report_id, "A Tool", "owner-a", f"req-{key}"
        )
    )
    created = catalog.by_request(f"req-{key}")
    assert created is not None and result.status == "REGISTERED_INACTIVE"
    return created


def _counts(catalog: SqlAlchemyToolCatalogStore) -> tuple[int, int, int, int]:
    with catalog.session_factory() as session:
        return (
            session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one(),
            session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one(),
            session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one(),
            session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one(),
        )


def _expect_violation(call, *, invariant: str) -> CatalogIntegrityViolation:
    with pytest.raises(CatalogIntegrityViolation) as caught:
        call()
    assert caught.value.code == "CATALOG_INTEGRITY_VIOLATION"
    assert caught.value.details["invariant"] == invariant
    return caught.value


def test_counter_behind_history_fails_closed_before_new_allocation(
    catalog: SqlAlchemyToolCatalogStore,
) -> None:
    seed = _register_via_handler(catalog, "a")
    _register_via_handler(catalog, "b")
    with catalog.session_factory.begin() as session:
        session.execute(text("UPDATE catalog_tools SET next_version=1"))
    before = _counts(catalog)
    error = _expect_violation(
        lambda: _register_via_handler(catalog, "c"),
        invariant="next_version_equals_maximum_version",
    )
    assert error.details["tool_id"] == seed.tool.tool_id
    assert error.details["persisted_next_version"] == 1
    assert error.details["observed_maximum_version"] == 2
    assert _counts(catalog) == before


def test_counter_ahead_of_history_fails_closed_before_gap_allocation(
    catalog: SqlAlchemyToolCatalogStore,
) -> None:
    _register_via_handler(catalog, "a")
    with catalog.session_factory.begin() as session:
        session.execute(text("UPDATE catalog_tools SET next_version=3"))
    before = _counts(catalog)
    error = _expect_violation(
        lambda: _register_via_handler(catalog, "b"),
        invariant="next_version_equals_maximum_version",
    )
    assert error.details["persisted_next_version"] == 3
    assert error.details["observed_maximum_version"] == 1
    assert _counts(catalog) == before


def test_orphan_registration_fails_closed_on_replay(catalog: SqlAlchemyToolCatalogStore) -> None:
    seed = _register_via_handler(catalog, "a")
    with catalog.session_factory.begin() as session:
        session.execute(text("PRAGMA foreign_keys=OFF"))
        session.execute(
            text("DELETE FROM catalog_tool_versions WHERE tool_version_id=:id"),
            {"id": seed.version.tool_version_id},
        )
    before = _counts(catalog)
    error = _expect_violation(
        lambda: catalog.by_request(seed.evidence.request_id),
        invariant="registration_tool_version_exists",
    )
    assert error.details["request_id"] == seed.evidence.request_id
    assert error.details["tool_version_id"] == seed.version.tool_version_id
    assert _counts(catalog) == before


def test_registration_report_cross_binding_fails_closed_on_replay(
    catalog: SqlAlchemyToolCatalogStore,
) -> None:
    first = _register_via_handler(catalog, "a")
    second = _register_via_handler(catalog, "b")
    with catalog.session_factory.begin() as session:
        session.execute(
            text(
                "UPDATE tool_registrations SET verification_report_id='corrupt-report' "
                "WHERE request_id=:request"
            ),
            {"request": second.evidence.request_id},
        )
        session.execute(
            text(
                "UPDATE tool_registrations SET verification_report_id=:report "
                "WHERE request_id=:request"
            ),
            {
                "report": second.evidence.verification_report_id,
                "request": first.evidence.request_id,
            },
        )
    before = _counts(catalog)
    error = _expect_violation(
        lambda: catalog.by_request(first.evidence.request_id),
        invariant="registration_version_binding",
    )
    assert error.details["expected_report_id"] == first.evidence.verification_report_id
    assert error.details["persisted_report_id"] == second.evidence.verification_report_id
    assert error.details["tool_version_id"] == first.version.tool_version_id
    assert _counts(catalog) == before


def test_artifact_digest_mismatch_fails_closed_on_replay(
    catalog: SqlAlchemyToolCatalogStore,
) -> None:
    seed = _register_via_handler(catalog, "a")
    with catalog.session_factory.begin() as session:
        session.execute(
            text("UPDATE catalog_tool_versions SET artifact_digest=:digest"),
            {"digest": "sha256:" + "b" * 64},
        )
    before = _counts(catalog)
    error = _expect_violation(
        lambda: catalog.by_request(seed.evidence.request_id),
        invariant="registration_evidence_digest",
    )
    assert error.details["request_id"] == seed.evidence.request_id
    assert _counts(catalog) == before


def test_evidence_digest_mismatch_fails_closed_on_replay(
    catalog: SqlAlchemyToolCatalogStore,
) -> None:
    seed = _register_via_handler(catalog, "a")
    with catalog.session_factory.begin() as session:
        session.execute(
            text("UPDATE tool_registrations SET registration_digest=:digest"),
            {"digest": "sha256:" + "0" * 64},
        )
    before = _counts(catalog)
    error = _expect_violation(
        lambda: catalog.by_request(seed.evidence.request_id),
        invariant="registration_evidence_digest",
    )
    assert error.details["request_id"] == seed.evidence.request_id
    assert _counts(catalog) == before
