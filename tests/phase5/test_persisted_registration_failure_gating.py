from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import text

from github_tool_agent.application.ports.verification_runtime import VerificationExecutionHandle
from github_tool_agent.application.services.tool_registration import (
    RegisterVerifiedToolRequest,
    RegistrationError,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.verification.validation import ValidationOutcome, VerificationReport
from tests.phase4.test_runtime_validation import context
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)


def _settings(tmp_path: Path, name: str) -> Settings:
    return Settings(
        data_directory=tmp_path / f"data-{name}",
        database_url=f"sqlite:///{tmp_path / f'{name}.db'}",
    )


def _request(
    session_id: str, report_id: str, request_id: str = "req_invalid"
) -> RegisterVerifiedToolRequest:
    return RegisterVerifiedToolRequest(session_id, report_id, "A Tool", "owner-a", request_id)


def _report(
    value, *, outcome: ValidationOutcome, cleanup_status: str, report_id: str
) -> VerificationReport:
    return VerificationReport(
        report_id,
        1,
        value.session.session_id,
        value.environment.sandbox_session_id,
        value.environment.workspace_id,
        value.environment.reservation_id,
        value.environment.build_artifact_id,
        value.artifact_digest,
        value.plan.plan_id,
        value.plan.digest,
        value.plan.pack_id,
        value.plan.pack_version,
        (),
        outcome,
        (),
        value.session.updated_at,
        value.session.updated_at,
        cleanup_status,
    )


def _catalog_counts(container) -> tuple[int, int, int]:
    with container.session_factory() as session:
        return session.execute(
            text(
                "SELECT "
                "(SELECT COUNT(*) FROM catalog_tool_versions), "
                "(SELECT COUNT(*) FROM tool_registrations), "
                "(SELECT COUNT(*) FROM catalog_tools)"
            )
        ).one()


def test_registration_rejects_missing_verification_context_without_catalog_mutation(
    tmp_path: Path,
) -> None:
    with build_container(_settings(tmp_path, "missing-context")) as container:
        before = _catalog_counts(container)
        request = _request("vfs_missing", "vrp_missing")
        with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_FOUND"):
            container.register_verified_tool(request)
        assert _catalog_counts(container) == before == (0, 0, 0)


def test_registration_rejects_missing_verification_report_without_catalog_mutation(
    tmp_path: Path,
) -> None:
    with build_container(_settings(tmp_path, "missing-report")) as container:
        value = context()
        container.verification_execution_store.register_context(value)
        before = _catalog_counts(container)
        with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_FOUND"):
            container.register_verified_tool(_request(value.session.session_id, "vrp_missing"))
        assert _catalog_counts(container) == before == (0, 0, 0)


def test_registration_rejects_active_verification_without_catalog_mutation(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path, "active-verification")) as container:
        value = context()
        store = container.verification_execution_store
        store.register_context(value)
        assert store.claim(value.session.session_id, value.session.revision)
        handle = VerificationExecutionHandle(
            "vexec_active",
            "sbx_1",
            value.session.session_id,
            "step_probe",
            value.session.updated_at,
        )
        store.record_active(value.session.session_id, handle)
        before = _catalog_counts(container)
        with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_FOUND"):
            container.register_verified_tool(_request(value.session.session_id, "vrp_active"))
        assert _catalog_counts(container) == before == (0, 0, 0)
        resolved = store.resolve(value.session.session_id)
        assert resolved is not None and resolved.session.state.value == "VALIDATING"
        assert store.load_active(value.session.session_id) is not None
        store.clear_active(value.session.session_id, handle.execution_id)


def test_registration_rejects_non_verified_report_without_catalog_mutation(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path, "rejected-report")) as container:
        value = context()
        store = container.verification_execution_store
        store.register_context(value)
        assert store.claim(value.session.session_id, value.session.revision)
        report = _report(
            value,
            outcome=ValidationOutcome.REJECTED,
            cleanup_status="SUCCEEDED",
            report_id="vrp_rejected",
        )
        store.finalize(report)
        before = _catalog_counts(container)
        with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_VERIFIED"):
            container.register_verified_tool(_request(value.session.session_id, report.report_id))
        assert _catalog_counts(container) == before == (0, 0, 0)
        persisted = store.existing_report(value.session.session_id)
        assert persisted is not None and persisted.outcome is ValidationOutcome.REJECTED


def test_registration_rejects_unsuccessful_cleanup_without_catalog_mutation(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path, "failed-cleanup")) as container:
        value = context()
        store = container.verification_execution_store
        store.register_context(value)
        assert store.claim(value.session.session_id, value.session.revision)
        report = _report(
            value,
            outcome=ValidationOutcome.VERIFIED,
            cleanup_status="FAILED",
            report_id="vrp_cleanup_failed",
        )
        store.finalize(report)
        store.record_cleanup(value.session.session_id, "FAILED", "CLEANUP_FAILED")
        before = _catalog_counts(container)
        with pytest.raises(RegistrationError, match="VERIFICATION_CLEANUP_INCOMPLETE"):
            container.register_verified_tool(_request(value.session.session_id, report.report_id))
        assert _catalog_counts(container) == before == (0, 0, 0)
        persisted = store.existing_report(value.session.session_id)
        assert persisted is not None and persisted.cleanup_status == "FAILED"


def test_registration_succeeds_after_recoverable_verification_completion(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path, "recoverable")) as container:
        fixture = persist_handler_ready_registration_fixture(
            container=container, fixture_key="recoverable"
        )
        result = container.register_verified_tool(fixture.registration_input)
        assert result.version_number == 1
        assert result.status == "REGISTERED_INACTIVE"
        assert result.idempotent_replay is False
