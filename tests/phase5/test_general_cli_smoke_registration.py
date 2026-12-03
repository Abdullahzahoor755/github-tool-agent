from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.execution.admission import (
    AdmissionDecision,
    AdmissionPolicyVersion,
    RuntimeAdmissionEvaluator,
    RuntimeAdmissionId,
    RuntimeAdmissionInput,
)
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)

PLAN_DIGEST = "sha256:" + "a" * 64
FINGERPRINT = "sha256:" + "b" * 64
NOW = Timestamp(datetime(2026, 1, 3, tzinfo=UTC))


def test_smoke_verified_report_registers_and_is_admitted(tmp_path: Path) -> None:
    database = tmp_path / "smoke.db"
    settings = Settings(data_directory=tmp_path / "data", database_url=f"sqlite:///{database}")
    with build_container(settings) as container:
        fixture = persist_handler_ready_registration_fixture(
            container=container,
            fixture_key="smoke",
            pack_id="CLI_SMOKE",
            pack_version="v1",
        )
        execution = container.verification_execution_store.resolve(fixture.verification_session_id)
        assert execution is not None
        assert execution.plan.pack_id == "CLI_SMOKE"

        registered = container.register_verified_tool(fixture.registration_input)
        assert registered.status == "REGISTERED_INACTIVE"
        assert registered.verification_report_id == fixture.verification_report_id

        registration = SqlAlchemyToolCatalogStore(container.session_factory).by_request(
            fixture.registration_input.request_id
        )
        assert registration is not None
        evidence = registration.evidence
        version = registration.version
        tool = registration.tool
        request = SimpleNamespace(
            execution_request_id="exec_request_smoke",
            request_id="request_smoke",
            owner_id=tool.owner_id,
            request_fingerprint=FINGERPRINT,
            plan_digest=PLAN_DIGEST,
        )
        snapshot = SimpleNamespace(
            request_id=request.request_id,
            owner_id=tool.owner_id,
            tool_id=tool.tool_id,
            tool_version_id=version.tool_version_id,
            artifact_id=version.artifact_id,
            plan_digest=PLAN_DIGEST,
            verification_report_id=version.verification_report_id,
        )
        attempt = SimpleNamespace(
            execution_attempt_id="attempt_smoke",
            execution_request_id=request.execution_request_id,
            owner_id=tool.owner_id,
            tool_id=tool.tool_id,
            tool_version_id=version.tool_version_id,
            artifact_id=version.artifact_id,
            plan_digest=PLAN_DIGEST,
            status="PENDING_RUNTIME",
        )
        admission = RuntimeAdmissionEvaluator().evaluate(
            RuntimeAdmissionInput(
                attempt,
                request,
                snapshot,
                tool,
                version,
                evidence,
                version.status.value,
                PLAN_DIGEST,
                FINGERPRINT,
                evidence.digest,
                version.verification_report_digest,
            ),
            RuntimeAdmissionId("admission_smoke"),
            AdmissionPolicyVersion(),
            NOW,
        )
        assert admission.decision is AdmissionDecision.ADMITTED
        assert admission.failures == ()
        assert admission.verification_report_id == fixture.verification_report_id
