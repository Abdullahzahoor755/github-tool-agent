from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from github_tool_agent.application.services.tool_registration import (
    RegisterVerifiedToolHandler,
    RegisterVerifiedToolRequest,
    RegistrationError,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import ValidationOutcome, VerificationReport
from tests.phase4.test_runtime_validation import context
from tests.phase4.test_verification_environment import NOW
from tests.phase5.test_tool_catalog_store import registration


class Executions:
    def __init__(self, value, report=None, active=None) -> None:
        self.value, self.report, self.active = value, report, active

    def resolve(self, _session):
        return self.value

    def existing_report(self, _session):
        return self.report

    def load_active(self, _session):
        return self.active


class Catalog:
    def by_request(self, _request):
        return None

    def by_report(self, _report):
        return None


class ReplayCatalog(Catalog):
    def __init__(self, item) -> None:
        self.item = item

    def by_request(self, _request):
        return self.item


def handler(executions):
    return RegisterVerifiedToolHandler(
        executions, Catalog(), lambda: None, SimpleNamespace(now=lambda: NOW), None
    )


def request() -> RegisterVerifiedToolRequest:
    return RegisterVerifiedToolRequest("vfs_1", "vrp_1", "safe-tool", "owner", "req-1")


def report(value, *, outcome=ValidationOutcome.VERIFIED, cleanup="SUCCEEDED"):
    item = value.session
    return VerificationReport(
        "vrp_1",
        1,
        item.session_id,
        "sbx_1",
        "wsp_1",
        "wrs_1",
        "bar_1",
        value.artifact_digest,
        value.plan.plan_id,
        value.plan.digest,
        value.plan.pack_id,
        value.plan.pack_version,
        (),
        outcome,
        (),
        NOW,
        NOW,
        cleanup,
    )


def test_registration_rejects_missing_report() -> None:
    value = context()
    with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_FOUND"):
        handler(Executions(value))(request())


@pytest.mark.parametrize(
    "outcome", [ValidationOutcome.REJECTED, ValidationOutcome.FAILED, ValidationOutcome.CANCELLED]
)
def test_registration_rejects_non_verified_report(outcome: ValidationOutcome) -> None:
    value = context()
    value.session.state = VerificationState.VERIFIED
    with pytest.raises(RegistrationError, match="VERIFICATION_REPORT_NOT_VERIFIED"):
        handler(Executions(value, report(value, outcome=outcome)))(request())


@pytest.mark.parametrize(
    "cleanup,active", [("FAILED", None), ("SUCCEEDED", ("run", "validator", None, None))]
)
def test_registration_rejects_unresolved_containment(cleanup: str, active) -> None:
    value = context()
    value.session.state = VerificationState.VERIFIED
    with pytest.raises(RegistrationError, match="VERIFICATION_CLEANUP_INCOMPLETE"):
        handler(Executions(value, report(value, cleanup=cleanup), active))(request())


def test_registration_rejects_plan_mismatch_before_catalog_write() -> None:
    value = context()
    value.session.state = VerificationState.VERIFIED
    altered = replace(report(value), plan_digest="sha256:" + "b" * 64)
    with pytest.raises(RegistrationError, match="VERIFICATION_NOT_REGISTERABLE"):
        handler(Executions(value, altered))(request())


@pytest.mark.parametrize(
    "changed",
    [
        {"verification_report_id": "other-report"},
        {"owner_id": "other-owner"},
        {"canonical_name": "other-tool"},
    ],
)
def test_request_replay_conflicts_fail_closed(changed: dict[str, str]) -> None:
    value = context()
    item = registration()
    incoming = replace(request(), **changed)
    service = RegisterVerifiedToolHandler(
        Executions(value), ReplayCatalog(item), lambda: None, SimpleNamespace(now=lambda: NOW), None
    )
    with pytest.raises(RegistrationError, match="REGISTRATION_REQUEST_CONFLICT"):
        service(incoming)
