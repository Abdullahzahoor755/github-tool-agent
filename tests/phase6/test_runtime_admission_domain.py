from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from github_tool_agent.domain.catalog.models import RegistrationEvidence, Tool, ToolVersion
from github_tool_agent.domain.execution.admission import (
    AdmissionDecision,
    AdmissionFailure,
    AdmissionFailureCode,
    AdmissionPolicyVersion,
    RuntimeAdmissionEvaluator,
    RuntimeAdmissionEvidence,
    RuntimeAdmissionId,
    RuntimeAdmissionInput,
)
from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import Timestamp


def _input(**changes):
    now = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
    tool = Tool("tool_1", "owner_1", "source_1", "admission-tool", "admission-tool", now)
    version = ToolVersion(
        "version_1",
        tool.tool_id,
        1,
        "artifact_1",
        "sha256:" + "1" * 64,
        "build_1",
        "snapshot_1",
        "session_1",
        "report_1",
        "sha256:" + "2" * 64,
        "plan_1",
        "v1",
        now,
    )
    evidence = RegistrationEvidence(
        "registration_1",
        "request_1",
        tool.tool_id,
        version.tool_version_id,
        version.verification_session_id,
        version.verification_report_id,
        version.verification_report_digest,
        version.artifact_id,
        version.artifact_digest,
        version.build_job_id,
        version.source_snapshot_id,
        tool.owner_id,
        "catalog-v1",
        now,
    )
    request = SimpleNamespace(
        execution_request_id="exec_request_1",
        request_id="request_1",
        owner_id="owner_1",
        request_fingerprint="sha256:" + "3" * 64,
        plan_digest="sha256:" + "4" * 64,
    )
    snapshot = SimpleNamespace(
        request_id="request_1",
        owner_id="owner_1",
        tool_id=tool.tool_id,
        tool_version_id=version.tool_version_id,
        artifact_id=version.artifact_id,
        plan_digest=request.plan_digest,
        verification_report_id=version.verification_report_id,
    )
    attempt = SimpleNamespace(
        execution_attempt_id="attempt_1",
        execution_request_id=request.execution_request_id,
        owner_id="owner_1",
        tool_id=tool.tool_id,
        tool_version_id=version.tool_version_id,
        artifact_id=version.artifact_id,
        plan_digest=request.plan_digest,
        status="PENDING_RUNTIME",
    )
    values = dict(
        attempt=attempt,
        request=request,
        snapshot=snapshot,
        tool=tool,
        tool_version=version,
        registration_evidence=evidence,
        registration_status="REGISTERED_INACTIVE",
        recomputed_plan_digest=request.plan_digest,
        recomputed_request_fingerprint=request.request_fingerprint,
        registration_evidence_digest=evidence.digest,
        verification_report_digest=version.verification_report_digest,
    )
    values.update(changes)
    return RuntimeAdmissionInput(**values)


def _evaluate(value):
    return RuntimeAdmissionEvaluator().evaluate(
        value,
        RuntimeAdmissionId("admission_1"),
        AdmissionPolicyVersion(),
        Timestamp(datetime(2026, 1, 2, tzinfo=UTC)),
    )


def test_valid_pending_runtime_execution_is_admitted() -> None:
    result = _evaluate(_input())
    assert result.decision is AdmissionDecision.ADMITTED
    assert result.failures == ()


def test_non_pending_runtime_attempt_is_rejected() -> None:
    result = _evaluate(
        _input(attempt=SimpleNamespace(**{**vars(_input().attempt), "status": "DONE"}))
    )
    assert AdmissionFailureCode.ATTEMPT_NOT_PENDING_RUNTIME in {
        failure.code for failure in result.failures
    }


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("owner_id", AdmissionFailureCode.OWNER_MISMATCH),
        ("tool_id", AdmissionFailureCode.TOOL_MISMATCH),
        ("tool_version_id", AdmissionFailureCode.TOOL_VERSION_MISMATCH),
        ("artifact_id", AdmissionFailureCode.ARTIFACT_MISMATCH),
    ],
)
def test_binding_mismatch_is_rejected(field, code) -> None:
    base = _input()
    attempt = vars(base.attempt).copy()
    attempt[field] = "different"
    result = _evaluate(_input(attempt=SimpleNamespace(**attempt)))
    assert code in {failure.code for failure in result.failures}


def test_plan_digest_mismatch_is_rejected() -> None:
    result = _evaluate(_input(recomputed_plan_digest="sha256:" + "9" * 64))
    assert AdmissionFailureCode.PLAN_DIGEST_MISMATCH in {
        failure.code for failure in result.failures
    }


def test_request_fingerprint_mismatch_is_rejected() -> None:
    result = _evaluate(_input(recomputed_request_fingerprint="sha256:" + "9" * 64))
    assert AdmissionFailureCode.REQUEST_FINGERPRINT_MISMATCH in {
        failure.code for failure in result.failures
    }


def test_missing_registration_evidence_is_rejected() -> None:
    result = _evaluate(_input(registration_evidence=None))
    assert AdmissionFailureCode.REGISTRATION_EVIDENCE_MISSING in {
        failure.code for failure in result.failures
    }


def test_admission_evidence_invariants_and_digest_determinism() -> None:
    result = _evaluate(_input())
    assert result.digest == _evaluate(_input()).digest
    with pytest.raises(DomainError, match="ADMITTED_EVIDENCE_HAS_FAILURES"):
        RuntimeAdmissionEvidence(
            result.runtime_admission_id,
            result.execution_attempt_id,
            result.execution_request_id,
            result.owner_id,
            result.tool_id,
            result.tool_version_id,
            result.artifact_id,
            result.plan_digest,
            result.request_fingerprint,
            result.policy_version,
            AdmissionDecision.ADMITTED,
            result.evaluated_at,
            (result.failures[0],)
            if result.failures
            else (AdmissionFailure(AdmissionFailureCode.OWNER_MISMATCH, "owner mismatch"),),
        )


def test_failure_order_is_deterministic() -> None:
    result = _evaluate(
        _input(registration_status="REVOKED", recomputed_plan_digest="sha256:" + "9" * 64)
    )
    assert [failure.code for failure in result.failures] == [
        AdmissionFailureCode.PLAN_DIGEST_MISMATCH,
        AdmissionFailureCode.REGISTRATION_NOT_INACTIVE,
    ]
