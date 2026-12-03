"""Pure, immutable runtime-admission decision domain."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from github_tool_agent.domain.catalog.models import RegistrationEvidence
from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import Timestamp

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class RuntimeAdmissionId(str):
    def __new__(cls, value: str) -> RuntimeAdmissionId:
        if not value or not value.strip():
            raise DomainError("RUNTIME_ADMISSION_ID_INVALID")
        return str.__new__(cls, value)


class AdmissionDecision(StrEnum):
    ADMITTED = "ADMITTED"
    REJECTED = "REJECTED"


class AdmissionFailureCode(StrEnum):
    ATTEMPT_NOT_PENDING_RUNTIME = "ATTEMPT_NOT_PENDING_RUNTIME"
    EXECUTION_REQUEST_MISMATCH = "EXECUTION_REQUEST_MISMATCH"
    OWNER_MISMATCH = "OWNER_MISMATCH"
    TOOL_MISMATCH = "TOOL_MISMATCH"
    TOOL_VERSION_MISMATCH = "TOOL_VERSION_MISMATCH"
    ARTIFACT_MISMATCH = "ARTIFACT_MISMATCH"
    PLAN_DIGEST_MISMATCH = "PLAN_DIGEST_MISMATCH"
    REQUEST_FINGERPRINT_MISMATCH = "REQUEST_FINGERPRINT_MISMATCH"
    TOOL_VERSION_NOT_REGISTERED = "TOOL_VERSION_NOT_REGISTERED"
    REGISTRATION_EVIDENCE_MISSING = "REGISTRATION_EVIDENCE_MISSING"
    REGISTRATION_EVIDENCE_INVALID = "REGISTRATION_EVIDENCE_INVALID"
    VERIFICATION_REPORT_MISMATCH = "VERIFICATION_REPORT_MISMATCH"
    REGISTRATION_NOT_INACTIVE = "REGISTRATION_NOT_INACTIVE"


@dataclass(frozen=True, slots=True)
class AdmissionFailure:
    code: AdmissionFailureCode
    message: str
    context: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.message or any(not key or not value for key, value in self.context):
            raise DomainError("ADMISSION_FAILURE_INVALID")


@dataclass(frozen=True, slots=True)
class AdmissionPolicyVersion:
    value: str = "runtime-admission/v1"

    def __post_init__(self) -> None:
        if not self.value or "/" not in self.value:
            raise DomainError("ADMISSION_POLICY_VERSION_INVALID")


@dataclass(frozen=True, slots=True)
class RuntimeAdmissionInput:
    attempt: Any
    request: Any
    snapshot: Any
    tool: Any
    tool_version: Any
    registration_evidence: RegistrationEvidence | None
    registration_status: str
    recomputed_plan_digest: str
    recomputed_request_fingerprint: str
    registration_evidence_digest: str
    verification_report_digest: str


@dataclass(frozen=True, slots=True)
class RuntimeAdmissionEvidence:
    runtime_admission_id: RuntimeAdmissionId
    execution_attempt_id: str
    execution_request_id: str
    owner_id: str
    tool_id: str
    tool_version_id: str
    artifact_id: str
    plan_digest: str
    request_fingerprint: str
    policy_version: AdmissionPolicyVersion
    decision: AdmissionDecision
    evaluated_at: Timestamp
    failures: tuple[AdmissionFailure, ...] = ()
    tool_registration_id: str = ""
    registration_evidence_digest: str = ""
    verification_report_id: str = ""
    verification_report_digest: str = ""

    def __post_init__(self) -> None:
        if (
            not self.execution_attempt_id
            or not self.execution_request_id
            or not self.owner_id
            or not self.tool_id
            or not self.tool_version_id
            or not self.artifact_id
            or not _DIGEST.fullmatch(self.plan_digest)
            or not _DIGEST.fullmatch(self.request_fingerprint)
        ):
            raise DomainError("RUNTIME_ADMISSION_EVIDENCE_INVALID")
        if self.decision is AdmissionDecision.ADMITTED and self.failures:
            raise DomainError("ADMITTED_EVIDENCE_HAS_FAILURES")
        if self.decision is AdmissionDecision.REJECTED and not self.failures:
            raise DomainError("REJECTED_EVIDENCE_HAS_NO_FAILURES")
        keys = [(failure.code, failure.context) for failure in self.failures]
        if len(keys) != len(set(keys)):
            raise DomainError("ADMISSION_FAILURES_NOT_UNIQUE")

    @property
    def digest(self) -> str:
        payload = asdict(self)
        payload["runtime_admission_id"] = str(self.runtime_admission_id)
        payload["policy_version"] = self.policy_version.value
        payload["decision"] = self.decision.value
        payload["evaluated_at"] = self.evaluated_at.value.isoformat()
        payload["failures"] = [
            {"code": failure.code.value, "message": failure.message, "context": failure.context}
            for failure in self.failures
        ]
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return "sha256:" + hashlib.sha256(encoded.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class RuntimeAdmissionEvaluator:
    def evaluate(
        self,
        input: RuntimeAdmissionInput,
        admission_id: RuntimeAdmissionId,
        policy_version: AdmissionPolicyVersion,
        evaluated_at: Timestamp,
    ) -> RuntimeAdmissionEvidence:
        failures: list[AdmissionFailure] = []

        def fail(code: AdmissionFailureCode, message: str) -> None:
            failures.append(AdmissionFailure(code, message))

        if getattr(input.attempt.status, "value", input.attempt.status) != "PENDING_RUNTIME":
            fail(
                AdmissionFailureCode.ATTEMPT_NOT_PENDING_RUNTIME,
                "execution attempt is not pending runtime",
            )
        if input.attempt.execution_request_id != input.request.execution_request_id:
            fail(
                AdmissionFailureCode.EXECUTION_REQUEST_MISMATCH,
                "attempt is bound to another request",
            )
        if input.snapshot.request_id != input.request.request_id:
            fail(
                AdmissionFailureCode.EXECUTION_REQUEST_MISMATCH,
                "snapshot is bound to another request",
            )
        if (
            input.attempt.owner_id != input.request.owner_id
            or input.snapshot.owner_id != input.request.owner_id
            or input.tool.owner_id != input.request.owner_id
        ):
            fail(AdmissionFailureCode.OWNER_MISMATCH, "authoritative owners do not match")
        if (
            input.snapshot.tool_id != input.tool.tool_id
            or input.attempt.tool_id != input.tool.tool_id
        ):
            fail(AdmissionFailureCode.TOOL_MISMATCH, "authoritative Tool identities do not match")
        if (
            input.snapshot.tool_version_id != input.tool_version.tool_version_id
            or input.attempt.tool_version_id != input.tool_version.tool_version_id
        ):
            fail(
                AdmissionFailureCode.TOOL_VERSION_MISMATCH,
                "authoritative ToolVersion identities do not match",
            )
        if (
            input.snapshot.artifact_id != input.tool_version.artifact_id
            or input.attempt.artifact_id != input.tool_version.artifact_id
        ):
            fail(
                AdmissionFailureCode.ARTIFACT_MISMATCH,
                "authoritative artifact identities do not match",
            )
        if (
            input.recomputed_plan_digest != input.request.plan_digest
            or input.snapshot.plan_digest != input.request.plan_digest
            or input.attempt.plan_digest != input.request.plan_digest
        ):
            fail(AdmissionFailureCode.PLAN_DIGEST_MISMATCH, "plan digests do not match")
        if input.request.request_fingerprint != input.recomputed_request_fingerprint:
            fail(
                AdmissionFailureCode.REQUEST_FINGERPRINT_MISMATCH,
                "request fingerprint does not match",
            )
        if input.registration_status != "REGISTERED_INACTIVE":
            fail(
                AdmissionFailureCode.REGISTRATION_NOT_INACTIVE,
                "ToolVersion registration is not inactive",
            )
        evidence = input.registration_evidence
        if evidence is None:
            fail(
                AdmissionFailureCode.REGISTRATION_EVIDENCE_MISSING,
                "registration evidence is missing",
            )
        else:
            if (
                evidence.digest != input.registration_evidence_digest
                or evidence.tool_id != input.tool.tool_id
                or evidence.tool_version_id != input.tool_version.tool_version_id
            ):
                fail(
                    AdmissionFailureCode.REGISTRATION_EVIDENCE_INVALID,
                    "registration evidence is invalid",
                )
            if (
                evidence.verification_report_id != input.snapshot.verification_report_id
                or evidence.verification_report_digest != input.verification_report_digest
            ):
                fail(
                    AdmissionFailureCode.VERIFICATION_REPORT_MISMATCH,
                    "verification report binding does not match",
                )

        decision = AdmissionDecision.REJECTED if failures else AdmissionDecision.ADMITTED
        return RuntimeAdmissionEvidence(
            admission_id,
            input.attempt.execution_attempt_id,
            input.request.execution_request_id,
            input.request.owner_id,
            input.tool.tool_id,
            input.tool_version.tool_version_id,
            input.tool_version.artifact_id,
            input.request.plan_digest,
            input.request.request_fingerprint,
            policy_version,
            decision,
            evaluated_at,
            tuple(failures),
            evidence.registration_id if evidence else "",
            evidence.digest if evidence else "",
            input.tool_version.verification_report_id,
            input.verification_report_digest,
        )
