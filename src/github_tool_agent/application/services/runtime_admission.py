"""Application orchestration for evaluating runtime admission."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace

from github_tool_agent.application.queries.execution_attempts import ExecutionAttemptQueryHandler
from github_tool_agent.application.services.execution_attempts import compute_request_fingerprint
from github_tool_agent.application.services.tool_execution_planning import compute_plan_digest
from github_tool_agent.domain.execution.admission import (
    AdmissionPolicyVersion,
    RuntimeAdmissionEvaluator,
    RuntimeAdmissionEvidence,
    RuntimeAdmissionId,
    RuntimeAdmissionInput,
)
from github_tool_agent.domain.shared.errors import ApplicationError
from github_tool_agent.domain.shared.value_objects import Timestamp


class RuntimeAdmissionInputAssemblyError(ApplicationError):
    code = "RUNTIME_ADMISSION_INPUT_ASSEMBLY_FAILED"


@dataclass(frozen=True, slots=True)
class EvaluateRuntimeAdmissionCommand:
    execution_attempt_id: str
    runtime_admission_id: RuntimeAdmissionId
    evaluated_at: Timestamp
    policy_version: AdmissionPolicyVersion = field(default_factory=AdmissionPolicyVersion)
    owner_id: str | None = None


@dataclass(frozen=True, slots=True)
class EvaluateRuntimeAdmissionHandler:
    attempts: ExecutionAttemptQueryHandler
    catalog: object
    evaluator: RuntimeAdmissionEvaluator

    def __call__(self, command: EvaluateRuntimeAdmissionCommand) -> RuntimeAdmissionEvidence:
        attempt = self.attempts.attempt(command.execution_attempt_id)
        if command.owner_id is not None and command.owner_id != attempt.owner_id:
            raise RuntimeAdmissionInputAssemblyError("RUNTIME_ADMISSION_NOT_FOUND")
        request = self.attempts.request(attempt.execution_request_id)
        snapshot = self.attempts.snapshot(request.request_id)
        metadata = self.catalog.version_by_number(snapshot.tool_id, snapshot.version_number)  # type: ignore[attr-defined]
        evidence = metadata.registration_evidence
        if evidence is None:
            raise RuntimeAdmissionInputAssemblyError("RUNTIME_ADMISSION_CATALOG_INTEGRITY_FAILED")
        tool = SimpleNamespace(tool_id=metadata.tool_id, owner_id=metadata.owner_id)
        version = SimpleNamespace(
            tool_version_id=metadata.tool_version_id,
            artifact_id=metadata.artifact_id,
            verification_report_id=metadata.verification_report_id,
        )
        recomputed_plan = compute_plan_digest(snapshot)  # type: ignore[arg-type]
        recomputed_fingerprint = compute_request_fingerprint(request.owner_id, snapshot)  # type: ignore[arg-type]
        assembled = RuntimeAdmissionInput(
            attempt,
            request,
            snapshot,
            tool,
            version,
            evidence,
            metadata.status,
            recomputed_plan,
            recomputed_fingerprint,
            evidence.digest,
            evidence.verification_report_digest,
        )
        return self.evaluator.evaluate(
            assembled, command.runtime_admission_id, command.policy_version, command.evaluated_at
        )
