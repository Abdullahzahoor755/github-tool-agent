from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Protocol

from github_tool_agent.application.ports.services import Clock, IdentifierGenerator
from github_tool_agent.application.services.tool_execution_planning import (
    ToolExecutionPlan,
    compute_plan_digest,
)
from github_tool_agent.domain.shared.errors import ToolExecutionPlanningError


class ExecutionAttemptStatus(StrEnum):
    PENDING_RUNTIME = "PENDING_RUNTIME"


@dataclass(frozen=True, slots=True)
class ExecutionPlanSnapshot:
    plan_digest: str
    request_id: str
    owner_id: str
    tool_id: str
    tool_version_id: str
    version_number: int
    artifact_id: str
    artifact_digest: str
    verification_report_id: str
    selection_policy: str
    descriptor_id: str
    descriptor_digest: str
    entrypoint: str
    arguments: tuple[tuple[str, object], ...]
    secret_bindings: tuple[tuple[str, str], ...]
    network_policy: str
    timeout_seconds: int
    workspace_policy: str
    canonical_name: str = ""
    source_identity: str = ""
    registration_digest: str = ""

    @classmethod
    def from_plan(cls, plan: ToolExecutionPlan) -> ExecutionPlanSnapshot:
        return cls(**asdict(plan))


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    execution_request_id: str
    request_id: str
    owner_id: str
    request_fingerprint: str
    plan_digest: str
    created_at: str


@dataclass(frozen=True, slots=True)
class ExecutionAttempt:
    execution_attempt_id: str
    execution_request_id: str
    owner_id: str
    tool_id: str
    tool_version_id: str
    artifact_id: str
    plan_digest: str
    status: ExecutionAttemptStatus
    attempt_number: int
    created_at: str


@dataclass(frozen=True, slots=True)
class CreateExecutionAttemptRequest:
    request_id: str
    owner_id: str
    plan: ToolExecutionPlan


@dataclass(frozen=True, slots=True)
class CreateExecutionAttemptResult:
    execution_request: ExecutionRequest
    execution_attempt: ExecutionAttempt
    replay: bool


class ExecutionAttemptStore(Protocol):
    def create(
        self, request: ExecutionRequest, snapshot: ExecutionPlanSnapshot, attempt_id: str
    ) -> CreateExecutionAttemptResult: ...
    def by_request(self, request_id: str) -> CreateExecutionAttemptResult | None: ...


@dataclass(frozen=True, slots=True)
class CreateExecutionAttemptHandler:
    store: ExecutionAttemptStore
    clock: Clock
    ids: IdentifierGenerator
    catalog: object | None = None

    def __call__(self, request: CreateExecutionAttemptRequest) -> CreateExecutionAttemptResult:
        plan = request.plan
        if request.owner_id != plan.owner_id:
            raise ToolExecutionPlanningError("EXECUTION_PLAN_BINDING_INVALID")
        if compute_plan_digest(plan) != plan.plan_digest:
            raise ToolExecutionPlanningError("EXECUTION_PLAN_INTEGRITY_FAILED")
        if self.catalog is not None:
            try:
                metadata = self.catalog.version_by_number(plan.tool_id, plan.version_number)  # type: ignore[attr-defined]
            except Exception as error:
                raise ToolExecutionPlanningError("EXECUTION_PLAN_BINDING_INVALID") from error
            if (
                metadata.tool_id != plan.tool_id
                or metadata.tool_version_id != plan.tool_version_id
                or metadata.status != "REGISTERED_INACTIVE"
                or metadata.artifact_id != plan.artifact_id
                or metadata.artifact_digest != plan.artifact_digest
                or metadata.verification_report_id != plan.verification_report_id
                or metadata.verification_outcome != "VERIFIED"
                or metadata.canonical_name != plan.canonical_name
                or metadata.source_identity != plan.source_identity
                or metadata.registration_digest != plan.registration_digest
                or metadata.registration_evidence is None
                or metadata.registration_evidence.tool_id != plan.tool_id
                or metadata.registration_evidence.tool_version_id != plan.tool_version_id
                or metadata.registration_evidence.verification_report_id
                != plan.verification_report_id
                or metadata.registration_evidence.artifact_id != plan.artifact_id
                or metadata.registration_evidence.artifact_digest != plan.artifact_digest
                or metadata.registration_owner_id != plan.owner_id
            ):
                raise ToolExecutionPlanningError("EXECUTION_PLAN_BINDING_INVALID")
        fingerprint = _fingerprint(request.owner_id, plan)
        existing = self.store.by_request(request.request_id)
        if existing is not None:
            if existing.execution_request.request_fingerprint != fingerprint:
                raise ToolExecutionPlanningError("EXECUTION_REQUEST_CONFLICT")
            return CreateExecutionAttemptResult(
                existing.execution_request, existing.execution_attempt, True
            )
        now = self.clock.now().value.isoformat()
        durable = ExecutionRequest(
            str(self.ids.new_execution_id()),
            request.request_id,
            request.owner_id,
            fingerprint,
            plan.plan_digest,
            now,
        )
        return self.store.create(
            durable, ExecutionPlanSnapshot.from_plan(plan), str(self.ids.new_execution_id())
        )


def _fingerprint(owner_id: str, plan: ToolExecutionPlan) -> str:
    payload = {"owner_id": owner_id, **asdict(plan)}
    payload.pop("request_id", None)
    payload.pop("plan_digest", None)
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
    )


def compute_request_fingerprint(owner_id: str, plan: ToolExecutionPlan) -> str:
    """Public adapter for the authoritative Phase 5 request fingerprint."""
    return _fingerprint(owner_id, plan)
