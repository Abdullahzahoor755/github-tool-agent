from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from github_tool_agent.application.ports.verification_runtime import VerificationExecutionHandle
from github_tool_agent.application.services.verification_environment import (
    PreparedVerificationEnvironment,
)
from github_tool_agent.domain.verification.models import VerificationPlan, VerificationSession
from github_tool_agent.domain.verification.validation import (
    ValidatorEvidence,
    VerificationReport,
)


@dataclass(frozen=True, slots=True)
class VerificationExecutionContext:
    session: VerificationSession
    environment: PreparedVerificationEnvironment
    plan: VerificationPlan
    artifact_digest: str


class VerificationExecutionStore(Protocol):
    def resolve(self, session_id: str) -> VerificationExecutionContext | None: ...
    def existing_report(self, session_id: str) -> VerificationReport | None: ...
    def claim(self, session_id: str, expected_revision: int) -> bool: ...
    def save_session(self, session: VerificationSession) -> None: ...
    def append_evidence(self, session_id: str, evidence: ValidatorEvidence) -> None: ...
    def finalize(self, report: VerificationReport) -> None: ...
    def record_cleanup(self, session_id: str, status: str, failure_code: str | None) -> None: ...
    def record_active(self, session_id: str, handle: VerificationExecutionHandle) -> None: ...
    def record_cancellation(self, session_id: str, at: str) -> None: ...
    def clear_active(self, session_id: str, execution_id: str) -> None: ...
    def load_active(self, session_id: str) -> tuple[str, str, str | None, str | None] | None: ...


class VerificationEnvironmentRevalidator(Protocol):
    def validate(self, context: VerificationExecutionContext) -> None: ...
