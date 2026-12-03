from __future__ import annotations

from typing import Protocol

from github_tool_agent.domain.verification.models import (
    VerificationOutputEvidence,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
)


class VerificationOutputCollector(Protocol):
    def collect(
        self,
        session: VerificationSession,
        plan: VerificationPlan,
        step: VerificationStep,
        sandbox_id: str,
    ) -> tuple[VerificationOutputEvidence, ...]: ...
