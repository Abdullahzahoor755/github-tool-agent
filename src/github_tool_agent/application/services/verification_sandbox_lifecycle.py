from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.commands.create_sandbox import (
    CreateSandboxCommand,
    CreateSandboxHandler,
    SandboxResult,
)
from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.domain.sandbox.models import WorkspaceReservation
from github_tool_agent.domain.shared.errors import SandboxPolicyBlocked
from github_tool_agent.domain.verification.models import VerificationPlan, VerificationSession


@dataclass(frozen=True, slots=True)
class ApprovedVerificationSandbox:
    sandbox_id: str
    runtime_id: str
    runtime_image_digest: str


class VerificationSandboxLifecycle:
    """Composes the existing Phase 4.1 creation path; Docker remains behind that handler."""

    def __init__(
        self,
        creator: CreateSandboxHandler,
        operations: SandboxOperationsHandler,
        runtime_register: Callable[[ApprovedVerificationSandbox], None],
        runtime_unregister: Callable[[str], None],
    ) -> None:
        self.creator = creator
        self.operations = operations
        self.runtime_register = runtime_register
        self.runtime_unregister = runtime_unregister

    def create_and_register(
        self,
        session: VerificationSession,
        plan: VerificationPlan,
        prepared_workspace: WorkspaceReservation | None = None,
    ) -> ApprovedVerificationSandbox:
        result = self.creator(
            CreateSandboxCommand(
                tool_id=session.tool_id,
                requester=session.requested_by,
                correlation_id=str(session.correlation_id),
                idempotency_key=f"verification-sandbox-{session.session_id}",
                source_artifact_id=session.source_artifact_id,
                owner_build_job_id=session.build_job_id,
                owner_verification_session_id=session.session_id,
                verification_plan_digest=plan.digest,
                verification_pack_id=plan.pack_id,
                verification_pack_version=plan.pack_version,
                prepared_workspace=prepared_workspace,
            )
        )
        return self._approve_and_register(session, plan, result)

    def _approve_and_register(
        self, session: VerificationSession, plan: VerificationPlan, result: SandboxResult
    ) -> ApprovedVerificationSandbox:
        item = self.operations.get(result.sandbox_id)
        labels = dict(item.labels)
        required = {
            "github-tool-agent.verification-session-id": session.session_id,
            "github-tool-agent.verification-plan-digest": plan.digest,
            "github-tool-agent.build-job-id": session.build_job_id,
            "github-tool-agent.verification-pack-id": plan.pack_id,
            "github-tool-agent.verification-pack-version": plan.pack_version,
            "github-tool-agent.resource-purpose": "verification",
        }
        if (
            item.runtime_instance_id is None
            or result.image_digest != plan.runtime_image_digest
            or labels != {**labels, **required}
        ):
            self._destroy(result.sandbox_id)
            raise SandboxPolicyBlocked("Verification sandbox policy approval failed.")
        approved = ApprovedVerificationSandbox(
            result.sandbox_id, str(item.runtime_instance_id), result.image_digest
        )
        try:
            self.operations.start(SandboxOperationCommand(result.sandbox_id, session.requested_by))
        except Exception:
            self._destroy(result.sandbox_id)
            raise
        self.runtime_register(approved)
        return approved

    def cleanup(self, sandbox_id: str) -> None:
        try:
            self.operations.destroy(SandboxOperationCommand(sandbox_id))
        finally:
            self.runtime_unregister(sandbox_id)

    def _destroy(self, sandbox_id: str) -> None:
        try:
            self.operations.destroy(SandboxOperationCommand(sandbox_id))
        finally:
            self.runtime_unregister(sandbox_id)
