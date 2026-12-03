from __future__ import annotations

from github_tool_agent.application.commands.sandbox_operations import SandboxOperationsHandler
from github_tool_agent.application.ports.verification_execution import (
    VerificationExecutionContext,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.verification.errors import VerificationIntegrityError


class SandboxEnvironmentRevalidator:
    """Revalidates persisted sandbox ownership before trusted validator execution."""

    def __init__(self, operations: SandboxOperationsHandler) -> None:
        self.operations = operations

    def validate(self, context: VerificationExecutionContext) -> None:
        environment = context.environment
        sandbox = self.operations.get(environment.sandbox_session_id)
        labels = dict(sandbox.labels)
        required = {
            "github-tool-agent.sandbox-id": environment.sandbox_session_id,
            "github-tool-agent.workspace-id": environment.workspace_id,
            "github-tool-agent.workspace-reservation-id": environment.reservation_id,
            "github-tool-agent.verification-session-id": context.session.session_id,
            "github-tool-agent.verification-plan-digest": context.plan.digest,
            "github-tool-agent.build-job-id": context.session.build_job_id,
            "github-tool-agent.verification-pack-id": context.plan.pack_id,
            "github-tool-agent.verification-pack-version": context.plan.pack_version,
            "github-tool-agent.resource-purpose": "verification",
        }
        staging = environment.staging_evidence
        if (
            sandbox.state not in {SandboxState.READY, SandboxState.RUNNING}
            or sandbox.runtime_instance_id is None
            or str(sandbox.runtime_instance_id) != environment.runtime_id
            or str(sandbox.workspace_identifier) != environment.workspace_id
            or any(labels.get(key) != value for key, value in required.items())
            or staging.workspace_id != environment.workspace_id
            or staging.reservation_id != environment.reservation_id
            or staging.artifact_id != environment.build_artifact_id
            or staging.artifact_digest != context.artifact_digest
            or staging.observed_digest != context.artifact_digest
            or staging.build_plan_digest != context.plan.build_plan_digest
        ):
            raise VerificationIntegrityError("VERIFICATION_RUNTIME_OWNERSHIP_MISMATCH")
