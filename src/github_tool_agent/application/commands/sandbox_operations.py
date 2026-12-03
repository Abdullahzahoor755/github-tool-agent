from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.commands.create_sandbox import SandboxResult
from github_tool_agent.application.ports.sandbox_runtime import SandboxRuntime
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import RuntimeEvidence, RuntimeImage, SandboxSession
from github_tool_agent.domain.shared.errors import (
    GitHubToolAgentError,
    SandboxNotFoundError,
    SandboxPolicyError,
)


@dataclass(frozen=True, slots=True)
class SandboxOperationCommand:
    sandbox_id: str
    actor: str = "system"


class SandboxOperationsHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        runtime: SandboxRuntime,
        workspaces: WorkspaceStore,
        clock: Clock,
        stop_timeout: int,
        ids: IdentifierGenerator,
    ) -> None:
        self.uow_factory, self.runtime, self.workspaces = uow_factory, runtime, workspaces
        self.clock, self.stop_timeout = clock, stop_timeout
        self.ids = ids

    def get(self, sandbox_id: str) -> SandboxSession:
        with self.uow_factory() as uow:
            item = uow.sandboxes.get_by_id(sandbox_id)
        if item is None:
            raise SandboxNotFoundError("Sandbox session was not found.")
        return item

    def list(self) -> tuple[SandboxSession, ...]:
        with self.uow_factory() as uow:
            return tuple(uow.sandboxes.list_all())

    def evidence(self, sandbox_id: str) -> tuple[RuntimeEvidence, ...]:
        with self.uow_factory() as uow:
            return tuple(uow.sandboxes.list_evidence(sandbox_id))

    def images(self) -> tuple[RuntimeImage, ...]:
        with self.uow_factory() as uow:
            return tuple(uow.sandbox_images.list_all())

    def start(self, command: SandboxOperationCommand) -> SandboxResult:
        item = self.get(command.sandbox_id)
        if item.runtime_instance_id is None:
            raise SandboxPolicyError("Sandbox has no managed runtime instance.")
        item.transition(SandboxState.STARTING, self.clock.now())
        self._save(item, command.actor, "sandbox.starting", AuditOutcome.SUCCESS)
        try:
            self.runtime.start(str(item.runtime_instance_id))
        except GitHubToolAgentError as error:
            item.fail(self.clock.now(), error.code, error.safe_message, error.retryable)
            self._save(item, command.actor, "sandbox.start_failed", AuditOutcome.FAILURE)
            raise
        item.transition(SandboxState.RUNNING, self.clock.now())
        self._save(item, command.actor, "sandbox.started", AuditOutcome.SUCCESS)
        return self._result(item)

    def stop(self, command: SandboxOperationCommand) -> SandboxResult:
        item = self.get(command.sandbox_id)
        if item.runtime_instance_id is None:
            raise SandboxPolicyError("Sandbox has no managed runtime instance.")
        item.transition(SandboxState.STOPPING, self.clock.now())
        self._save(item, command.actor, "sandbox.stopping", AuditOutcome.SUCCESS)
        try:
            self.runtime.stop(str(item.runtime_instance_id), self.stop_timeout)
        except GitHubToolAgentError as error:
            item.fail(self.clock.now(), error.code, error.safe_message, error.retryable)
            self._save(item, command.actor, "sandbox.stop_failed", AuditOutcome.FAILURE)
            raise
        item.transition(SandboxState.STOPPED, self.clock.now())
        self._save(item, command.actor, "sandbox.stopped", AuditOutcome.SUCCESS)
        return self._result(item)

    def destroy(self, command: SandboxOperationCommand) -> SandboxResult:
        item = self.get(command.sandbox_id)
        if item.state in {SandboxState.DESTROYED, SandboxState.POLICY_BLOCKED}:
            return self._result(item)
        if item.state is SandboxState.RUNNING:
            self.stop(command)
            item = self.get(command.sandbox_id)
        item.transition(SandboxState.DESTROYING, self.clock.now())
        self._save(item, command.actor, "sandbox.destroying", AuditOutcome.SUCCESS)
        try:
            if item.runtime_instance_id:
                self.runtime.remove(str(item.runtime_instance_id), True)
            reservation_id = dict(item.labels).get("github-tool-agent.workspace-reservation-id")
            if reservation_id:
                self.workspaces.release_attached_reservation(
                    reservation_id,
                    item.workspace_identifier,
                    str(item.sandbox_id),
                )
            else:
                self.workspaces.remove(item.workspace_identifier)
        except GitHubToolAgentError:
            item.transition(SandboxState.CLEANUP_FAILED, self.clock.now())
            self._save(item, command.actor, "sandbox.cleanup_failed", AuditOutcome.FAILURE)
            raise
        item.transition(SandboxState.DESTROYED, self.clock.now())
        self._save(item, command.actor, "sandbox.destroyed", AuditOutcome.SUCCESS)
        return self._result(item)

    def _save(
        self,
        item: SandboxSession,
        actor: str,
        action: str,
        outcome: AuditOutcome,
    ) -> None:
        with self.uow_factory() as uow:
            uow.sandboxes.save(item)
            uow.domain_events.append_many(item.pull_events())
            uow.audit_events.append(
                AuditEvent(
                    self.ids.new_audit_event_id(),
                    item.correlation_id,
                    ActorType.AGENT,
                    actor,
                    action,
                    "SandboxSession",
                    str(item.sandbox_id),
                    self.clock.now(),
                    outcome,
                    metadata={"state": item.state.value, "tool_id": item.tool_id},
                )
            )
            uow.commit()

    @staticmethod
    def _result(item: SandboxSession) -> SandboxResult:
        return SandboxResult(
            str(item.sandbox_id),
            item.tool_id,
            item.source_artifact_id,
            item.state.value,
            item.runtime_backend.value,
            str(item.runtime_instance_id) if item.runtime_instance_id else None,
            str(item.base_image_reference),
            str(item.base_image_digest),
            str(item.policy_id),
            str(item.policy_version),
        )
