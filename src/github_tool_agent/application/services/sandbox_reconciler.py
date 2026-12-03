from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from github_tool_agent.application.ports.sandbox_runtime import SandboxRuntime
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.value_objects import CorrelationId


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    dry_run: bool
    expired: tuple[str, ...]
    missing_runtime: tuple[str, ...]
    removed_orphans: tuple[str, ...]
    stale_workspaces: tuple[str, ...]


class SandboxReconciler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        runtime: SandboxRuntime,
        workspaces: WorkspaceStore,
        clock: Clock,
        ids: IdentifierGenerator,
    ) -> None:
        self.uow_factory, self.runtime, self.workspaces, self.clock = (
            uow_factory,
            runtime,
            workspaces,
            clock,
        )
        self.ids = ids

    def reconcile(self, dry_run: bool = False) -> ReconciliationResult:
        with self.uow_factory() as uow:
            sessions = tuple(uow.sandboxes.list_active())
        managed = {str(item.runtime_id): item for item in self.runtime.list_managed()}
        known_runtime = {
            str(item.runtime_instance_id) for item in sessions if item.runtime_instance_id
        }
        expired, missing, orphans = [], [], []
        now = self.clock.now()
        for item in sessions:
            if now.value - item.created_at.value > timedelta(seconds=int(item.lifetime.value)):
                expired.append(str(item.sandbox_id))
                if not dry_run:
                    if item.runtime_instance_id:
                        self.runtime.remove(str(item.runtime_instance_id), True)
                    self.workspaces.remove(item.workspace_identifier)
                    item.block(now, "SANDBOX_EXPIRED", "Sandbox exceeded its maximum lifetime.")
                    with self.uow_factory() as uow:
                        uow.sandboxes.save(item)
                        uow.domain_events.append_many(
                            (
                                DomainEvent(
                                    "SandboxExpired",
                                    "SandboxSession",
                                    str(item.sandbox_id),
                                    now,
                                    item.correlation_id,
                                    {"tool_id": item.tool_id},
                                ),
                                *item.pull_events(),
                            )
                        )
                        self._audit(
                            uow,
                            str(item.sandbox_id),
                            item.correlation_id,
                            "sandbox.expired",
                            AuditOutcome.SUCCESS,
                        )
                        uow.commit()
            elif item.runtime_instance_id and str(item.runtime_instance_id) not in managed:
                missing.append(str(item.sandbox_id))
                if not dry_run:
                    item.block(
                        now,
                        "RUNTIME_RESOURCE_MISSING",
                        "Managed runtime resource is missing.",
                    )
                    with self.uow_factory() as uow:
                        uow.sandboxes.save(item)
                        uow.domain_events.append_many(item.pull_events())
                        self._audit(
                            uow,
                            str(item.sandbox_id),
                            item.correlation_id,
                            "sandbox.runtime_missing",
                            AuditOutcome.FAILURE,
                        )
                        uow.commit()
        for runtime_id in sorted(set(managed) - known_runtime):
            orphans.append(runtime_id)
            if not dry_run:
                self.runtime.remove(runtime_id, True)
                self._audit_orphan(runtime_id, "sandbox.orphan_removed")
        known_workspaces = {str(item.workspace_identifier) for item in sessions}
        stale = tuple(
            str(item)
            for item in self.workspaces.list_identifiers()
            if str(item) not in known_workspaces
        )
        if not dry_run:
            from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier

            for identifier in stale:
                self.workspaces.remove(WorkspaceIdentifier(identifier))
                self._audit_orphan(identifier, "sandbox.stale_workspace_removed")
        return ReconciliationResult(dry_run, tuple(expired), tuple(missing), tuple(orphans), stale)

    def _audit_orphan(self, resource_id: str, action: str) -> None:
        with self.uow_factory() as uow:
            self._audit(
                uow,
                resource_id,
                self.ids.new_correlation_id(),
                action,
                AuditOutcome.SUCCESS,
            )
            uow.commit()

    def _audit(
        self,
        uow: UnitOfWork,
        resource_id: str,
        correlation_id: CorrelationId,
        action: str,
        outcome: AuditOutcome,
    ) -> None:
        uow.audit_events.append(
            AuditEvent(
                self.ids.new_audit_event_id(),
                correlation_id,
                ActorType.SCHEDULER,
                "sandbox-reconciler",
                action,
                "SandboxSession",
                resource_id,
                self.clock.now(),
                outcome,
                metadata={"managed_resource": True},
            )
        )
