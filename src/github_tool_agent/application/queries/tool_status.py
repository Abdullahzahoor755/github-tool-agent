from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from github_tool_agent.application.ports.services import UnitOfWork
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus


@dataclass(frozen=True, slots=True)
class ToolStatusView:
    """Read-only lifecycle status for a tool that is not yet in the catalog."""

    tool_id: str
    name: str
    status: str
    risk: str
    failure_reason: str | None


@dataclass(frozen=True, slots=True)
class CatalogEmptyState:
    """Explain why a verified catalog is empty using registered tool and build evidence."""

    registered_tools: int
    pending_tools: int
    failed_tools: int
    blocked_tools: int
    pending: tuple[ToolStatusView, ...]

    @property
    def has_pending(self) -> bool:
        return bool(self.pending)

    def summary(self) -> str:
        if not self.pending:
            return (
                "No tools have been acquired yet. Discover or acquire a repository, then "
                "build, verify, and register it before it appears in the catalog."
            )
        awaiting = self.pending_tools - self.failed_tools - self.blocked_tools
        return (
            f"{self.pending_tools} tool(s) are not yet registered: "
            f"{self.failed_tools} failed, {self.blocked_tools} blocked, "
            f"{awaiting} awaiting build/verification."
        )


_FAILED_STATES = {"FAILED", "BUILD_FAILED", "INSPECTION_FAILED", "QUARANTINED"}
_BLOCKED_STATES = {"POLICY_BLOCKED", "BLOCKED"}


@dataclass(frozen=True, slots=True)
class ToolStatusQueryHandler:
    """Reads registered tool lifecycle status for operator-facing views."""

    uow_factory: Callable[[], UnitOfWork]

    def list_pending(self) -> tuple[ToolStatusView, ...]:
        return self.catalog_empty_state().pending

    def catalog_empty_state(self) -> CatalogEmptyState:
        catalog_states = {
            ToolLifecycleStatus.VERIFIED,
            ToolLifecycleStatus.ACTIVE,
            ToolLifecycleStatus.DISABLED,
            ToolLifecycleStatus.DEPRECATED,
        }
        with self.uow_factory() as uow:
            tools = tuple(uow.registered_tools.list_by_status())
            latest_failures = self._latest_build_failures(uow)
            pending = tuple(
                ToolStatusView(
                    tool_id=str(tool.tool_id),
                    name=str(tool.name),
                    status=tool.status.value,
                    risk=tool.risk.value,
                    failure_reason=tool.failure_reason or latest_failures.get(str(tool.tool_id)),
                )
                for tool in tools
                if tool.status not in catalog_states
            )
        failed = sum(1 for view in pending if view.status in _FAILED_STATES)
        blocked = sum(1 for view in pending if view.status in _BLOCKED_STATES)
        return CatalogEmptyState(
            registered_tools=sum(1 for tool in tools if tool.status in catalog_states),
            pending_tools=len(pending),
            failed_tools=failed,
            blocked_tools=blocked,
            pending=pending,
        )

    @staticmethod
    def _latest_build_failures(uow: Any) -> dict[str, str]:
        repository = getattr(uow, "build_jobs", None)
        list_all = getattr(repository, "list_all", None)
        if list_all is None:
            return {}
        latest: dict[str, tuple[tuple[int, float | str], str]] = {}
        for job in list_all():
            failure_code = getattr(job, "failure_code", None)
            if not failure_code:
                continue
            tool_id = str(getattr(job, "tool_id", ""))
            updated_at = ToolStatusQueryHandler._timestamp_key(getattr(job, "updated_at", None))
            previous = latest.get(tool_id)
            if previous is None or updated_at > previous[0]:
                latest[tool_id] = (updated_at, str(failure_code))
        return {tool_id: value[1] for tool_id, value in latest.items()}

    @staticmethod
    def _timestamp_key(value: Any) -> tuple[int, float | str]:
        """Return a comparable key for domain, raw, and legacy persisted timestamps."""
        raw = getattr(value, "value", value)
        if isinstance(raw, datetime):
            normalized = raw.replace(tzinfo=UTC) if raw.tzinfo is None else raw.astimezone(UTC)
            return (2, normalized.timestamp())
        if isinstance(raw, str):
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return (1, raw)
            normalized = (
                parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
            )
            return (2, normalized.timestamp())
        if isinstance(raw, int | float):
            return (2, float(raw))
        return (0, "")
