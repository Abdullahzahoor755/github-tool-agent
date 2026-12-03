from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from github_tool_agent.application.dto.results import ToolResult
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.shared.errors import (
    AcquisitionNotFoundError,
    DuplicateToolError,
    ToolNotFoundError,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    ContentDigest,
    CorrelationId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool


@dataclass(frozen=True, slots=True)
class RegisterDiscoveredToolCommand:
    acquisition_id: str
    tool_name: str
    description: str
    repository_url: str
    owner: str
    repository_name: str
    commit_sha: str
    detected_runtime: str
    license: str
    content_digest: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ChangeToolLifecycleCommand:
    tool_id: str
    requested_transition: ToolLifecycleStatus
    actor: str
    reason: str
    correlation_id: str


class RegisterDiscoveredToolHandler:
    def __init__(
        self, uow_factory: Callable[[], UnitOfWork], clock: Clock, ids: IdentifierGenerator
    ) -> None:
        self.uow_factory, self.clock, self.ids = uow_factory, clock, ids

    def __call__(self, c: RegisterDiscoveredToolCommand) -> ToolResult:
        now, url, commit, digest = (
            self.clock.now(),
            RepositoryUrl(c.repository_url),
            CommitSha(c.commit_sha),
            ContentDigest(c.content_digest),
        )
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(AcquisitionId(c.acquisition_id))
            if acquisition is None:
                raise AcquisitionNotFoundError("Acquisition was not found.")
            if uow.registered_tools.get_by_repository_and_commit(
                url, str(commit)
            ) or uow.registered_tools.exists_by_content_digest(digest):
                raise DuplicateToolError(
                    "This repository version or content is already registered."
                )
            tool_id = self.ids.new_tool_id()
            tool = RegisteredTool.discover(
                tool_id=tool_id,
                name=ToolName(c.tool_name),
                description=c.description,
                repository_url=url,
                owner=RepositoryOwner(c.owner),
                repository_name=RepositoryName(c.repository_name),
                commit_sha=commit,
                detected_runtime=c.detected_runtime,
                license=LicenseIdentifier(c.license),
                content_digest=digest,
                created_at=now,
                updated_at=now,
                correlation_id=acquisition.correlation_id,
                metadata=c.metadata,
            )
            acquisition.link_tool(tool_id)
            uow.registered_tools.add(tool)
            uow.acquisitions.save(acquisition)
            uow.audit_events.append(
                AuditEvent(
                    self.ids.new_audit_event_id(),
                    acquisition.correlation_id,
                    ActorType.AGENT,
                    "application",
                    "tool.discover",
                    "RegisteredTool",
                    str(tool_id),
                    now,
                    AuditOutcome.SUCCESS,
                )
            )
            uow.domain_events.append_many(tool.pull_events())
            uow.commit()
        return ToolResult(
            str(tool_id), str(tool.name), tool.status.value, str(url), str(commit), tool.metadata
        )


class ChangeToolLifecycleHandler:
    def __init__(
        self, uow_factory: Callable[[], UnitOfWork], clock: Clock, ids: IdentifierGenerator
    ) -> None:
        self.uow_factory, self.clock, self.ids = uow_factory, clock, ids

    def __call__(self, c: ChangeToolLifecycleCommand) -> ToolResult:
        now, correlation = self.clock.now(), CorrelationId(c.correlation_id)
        with self.uow_factory() as uow:
            tool = uow.registered_tools.get_by_id(ToolId(c.tool_id))
            if tool is None:
                raise ToolNotFoundError("Tool was not found.")
            tool.transition(c.requested_transition, now, reason=c.reason)
            uow.registered_tools.save(tool)
            uow.audit_events.append(
                AuditEvent(
                    self.ids.new_audit_event_id(),
                    correlation,
                    ActorType.AGENT,
                    c.actor,
                    "tool.lifecycle.change",
                    "RegisteredTool",
                    c.tool_id,
                    now,
                    AuditOutcome.SUCCESS,
                    metadata={"new_status": tool.status.value, "reason": c.reason},
                )
            )
            uow.domain_events.append_many(tool.pull_events())
            uow.commit()
        return ToolResult(
            c.tool_id,
            str(tool.name),
            tool.status.value,
            str(tool.repository_url),
            str(tool.commit_sha),
            tool.metadata,
        )
