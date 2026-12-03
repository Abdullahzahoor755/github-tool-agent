from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import (
    CommitSha,
    ContentDigest,
    CorrelationId,
    ImageDigest,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    SemanticVersion,
    Timestamp,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus, ensure_tool_transition


@dataclass(slots=True)
class RegisteredTool:
    tool_id: ToolId
    name: ToolName
    description: str
    repository_url: RepositoryUrl
    owner: RepositoryOwner
    repository_name: RepositoryName
    commit_sha: CommitSha
    detected_runtime: str
    license: LicenseIdentifier
    content_digest: ContentDigest
    created_at: Timestamp
    updated_at: Timestamp
    correlation_id: CorrelationId
    status: ToolLifecycleStatus = ToolLifecycleStatus.DISCOVERED
    declared_version: SemanticVersion | None = None
    image_digest: ImageDigest | None = None
    verification_at: Timestamp | None = None
    verification_expiry: Timestamp | None = None
    risk: RiskLevel = RiskLevel.UNKNOWN
    failure_reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    revision: int = 1
    events: list[DomainEvent] = field(default_factory=list, repr=False)

    @classmethod
    def discover(cls, **kwargs: Any) -> RegisteredTool:
        tool = cls(**kwargs)
        tool.events.append(tool._event("ToolDiscovered", tool.created_at))
        return tool

    @property
    def active(self) -> bool:
        return self.status is ToolLifecycleStatus.ACTIVE

    def transition(
        self,
        target: ToolLifecycleStatus,
        at: Timestamp,
        *,
        reason: str | None = None,
        verification_valid_for: timedelta | None = None,
    ) -> None:
        ensure_tool_transition(self.status, target)
        if target is ToolLifecycleStatus.ACTIVE and self.risk is RiskLevel.CRITICAL:
            raise DomainError("Critical-risk tools cannot be activated.")
        self.status, self.updated_at = target, at
        self.failure_reason = reason if target.name.endswith("FAILED") else None
        if target is ToolLifecycleStatus.VERIFIED:
            self.verification_at = at
            self.verification_expiry = (
                Timestamp(at.value + verification_valid_for) if verification_valid_for else None
            )
        names = {
            ToolLifecycleStatus.PENDING_INSPECTION: "ToolInspectionRequested",
            ToolLifecycleStatus.INSPECTION_FAILED: "ToolInspectionFailed",
            ToolLifecycleStatus.APPROVED_FOR_BUILD: "ToolApprovedForBuild",
            ToolLifecycleStatus.BUILDING: "ToolBuildStarted",
            ToolLifecycleStatus.BUILD_FAILED: "ToolBuildFailed",
            ToolLifecycleStatus.VERIFYING: "ToolVerificationStarted",
            ToolLifecycleStatus.VERIFICATION_FAILED: "ToolVerificationFailed",
            ToolLifecycleStatus.VERIFIED: "ToolVerified",
            ToolLifecycleStatus.ACTIVE: "ToolActivated",
            ToolLifecycleStatus.DISABLED: "ToolDisabled",
            ToolLifecycleStatus.QUARANTINED: "ToolQuarantined",
            ToolLifecycleStatus.DEPRECATED: "ToolDeprecated",
            ToolLifecycleStatus.REMOVED: "ToolRemoved",
        }
        if target in names:
            self.events.append(self._event(names[target], at, {"reason": reason} if reason else {}))

    def _event(
        self, name: str, at: Timestamp, payload: dict[str, Any] | None = None
    ) -> DomainEvent:
        return DomainEvent(
            name, "RegisteredTool", str(self.tool_id), at, self.correlation_id, payload or {}
        )

    def pull_events(self) -> tuple[DomainEvent, ...]:
        events, self.events = tuple(self.events), []
        return events

    def mark_pending_inspection(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.PENDING_INSPECTION, at)

    def mark_inspection_failed(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.INSPECTION_FAILED, at, reason=reason)

    def approve_for_build(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.APPROVED_FOR_BUILD, at)

    def mark_build_started(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.BUILDING, at)

    def mark_build_failed(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.BUILD_FAILED, at, reason=reason)

    def mark_pending_verification(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.PENDING_VERIFICATION, at)

    def mark_verification_started(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.VERIFYING, at)

    def mark_verification_failed(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.VERIFICATION_FAILED, at, reason=reason)

    def mark_verified(self, at: Timestamp, valid_for: timedelta) -> None:
        self.transition(ToolLifecycleStatus.VERIFIED, at, verification_valid_for=valid_for)

    def activate(self, at: Timestamp) -> None:
        self.transition(ToolLifecycleStatus.ACTIVE, at)

    def disable(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.DISABLED, at, reason=reason)

    def quarantine(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.QUARANTINED, at, reason=reason)

    def deprecate(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.DEPRECATED, at, reason=reason)

    def remove(self, at: Timestamp, reason: str) -> None:
        self.transition(ToolLifecycleStatus.REMOVED, at, reason=reason)
