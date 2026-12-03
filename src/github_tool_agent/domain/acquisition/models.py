from __future__ import annotations

from dataclasses import dataclass, field

from github_tool_agent.domain.acquisition.lifecycle import (
    AcquisitionStage,
    ensure_acquisition_transition,
)
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    CorrelationId,
    RepositoryUrl,
    Timestamp,
    ToolId,
)


@dataclass(slots=True)
class AcquisitionSession:
    acquisition_id: AcquisitionId
    requested_repository_url: RepositoryUrl
    requester_identity: str
    requested_at: Timestamp
    started_at: Timestamp
    correlation_id: CorrelationId
    requested_capability: str | None = None
    stage: AcquisitionStage = AcquisitionStage.REQUESTED
    pinned_commit: CommitSha | None = None
    associated_tool_id: ToolId | None = None
    failure_code: str | None = None
    failure_message: str | None = None
    completed_at: Timestamp | None = None
    revision: int = 1
    attempt_count: int = 0
    retryable: bool = False
    failure_stage: str | None = None
    last_attempt_at: Timestamp | None = None
    events: list[DomainEvent] = field(default_factory=list, repr=False)

    @classmethod
    def start(
        cls,
        *,
        acquisition_id: AcquisitionId,
        repository_url: RepositoryUrl,
        requester_identity: str,
        requested_at: Timestamp,
        correlation_id: CorrelationId,
        requested_capability: str | None = None,
    ) -> AcquisitionSession:
        session = cls(
            acquisition_id,
            repository_url,
            requester_identity,
            requested_at,
            requested_at,
            correlation_id,
            requested_capability,
        )
        session.events.append(
            DomainEvent(
                "AcquisitionStarted",
                "AcquisitionSession",
                str(acquisition_id),
                requested_at,
                correlation_id,
                {"repository_url": str(repository_url)},
            )
        )
        return session

    def transition(self, target: AcquisitionStage, at: Timestamp) -> None:
        ensure_acquisition_transition(self.stage, target)
        self.stage = target
        if target in {
            AcquisitionStage.COMPLETED,
            AcquisitionStage.FAILED,
            AcquisitionStage.CANCELLED,
        }:
            self.completed_at = at
        event_name = {
            AcquisitionStage.COMPLETED: "AcquisitionCompleted",
            AcquisitionStage.FAILED: "AcquisitionFailed",
        }.get(target)
        if event_name:
            self.events.append(
                DomainEvent(
                    event_name,
                    "AcquisitionSession",
                    str(self.acquisition_id),
                    at,
                    self.correlation_id,
                )
            )

    def link_tool(self, tool_id: ToolId) -> None:
        if self.stage not in {
            AcquisitionStage.RESOLVED,
            AcquisitionStage.INSPECTING,
            AcquisitionStage.REGISTERING,
        }:
            from github_tool_agent.domain.shared.errors import InvalidAcquisitionTransition

            raise InvalidAcquisitionTransition(
                "Discovery metadata cannot be registered at this stage."
            )
        self.associated_tool_id = tool_id

    def pull_events(self) -> tuple[DomainEvent, ...]:
        events, self.events = tuple(self.events), []
        return events

    def record_failure(self, code: str, message: str, *, retryable: bool, at: Timestamp) -> None:
        failed_stage = self.stage.value
        if self.stage not in {
            AcquisitionStage.FAILED,
            AcquisitionStage.COMPLETED,
            AcquisitionStage.CANCELLED,
        }:
            self.transition(AcquisitionStage.FAILED, at)
        self.failure_code = code
        self.failure_message = message
        self.retryable = retryable
        self.failure_stage = failed_stage
        self.last_attempt_at = at
