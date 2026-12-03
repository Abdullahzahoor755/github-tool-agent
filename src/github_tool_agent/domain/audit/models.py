from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from github_tool_agent.domain.shared.value_objects import AuditEventId, CorrelationId, Timestamp


class ActorType(StrEnum):
    USER = "USER"
    AGENT = "AGENT"
    SYSTEM = "SYSTEM"
    ADMIN = "ADMIN"
    SCHEDULER = "SCHEDULER"


class AuditOutcome(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"


class Redactor(Protocol):
    def redact(self, value: Any) -> Any: ...


@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: AuditEventId
    correlation_id: CorrelationId
    actor_type: ActorType
    actor_identifier: str
    action: str
    resource_type: str
    resource_identifier: str
    timestamp: Timestamp
    outcome: AuditOutcome
    causation_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
