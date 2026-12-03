from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp


@dataclass(frozen=True, slots=True)
class DomainEvent:
    name: str
    aggregate_type: str
    aggregate_id: str
    occurred_at: Timestamp
    correlation_id: CorrelationId
    payload: dict[str, Any] = field(default_factory=dict)


EVENT_NAMES = frozenset(
    {
        "ToolDiscovered",
        "ToolInspectionRequested",
        "ToolInspectionFailed",
        "ToolApprovedForBuild",
        "ToolBuildStarted",
        "ToolBuildFailed",
        "ToolVerificationStarted",
        "ToolVerificationFailed",
        "ToolVerified",
        "ToolActivated",
        "ToolDisabled",
        "ToolQuarantined",
        "ToolDeprecated",
        "ToolRemoved",
        "AcquisitionStarted",
        "AcquisitionFailed",
        "AcquisitionCompleted",
    }
)
