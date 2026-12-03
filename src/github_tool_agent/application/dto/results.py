from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class AcquisitionResult:
    acquisition_id: str
    repository_url: str
    stage: str
    correlation_id: str
    requested_at: datetime


@dataclass(frozen=True, slots=True)
class ToolResult:
    tool_id: str
    name: str
    status: str
    repository_url: str
    commit_sha: str
    metadata: dict[str, Any]
