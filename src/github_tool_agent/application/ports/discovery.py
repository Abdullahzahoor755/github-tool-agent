from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from github_tool_agent.domain.discovery.models import RepositoryCandidate, ToolRequirement
from github_tool_agent.domain.inspection.models import InspectionReport


class RequirementInterpreter(Protocol):
    def interpret(self, request: str) -> ToolRequirement: ...


class RepositorySearchPort(Protocol):
    def search_repositories(
        self,
        search_query: str,
        page: int,
        per_page: int,
        sort: str = "best-match",
        order: str = "desc",
    ) -> Sequence[RepositoryCandidate]: ...


class RepositoryInspectorPort(Protocol):
    def inspect(self, source_artifact_id: str, source_root: Path) -> InspectionReport: ...
