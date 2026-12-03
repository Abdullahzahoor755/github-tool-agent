from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from github_tool_agent.domain.verification.registry import FixtureDefinition


@dataclass(frozen=True, slots=True)
class MaterializedFixture:
    fixture_id: str
    version: str
    relative_path: str
    digest: str
    size_bytes: int


class TrustedFixtureMaterializer(Protocol):
    def materialize(self, sandbox_id: str, fixture: FixtureDefinition) -> MaterializedFixture: ...
    def cleanup(self, sandbox_id: str) -> None: ...
