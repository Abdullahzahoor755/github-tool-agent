from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    BuildArtifact,
    BuildNetworkMode,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.value_objects import Timestamp


@dataclass(frozen=True, slots=True)
class BuildNetworkEvidence:
    mode: BuildNetworkMode
    allowed_registries: tuple[str, ...]
    allowed_git_hosts: tuple[str, ...]
    enforcement: str
    passed: bool


class BuildNetworkController(Protocol):
    def prepare(
        self,
        runtime_id: str,
        mode: BuildNetworkMode,
        allowed_registries: tuple[str, ...],
        allowed_git_hosts: tuple[str, ...],
    ) -> BuildNetworkEvidence: ...

    def disable(self, runtime_id: str) -> BuildNetworkEvidence: ...


class BuildArtifactCollector(Protocol):
    def collect(
        self,
        job_id: str,
        workspace: WorkspaceIdentifier,
        declarations: tuple[ArtifactDeclaration, ...],
        at: Timestamp,
    ) -> tuple[BuildArtifact, ...]: ...
