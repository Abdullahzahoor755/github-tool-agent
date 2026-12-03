from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier, WorkspaceReservation
from github_tool_agent.domain.shared.errors import WorkspaceSafetyError


@dataclass(frozen=True, slots=True)
class BuildTreeLimits:
    maximum_files: int = 20_000
    maximum_total_bytes: int = 500 * 1024 * 1024
    maximum_file_bytes: int = 50 * 1024 * 1024
    maximum_depth: int = 30

    def __post_init__(self) -> None:
        if any(
            isinstance(value, bool) or value <= 0
            for value in (
                self.maximum_files,
                self.maximum_total_bytes,
                self.maximum_file_bytes,
                self.maximum_depth,
            )
        ):
            raise WorkspaceSafetyError("Build tree limits must be positive.")
        if self.maximum_file_bytes > self.maximum_total_bytes:
            raise WorkspaceSafetyError("Single-file limit exceeds the build tree limit.")


@dataclass(frozen=True, slots=True)
class BuildTreeCopyResult:
    file_count: int
    directory_count: int
    total_bytes: int
    content_digest: str


class WorkspaceStore(Protocol):
    def reserve(self, owner_id: str, purpose: str) -> WorkspaceReservation: ...
    def prepare_reserved(self, reservation: WorkspaceReservation) -> None: ...
    def validate_reservation(
        self, reservation: WorkspaceReservation, owner_id: str, purpose: str
    ) -> None: ...
    def attach_reservation(self, reservation: WorkspaceReservation, sandbox_id: str) -> None: ...
    def release_reservation(self, reservation: WorkspaceReservation) -> None: ...
    def release_attached_reservation(
        self,
        reservation_id: str,
        workspace_id: WorkspaceIdentifier,
        sandbox_id: str,
    ) -> None: ...
    def prepare(self, identifier: WorkspaceIdentifier, source: Path) -> None: ...
    def copy_source_to_build(
        self, identifier: WorkspaceIdentifier, limits: BuildTreeLimits
    ) -> BuildTreeCopyResult: ...
    def prepare_output_directories(
        self, identifier: WorkspaceIdentifier, relative_paths: tuple[str, ...]
    ) -> tuple[str, ...]: ...
    def host_path(self, identifier: WorkspaceIdentifier, component: str) -> Path: ...
    def remove(self, identifier: WorkspaceIdentifier) -> None: ...
    def list_identifiers(self) -> tuple[WorkspaceIdentifier, ...]: ...
