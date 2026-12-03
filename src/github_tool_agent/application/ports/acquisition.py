from __future__ import annotations

from collections.abc import Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Protocol

from github_tool_agent.domain.acquisition.source_models import (
    CommitMetadata,
    InventoryEntry,
    ProvenanceManifest,
    RepositoryMetadata,
    SourceInventorySummary,
)
from github_tool_agent.domain.shared.value_objects import ContentDigest


class GitHubRepositoryPort(Protocol):
    def get_repository(self, owner: str, repository: str) -> RepositoryMetadata: ...
    def resolve_reference(self, owner: str, repository: str, reference: str) -> str: ...
    def get_commit(self, owner: str, repository: str, commit_sha: str) -> CommitMetadata: ...
    def download_archive(
        self, owner: str, repository: str, commit_sha: str, destination: Path
    ) -> tuple[ContentDigest, int]: ...


class ArchiveExtractorPort(Protocol):
    def extract(self, archive: Path, destination: Path) -> None: ...


class ContentHasherPort(Protocol):
    def hash_tree(
        self, root: Path
    ) -> tuple[ContentDigest, Sequence[InventoryEntry], SourceInventorySummary]: ...


class SourceStorePort(Protocol):
    def staging_directory(self) -> AbstractContextManager[Path]: ...
    def finalize(
        self,
        staging: Path,
        owner: str,
        repository: str,
        commit_sha: str,
        provenance: ProvenanceManifest,
        inventory: Sequence[InventoryEntry],
    ) -> str: ...
    def source_path(self, relative_location: str) -> Path: ...
    def exists(self, owner: str, repository: str, commit_sha: str) -> bool: ...


class AcquisitionLockPort(Protocol):
    def acquire(
        self, owner: str, repository: str, commit_sha: str
    ) -> AbstractContextManager[None]: ...
