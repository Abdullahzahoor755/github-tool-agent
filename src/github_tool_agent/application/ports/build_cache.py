from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True, slots=True)
class StoredBuildCache:
    relative_path: str
    digest: str
    size_bytes: int


class BuildCacheStore(Protocol):
    def seal(self, cache_key: str, source: Path) -> StoredBuildCache: ...
    def verify(self, relative_path: str, expected_digest: str) -> StoredBuildCache: ...
    def restore(
        self, relative_path: str, expected_digest: str, destination: Path
    ) -> StoredBuildCache: ...
    def remove(self, relative_path: str) -> None: ...
    def list_relative_paths(self) -> tuple[str, ...]: ...
