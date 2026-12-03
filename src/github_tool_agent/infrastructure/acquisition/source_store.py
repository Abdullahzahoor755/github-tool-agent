from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from github_tool_agent.domain.acquisition.source_models import InventoryEntry, ProvenanceManifest
from github_tool_agent.domain.shared.errors import SourceIntegrityError


class FileSystemSourceStore:
    def __init__(self, root: Path, temporary_root: Path) -> None:
        self.root = root.resolve()
        self.temporary_root = temporary_root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.temporary_root.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def staging_directory(self) -> Iterator[Path]:
        staging = Path(tempfile.mkdtemp(prefix="acquire-", dir=self.temporary_root))
        try:
            yield staging
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def finalize(
        self,
        staging: Path,
        owner: str,
        repository: str,
        commit_sha: str,
        provenance: ProvenanceManifest,
        inventory: Sequence[InventoryEntry],
    ) -> str:
        target = self._version_path(owner, repository, commit_sha)
        if target.exists():
            raise FileExistsError("Immutable source version already exists.")
        (staging / "provenance.json").write_text(
            json.dumps(asdict(provenance), sort_keys=True, separators=(",", ":"))
        )
        (staging / "inventory.json").write_text(
            json.dumps([asdict(item) for item in inventory], sort_keys=True, separators=(",", ":"))
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(staging, target)
        return target.relative_to(self.root).as_posix()

    def source_path(self, relative_location: str) -> Path:
        candidate = (self.root / relative_location).resolve()
        if not candidate.is_relative_to(self.root):
            raise SourceIntegrityError("Stored source path escaped its root.")
        return candidate / "source"

    def exists(self, owner: str, repository: str, commit_sha: str) -> bool:
        target = self._version_path(owner, repository, commit_sha)
        return (
            (target / "source").is_dir()
            and (target / "provenance.json").is_file()
            and (target / "inventory.json").is_file()
        )

    def _version_path(self, owner: str, repository: str, commit_sha: str) -> Path:
        def safe(value: str) -> str:
            return "".join(c.lower() for c in value if c.isalnum() or c in "-_.")

        components = (safe(owner), safe(repository), safe(commit_sha))
        if any(not item for item in components):
            raise SourceIntegrityError("Invalid source identity component.")
        return self.root / "github" / components[0] / components[1] / components[2]
