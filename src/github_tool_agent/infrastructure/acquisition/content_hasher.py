from __future__ import annotations

import hashlib
import mimetypes
import os
from collections import Counter
from pathlib import Path

from github_tool_agent.domain.acquisition.source_models import (
    InventoryEntry,
    SourceInventorySummary,
)
from github_tool_agent.domain.shared.errors import SourceIntegrityError
from github_tool_agent.domain.shared.value_objects import ContentDigest


class CanonicalContentHasher:
    algorithm_version = 1

    def __init__(self, chunk_size: int = 1024 * 1024) -> None:
        self.chunk_size = chunk_size

    def hash_tree(
        self, root: Path
    ) -> tuple[ContentDigest, list[InventoryEntry], SourceInventorySummary]:
        files: list[Path] = []
        directories = 0
        for current, dirnames, filenames in os.walk(root, followlinks=False):
            base = Path(current)
            if base.is_symlink():
                raise SourceIntegrityError("Symlinks are not permitted in stored source.")
            directories += len(dirnames)
            for name in filenames:
                path = base / name
                if path.is_symlink() or not path.is_file():
                    raise SourceIntegrityError("Unsupported source entry.")
                files.append(path)
        files.sort(key=lambda p: p.relative_to(root).as_posix().encode())
        canonical = hashlib.sha256()
        entries: list[InventoryEntry] = []
        total = largest = executable = deepest = 0
        extensions: Counter[str] = Counter()
        for path in files:
            relative = path.relative_to(root).as_posix()
            size = path.stat().st_size
            file_hash = hashlib.sha256()
            canonical.update(relative.encode())
            canonical.update(b"\0")
            canonical.update(str(size).encode())
            canonical.update(b"\0")
            with path.open("rb") as stream:
                while chunk := stream.read(self.chunk_size):
                    file_hash.update(chunk)
                    canonical.update(chunk)
            canonical.update(b"\0")
            is_executable = bool(path.stat().st_mode & 0o111)
            extension = path.suffix.lower() or None
            if extension:
                extensions[extension] += 1
            entries.append(
                InventoryEntry(
                    relative,
                    "file",
                    size,
                    file_hash.hexdigest(),
                    is_executable,
                    extension=extension,
                    mime_type=mimetypes.guess_type(relative)[0],
                )
            )
            total += size
            largest = max(largest, size)
            deepest = max(deepest, len(Path(relative).parts))
            executable += int(is_executable)
        summary = SourceInventorySummary(
            len(files), directories, 0, total, largest, deepest, dict(extensions), executable
        )
        return ContentDigest(f"sha256:{canonical.hexdigest()}"), entries, summary
