from __future__ import annotations

import os
import shutil
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from github_tool_agent.domain.shared.errors import UnsafeArchiveError


@dataclass(frozen=True, slots=True)
class ExtractionLimits:
    maximum_total_bytes: int
    maximum_single_file_bytes: int
    maximum_file_count: int
    maximum_depth: int
    maximum_path_length: int
    maximum_filename_length: int
    maximum_compression_ratio: float


class SafeTarExtractor:
    version = "safe-tar-v1"

    def __init__(self, limits: ExtractionLimits) -> None:
        self.limits = limits

    def extract(self, archive: Path, destination: Path) -> None:
        destination.mkdir(parents=True, exist_ok=False)
        try:
            with tarfile.open(archive, mode="r:gz") as tar:
                entries = self._validate(tar, archive.stat().st_size)
                for member, relative in entries:
                    target = destination.joinpath(*relative.parts)
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    elif member.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        source = tar.extractfile(member)
                        if source is None:
                            raise UnsafeArchiveError("Malformed archive file entry.")
                        with source, target.open("xb") as output:
                            shutil.copyfileobj(source, output, 1024 * 1024)
                        target.chmod(0o755 if member.mode & stat.S_IXUSR else 0o644)
            self._strip_single_archive_root(destination)
        except (tarfile.TarError, OSError) as error:
            shutil.rmtree(destination, ignore_errors=True)
            if isinstance(error, UnsafeArchiveError):
                raise
            raise UnsafeArchiveError("Archive is malformed or could not be extracted.") from error
        except UnsafeArchiveError:
            shutil.rmtree(destination, ignore_errors=True)
            raise

    def _validate(
        self, tar: tarfile.TarFile, compressed_size: int
    ) -> list[tuple[tarfile.TarInfo, PurePosixPath]]:
        accepted: list[tuple[tarfile.TarInfo, PurePosixPath]] = []
        seen: set[str] = set()
        casefolded: set[str] = set()
        total = files = 0
        for member in tar:
            relative = self._safe_path(member.name)
            key = relative.as_posix()
            if key in seen or key.casefold() in casefolded:
                raise UnsafeArchiveError("Archive contains duplicate or case-colliding paths.")
            seen.add(key)
            casefolded.add(key.casefold())
            if member.issym() or member.islnk():
                raise UnsafeArchiveError("Archive links are not permitted.")
            if not (member.isfile() or member.isdir()):
                raise UnsafeArchiveError("Archive contains an unsupported file type.")
            if member.isfile():
                files += 1
                total += member.size
                if member.size > self.limits.maximum_single_file_bytes:
                    raise UnsafeArchiveError("Archive file exceeds the size limit.")
            accepted.append((member, relative))
        if files > self.limits.maximum_file_count or total > self.limits.maximum_total_bytes:
            raise UnsafeArchiveError("Archive extraction limits were exceeded.")
        if compressed_size > 0 and total / compressed_size > self.limits.maximum_compression_ratio:
            raise UnsafeArchiveError("Archive compression ratio exceeds the safety limit.")
        return accepted

    def _safe_path(self, name: str) -> PurePosixPath:
        if "\x00" in name or name.startswith(("/", "\\", "//")) or PureWindowsPath(name).drive:
            raise UnsafeArchiveError("Archive contains an unsafe path.")
        path = PurePosixPath(name)
        if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
            raise UnsafeArchiveError("Archive path traversal was rejected.")
        if (
            len(path.as_posix()) > self.limits.maximum_path_length
            or len(path.parts) > self.limits.maximum_depth
        ):
            raise UnsafeArchiveError("Archive path exceeds configured limits.")
        if any(len(part) > self.limits.maximum_filename_length for part in path.parts):
            raise UnsafeArchiveError("Archive filename exceeds configured limits.")
        return path

    @staticmethod
    def _strip_single_archive_root(destination: Path) -> None:
        children = list(destination.iterdir())
        if len(children) == 1 and children[0].is_dir() and not children[0].is_symlink():
            root = children[0]
            for child in root.iterdir():
                os.replace(child, destination / child.name)
            root.rmdir()
