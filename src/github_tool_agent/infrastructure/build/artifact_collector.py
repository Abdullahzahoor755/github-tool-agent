from __future__ import annotations

import hashlib
import os
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from github_tool_agent.application.ports.services import IdentifierGenerator
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    BuildArtifact,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import BuildArtifactError
from github_tool_agent.domain.shared.value_objects import Timestamp


class StructuralArtifactCollector:
    """Collect declared outputs as inert bytes and verify their container format."""

    def __init__(
        self,
        workspaces: WorkspaceStore,
        ids: IdentifierGenerator,
        maximum_count: int,
        maximum_size_bytes: int,
    ) -> None:
        if maximum_count <= 0 or maximum_size_bytes <= 0:
            raise BuildArtifactError("Artifact collection limits must be positive.")
        self.workspaces = workspaces
        self.ids = ids
        self.maximum_count = maximum_count
        self.maximum_size_bytes = maximum_size_bytes

    def collect(
        self,
        job_id: str,
        workspace: WorkspaceIdentifier,
        declarations: tuple[ArtifactDeclaration, ...],
        at: Timestamp,
    ) -> tuple[BuildArtifact, ...]:
        output_root = self.workspaces.host_path(workspace, "output")
        self._validate_output_tree(output_root)
        candidates: list[tuple[Path, ArtifactKind]] = []
        for declaration in declarations:
            pattern = declaration.path.removeprefix("/workspace/output/")
            matches = sorted(output_root.glob(pattern))
            if declaration.required and not matches:
                raise BuildArtifactError("A required declared artifact is missing.")
            candidates.extend((match, declaration.kind) for match in matches)
        unique: dict[str, tuple[Path, ArtifactKind]] = {}
        for path, kind in candidates:
            relative = path.relative_to(output_root).as_posix()
            existing = unique.get(relative)
            if existing is not None and existing[1] is not kind:
                raise BuildArtifactError("Artifact declarations disagree about output type.")
            unique[relative] = (path, kind)
        if len(unique) > self.maximum_count:
            raise BuildArtifactError("Artifact count exceeds the configured bound.")
        result = [
            self._record(job_id, output_root, path, kind, at) for path, kind in unique.values()
        ]
        if not result:
            raise BuildArtifactError("A successful build must produce verified artifacts.")
        return tuple(result)

    def _record(
        self,
        job_id: str,
        root: Path,
        path: Path,
        kind: ArtifactKind,
        at: Timestamp,
    ) -> BuildArtifact:
        self._validate_entry(root, path)
        relative = path.relative_to(root).as_posix()
        if path.is_dir():
            if kind is not ArtifactKind.DIRECTORY:
                raise BuildArtifactError("A file artifact declaration resolved to a directory.")
            digest, size = self._hash_directory(root, path)
            detected, media_type, executable = "directory", "inode/directory", False
        else:
            size = path.stat(follow_symlinks=False).st_size
            if size > self.maximum_size_bytes:
                raise BuildArtifactError("Artifact exceeds the configured size bound.")
            digest = self._hash_file(path)
            detected, media_type = self._verify_structure(path, kind)
            executable = bool(path.stat(follow_symlinks=False).st_mode & 0o111)
            if kind is ArtifactKind.NATIVE_BINARY and not executable:
                raise BuildArtifactError("Native artifact is not marked executable.")
        return BuildArtifact(
            self.ids.new_build_artifact_id(),
            job_id,
            relative,
            kind,
            digest,
            size,
            media_type,
            True,
            at,
            executable,
            detected,
        )

    def _hash_directory(self, output_root: Path, directory: Path) -> tuple[str, int]:
        digest, total, seen = hashlib.sha256(), 0, set()
        for entry in sorted(directory.rglob("*")):
            self._validate_entry(output_root, entry)
            relative = entry.relative_to(directory).as_posix()
            folded = relative.casefold()
            if folded in seen:
                raise BuildArtifactError("Artifact tree contains a case-colliding path.")
            seen.add(folded)
            if len(seen) > self.maximum_count * 100 or len(PurePosixPath(relative).parts) > 30:
                raise BuildArtifactError("Artifact directory exceeds traversal bounds.")
            mode = entry.stat(follow_symlinks=False).st_mode
            digest.update(relative.encode())
            digest.update(str(stat.S_IMODE(mode)).encode())
            if entry.is_file():
                size = entry.stat(follow_symlinks=False).st_size
                total += size
                if total > self.maximum_size_bytes:
                    raise BuildArtifactError("Artifact directory exceeds the size bound.")
                digest.update(self._hash_file(entry).encode())
        return "sha256:" + digest.hexdigest(), total

    @staticmethod
    def _validate_entry(root: Path, path: Path) -> None:
        try:
            relative = path.relative_to(root)
        except ValueError as error:
            raise BuildArtifactError("Artifact path escaped the controlled output root.") from error
        if ".." in PurePosixPath(relative.as_posix()).parts or path.is_symlink():
            raise BuildArtifactError("Artifact links and path escapes are forbidden.")
        metadata = path.stat(follow_symlinks=False)
        mode = metadata.st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise BuildArtifactError("Artifact contains a special filesystem entry.")
        if stat.S_ISREG(mode) and metadata.st_nlink != 1:
            raise BuildArtifactError("Hard-linked artifacts are forbidden.")
        if mode & (stat.S_ISUID | stat.S_ISGID):
            raise BuildArtifactError("Set-ID artifact permissions are forbidden.")
        if stat.S_ISREG(mode) and mode & 0o111 and mode & stat.S_IWOTH:
            raise BuildArtifactError("World-writable executable artifacts are forbidden.")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root.resolve(strict=True)):
            raise BuildArtifactError("Artifact path escaped the controlled output root.")

    def _hash_file(self, path: Path) -> str:
        digest = hashlib.sha256()
        expected = path.stat(follow_symlinks=False)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_nlink != 1
                    or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode)
                    != (expected.st_dev, expected.st_ino, expected.st_size, expected.st_mode)
                ):
                    raise BuildArtifactError("Artifact changed before integrity hashing.")
                copied = 0
                while chunk := handle.read(1024 * 1024):
                    digest.update(chunk)
                    copied += len(chunk)
                    if copied > self.maximum_size_bytes:
                        raise BuildArtifactError("Artifact exceeds the configured size bound.")
                after = os.fstat(handle.fileno())
                if (
                    copied != opened.st_size
                    or after.st_size != opened.st_size
                    or after.st_mode != opened.st_mode
                    or after.st_mtime_ns != opened.st_mtime_ns
                ):
                    raise BuildArtifactError("Artifact changed during integrity hashing.")
        except BuildArtifactError:
            raise
        except OSError as error:
            raise BuildArtifactError("Artifact could not be read safely.") from error
        return "sha256:" + digest.hexdigest()

    @staticmethod
    def _read_prefix(path: Path, length: int) -> bytes:
        expected = path.stat(follow_symlinks=False)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_nlink != 1
                    or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode)
                    != (expected.st_dev, expected.st_ino, expected.st_size, expected.st_mode)
                ):
                    raise BuildArtifactError("Artifact changed before format verification.")
                value = handle.read(length)
                after = os.fstat(handle.fileno())
                if after.st_size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns:
                    raise BuildArtifactError("Artifact changed during format verification.")
                return value
        except BuildArtifactError:
            raise
        except OSError as error:
            raise BuildArtifactError("Artifact format could not be read safely.") from error

    def _verify_structure(self, path: Path, kind: ArtifactKind) -> tuple[str, str]:
        if kind in {ArtifactKind.PYTHON_WHEEL, ArtifactKind.JAVA_ARCHIVE}:
            if not zipfile.is_zipfile(path):
                raise BuildArtifactError("Declared archive artifact is not a valid ZIP container.")
            with zipfile.ZipFile(path) as archive:
                entries = tuple(archive.infolist())
                names = tuple(item.filename for item in entries)
                if any(name.startswith("/") or ".." in PurePosixPath(name).parts for name in names):
                    raise BuildArtifactError("Archive artifact contains an unsafe member path.")
                if (
                    len(entries) > self.maximum_count * 100
                    or sum(item.file_size for item in entries) > self.maximum_size_bytes
                    or any(
                        stat.S_ISLNK(item.external_attr >> 16)
                        or stat.S_ISCHR(item.external_attr >> 16)
                        or stat.S_ISBLK(item.external_attr >> 16)
                        for item in entries
                    )
                ):
                    raise BuildArtifactError("Archive artifact exceeds structural safety bounds.")
                if kind is ArtifactKind.PYTHON_WHEEL and not any(
                    name.endswith(".dist-info/WHEEL") for name in names
                ):
                    raise BuildArtifactError("Python wheel metadata is missing.")
                if kind is ArtifactKind.JAVA_ARCHIVE and not names:
                    raise BuildArtifactError("Java archive is empty.")
            media = (
                "application/vnd.python.wheel+zip"
                if kind is ArtifactKind.PYTHON_WHEEL
                else "application/java-archive"
            )
            return "zip", media
        if kind is ArtifactKind.NATIVE_BINARY:
            header = self._read_prefix(path, 20)
            if (
                len(header) < 20
                or header[:4] != b"\x7fELF"
                or header[4] not in {1, 2}
                or header[5] not in {1, 2}
                or header[6] != 1
                or int.from_bytes(header[16:18], "little" if header[5] == 1 else "big")
                not in {2, 3}
            ):
                raise BuildArtifactError("Native artifact is not a Linux ELF binary.")
            return "elf", "application/x-elf"
        if kind is ArtifactKind.NODE_DISTRIBUTION:
            if path.suffix == ".tgz":
                try:
                    with tarfile.open(path, "r:gz") as archive:
                        members = archive.getmembers()
                except (OSError, tarfile.TarError) as error:
                    raise BuildArtifactError(
                        "Node distribution is not a valid gzip tar archive."
                    ) from error
                if not members or len(members) > self.maximum_count * 100:
                    raise BuildArtifactError("Node distribution member count is invalid.")
                total = 0
                for member in members:
                    member_path = PurePosixPath(member.name)
                    if (
                        member_path.is_absolute()
                        or ".." in member_path.parts
                        or not (member.isfile() or member.isdir())
                    ):
                        raise BuildArtifactError("Node distribution contains an unsafe member.")
                    total += member.size
                    if total > self.maximum_size_bytes:
                        raise BuildArtifactError("Node distribution exceeds its size bound.")
                return "tar-gzip", "application/gzip"
            if path.suffix not in {".js", ".cjs"}:
                raise BuildArtifactError("Node distribution has an unexpected structure.")
        if kind is ArtifactKind.DIRECTORY:
            raise BuildArtifactError("A directory declaration resolved to a regular file.")
        media = (
            "application/javascript"
            if kind is ArtifactKind.NODE_DISTRIBUTION
            else "application/octet-stream"
        )
        return path.suffix.lstrip(".") or "file", media

    def _validate_output_tree(self, root: Path) -> None:
        seen: set[str] = set()
        total = 0
        for path in sorted(root.rglob("*")):
            self._validate_entry(root, path)
            relative = path.relative_to(root).as_posix()
            normalized = relative.casefold()
            if normalized in seen:
                raise BuildArtifactError("Build output contains a case-colliding path.")
            seen.add(normalized)
            if len(seen) > self.maximum_count * 100 or len(PurePosixPath(relative).parts) > 30:
                raise BuildArtifactError("Build output exceeds traversal bounds.")
            if path.is_file():
                size = path.stat(follow_symlinks=False).st_size
                if size > self.maximum_size_bytes:
                    raise BuildArtifactError("Build output contains an oversized file.")
                total += size
                if total > self.maximum_count * self.maximum_size_bytes:
                    raise BuildArtifactError("Build output exceeds the aggregate artifact bound.")
