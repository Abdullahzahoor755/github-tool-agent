from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import unicodedata
from pathlib import Path, PurePosixPath

from github_tool_agent.application.ports.workspace import (
    BuildTreeCopyResult,
    BuildTreeLimits,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier, WorkspaceReservation
from github_tool_agent.domain.shared.errors import WorkspaceSafetyError


class FileSystemWorkspaceStore:
    _COMPONENTS = ("source", "build", "input", "output", "cache", "logs")
    _SAFE_COMPONENT = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")

    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()
        if self.root in {
            Path("/"),
            Path("/home"),
            Path("/etc"),
            Path("/proc"),
            Path("/sys"),
            Path("/dev"),
        }:
            raise WorkspaceSafetyError("Sandbox workspace root is unsafe.")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        self._reservations: dict[str, tuple[WorkspaceReservation, str]] = {}

    def reserve(self, owner_id: str, purpose: str) -> WorkspaceReservation:
        import secrets

        reservation = WorkspaceReservation(
            WorkspaceIdentifier(f"wsp_{secrets.token_hex(16)}"),
            f"wrs_{secrets.token_hex(16)}",
            owner_id,
            purpose,
            1,
        )
        self._reservations[reservation.reservation_id] = (reservation, "RESERVED")
        return reservation

    def prepare_reserved(self, reservation: WorkspaceReservation) -> None:
        self.validate_reservation(reservation, reservation.owner_id, reservation.purpose)
        workspace = self._resolve(reservation.workspace_id)
        if workspace.exists():
            raise WorkspaceSafetyError("Reserved workspace already exists.")
        workspace.mkdir(mode=0o700)
        for name in self._COMPONENTS:
            component = workspace / name
            component.mkdir(mode=0o777)
            component.chmod(0o777)
        self._reservations[reservation.reservation_id] = (reservation, "PREPARED")

    def validate_reservation(
        self, reservation: WorkspaceReservation, owner_id: str, purpose: str
    ) -> None:
        stored = self._reservations.get(reservation.reservation_id)
        if (
            stored is None
            or stored[0] != reservation
            or owner_id != reservation.owner_id
            or purpose != reservation.purpose
            or stored[1] not in {"RESERVED", "PREPARED"}
        ):
            raise WorkspaceSafetyError("Workspace reservation is not authorized.")

    def attach_reservation(self, reservation: WorkspaceReservation, sandbox_id: str) -> None:
        self.validate_reservation(reservation, reservation.owner_id, reservation.purpose)
        if self._reservations[reservation.reservation_id][1] != "PREPARED":
            raise WorkspaceSafetyError("Workspace reservation is not prepared.")
        self._reservations[reservation.reservation_id] = (reservation, f"ATTACHED:{sandbox_id}")

    def release_reservation(self, reservation: WorkspaceReservation) -> None:
        stored = self._reservations.get(reservation.reservation_id)
        if stored is None or stored[0] != reservation:
            raise WorkspaceSafetyError("Workspace reservation is not authorized.")
        self.remove(reservation.workspace_id)
        self._reservations[reservation.reservation_id] = (reservation, "RELEASED")

    def release_attached_reservation(
        self,
        reservation_id: str,
        workspace_id: WorkspaceIdentifier,
        sandbox_id: str,
    ) -> None:
        stored = self._reservations.get(reservation_id)
        if (
            stored is None
            or stored[0].workspace_id != workspace_id
            or stored[1] != f"ATTACHED:{sandbox_id}"
        ):
            raise WorkspaceSafetyError("Workspace reservation is not authorized.")
        self.release_reservation(stored[0])

    def prepare(self, identifier: WorkspaceIdentifier, source: Path) -> None:
        if source.is_symlink():
            raise WorkspaceSafetyError("Immutable source root cannot be a symlink.")
        source = source.resolve(strict=True)
        if not source.is_dir():
            raise WorkspaceSafetyError("Immutable source directory is unavailable.")
        target = self._resolve(identifier)
        if target.exists():
            if all(
                (target / name).is_dir() and not (target / name).is_symlink()
                for name in self._COMPONENTS
            ):
                return
            raise WorkspaceSafetyError("Existing sandbox workspace is incomplete.")
        staging = Path(tempfile.mkdtemp(prefix=f".{identifier}-", dir=self.root))
        try:
            staging.chmod(0o700)
            self._copy_validated_tree(
                source,
                staging / "source",
                BuildTreeLimits(),
                writable=False,
            )
            for name in self._COMPONENTS[1:]:
                mode = 0o555 if name == "input" else 0o777
                component = staging / name
                component.mkdir(mode=mode)
                component.chmod(mode)
            os.replace(staging, target)
        except WorkspaceSafetyError:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        except OSError as error:
            shutil.rmtree(staging, ignore_errors=True)
            raise WorkspaceSafetyError("Sandbox workspace preparation failed.") from error

    def copy_source_to_build(
        self, identifier: WorkspaceIdentifier, limits: BuildTreeLimits
    ) -> BuildTreeCopyResult:
        workspace = self._resolve(identifier)
        source = self.host_path(identifier, "source")
        target = self.host_path(identifier, "build")
        if any(target.iterdir()):
            raise WorkspaceSafetyError("Build tree is not empty.")
        staging = Path(tempfile.mkdtemp(prefix=".build-", dir=workspace))
        try:
            result = self._copy_validated_tree(source, staging, limits, writable=True)
            os.replace(staging, target)
            return result
        except WorkspaceSafetyError:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        except OSError as error:
            shutil.rmtree(staging, ignore_errors=True)
            raise WorkspaceSafetyError("Trusted build tree copy failed.") from error

    def prepare_output_directories(
        self,
        identifier: WorkspaceIdentifier,
        relative_paths: tuple[str, ...],
    ) -> tuple[str, ...]:
        output = self.host_path(identifier, "output")
        normalized: dict[str, PurePosixPath] = {}
        for value in relative_paths:
            path = PurePosixPath(value)
            if (
                not value
                or path.is_absolute()
                or str(path) != value
                or value == "."
                or ".." in path.parts
                or len(path.parts) > 10
                or any(
                    not part
                    or len(part) > 128
                    or part.startswith(".")
                    or not set(part) <= self._SAFE_COMPONENT
                    for part in path.parts
                )
            ):
                raise WorkspaceSafetyError("Build output directory path is unsafe.")
            key = unicodedata.normalize("NFC", path.as_posix()).casefold()
            if key in normalized:
                if normalized[key] != path:
                    raise WorkspaceSafetyError("Build output directories contain a case collision.")
                continue
            normalized[key] = path
        output.chmod(0o777)
        prepared: list[str] = []
        for path in sorted(normalized.values(), key=lambda item: item.as_posix().encode()):
            current = output
            for component in path.parts:
                case_key = unicodedata.normalize("NFC", component).casefold()
                collision = next(
                    (
                        item
                        for item in current.iterdir()
                        if unicodedata.normalize("NFC", item.name).casefold() == case_key
                        and item.name != component
                    ),
                    None,
                )
                if collision is not None:
                    raise WorkspaceSafetyError("Existing build output contains a case collision.")
                candidate = current / component
                if candidate.is_symlink():
                    raise WorkspaceSafetyError("Build output directory cannot traverse a link.")
                if candidate.exists() and not candidate.is_dir():
                    raise WorkspaceSafetyError("Build output directory collides with a file.")
                candidate.mkdir(mode=0o777, exist_ok=True)
                resolved = candidate.resolve(strict=True)
                if not resolved.is_relative_to(output) or resolved != candidate:
                    raise WorkspaceSafetyError("Build output directory escaped its root.")
                candidate.chmod(0o777)
                current = candidate
            prepared.append(path.as_posix())
        return tuple(prepared)

    def host_path(self, identifier: WorkspaceIdentifier, component: str) -> Path:
        if component not in self._COMPONENTS:
            raise WorkspaceSafetyError("Unknown sandbox workspace component.")
        workspace = self._resolve(identifier)
        candidate = workspace / component
        if candidate.is_symlink():
            raise WorkspaceSafetyError("Sandbox workspace component cannot be a symlink.")
        path = candidate.resolve(strict=True)
        if not path.is_relative_to(self.root) or path.parent != workspace:
            raise WorkspaceSafetyError("Sandbox workspace path escaped its root.")
        return path

    def remove(self, identifier: WorkspaceIdentifier) -> None:
        target = self._resolve(identifier)
        if target.exists():
            resolved = target.resolve(strict=True)
            if (
                resolved != target
                or not resolved.is_relative_to(self.root)
                or resolved.parent != self.root
            ):
                raise WorkspaceSafetyError("Refusing unsafe sandbox cleanup path.")
            target.chmod(0o700)
            for path in target.rglob("*"):
                if path.is_symlink():
                    continue
                path.chmod(0o700 if path.is_dir() else 0o600)
            shutil.rmtree(target)

    def list_identifiers(self) -> tuple[WorkspaceIdentifier, ...]:
        return tuple(
            WorkspaceIdentifier(path.name)
            for path in sorted(self.root.iterdir())
            if path.is_dir() and not path.name.startswith(".")
        )

    def _resolve(self, identifier: WorkspaceIdentifier) -> Path:
        target = self.root / str(identifier)
        if target.parent.resolve() != self.root:
            raise WorkspaceSafetyError("Sandbox workspace escaped managed root.")
        return target

    @classmethod
    def _copy_validated_tree(
        cls,
        source: Path,
        destination: Path,
        limits: BuildTreeLimits,
        *,
        writable: bool,
    ) -> BuildTreeCopyResult:
        destination.mkdir(mode=0o700, exist_ok=True)
        destination.chmod(0o700)
        seen_names: set[str] = set()
        file_count = 0
        directory_count = 0
        total_bytes = 0

        def copy_directory(current: Path, relative_parent: Path) -> None:
            nonlocal directory_count, file_count, total_bytes
            try:
                entries = sorted(os.scandir(current), key=lambda item: item.name)
            except OSError as error:
                raise WorkspaceSafetyError(
                    "Build source tree cannot be enumerated safely."
                ) from error
            for entry in entries:
                relative = relative_parent / entry.name
                depth = len(relative.parts)
                normalized = unicodedata.normalize("NFC", relative.as_posix()).casefold()
                if depth > limits.maximum_depth:
                    raise WorkspaceSafetyError("Build source tree exceeds the depth limit.")
                if normalized in seen_names:
                    raise WorkspaceSafetyError("Build source tree contains a case collision.")
                seen_names.add(normalized)
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as error:
                    raise WorkspaceSafetyError(
                        "Build source metadata cannot be read safely."
                    ) from error
                mode = metadata.st_mode
                if stat.S_ISLNK(mode):
                    raise WorkspaceSafetyError("Build source tree contains a symlink.")
                target = destination / relative
                if stat.S_ISDIR(mode):
                    directory_count += 1
                    target.mkdir(mode=0o700)
                    copy_directory(Path(entry.path), relative)
                    target.chmod(0o777 if writable else 0o555)
                    continue
                if not stat.S_ISREG(mode):
                    raise WorkspaceSafetyError("Build source tree contains a special file.")
                if metadata.st_nlink != 1:
                    raise WorkspaceSafetyError("Build source tree contains a hard-linked file.")
                if mode & (stat.S_ISUID | stat.S_ISGID):
                    raise WorkspaceSafetyError("Build source tree contains a set-ID file.")
                file_count += 1
                total_bytes += metadata.st_size
                if file_count > limits.maximum_files:
                    raise WorkspaceSafetyError("Build source tree exceeds the file-count limit.")
                if metadata.st_size > limits.maximum_file_bytes:
                    raise WorkspaceSafetyError("Build source tree contains an oversized file.")
                if total_bytes > limits.maximum_total_bytes:
                    raise WorkspaceSafetyError("Build source tree exceeds the byte limit.")
                copied = cls._copy_regular_file(Path(entry.path), target)
                if copied != metadata.st_size:
                    raise WorkspaceSafetyError("Build source changed while it was copied.")
                target.chmod(0o666 if writable else 0o444)

        copy_directory(source, Path())
        destination.chmod(0o777 if writable else 0o555)
        return BuildTreeCopyResult(
            file_count,
            directory_count,
            total_bytes,
            cls._canonical_content_digest(destination),
        )

    @staticmethod
    def _copy_regular_file(source: Path, target: Path) -> int:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        copied = 0
        try:
            descriptor = os.open(source, flags)
            with os.fdopen(descriptor, "rb") as source_file, target.open("xb") as target_file:
                while chunk := source_file.read(1024 * 1024):
                    target_file.write(chunk)
                    copied += len(chunk)
        except OSError as error:
            raise WorkspaceSafetyError("Build source file cannot be copied safely.") from error
        return copied

    @staticmethod
    def _canonical_content_digest(root: Path) -> str:
        files: list[Path] = []
        for current, directories, names in os.walk(root, followlinks=False):
            directories.sort()
            base = Path(current)
            files.extend(base / name for name in names)
        canonical = hashlib.sha256()
        for path in sorted(files, key=lambda item: item.relative_to(root).as_posix().encode()):
            relative = path.relative_to(root).as_posix()
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode):
                raise WorkspaceSafetyError("Copied build tree contains an unsafe entry.")
            canonical.update(relative.encode())
            canonical.update(b"\0")
            canonical.update(str(metadata.st_size).encode())
            canonical.update(b"\0")
            with path.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    canonical.update(chunk)
            canonical.update(b"\0")
        return f"sha256:{canonical.hexdigest()}"
