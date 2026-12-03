from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path, PurePosixPath

from github_tool_agent.application.ports.build_cache import StoredBuildCache
from github_tool_agent.domain.shared.errors import BuildArtifactError


class FileSystemBuildCache:
    """Managed content-addressed cache; only verified build trees may be sealed."""

    def __init__(self, root: Path, maximum_size_bytes: int) -> None:
        self.root = root.expanduser().resolve()
        if self.root in {Path("/"), Path("/home"), Path("/etc"), Path("/proc"), Path("/sys")}:
            raise BuildArtifactError("Build cache root is unsafe.")
        if maximum_size_bytes <= 0:
            raise BuildArtifactError("Build cache size must be positive.")
        self.maximum_size_bytes = maximum_size_bytes
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)

    def seal(self, cache_key: str, source: Path) -> StoredBuildCache:
        identifier = self._identifier(cache_key)
        try:
            source = source.resolve(strict=True)
        except OSError as error:
            raise BuildArtifactError("Verified artifact directory is unavailable.") from error
        if not source.is_dir():
            raise BuildArtifactError("Only a verified artifact directory can be cached.")
        digest, size = self._tree_digest(source)
        target = self.root / identifier
        if target.exists():
            existing_digest, existing_size = self._tree_digest(target)
            if (existing_digest, existing_size) != (digest, size):
                raise BuildArtifactError("Existing cache content failed integrity verification.")
            return StoredBuildCache(identifier, digest, size)
        current_size = sum(
            self._tree_digest(path)[1]
            for path in self.root.iterdir()
            if path.is_dir() and not path.name.startswith(".")
        )
        if current_size + size > self.maximum_size_bytes:
            raise BuildArtifactError("Managed build cache exceeds its total size bound.")
        staging = Path(tempfile.mkdtemp(prefix=f".{identifier}-", dir=self.root))
        try:
            shutil.copytree(
                source,
                staging / "content",
                copy_function=self._copy_regular_file,
                symlinks=True,
            )
            copied = staging / "content"
            copied_digest, copied_size = self._tree_digest(copied)
            if (copied_digest, copied_size) != (digest, size):
                raise BuildArtifactError("Cache copy integrity verification failed.")
            os.replace(copied, target)
        except OSError as error:
            raise BuildArtifactError("Managed build cache write failed.") from error
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return StoredBuildCache(identifier, digest, size)

    def verify(self, relative_path: str, expected_digest: str) -> StoredBuildCache:
        source = self._resolve(relative_path)
        digest, size = self._tree_digest(source)
        if digest != expected_digest:
            raise BuildArtifactError("Cached build result failed digest verification.")
        return StoredBuildCache(relative_path, digest, size)

    def restore(
        self, relative_path: str, expected_digest: str, destination: Path
    ) -> StoredBuildCache:
        verified = self.verify(relative_path, expected_digest)
        source = self._resolve(relative_path)
        try:
            destination = destination.resolve(strict=True)
        except OSError as error:
            raise BuildArtifactError("Cache restore destination is unavailable.") from error
        if not destination.is_dir() or any(destination.iterdir()):
            raise BuildArtifactError(
                "Cache restore destination must be an empty managed directory."
            )
        try:
            staging = Path(tempfile.mkdtemp(prefix=".build-cache-restore-", dir=destination.parent))
        except OSError as error:
            raise BuildArtifactError("Cache restore staging could not be created.") from error
        staging.chmod(0o700)
        restored = staging / "content"
        try:
            shutil.copytree(
                source,
                restored,
                copy_function=self._copy_regular_file,
                symlinks=True,
            )
            restored_digest, restored_size = self._tree_digest(restored)
            if (restored_digest, restored_size) != (
                expected_digest,
                verified.size_bytes,
            ):
                raise BuildArtifactError("Restored build cache failed integrity verification.")
            destination.rmdir()
            os.replace(restored, destination)
            final_digest, final_size = self._tree_digest(destination)
            if (final_digest, final_size) != (expected_digest, verified.size_bytes):
                raise BuildArtifactError("Materialized build cache failed integrity verification.")
            return StoredBuildCache(relative_path, final_digest, final_size)
        except BuildArtifactError:
            raise
        except OSError as error:
            raise BuildArtifactError("Managed build cache restore failed.") from error
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def remove(self, relative_path: str) -> None:
        target = self._resolve(relative_path, require_exists=False)
        try:
            if target.exists():
                shutil.rmtree(target)
        except OSError as error:
            raise BuildArtifactError("Managed build cache removal failed.") from error

    def list_relative_paths(self) -> tuple[str, ...]:
        return tuple(
            path.name
            for path in sorted(self.root.iterdir())
            if path.is_dir() and not path.name.startswith(".")
        )

    def _tree_digest(self, root: Path) -> tuple[str, int]:
        digest, size, names = hashlib.sha256(), 0, set()
        try:
            for path in sorted(root.rglob("*")):
                metadata = path.stat(follow_symlinks=False)
                relative = path.relative_to(root).as_posix()
                folded = relative.casefold()
                if folded in names:
                    raise BuildArtifactError("Cache content contains case-colliding paths.")
                names.add(folded)
                is_file = stat.S_ISREG(metadata.st_mode)
                is_directory = stat.S_ISDIR(metadata.st_mode)
                if path.is_symlink() or not (is_file or is_directory):
                    raise BuildArtifactError("Cache content contains an unsafe filesystem entry.")
                if is_file:
                    unsafe_mode = metadata.st_mode & (stat.S_ISUID | stat.S_ISGID) or (
                        metadata.st_mode & 0o111 and metadata.st_mode & stat.S_IWOTH
                    )
                    if metadata.st_nlink != 1 or unsafe_mode:
                        raise BuildArtifactError("Cache content contains unsafe file metadata.")
                    size += metadata.st_size
                    if size > self.maximum_size_bytes:
                        raise BuildArtifactError("Build cache entry exceeds its size bound.")
                encoded_path = relative.encode()
                digest.update(len(encoded_path).to_bytes(4, "big"))
                digest.update(encoded_path)
                digest.update(b"d" if is_directory else b"f")
                digest.update(stat.S_IMODE(metadata.st_mode).to_bytes(4, "big"))
                if is_file:
                    digest.update(metadata.st_size.to_bytes(8, "big"))
                    self._update_regular_file_digest(digest, path, metadata)
        except OSError as error:
            raise BuildArtifactError("Cache tree could not be read safely.") from error
        return "sha256:" + digest.hexdigest(), size

    @staticmethod
    def _update_regular_file_digest(
        digest: hashlib._Hash, path: Path, expected: os.stat_result
    ) -> None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode)
                != (expected.st_dev, expected.st_ino, expected.st_size, expected.st_mode)
            ):
                raise BuildArtifactError("Cache file changed before integrity hashing.")
            copied = 0
            with os.fdopen(descriptor, "rb", closefd=False) as handle:
                while chunk := handle.read(1024 * 1024):
                    digest.update(chunk)
                    copied += len(chunk)
            after = os.fstat(descriptor)
            if (
                copied != opened.st_size
                or after.st_size != opened.st_size
                or after.st_mode != opened.st_mode
                or after.st_mtime_ns != opened.st_mtime_ns
            ):
                raise BuildArtifactError("Cache file changed during integrity hashing.")
        finally:
            os.close(descriptor)

    @staticmethod
    def _copy_regular_file(source: str, destination: str) -> str:
        source_path = Path(source)
        target = Path(destination)
        try:
            before = source_path.stat(follow_symlinks=False)
        except OSError as error:
            raise BuildArtifactError("Cache source metadata could not be read safely.") from error
        unsafe_mode = before.st_mode & (stat.S_ISUID | stat.S_ISGID) or (
            before.st_mode & 0o111 and before.st_mode & stat.S_IWOTH
        )
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or unsafe_mode:
            raise BuildArtifactError("Cache copy source is not a safe regular file.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(source_path, flags)
            try:
                opened = os.fstat(descriptor)
            except OSError:
                os.close(descriptor)
                raise
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            ):
                os.close(descriptor)
                raise BuildArtifactError("Cache source changed before it could be copied.")
            copied = 0
            with os.fdopen(descriptor, "rb") as source_file, target.open("xb") as target_file:
                while chunk := source_file.read(1024 * 1024):
                    target_file.write(chunk)
                    copied += len(chunk)
            if copied != opened.st_size:
                raise BuildArtifactError("Cache source changed while it was copied.")
            target.chmod(stat.S_IMODE(opened.st_mode))
        except BuildArtifactError:
            raise
        except OSError as error:
            raise BuildArtifactError("Cache regular file copy failed.") from error
        return str(target)

    def _resolve(self, relative_path: str, require_exists: bool = True) -> Path:
        path = PurePosixPath(relative_path)
        if (
            path.is_absolute()
            or len(path.parts) != 1
            or ".." in path.parts
            or re.fullmatch(r"cache-[a-f0-9]{64}", relative_path) is None
        ):
            raise BuildArtifactError("Build cache path is not a managed identifier.")
        target = self.root / relative_path
        try:
            resolved = target.resolve(strict=require_exists)
        except OSError as error:
            raise BuildArtifactError("Managed build cache entry is unavailable.") from error
        if resolved.parent != self.root:
            raise BuildArtifactError("Build cache path escaped its managed root.")
        return resolved

    @staticmethod
    def _identifier(cache_key: str) -> str:
        if not cache_key.startswith("sha256:") or len(cache_key) != 71:
            raise BuildArtifactError("Build cache key must be a sha256 digest.")
        try:
            int(cache_key[7:], 16)
        except ValueError as error:
            raise BuildArtifactError("Build cache key must be a sha256 digest.") from error
        return f"cache-{cache_key[7:]}"
