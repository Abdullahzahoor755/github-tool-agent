from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from github_tool_agent.domain.shared.errors import AcquisitionLockTimeout


class FileAcquisitionLock:
    def __init__(self, root: Path, timeout_seconds: float, stale_seconds: int) -> None:
        self.root = root.resolve()
        self.timeout = timeout_seconds
        self.stale = stale_seconds
        self.root.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def acquire(self, owner: str, repository: str, commit_sha: str) -> Iterator[None]:
        key = f"{owner.lower()}-{repository.lower()}-{commit_sha}.lock"
        path = self.root / key
        deadline = time.monotonic() + self.timeout
        descriptor: int | None = None
        while descriptor is None:
            try:
                descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.write(descriptor, str(os.getpid()).encode())
            except FileExistsError:
                try:
                    if time.time() - path.stat().st_mtime > self.stale:
                        path.unlink()
                        continue
                except FileNotFoundError:
                    continue
                if time.monotonic() >= deadline:
                    raise AcquisitionLockTimeout(
                        "Timed out waiting for repository acquisition lock."
                    ) from None
                time.sleep(0.05)
        try:
            yield None
        finally:
            os.close(descriptor)
            with suppress(FileNotFoundError):
                path.unlink()
