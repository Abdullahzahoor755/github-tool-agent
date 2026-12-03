from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path, PurePosixPath

from github_tool_agent.application.ports.trusted_fixture_store import (
    MaterializedFixture,
)
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.registry import FixtureDefinition

_FIXTURE_BYTES = {
    (
        "fixture_csv_edge_cases",
        "v1",
    ): b'name,code,note\nAlice,001,"hello, world"\nZo\xc3\xab,TRUE,""\n',
    ("fixture_csv_malformed", "v1"): b'name,code\n"unterminated,001\n',
    ("fixture_cli_smoke", "v1"): b"",
}


class FileSystemTrustedFixtureMaterializer:
    """Publishes only built-in synthetic fixtures into the managed input mount."""

    def __init__(self, workspaces: WorkspaceStore) -> None:
        self.workspaces = workspaces

    def materialize(self, sandbox_id: str, fixture: FixtureDefinition) -> MaterializedFixture:
        if fixture.platform_owner != "github-tool-agent":
            raise VerificationPolicyError("Repository-owned fixtures are forbidden.")
        content = _FIXTURE_BYTES.get((fixture.fixture_id, fixture.version))
        if content is None:
            raise VerificationIntegrityError("FIXTURE_UNAVAILABLE")
        if len(content) != fixture.expected_size_bytes:
            raise VerificationIntegrityError("FIXTURE_SIZE_MISMATCH")
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        if digest != fixture.content_digest:
            raise VerificationIntegrityError("FIXTURE_DIGEST_MISMATCH")
        identifier = WorkspaceIdentifier(sandbox_id)
        root = self.workspaces.host_path(identifier, "input")
        destination = self._destination(root, fixture)
        self._publish(destination, content)
        return MaterializedFixture(
            fixture.fixture_id,
            fixture.version,
            f"fixtures/{destination.name}",
            digest,
            len(content),
        )

    def cleanup(self, sandbox_id: str) -> None:
        root = self.workspaces.host_path(WorkspaceIdentifier(sandbox_id), "input")
        if root.is_symlink() or not root.is_dir():
            raise VerificationPolicyError("Managed fixture root is unsafe.")
        for entry in root.iterdir():
            if entry.is_symlink() or not entry.is_file() or entry.name.startswith("."):
                raise VerificationPolicyError("Managed fixture root contains unsafe content.")
            entry.unlink()

    @staticmethod
    def _destination(root: Path, fixture: FixtureDefinition) -> Path:
        name = f"{fixture.fixture_id}-{fixture.version}.csv"
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or len(path.parts) != 1:
            raise VerificationPolicyError("Fixture destination is unsafe.")
        if root.is_symlink() or not root.is_dir():
            raise VerificationPolicyError("Managed fixture root is unsafe.")
        resolved = root.resolve(strict=True)
        if not resolved.is_relative_to(root.parent.resolve(strict=True)):
            raise VerificationPolicyError("Managed fixture root escaped its workspace.")
        destination = root / name
        if destination.exists() and destination.is_symlink():
            raise VerificationPolicyError("Fixture destination cannot be a symlink.")
        return destination

    @staticmethod
    def _publish(destination: Path, content: bytes) -> None:
        root = destination.parent
        original_mode = stat.S_IMODE(root.stat(follow_symlinks=False).st_mode)
        root.chmod(0o700)
        try:
            if destination.exists():
                if (
                    not destination.is_file()
                    or destination.stat(follow_symlinks=False).st_nlink != 1
                ):
                    raise VerificationPolicyError("Existing fixture destination is unsafe.")
                existing = destination.read_bytes()
                if existing != content:
                    raise VerificationIntegrityError("FIXTURE_DESTINATION_CONFLICT")
                return
            descriptor, temporary = tempfile.mkstemp(prefix=".fixture-", dir=root)
            try:
                os.fchmod(descriptor, 0o400)
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                staged = Path(temporary)
                if hashlib.sha256(staged.read_bytes()).digest() != hashlib.sha256(content).digest():
                    raise VerificationIntegrityError("FIXTURE_DIGEST_MISMATCH")
                os.replace(staged, destination)
                destination.chmod(0o400)
            finally:
                Path(temporary).unlink(missing_ok=True)
        except OSError as error:
            raise VerificationPolicyError("Fixture materialization failed.") from error
        finally:
            root.chmod(original_mode)
