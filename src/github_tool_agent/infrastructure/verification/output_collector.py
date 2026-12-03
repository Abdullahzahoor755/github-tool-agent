from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path, PurePosixPath

from github_tool_agent.application.ports.verification_output import VerificationOutputCollector
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.models import (
    VerificationOutputEvidence,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
)


class SafeVerificationOutputCollector(VerificationOutputCollector):
    def __init__(self, workspaces: WorkspaceStore, maximum_bytes: int = 1024 * 1024) -> None:
        if maximum_bytes <= 0:
            raise VerificationPolicyError("Verification output limit must be positive.")
        self.workspaces = workspaces
        self.maximum_bytes = maximum_bytes

    def collect(
        self,
        session: VerificationSession,
        plan: VerificationPlan,
        step: VerificationStep,
        sandbox_id: str,
    ) -> tuple[VerificationOutputEvidence, ...]:
        root = self.workspaces.host_path(WorkspaceIdentifier(sandbox_id), "output")
        if root.is_symlink() or not root.is_dir():
            raise VerificationPolicyError("Managed verification output root is unsafe.")
        declared = tuple(step.expected_outputs)
        if not declared:
            return ()
        expected = {self._relative(value) for value in declared}
        actual = {entry.relative_to(root).as_posix() for entry in root.iterdir()}
        if actual - expected:
            raise VerificationIntegrityError("UNDECLARED_OUTPUT")
        evidence = []
        for relative in sorted(expected):
            path = root / relative
            if not path.exists():
                raise VerificationIntegrityError("DECLARED_OUTPUT_MISSING")
            evidence.append(self._record(session, plan, step, root, path, relative, sandbox_id))
        return tuple(evidence)

    @staticmethod
    def _relative(value: str) -> str:
        path = PurePosixPath(value)
        if not value or path.is_absolute() or ".." in path.parts or len(path.parts) != 1:
            raise VerificationPolicyError("Verification output declaration is unsafe.")
        return path.as_posix()

    def _record(
        self,
        session: VerificationSession,
        plan: VerificationPlan,
        step: VerificationStep,
        root: Path,
        path: Path,
        relative: str,
        sandbox_id: str,
    ) -> VerificationOutputEvidence:
        if path.is_symlink():
            raise VerificationIntegrityError("OUTPUT_PATH_VIOLATION")
        metadata = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise VerificationIntegrityError("OUTPUT_PATH_VIOLATION")
        if metadata.st_size > self.maximum_bytes or metadata.st_mode & (
            stat.S_ISUID | stat.S_ISGID
        ):
            raise VerificationIntegrityError("OUTPUT_LIMIT_EXCEEDED")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                digest = hashlib.sha256()
                while chunk := handle.read(64 * 1024):
                    digest.update(chunk)
        except OSError as error:
            raise VerificationIntegrityError("OUTPUT_COLLECTION_FAILED") from error
        media_type = "application/json" if path.suffix == ".json" else "application/octet-stream"
        return VerificationOutputEvidence(
            f"out_{session.session_id}_{step.step_id}",
            session.session_id,
            step.step_id,
            relative,
            "sha256:" + digest.hexdigest(),
            metadata.st_size,
            media_type,
            plan.digest,
            (
                ("pack_id", plan.pack_id),
                ("pack_version", plan.pack_version),
                ("sandbox_id", sandbox_id),
                ("structural_validation", "PENDING"),
                ("semantic_validation", "PENDING"),
            ),
        )
