from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStager,
    VerificationArtifactStagingEvidence,
)
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactVerificationState,
    BuildArtifact,
    BuildJob,
    BuildPlan,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier, WorkspaceReservation
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.models import VerificationSession


class FileSystemVerificationArtifactStager(VerificationArtifactStager):
    """Copies only pre-registered Phase 4.2 artifact paths into a managed build mount."""

    def __init__(
        self, workspaces: WorkspaceStore, artifact_root: Path, sources: dict[str, Path]
    ) -> None:
        self.workspaces = workspaces
        self.artifact_root = artifact_root.resolve(strict=True)
        self.sources = dict(sources)

    def stage(
        self,
        session: VerificationSession,
        job: BuildJob,
        plan: BuildPlan,
        artifact: BuildArtifact,
        reservation: WorkspaceReservation,
        at: Timestamp,
    ) -> VerificationArtifactStagingEvidence:
        if (
            job.state is not BuildState.SUCCEEDED
            or job.job_id != session.build_job_id
            or artifact.job_id != job.job_id
            or artifact.verification_state is not ArtifactVerificationState.VERIFIED
            or not artifact.structurally_verified
            or job.source_digest != plan.source_digest
            or job.plan_id != plan.plan_id
        ):
            raise VerificationIntegrityError("ARTIFACT_PROVENANCE_FAILED")
        source = self.sources.get(artifact.artifact_id)
        if source is None:
            raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
        source = self._safe_source(source, artifact)
        target_root = self.workspaces.host_path(reservation.workspace_id, "build")
        if target_root.is_symlink() or not target_root.is_dir():
            raise VerificationPolicyError("Managed artifact staging root is unsafe.")
        target = target_root / "verified-artifact"
        self._copy_atomic(source, target, artifact)
        return VerificationArtifactStagingEvidence(
            session.session_id,
            job.job_id,
            artifact.artifact_id,
            artifact.digest,
            artifact.size_bytes,
            plan.source_digest,
            plan.digest,
            plan.base_image_digest,
            "/workspace/build/verified-artifact",
            at,
            str(reservation.workspace_id),
            reservation.reservation_id,
            artifact.digest,
            artifact.size_bytes,
        )

    def cleanup(self, workspace_id: str) -> None:
        target = (
            self.workspaces.host_path(WorkspaceIdentifier(workspace_id), "build")
            / "verified-artifact"
        )
        if target.exists() and not target.is_symlink():
            target.unlink()

    def _safe_source(self, source: Path, artifact: BuildArtifact) -> Path:
        try:
            resolved = source.resolve(strict=True)
        except OSError as error:
            raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE") from error
        if not resolved.is_relative_to(self.artifact_root) or source.is_symlink():
            raise VerificationIntegrityError("ARTIFACT_PATH_VIOLATION")
        metadata = source.stat(follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise VerificationIntegrityError("ARTIFACT_TYPE_UNSUPPORTED")
        if metadata.st_size != artifact.size_bytes or self._digest(source) != artifact.digest:
            raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED")
        return source

    def _copy_atomic(self, source: Path, target: Path, artifact: BuildArtifact) -> None:
        if target.exists():
            if target.is_symlink() or self._digest(target) != artifact.digest:
                raise VerificationIntegrityError("ARTIFACT_STAGING_FAILED")
            return
        descriptor, temporary = tempfile.mkstemp(prefix=".artifact-", dir=target.parent)
        staged = Path(temporary)
        try:
            os.fchmod(descriptor, 0o400)
            with os.fdopen(descriptor, "wb") as output:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                source_fd = os.open(source, flags)
                with os.fdopen(source_fd, "rb") as input_file:
                    while chunk := input_file.read(64 * 1024):
                        output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if (
                staged.stat().st_size != artifact.size_bytes
                or self._digest(staged) != artifact.digest
            ):
                raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED")
            os.replace(staged, target)
            target.chmod(0o555 if artifact.executable else 0o444)
            if self._digest(target) != artifact.digest:
                target.unlink(missing_ok=True)
                raise VerificationIntegrityError("ARTIFACT_STAGING_FAILED")
        except OSError as error:
            raise VerificationIntegrityError("ARTIFACT_STAGING_FAILED") from error
        finally:
            staged.unlink(missing_ok=True)

    @staticmethod
    def _digest(path: Path) -> str:
        digest = hashlib.sha256()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                while chunk := handle.read(64 * 1024):
                    digest.update(chunk)
        except OSError as error:
            raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED") from error
        return "sha256:" + digest.hexdigest()
