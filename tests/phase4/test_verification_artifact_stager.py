from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from github_tool_agent.domain.verification.errors import VerificationIntegrityError
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore
from github_tool_agent.infrastructure.verification.artifact_stager import (
    FileSystemVerificationArtifactStager,
)
from tests.phase4.test_verification_environment import NOW, records, session


def setup_stager(tmp_path: Path):
    artifact_root = tmp_path / "artifacts"
    artifact_root.mkdir()
    source = artifact_root / "tool.bin"
    content = b"trusted-artifact"
    source.write_bytes(content)
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    job, plan, artifact = records()
    artifact.digest = digest
    artifact.size_bytes = len(content)
    workspaces = FileSystemWorkspaceStore(tmp_path / "workspaces")
    reservation = workspaces.reserve("ver_1", "verification")
    workspaces.prepare_reserved(reservation)
    stager = FileSystemVerificationArtifactStager(
        workspaces, artifact_root, {artifact.artifact_id: source}
    )
    return stager, workspaces, reservation, source, job, plan, artifact, content


def test_stager_records_observed_proof_and_publishes_read_only(tmp_path: Path) -> None:
    stager, workspaces, reservation, _, job, plan, artifact, content = setup_stager(tmp_path)
    evidence = stager.stage(session(), job, plan, artifact, reservation, NOW)
    staged = workspaces.host_path(reservation.workspace_id, "build") / "verified-artifact"
    assert staged.read_bytes() == content
    assert staged.stat().st_mode & 0o222 == 0
    assert evidence.workspace_id == str(reservation.workspace_id)
    assert evidence.reservation_id == reservation.reservation_id
    assert evidence.observed_digest == evidence.artifact_digest == artifact.digest
    assert evidence.observed_size_bytes == evidence.artifact_size_bytes == len(content)


def test_stager_rejects_symlink_and_registered_size_mismatch(tmp_path: Path) -> None:
    stager, _, reservation, source, job, plan, artifact, _ = setup_stager(tmp_path)
    real = source.with_name("real.bin")
    source.rename(real)
    source.symlink_to(real)
    with pytest.raises(VerificationIntegrityError, match="ARTIFACT_PATH_VIOLATION"):
        stager.stage(session(), job, plan, artifact, reservation, NOW)

    source.unlink()
    real.rename(source)
    artifact.size_bytes += 1
    with pytest.raises(VerificationIntegrityError, match="ARTIFACT_INTEGRITY_FAILED"):
        stager.stage(session(), job, plan, artifact, reservation, NOW)


def test_stager_rejects_conflicting_existing_destination(tmp_path: Path) -> None:
    stager, workspaces, reservation, _, job, plan, artifact, _ = setup_stager(tmp_path)
    target = workspaces.host_path(reservation.workspace_id, "build") / "verified-artifact"
    target.write_bytes(b"conflict")
    with pytest.raises(VerificationIntegrityError, match="ARTIFACT_STAGING_FAILED"):
        stager.stage(session(), job, plan, artifact, reservation, NOW)
