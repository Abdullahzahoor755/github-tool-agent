from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from github_tool_agent.domain.build.models import BuildArtifact, BuildJob, BuildPlan
from github_tool_agent.domain.sandbox.models import WorkspaceReservation
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.verification.models import VerificationSession


@dataclass(frozen=True, slots=True)
class VerificationArtifactStagingEvidence:
    session_id: str
    build_job_id: str
    artifact_id: str
    artifact_digest: str
    artifact_size_bytes: int
    source_digest: str
    build_plan_digest: str
    runtime_image_digest: str
    logical_path: str
    staged_at: Timestamp
    workspace_id: str
    reservation_id: str
    observed_digest: str
    observed_size_bytes: int
    method: str = "ATOMIC_NOFOLLOW_COPY"
    read_only_required: bool = True


class VerificationArtifactStager(Protocol):
    def stage(
        self,
        session: VerificationSession,
        job: BuildJob,
        plan: BuildPlan,
        artifact: BuildArtifact,
        reservation: WorkspaceReservation,
        at: Timestamp,
    ) -> VerificationArtifactStagingEvidence: ...

    def cleanup(self, workspace_id: str) -> None: ...
