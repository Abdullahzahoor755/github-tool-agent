from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.ports.trusted_fixture_store import (
    MaterializedFixture,
    TrustedFixtureMaterializer,
)
from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStager,
    VerificationArtifactStagingEvidence,
)
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    ApprovedVerificationSandbox,
    VerificationSandboxLifecycle,
)
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactVerificationState,
    BuildArtifact,
    BuildJob,
    BuildPlan,
)
from github_tool_agent.domain.sandbox.models import WorkspaceReservation
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
    VerificationPreparationCancelled,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import VerificationPlan, VerificationSession
from github_tool_agent.domain.verification.registry import FixtureDefinition


@dataclass(frozen=True, slots=True)
class PreparedVerificationEnvironment:
    verification_session_id: str
    sandbox_session_id: str
    runtime_id: str
    workspace_id: str
    reservation_id: str
    build_artifact_id: str
    staging_evidence: VerificationArtifactStagingEvidence
    fixtures: tuple[MaterializedFixture, ...]
    verification_plan_id: str
    verification_plan_digest: str
    pack_id: str
    pack_version: str
    state: VerificationState = VerificationState.READY_FOR_VALIDATION


class VerificationEnvironmentPreparer:
    """Stages trusted inputs before creating one policy-verified sandbox."""

    def __init__(
        self,
        workspaces: WorkspaceStore,
        fixtures: TrustedFixtureMaterializer,
        artifact_stager: VerificationArtifactStager,
        sandboxes: VerificationSandboxLifecycle,
        now: Callable[[], Timestamp],
        persist: Callable[[PreparedVerificationEnvironment], None] | None = None,
    ) -> None:
        self.workspaces = workspaces
        self.fixtures = fixtures
        self.artifact_stager = artifact_stager
        self.sandboxes = sandboxes
        self.now = now
        self.persist = persist or (lambda environment: None)

    def prepare(
        self,
        session: VerificationSession,
        job: BuildJob,
        build_plan: BuildPlan,
        artifact: BuildArtifact,
        verification_plan: VerificationPlan,
        fixture_definitions: tuple[FixtureDefinition, ...],
        cancelled: Callable[[], bool] | None = None,
    ) -> PreparedVerificationEnvironment:
        cancellation = cancelled or (lambda: False)
        self._validate(
            session,
            job,
            build_plan,
            artifact,
            verification_plan,
            fixture_definitions,
        )
        reservation: WorkspaceReservation | None = None
        sandbox: ApprovedVerificationSandbox | None = None
        workspace_prepared = False
        materialized: list[MaterializedFixture] = []
        try:
            self._cancel(cancellation)
            reservation = self.workspaces.reserve(session.session_id, "verification")
            self.workspaces.prepare_reserved(reservation)
            workspace_prepared = True
            self._cancel(cancellation)
            session.transition(
                VerificationState.VALIDATING_BUILD, self.now(), "VerificationBuildValidated"
            )
            session.transition(
                VerificationState.ANALYZING_CAPABILITY,
                self.now(),
                "VerificationCapabilityAnalyzed",
            )
            session.transition(VerificationState.PLANNING, self.now(), "VerificationPlanGenerated")
            session.attach_plan(verification_plan.plan_id)
            session.transition(
                VerificationState.AWAITING_APPROVAL,
                self.now(),
                "VerificationApprovalNotRequired",
            )
            session.transition(
                VerificationState.PREPARING_SANDBOX,
                self.now(),
                "VerificationEnvironmentPreparing",
            )
            self._cancel(cancellation)
            for definition in fixture_definitions:
                materialized.append(
                    self.fixtures.materialize(str(reservation.workspace_id), definition)
                )
            self._cancel(cancellation)
            evidence = self.artifact_stager.stage(
                session, job, build_plan, artifact, reservation, self.now()
            )
            if (
                evidence.workspace_id != str(reservation.workspace_id)
                or evidence.reservation_id != reservation.reservation_id
                or evidence.observed_digest != artifact.digest
                or evidence.observed_size_bytes != artifact.size_bytes
            ):
                raise VerificationIntegrityError("ARTIFACT_POST_STAGE_MISMATCH")
            self._cancel(cancellation)
            sandbox = self.sandboxes.create_and_register(session, verification_plan, reservation)
            session.attach_sandbox(sandbox.sandbox_id)
            self._cancel(cancellation)
            session.transition(
                VerificationState.PREPARING_FIXTURES,
                self.now(),
                "VerificationInputsPrepared",
            )
            environment = PreparedVerificationEnvironment(
                session.session_id,
                sandbox.sandbox_id,
                sandbox.runtime_id,
                str(reservation.workspace_id),
                reservation.reservation_id,
                artifact.artifact_id,
                evidence,
                tuple(materialized),
                verification_plan.plan_id,
                verification_plan.digest,
                verification_plan.pack_id,
                verification_plan.pack_version,
            )
            self._cancel(cancellation)
            self.persist(environment)
            session.transition(
                VerificationState.READY_FOR_VALIDATION,
                self.now(),
                "VerificationEnvironmentReady",
            )
            return environment
        except Exception as error:
            try:
                self._cleanup(reservation, sandbox, workspace_prepared)
            except Exception as cleanup_error:
                error.add_note(
                    f"Verification preparation cleanup also failed: {type(cleanup_error).__name__}"
                )
            if session.state is not VerificationState.CANCELLED:
                if isinstance(error, VerificationPreparationCancelled):
                    session.fail(
                        VerificationState.CANCELLED,
                        "VERIFICATION_PREPARATION_CANCELLED",
                        "Verification preparation was cancelled.",
                        self.now(),
                    )
                elif session.state is not VerificationState.REQUESTED:
                    session.fail(
                        VerificationState.POLICY_BLOCKED,
                        "VERIFICATION_ENVIRONMENT_PREPARATION_FAILED",
                        "Verification environment preparation failed.",
                        self.now(),
                    )
            raise

    def _cleanup(
        self,
        reservation: WorkspaceReservation | None,
        sandbox: ApprovedVerificationSandbox | None,
        workspace_prepared: bool,
    ) -> None:
        if sandbox is not None:
            self.sandboxes.cleanup(sandbox.sandbox_id)
            return
        if reservation is not None:
            workspace_id = str(reservation.workspace_id)
            cleanup_error: Exception | None = None
            if workspace_prepared:
                for cleanup in (self.artifact_stager.cleanup, self.fixtures.cleanup):
                    try:
                        cleanup(workspace_id)
                    except Exception as error:
                        cleanup_error = cleanup_error or error
            try:
                self.workspaces.release_reservation(reservation)
            except Exception as error:
                cleanup_error = cleanup_error or error
            if cleanup_error is not None:
                raise VerificationPolicyError(
                    "Verification preparation cleanup failed."
                ) from cleanup_error

    @staticmethod
    def _cancel(cancelled: Callable[[], bool]) -> None:
        if cancelled():
            raise VerificationPreparationCancelled("Verification preparation was cancelled.")

    @staticmethod
    def _validate(
        session: VerificationSession,
        job: BuildJob,
        plan: BuildPlan,
        artifact: BuildArtifact,
        verification_plan: VerificationPlan,
        fixture_definitions: tuple[FixtureDefinition, ...],
    ) -> None:
        if session.state is not VerificationState.REQUESTED or session.sandbox_session_id:
            raise VerificationPolicyError("Verification session cannot prepare an environment.")
        if (
            job.state is not BuildState.SUCCEEDED
            or job.job_id != session.build_job_id
            or job.plan_id != plan.plan_id
            or job.source_artifact_id != session.source_artifact_id
            or job.source_digest != plan.source_digest
            or artifact.artifact_id not in session.build_artifact_ids
            or artifact.job_id != job.job_id
            or artifact.verification_state is not ArtifactVerificationState.VERIFIED
            or not artifact.structurally_verified
            or verification_plan.build_job_id != job.job_id
            or verification_plan.build_plan_digest != plan.digest
            or verification_plan.source_digest != plan.source_digest
            or artifact.digest not in verification_plan.build_artifact_digests
            or verification_plan.approval_required
            or tuple(sorted((item.fixture_id, item.version) for item in fixture_definitions))
            != verification_plan.fixture_versions
        ):
            raise VerificationIntegrityError("VERIFICATION_BUILD_ARTIFACT_MISMATCH")
