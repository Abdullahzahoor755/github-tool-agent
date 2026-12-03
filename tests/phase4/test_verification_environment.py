from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import cast

import pytest

from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStagingEvidence,
)
from github_tool_agent.application.services.verification_environment import (
    PreparedVerificationEnvironment,
    VerificationEnvironmentPreparer,
)
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    ApprovedVerificationSandbox,
)
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactVerificationState,
    BuildArtifact,
    BuildJob,
    BuildPlan,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier, WorkspaceReservation
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.errors import (
    VerificationError,
    VerificationIntegrityError,
    VerificationPolicyError,
    VerificationPreparationCancelled,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import (
    VerificationInterface,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
    VerificationStepType,
)

NOW = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
DIGEST = "sha256:" + "a" * 64


def session() -> VerificationSession:
    return VerificationSession(
        "ver_1",
        "tool_1",
        "snap_1",
        "src_1",
        "insp_1",
        "bld_1",
        "bpl_1",
        ("bar_1",),
        ("cap_1",),
        "idem_1",
        "tester",
        CorrelationId("cor_" + "1" * 32),
        NOW,
        NOW,
    )


def verification_plan() -> VerificationPlan:
    step = VerificationStep(
        "step_probe",
        VerificationStepType.INTERFACE_PROBE,
        "STDIN_STDOUT_RUN",
        ("tool",),
        "/workspace/build",
        (),
        (),
        (),
        "NONE",
        "safe",
        "NO_CHILDREN",
        1,
        1,
        1,
        1,
        1,
        1,
        1,
        (0,),
        (),
        "BLOCK_LATER_STEPS",
    )
    return VerificationPlan(
        "vplan_1",
        1,
        "tool_1",
        "bld_1",
        DIGEST,
        (DIGEST,),
        DIGEST,
        "inspection-v1",
        ("cap_1",),
        VerificationInterface.CLI,
        "STDIN_STDOUT_RUN",
        "TRUSTED",
        "CSV_TO_JSON",
        "v1",
        (),
        (step,),
        (),
        (),
        (),
        (),
        "fs-v1",
        "NO_CHILDREN",
        "NONE",
        (("memory", 1),),
        1,
        1,
        "score-v1",
        DIGEST,
        "security-v1",
        "agent-v1",
        "amd64",
        False,
    )


def records():
    job = SimpleNamespace(
        state=BuildState.SUCCEEDED,
        job_id="bld_1",
        plan_id="bpl_1",
        source_artifact_id="src_1",
        source_digest=DIGEST,
    )
    plan = SimpleNamespace(
        plan_id="bpl_1",
        source_digest=DIGEST,
        digest=DIGEST,
        base_image_digest=DIGEST,
    )
    artifact = SimpleNamespace(
        artifact_id="bar_1",
        job_id="bld_1",
        digest=DIGEST,
        size_bytes=7,
        verification_state=ArtifactVerificationState.VERIFIED,
        structurally_verified=True,
        executable=False,
    )
    return cast(BuildJob, job), cast(BuildPlan, plan), cast(BuildArtifact, artifact)


class Workspaces:
    def __init__(self, calls: list[str]) -> None:
        self.calls = calls
        self.reservation = WorkspaceReservation(
            WorkspaceIdentifier("wsp_1"), "wrs_1", "ver_1", "verification", 1
        )

    def reserve(self, owner: str, purpose: str) -> WorkspaceReservation:
        assert (owner, purpose) == ("ver_1", "verification")
        self.calls.append("reserve")
        return self.reservation

    def prepare_reserved(self, reservation: WorkspaceReservation) -> None:
        assert reservation is self.reservation
        self.calls.append("prepare")

    def release_reservation(self, reservation: WorkspaceReservation) -> None:
        assert reservation is self.reservation
        self.calls.append("release")


class Fixtures:
    def __init__(self, calls: list[str], fail: bool = False) -> None:
        self.calls, self.fail = calls, fail

    def materialize(self, workspace_id: str, definition: object):
        assert workspace_id == "wsp_1"
        self.calls.append("fixtures")
        if self.fail:
            raise VerificationPolicyError("fixture failed")
        return SimpleNamespace(fixture_id="fixture_1")

    def cleanup(self, workspace_id: str) -> None:
        assert workspace_id == "wsp_1"
        self.calls.append("fixture_cleanup")


class Stager:
    def __init__(self, calls: list[str], fail: bool = False, mismatch: bool = False) -> None:
        self.calls, self.fail, self.mismatch = calls, fail, mismatch

    def stage(self, session, job, plan, artifact, reservation, at):
        self.calls.append("stage")
        if self.fail:
            raise VerificationIntegrityError("ARTIFACT_STAGING_FAILED")
        return VerificationArtifactStagingEvidence(
            session.session_id,
            job.job_id,
            artifact.artifact_id,
            artifact.digest,
            artifact.size_bytes,
            plan.source_digest,
            plan.digest,
            DIGEST,
            "/workspace/build/verified-artifact",
            at,
            str(reservation.workspace_id),
            reservation.reservation_id,
            "sha256:" + "b" * 64 if self.mismatch else artifact.digest,
            artifact.size_bytes,
        )

    def cleanup(self, workspace_id: str) -> None:
        assert workspace_id == "wsp_1"
        self.calls.append("artifact_cleanup")


class Sandboxes:
    def __init__(self, calls: list[str], fail: bool = False) -> None:
        self.calls, self.fail = calls, fail
        self.reservation = None

    def create_and_register(self, session, plan, prepared_workspace=None):
        self.calls.append("sandbox")
        self.reservation = prepared_workspace
        if self.fail:
            raise VerificationPolicyError("sandbox failed")
        return ApprovedVerificationSandbox("sbx_1", "runtime_1", DIGEST)

    def cleanup(self, sandbox_id: str) -> None:
        assert sandbox_id == "sbx_1"
        self.calls.append("destroy")


def service(
    calls: list[str],
    *,
    fixture_fail: bool = False,
    stage_fail: bool = False,
    stage_mismatch: bool = False,
    sandbox_fail: bool = False,
    persist=None,
):
    workspaces = Workspaces(calls)
    fixtures = Fixtures(calls, fixture_fail)
    stager = Stager(calls, stage_fail, stage_mismatch)
    sandboxes = Sandboxes(calls, sandbox_fail)
    preparer = VerificationEnvironmentPreparer(
        cast(object, workspaces),
        cast(object, fixtures),
        cast(object, stager),
        cast(object, sandboxes),
        lambda: NOW,
        persist,
    )
    return preparer, workspaces, sandboxes


def prepare(preparer, item=None, cancelled=None) -> PreparedVerificationEnvironment:
    job, plan, artifact = records()
    return preparer.prepare(
        item or session(), job, plan, artifact, verification_plan(), (), cancelled
    )


def test_prepares_verified_artifact_in_same_workspace_before_sandbox() -> None:
    calls: list[str] = []
    preparer, workspaces, sandboxes = service(calls)
    result = prepare(preparer)
    assert calls == ["reserve", "prepare", "stage", "sandbox"]
    assert result.state is VerificationState.READY_FOR_VALIDATION
    assert result.workspace_id == result.staging_evidence.workspace_id == "wsp_1"
    assert result.reservation_id == "wrs_1"
    assert sandboxes.reservation is workspaces.reservation


def test_rejects_invalid_build_before_workspace_reservation() -> None:
    calls: list[str] = []
    preparer, _, _ = service(calls)
    job, plan, artifact = records()
    job.state = BuildState.FAILED
    with pytest.raises(VerificationIntegrityError):
        preparer.prepare(session(), job, plan, artifact, verification_plan(), ())
    assert calls == []


@pytest.mark.parametrize("failure", ["fixture", "stage", "mismatch", "sandbox"])
def test_pre_sandbox_failures_release_the_reservation(failure: str) -> None:
    calls: list[str] = []
    preparer, _, _ = service(
        calls,
        fixture_fail=failure == "fixture",
        stage_fail=failure == "stage",
        stage_mismatch=failure == "mismatch",
        sandbox_fail=failure == "sandbox",
    )
    definitions = (
        (SimpleNamespace(fixture_id="fixture_1", version="v1"),) if failure == "fixture" else ()
    )
    selected_plan = verification_plan()
    if failure == "fixture":
        selected_plan = replace(selected_plan, fixture_versions=(("fixture_1", "v1"),))
    job, plan, artifact = records()
    with pytest.raises(VerificationError):
        preparer.prepare(session(), job, plan, artifact, selected_plan, cast(tuple, definitions))
    assert "sandbox" not in calls or failure == "sandbox"
    assert calls[-3:] == ["artifact_cleanup", "fixture_cleanup", "release"]


@pytest.mark.parametrize("cancel_at", range(1, 8))
def test_cancellation_cleans_the_correct_ownership_stage(cancel_at: int) -> None:
    calls: list[str] = []
    preparer, _, _ = service(calls)
    checks = 0

    def cancelled() -> bool:
        nonlocal checks
        checks += 1
        return checks == cancel_at

    with pytest.raises(VerificationPreparationCancelled):
        prepare(preparer, cancelled=cancelled)
    if "sandbox" in calls:
        assert calls[-1] == "destroy"
        assert "release" not in calls
    elif "reserve" in calls:
        assert calls[-1] == "release"
    else:
        assert calls == []


def test_persistence_failure_destroys_live_runtime_before_release() -> None:
    calls: list[str] = []

    def fail_persist(environment: PreparedVerificationEnvironment) -> None:
        calls.append("persist")
        raise VerificationPolicyError("persistence failed")

    preparer, _, _ = service(calls, persist=fail_persist)
    with pytest.raises(VerificationPolicyError):
        prepare(preparer)
    assert calls[-2:] == ["persist", "destroy"]


def test_ready_session_is_idempotently_rejected_without_second_workspace() -> None:
    calls: list[str] = []
    preparer, _, _ = service(calls)
    item = session()
    prepare(preparer, item)
    with pytest.raises(VerificationPolicyError):
        prepare(preparer, item)
    assert calls.count("reserve") == 1
