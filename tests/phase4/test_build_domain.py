from dataclasses import replace
from datetime import UTC, datetime

import pytest

from github_tool_agent.config.settings import BuildSettings, Settings
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    BuildApproval,
    BuildArtifact,
    BuildJob,
    BuildNetworkMode,
    BuildPlan,
    BuildPolicyDecision,
    BuildRuntime,
    BuildStep,
    BuildStrategy,
    PolicyDecisionKind,
    ReproducibilityClass,
    RuntimeDetection,
)
from github_tool_agent.domain.shared.errors import (
    BuildPolicyError,
    ConfigurationError,
    InvalidBuildTransition,
)
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp

NOW = Timestamp(datetime.now(UTC))
SOURCE_DIGEST = "sha256:" + "a" * 64
IMAGE_DIGEST = "sha256:" + "b" * 64


def step() -> BuildStep:
    return BuildStep(
        "step_install",
        "python_module_pip",
        ("python", "-m", "pip", "install", "--require-hashes", "-r", "requirements.txt"),
        "/workspace/build",
        ("HOME", "PIP_CACHE_DIR"),
        BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
        60,
        ("/workspace/output/tool.whl",),
    )


def plan(plan_id: str = "bpl_" + "1" * 32) -> BuildPlan:
    return BuildPlan(
        plan_id,
        SOURCE_DIGEST,
        "c" * 40,
        BuildRuntime.PYTHON,
        "3.12",
        "python:3.12-slim",
        IMAGE_DIGEST,
        BuildStrategy.PYTHON_PIP_LOCKED,
        "python",
        ("pyproject.toml", "requirements.txt"),
        ("requirements.txt",),
        (step(),),
        "/workspace/source",
        "/workspace/build",
        "/workspace/input",
        "/workspace/output",
        "/workspace/cache",
        "/workspace/logs",
        ("pypi.org",),
        (),
        ("HOME", "PIP_CACHE_DIR"),
        (),
        (ArtifactDeclaration("/workspace/output/tool.whl", ArtifactKind.PYTHON_WHEEL),),
        ReproducibilityClass.LOCKED,
        (),
        False,
        1,
        "build-policy-v1",
        "build-detector-v1",
        "0.1.0",
        "amd64",
        (("memory_bytes", 1024), ("pids", 32)),
    )


def job() -> BuildJob:
    return BuildJob(
        "bld_" + "1" * 32,
        "tool_" + "2" * 32,
        "src_" + "3" * 32,
        "ir_" + "4" * 32,
        "c" * 40,
        SOURCE_DIGEST,
        BuildState.REQUESTED,
        1,
        "idempotency-key",
        "fingerprint",
        "tester",
        CorrelationId("cor_" + "5" * 32),
        NOW,
        NOW,
    )


def test_build_lifecycle_plan_approval_and_events() -> None:
    item = job()
    with pytest.raises(InvalidBuildTransition):
        item.transition(BuildState.BUILDING, NOW)
    item.transition(BuildState.VALIDATING_SOURCE, NOW)
    item.transition(BuildState.ANALYZING, NOW)
    item.transition(BuildState.PLANNING, NOW)
    item.attach_plan(plan())
    item.transition(BuildState.AWAITING_APPROVAL, NOW)
    item.approve(
        BuildApproval("APPROVED", (), "build-policy-v1", "reviewer", NOW, "SINGLE_BUILD"),
        NOW,
    )
    for state in (
        BuildState.INSTALLING_DEPENDENCIES,
        BuildState.BUILDING,
        BuildState.VERIFYING_ARTIFACTS,
        BuildState.SUCCEEDED,
    ):
        item.transition(state, NOW)
    assert item.started_at and item.completed_at and item.plan_id
    assert {event.name for event in item.pull_events()} >= {
        "BuildAnalysisStarted",
        "BuildApprovalRequired",
        "BuildSucceeded",
    }
    with pytest.raises(InvalidBuildTransition):
        item.transition(BuildState.FAILED, NOW)


def test_failure_rejection_and_retry_preserve_attempt_history() -> None:
    item = job()
    item.transition(BuildState.VALIDATING_SOURCE, NOW)
    item.fail(BuildState.TIMED_OUT, NOW, "STEP_TIMEOUT", "safe", True)
    retried = item.retry(
        "bld_" + "6" * 32,
        "retry-key",
        CorrelationId("cor_" + "7" * 32),
        NOW,
    )
    assert retried.attempt == 2 and retried.parent_job_id == item.job_id
    with pytest.raises(BuildPolicyError):
        retried.retry("bld_" + "8" * 32, "bad", retried.correlation_id, NOW)

    rejected = job()
    for state in (
        BuildState.VALIDATING_SOURCE,
        BuildState.ANALYZING,
        BuildState.PLANNING,
        BuildState.AWAITING_APPROVAL,
    ):
        rejected.transition(state, NOW)
    rejected.approve(
        BuildApproval("REJECTED", ("risk",), "build-policy-v1", "reviewer", NOW, "PLAN"),
        NOW,
    )
    assert rejected.state is BuildState.POLICY_BLOCKED


def test_plan_digest_is_deterministic_and_content_addressed() -> None:
    first = plan()
    second = plan("bpl_" + "9" * 32)
    assert first.digest == second.digest == first.calculate_digest()
    assert replace(first, runtime_version="3.13").digest != first.digest
    assert first.canonical_payload()["steps"][0]["executable_id"] == "python_module_pip"


def test_runtime_detection_policy_and_value_validation() -> None:
    detection = RuntimeDetection(
        BuildRuntime.PYTHON,
        (BuildRuntime.PYTHON,),
        ("pyproject.toml",),
        ("uv.lock",),
        (("pyproject.toml", SOURCE_DIGEST),),
        ("PYPROJECT_PRESENT",),
        False,
        "build-detector-v1",
    )
    assert detection.primary_runtime is BuildRuntime.PYTHON
    decision = BuildPolicyDecision(
        PolicyDecisionKind.REQUIRE_APPROVAL,
        ("INSTALL_SCRIPT",),
        (),
        "build-policy-v1",
        True,
    )
    assert decision.requires_approval
    with pytest.raises(BuildPolicyError):
        replace(decision, requires_approval=False)
    with pytest.raises(BuildPolicyError):
        replace(detection, manifest_paths=("../escape",))
    with pytest.raises(BuildPolicyError):
        replace(step(), working_directory="/home/user")
    with pytest.raises(BuildPolicyError):
        replace(plan(), allowed_registries=("*",))
    with pytest.raises(BuildPolicyError):
        BuildArtifact(
            "bad",
            job().job_id,
            "../escape",
            ArtifactKind.FILE,
            SOURCE_DIGEST,
            1,
            "application/octet-stream",
            True,
            NOW,
        )


@pytest.mark.parametrize(
    "change",
    [
        {"maximum_build_duration_seconds": 0},
        {"maximum_dependency_duration_seconds": 2000},
        {"maximum_artifact_count": -1},
        {"allowed_registries": ("*",)},
        {"trusted_base_images": {}},
        {"direct_url_policy": "ANY"},
    ],
)
def test_build_settings_reject_unbounded_or_contradictory_values(change) -> None:
    with pytest.raises(ConfigurationError):
        BuildSettings(**change)


def test_production_requires_pinned_builder_images() -> None:
    with pytest.raises(ConfigurationError):
        Settings(environment="production")
