from __future__ import annotations

from types import SimpleNamespace

import pytest

from github_tool_agent.application.commands.execute_build import (
    ExecuteBuildCommand,
    ExecuteBuildHandler,
)
from github_tool_agent.application.services.build_reconciler import BuildReconciler
from github_tool_agent.config.settings import BuildSettings
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    BuildNetworkMode,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.shared.errors import (
    BuildArtifactError,
    BuildPolicyError,
    BuildRuntimeError,
    GitHubToolAgentError,
    SandboxPolicyBlocked,
    WorkspaceSafetyError,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.infrastructure.build.network_policy import (
    DisabledBuildNetworkController,
)
from tests.phase4.test_build_workflow import (
    JOB_ID,
    NOW,
    ArtifactRepo,
    Clock,
    Runtime,
    SandboxOperations,
    Store,
    Uow,
    build_job,
    build_sandbox,
    execution_fixture,
    execution_result,
    plan,
    reconciliation_job,
    tool,
)


def test_disabled_network_controller_allows_only_network_none() -> None:
    controller = DisabledBuildNetworkController()

    prepared = controller.prepare(
        "runtime-1",
        BuildNetworkMode.NONE,
        ("registry.example",),
        ("git.example",),
    )
    disabled = controller.disable("runtime-1")

    assert prepared.mode is BuildNetworkMode.NONE
    assert prepared.allowed_registries == ()
    assert prepared.allowed_git_hosts == ()
    assert prepared.enforcement == "container-network-none"
    assert prepared.passed
    assert disabled.mode is BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL
    assert disabled.passed


@pytest.mark.parametrize("operation", ["prepare", "disable"])
def test_disabled_network_controller_requires_a_managed_runtime(operation: str) -> None:
    controller = DisabledBuildNetworkController()
    with pytest.raises(BuildRuntimeError, match="runtime identifier is required"):
        if operation == "prepare":
            controller.prepare("", BuildNetworkMode.NONE, (), ())
        else:
            controller.disable("")


def test_disabled_network_controller_rejects_dependency_egress() -> None:
    controller = DisabledBuildNetworkController()
    with pytest.raises(BuildRuntimeError, match="network capability is unavailable") as captured:
        controller.prepare(
            "runtime-1",
            BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
            ("registry.example",),
            (),
        )
    assert captured.value.details == {"mode": "DEPENDENCY_REGISTRIES_ONLY"}


def test_execute_build_static_guards_cover_environment_outputs_and_error_mapping() -> None:
    declarations = (
        ArtifactDeclaration("/workspace/output/dist", ArtifactKind.DIRECTORY),
        ArtifactDeclaration("/workspace/output/packages/tool.whl", ArtifactKind.PYTHON_WHEEL),
        ArtifactDeclaration("/workspace/output/tool", ArtifactKind.FILE),
    )
    assert ExecuteBuildHandler._output_directories(SimpleNamespace(artifacts=declarations)) == (
        "dist",
        "packages",
    )
    assert ExecuteBuildHandler._environment(
        SimpleNamespace(environment_names=("HOME", "CGO_ENABLED"))
    ) == (("HOME", "/workspace/build"), ("CGO_ENABLED", "0"))
    with pytest.raises(BuildPolicyError, match="unconfigured environment"):
        ExecuteBuildHandler._environment(SimpleNamespace(environment_names=("UNKNOWN",)))

    assert ExecuteBuildHandler._exception_state(BuildArtifactError("bad")) is (
        BuildState.ARTIFACT_INVALID
    )
    assert ExecuteBuildHandler._exception_state(BuildRuntimeError("bad")) is (
        BuildState.NETWORK_BLOCKED
    )
    for error in (
        BuildPolicyError("bad"),
        SandboxPolicyBlocked("bad"),
        WorkspaceSafetyError("bad"),
    ):
        assert ExecuteBuildHandler._exception_state(error) is BuildState.POLICY_BLOCKED
    assert ExecuteBuildHandler._exception_state(GitHubToolAgentError("bad")) is BuildState.FAILED


def test_execute_build_rejects_disabled_missing_plan_and_invalid_start_state(tmp_path) -> None:
    fixture = execution_fixture(tmp_path / "disabled", ())
    fixture.handler.build_settings = BuildSettings(enabled=False)
    with pytest.raises(BuildPolicyError, match="orchestration is disabled"):
        fixture.handler(ExecuteBuildCommand(JOB_ID))

    missing = execution_fixture(tmp_path / "missing", ())
    missing.store.plans.items.clear()
    with pytest.raises(BuildPolicyError, match="no persisted trusted plan"):
        missing.handler(ExecuteBuildCommand(JOB_ID))

    invalid = execution_fixture(tmp_path / "state", ())
    invalid.store.jobs.items[JOB_ID] = build_job(
        invalid.build_plan,
        state=BuildState.BUILDING,
    )
    with pytest.raises(BuildPolicyError, match="not ready for sandbox preparation"):
        invalid.handler(ExecuteBuildCommand(JOB_ID))


@pytest.mark.parametrize(
    ("mutation", "expected_state"),
    [
        ("sandbox-not-ready", BuildState.POLICY_BLOCKED),
        ("image-drift", BuildState.POLICY_BLOCKED),
        ("source-drift", BuildState.POLICY_BLOCKED),
        ("network-disable", BuildState.NETWORK_BLOCKED),
    ],
)
def test_execute_build_maps_preparation_and_network_shutdown_guards(
    tmp_path, mutation: str, expected_state: BuildState
) -> None:
    fixture = execution_fixture(
        tmp_path / mutation,
        (execution_result(), execution_result()),
    )
    if mutation == "sandbox-not-ready":
        fixture.handler.create_sandbox = lambda _command: SimpleNamespace(
            state="STOPPED",
            runtime_instance_id=None,
        )
    elif mutation == "image-drift":
        fixture.create.image_digest = "sha256:" + "f" * 64
    elif mutation == "source-drift":
        fixture.handler.workspaces.copy_source_to_build = lambda *_args: SimpleNamespace(
            content_digest="sha256:" + "f" * 64,
            file_count=1,
            directory_count=1,
            total_bytes=1,
        )
    else:
        fixture.handler.network.disable = lambda _runtime_id: SimpleNamespace(passed=False)

    result = fixture.handler(ExecuteBuildCommand(JOB_ID))

    assert result.state == expected_state.value
    assert fixture.store.evidence.cleanups[-1].outcome == "SUCCESS"


def test_execute_build_requires_complete_runtime_detection_evidence(tmp_path) -> None:
    fixture = execution_fixture(tmp_path, ())
    fixture.store.plans.detections.clear()
    with pytest.raises(BuildPolicyError, match="runtime detection evidence is missing"):
        fixture.handler(ExecuteBuildCommand(JOB_ID))

    fixture = execution_fixture(tmp_path / "lock", ())
    detection = fixture.store.plans.detections[fixture.build_plan.plan_id]
    fixture.store.plans.detections[fixture.build_plan.plan_id] = SimpleNamespace(
        manifest_digests=(detection.manifest_digests[0],)
    )
    with pytest.raises(BuildPolicyError, match="lockfile digest evidence is incomplete"):
        fixture.handler(ExecuteBuildCommand(JOB_ID))


def test_reconciler_maps_runtime_only_drift_and_updates_building_tool() -> None:
    store = Store()
    store.tool.item = tool(ToolLifecycleStatus.BUILDING)
    missing_runtime = reconciliation_job(
        "bld_" + "a" * 32,
        BuildState.BUILDING,
        NOW,
        "sbx_" + "a" * 32,
    )
    store.jobs.add(missing_runtime)
    store.sandboxes.items[missing_runtime.sandbox_id] = build_sandbox(
        missing_runtime.job_id,
        missing_runtime.sandbox_id,
        runtime_id="missing-runtime",
        state=SandboxState.RUNNING,
    )
    operations = SandboxOperations()
    reconciler = BuildReconciler(
        lambda: Uow(store),
        Runtime(()),
        operations,
        Clock(),
        maximum_duration_seconds=3600,
    )

    result = reconciler.reconcile(dry_run=False)

    assert result.missing_runtimes == (missing_runtime.job_id,)
    assert missing_runtime.failure_code == "BUILD_RUNTIME_MISSING"
    assert store.tool.item.status is ToolLifecycleStatus.BUILD_FAILED
    assert operations.destroyed == [missing_runtime.sandbox_id]


def test_reconciler_fails_closed_for_unowned_active_sandbox() -> None:
    store = Store()
    job = reconciliation_job(
        "bld_" + "b" * 32,
        BuildState.BUILDING,
        NOW,
        "sbx_" + "b" * 32,
    )
    store.jobs.add(job)
    store.sandboxes.items[job.sandbox_id] = SimpleNamespace(
        sandbox_id=job.sandbox_id,
        runtime_instance_id="runtime-1",
        state=SandboxState.RUNNING,
        idempotency_key="ordinary-sandbox",
        labels={"github-tool-agent.managed": "true"},
    )
    operations = SandboxOperations()
    reconciler = BuildReconciler(
        lambda: Uow(store), Runtime(()), operations, Clock(), maximum_duration_seconds=3600
    )

    result = reconciler.reconcile(dry_run=False)

    assert result.missing_sandboxes == (job.job_id,)
    assert result.cleanup_failures == (job.job_id,)
    assert job.state is BuildState.CLEANUP_FAILED
    assert job.failure_code == "BUILD_SANDBOX_OWNERSHIP_INVALID"
    assert operations.destroyed == []


def test_reconciler_reports_orphan_cleanup_failure_and_ignores_terminal_sandboxes() -> None:
    store = Store()
    orphan_id = "sbx_" + "c" * 32
    store.sandboxes.items[orphan_id] = SimpleNamespace(
        sandbox_id=orphan_id,
        runtime_instance_id="runtime-orphan",
        state=SandboxState.READY,
        idempotency_key="build-sandbox-" + "bld_" + "c" * 32,
        labels={
            "github-tool-agent.managed": "true",
            "github-tool-agent.build-job-id": "bld_" + "c" * 32,
        },
    )
    for suffix, state in (("d", SandboxState.DESTROYED), ("e", SandboxState.POLICY_BLOCKED)):
        sandbox_id = "sbx_" + suffix * 32
        store.sandboxes.items[sandbox_id] = build_sandbox(
            "bld_" + suffix * 32,
            sandbox_id,
            state=state,
        )
    reconciler = BuildReconciler(
        lambda: Uow(store),
        Runtime(()),
        SandboxOperations(fail_destroy=True),
        Clock(),
        maximum_duration_seconds=3600,
    )

    result = reconciler.reconcile(dry_run=False)

    assert result.orphaned_sandboxes == (orphan_id,)
    assert result.cleanup_failures == (orphan_id,)


def test_reconciler_recognizes_complete_artifacts_and_records_incomplete_once() -> None:
    store = Store()
    complete_plan = plan(plan_id="bpl_" + "f" * 32)
    complete = build_job(
        complete_plan,
        state=BuildState.SUCCEEDED,
        job_id="bld_" + "f" * 32,
    )
    store.jobs.add(complete)
    store.plans.add(complete_plan, NOW)
    source_artifact = SimpleNamespace(
        job_id=complete.job_id,
        structurally_verified=True,
    )
    store.artifacts = ArtifactRepo()
    store.artifacts.items.append(source_artifact)

    incomplete = reconciliation_job("bld_" + "9" * 32, BuildState.SUCCEEDED, NOW)
    store.jobs.add(incomplete)
    reconciler = BuildReconciler(
        lambda: Uow(store), Runtime(()), SandboxOperations(), Clock(), 3600
    )

    first = reconciler.reconcile(dry_run=False)
    second = reconciler.reconcile(dry_run=False)

    assert complete.job_id not in first.incomplete_artifacts
    assert first.incomplete_artifacts == (incomplete.job_id,)
    assert second.incomplete_artifacts == first.incomplete_artifacts
    failures = store.evidence.list_failures(incomplete.job_id)
    assert [item.failure_code for item in failures] == ["INCOMPLETE_ARTIFACT_EXPORT"]
