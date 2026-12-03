from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from github_tool_agent.application.commands.build import (
    RequestBuildCommand,
    RequestBuildHandler,
)
from github_tool_agent.application.commands.build_operations import (
    BuildDecisionCommand,
    BuildOperationCommand,
    BuildOperationsHandler,
)
from github_tool_agent.application.commands.create_sandbox import SandboxResult
from github_tool_agent.application.commands.execute_build import (
    ExecuteBuildCommand,
    ExecuteBuildHandler,
)
from github_tool_agent.application.commands.sandbox_operations import SandboxOperationCommand
from github_tool_agent.application.ports.build_cache import StoredBuildCache
from github_tool_agent.application.ports.build_runtime import BuildNetworkEvidence
from github_tool_agent.application.ports.sandbox_runtime import (
    RuntimeExecutionResult,
    RuntimeResourceEvidence,
)
from github_tool_agent.application.ports.workspace import BuildTreeCopyResult
from github_tool_agent.application.services.build import (
    BuildPlanGenerator,
    BuildPlanRequest,
    DependencyAnalysis,
    LogSanitizer,
    StrategySelection,
    TrustedBuildImage,
    TrustedCommandCatalog,
    deterministic_cache_key,
)
from github_tool_agent.application.services.build_reconciler import BuildReconciler
from github_tool_agent.config.settings import BuildSettings, SandboxSettings
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    BuildApproval,
    BuildArtifact,
    BuildCacheEntry,
    BuildCacheKind,
    BuildJob,
    BuildNetworkMode,
    BuildPolicyDecision,
    BuildRuntime,
    BuildStrategy,
    CacheVerificationState,
    PolicyDecisionKind,
    RuntimeDetection,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import (
    ImageDigest,
    RuntimeHealth,
    RuntimeHealthStatus,
    RuntimeImage,
)
from github_tool_agent.domain.shared.errors import (
    BuildArtifactError,
    BuildIdempotencyConflict,
    BuildNotFoundError,
    BuildPolicyError,
    BuildRuntimeError,
)
from github_tool_agent.domain.shared.value_objects import (
    AuditEventId,
    CommitSha,
    ContentDigest,
    CorrelationId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool

NOW = Timestamp(datetime(2026, 7, 18, 12, 0, tzinfo=UTC))
SOURCE_DIGEST = "sha256:" + "a" * 64
IMAGE_DIGEST = "sha256:" + "b" * 64
ARTIFACT_DIGEST = "sha256:" + "d" * 64
COMMIT = "c" * 40
TOOL_ID = "tool_" + "1" * 32
JOB_ID = "bld_" + "2" * 32


class Clock:
    def __init__(self, now: Timestamp = NOW) -> None:
        self.value = now

    def now(self) -> Timestamp:
        return self.value


class Ids:
    def __init__(self) -> None:
        self.count = 100

    def _new(self, prefix: str) -> str:
        self.count += 1
        return f"{prefix}_{self.count:032x}"

    def new_build_id(self) -> str:
        return self._new("bld")

    def new_build_plan_id(self) -> str:
        return self._new("bpl")

    def new_build_step_execution_id(self) -> str:
        return self._new("bse")

    def new_build_artifact_id(self) -> str:
        return self._new("bar")

    def new_build_cache_id(self) -> str:
        return self._new("bce")

    def new_audit_event_id(self) -> AuditEventId:
        return AuditEventId(self._new("aud"))


class Collector:
    def __init__(self) -> None:
        self.items = []

    def append(self, item) -> None:
        self.items.append(item)

    def append_many(self, items) -> None:
        self.items.extend(items)


class SingleRepo:
    def __init__(self, item=None) -> None:
        self.item = item

    def get_by_id(self, _key):
        return self.item

    def get_by_content_digest(self, _digest):
        return self.item

    def get_by_source_version(self, *_keys):
        return self.item

    def save(self, item) -> None:
        self.item = item


class JobRepo:
    def __init__(self) -> None:
        self.items: dict[str, BuildJob] = {}

    def add(self, item: BuildJob) -> None:
        self.items[item.job_id] = item

    save = add

    def get_by_id(self, key: str) -> BuildJob | None:
        return self.items.get(key)

    def get_by_idempotency_key(self, key: str) -> BuildJob | None:
        return next((item for item in self.items.values() if item.idempotency_key == key), None)

    def list_active(self) -> list[BuildJob]:
        terminal = {
            BuildState.SUCCEEDED,
            BuildState.POLICY_BLOCKED,
            BuildState.UNSUPPORTED,
            BuildState.FAILED,
            BuildState.TIMED_OUT,
            BuildState.RESOURCE_EXHAUSTED,
            BuildState.NETWORK_BLOCKED,
            BuildState.DEPENDENCY_FAILED,
            BuildState.BUILD_FAILED,
            BuildState.ARTIFACT_INVALID,
            BuildState.CANCELLED,
            BuildState.CLEANUP_FAILED,
        }
        return [item for item in self.items.values() if item.state not in terminal]

    def list_by_state(self, state: BuildState | None = None) -> list[BuildJob]:
        if state is None:
            return list(self.items.values())
        return [item for item in self.items.values() if item.state is state]


class PlanRepo:
    def __init__(self) -> None:
        self.items = {}
        self.detections = {}
        self.dependencies = {}
        self.decisions = {}

    def add(self, item, _at) -> None:
        self.items[item.plan_id] = item

    def get_by_id(self, key):
        return self.items.get(key)

    def get_by_digest(self, digest):
        return next((item for item in self.items.values() if item.digest == digest), None)

    def add_runtime_detection(self, plan_id, detection, _at) -> None:
        self.detections[plan_id] = detection

    def get_runtime_detection(self, plan_id):
        return self.detections.get(plan_id)

    def add_dependencies(self, plan_id, records) -> None:
        self.dependencies[plan_id] = tuple(records)

    def list_dependencies(self, plan_id):
        return self.dependencies.get(plan_id, ())

    def record_policy_decision(self, job_id, _plan_id, decision, _at, approval=None) -> None:
        self.decisions.setdefault(job_id, []).append(decision)
        if approval is not None:
            self.decisions.setdefault(f"{job_id}:approvals", []).append(approval)

    def list_policy_decisions(self, job_id):
        return self.decisions.get(job_id, ())


class ArtifactRepo:
    def __init__(self) -> None:
        self.items: list[BuildArtifact] = []

    def add(self, item: BuildArtifact) -> None:
        self.items.append(item)

    def get_by_id(self, key: str) -> BuildArtifact | None:
        return next((item for item in self.items if item.artifact_id == key), None)

    def list_by_job(self, job_id: str) -> list[BuildArtifact]:
        return [item for item in self.items if item.job_id == job_id]


class EvidenceRepo:
    def __init__(self) -> None:
        self.evidence = []
        self.steps = {}
        self.logs = []
        self.resources = []
        self.failures = []
        self.cleanups = []

    def append(self, job_id, evidence) -> None:
        self.evidence.append((job_id, evidence))

    def list_evidence(self, job_id):
        return [item for key, item in self.evidence if key == job_id]

    list_by_job = list_evidence

    def add_step_execution(self, item) -> None:
        self.steps[item.execution_id] = item

    save_step_execution = add_step_execution

    def list_step_executions(self, job_id):
        return [item for item in self.steps.values() if item.job_id == job_id]

    def append_log(self, item) -> None:
        self.logs.append(item)

    def list_logs(self, job_id):
        return [item for item in self.logs if item.job_id == job_id]

    def append_resource_evidence(self, item) -> None:
        self.resources.append(item)

    def list_resource_evidence(self, job_id):
        return [item for item in self.resources if item.job_id == job_id]

    def append_failure(self, item) -> None:
        self.failures.append(item)

    def list_failures(self, job_id):
        return [item for item in self.failures if item.job_id == job_id]

    def append_cleanup(self, item) -> None:
        self.cleanups.append(item)

    def list_cleanup(self, job_id):
        return [item for item in self.cleanups if item.job_id == job_id]


class CacheRepo:
    def __init__(self) -> None:
        self.items: dict[str, BuildCacheEntry] = {}

    def add(self, item: BuildCacheEntry) -> None:
        self.items[item.cache_key] = item

    save = add

    def get_by_key(self, key: str, *, verified_only: bool = False):
        item = self.items.get(key)
        if (
            verified_only
            and item
            and item.verification_state is not CacheVerificationState.VERIFIED
        ):
            return None
        return item

    def list_all(self):
        return list(self.items.values())

    def remove(self, key: str) -> None:
        self.items.pop(key, None)


class SandboxRepo:
    def __init__(self) -> None:
        self.items = {}

    def list_all(self):
        return list(self.items.values())

    def get_by_id(self, key):
        return self.items.get(key)


class Store:
    def __init__(self) -> None:
        self.jobs = JobRepo()
        self.plans = PlanRepo()
        self.artifacts = ArtifactRepo()
        self.evidence = EvidenceRepo()
        self.cache = CacheRepo()
        self.sandboxes = SandboxRepo()
        self.tool = SingleRepo()
        self.source = SingleRepo()
        self.report = SingleRepo()
        self.snapshot = SingleRepo()
        self.audit = Collector()
        self.events = Collector()
        self.commits = 0


class Uow:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.build_jobs = store.jobs
        self.build_plans = store.plans
        self.build_artifacts = store.artifacts
        self.build_evidence = store.evidence
        self.build_cache = store.cache
        self.sandboxes = store.sandboxes
        self.registered_tools = store.tool
        self.source_artifacts = store.source
        self.inspections = store.report
        self.repository_snapshots = store.snapshot
        self.audit_events = store.audit
        self.domain_events = store.events

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        return None

    def commit(self) -> None:
        self.store.commits += 1


class SourceStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def source_path(self, _relative: str) -> Path:
        return self.path


class FixedDetector:
    def __init__(self, detection: RuntimeDetection) -> None:
        self.detection = detection

    def detect(self, _path: Path) -> RuntimeDetection:
        return self.detection


class FixedSelector:
    def __init__(self, selection: StrategySelection) -> None:
        self.selection = selection

    def select(self, _detection: RuntimeDetection) -> StrategySelection:
        return self.selection


class FixedDependencyPolicy:
    def __init__(self, analysis: DependencyAnalysis) -> None:
        self.analysis = analysis

    def analyze(self, _path: Path, _detection: RuntimeDetection) -> DependencyAnalysis:
        return self.analysis


class ApprovalGuard:
    accepted_scanner_version = "static-v1"

    def validate(self, *_args) -> None:
        return None


class Runtime:
    def __init__(self, results=(), status=RuntimeHealthStatus.HEALTHY) -> None:
        self.results = list(results)
        self.status = status
        self.requests = []
        self.managed = []

    def doctor(self) -> RuntimeHealth:
        return RuntimeHealth(self.status, "1.47", "amd64", {})

    def ensure_base_image(self, request) -> RuntimeImage:
        return RuntimeImage(
            request.reference,
            ImageDigest(IMAGE_DIGEST),
            request.architecture,
            "linux",
            NOW,
        )

    def execute(self, request) -> RuntimeExecutionResult:
        self.requests.append(request)
        return self.results.pop(0)

    def list_managed(self):
        return tuple(self.managed)


class CreateSandbox:
    def __init__(self, image_digest: str = IMAGE_DIGEST) -> None:
        self.image_digest = image_digest
        self.calls = []

    def __call__(self, command) -> SandboxResult:
        self.calls.append(command)
        return SandboxResult(
            "sbx_" + "8" * 32,
            command.tool_id,
            command.source_artifact_id or "src",
            "READY",
            "docker",
            "runtime-1",
            command.base_image_override or "golang:1.24",
            self.image_digest,
            "policy",
            "v1",
        )


class SandboxOperations:
    def __init__(self, fail_destroy: bool = False) -> None:
        self.started = []
        self.stopped = []
        self.destroyed = []
        self.fail_destroy = fail_destroy

    def start(self, command: SandboxOperationCommand):
        self.started.append(command.sandbox_id)
        return SimpleNamespace(state="RUNNING")

    def stop(self, command: SandboxOperationCommand):
        self.stopped.append(command.sandbox_id)
        return SimpleNamespace(state="STOPPED")

    def destroy(self, command: SandboxOperationCommand):
        self.destroyed.append(command.sandbox_id)
        if self.fail_destroy:
            raise BuildRuntimeError("cleanup failed")
        return SimpleNamespace(state="DESTROYED")


class Workspaces:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.prepared = []

    def copy_source_to_build(self, _identifier, _limits) -> BuildTreeCopyResult:
        return BuildTreeCopyResult(2, 1, 42, SOURCE_DIGEST)

    def prepare_output_directories(self, _identifier, paths):
        self.prepared.extend(paths)
        return tuple(paths)

    def host_path(self, _identifier, component: str) -> Path:
        path = self.root / component
        path.mkdir(parents=True, exist_ok=True)
        return path


class Network:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.prepared = []
        self.disabled = 0

    def prepare(self, _runtime_id, mode, registries, git_hosts) -> BuildNetworkEvidence:
        if self.fail:
            raise BuildRuntimeError("network isolation failed")
        self.prepared.append(mode)
        return BuildNetworkEvidence(mode, registries, git_hosts, "test-proxy", True)

    def disable(self, _runtime_id) -> BuildNetworkEvidence:
        self.disabled += 1
        return BuildNetworkEvidence(
            BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
            (),
            (),
            "network-none",
            True,
        )


class Artifacts:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.calls = []

    def collect(self, job_id, workspace, declarations, at):
        self.calls.append((job_id, str(workspace), declarations))
        if self.fail:
            raise BuildArtifactError("artifact invalid")
        declaration = declarations[0]
        return (
            BuildArtifact(
                "bar_" + "7" * 32,
                job_id,
                "tool",
                declaration.kind,
                ARTIFACT_DIGEST,
                12,
                "application/octet-stream",
                True,
                at,
                True,
                "ELF",
            ),
        )


class CacheStore:
    def __init__(self) -> None:
        self.sealed = []
        self.verified = []
        self.restored = []

    def seal(self, key: str, _source: Path) -> StoredBuildCache:
        self.sealed.append(key)
        return StoredBuildCache(f"final/{key}", ARTIFACT_DIGEST, 12)

    def verify(self, path: str, digest: str) -> StoredBuildCache:
        self.verified.append((path, digest))
        return StoredBuildCache(path, digest, 12)

    def restore(self, path: str, digest: str, destination: Path) -> StoredBuildCache:
        self.restored.append((path, digest, destination))
        destination.mkdir(parents=True, exist_ok=True)
        artifact = destination / "tool"
        artifact.write_bytes(b"\x7fELFcached")
        artifact.chmod(0o755)
        return StoredBuildCache(path, digest, 12)


def detection(*, online: bool = True) -> RuntimeDetection:
    lockfile = "go.sum" if online else "vendor/modules.txt"
    return RuntimeDetection(
        BuildRuntime.GO,
        (BuildRuntime.GO,),
        ("go.mod",),
        (lockfile,),
        (("go.mod", SOURCE_DIGEST), (lockfile, ARTIFACT_DIGEST)),
        ("GO_MODULE_PRESENT",),
        False,
        "build-detector-v1",
    )


def selection(*, online: bool = True, approval: bool = False) -> StrategySelection:
    return StrategySelection(
        BuildStrategy.GO_MODULE_BUILD if online else BuildStrategy.GO_VENDOR_BUILD,
        "go.sum" if online else "vendor/modules.txt",
        ("LOCKED_GO_MODULE",),
        online,
        approval,
    )


def analysis(decision: PolicyDecisionKind = PolicyDecisionKind.ALLOW) -> DependencyAnalysis:
    return DependencyAnalysis(
        (),
        BuildPolicyDecision(
            decision,
            ("POLICY_REJECTED",) if decision is PolicyDecisionKind.REJECT else (),
            (),
            "build-policy-v1",
            decision is PolicyDecisionKind.REQUIRE_APPROVAL,
            NOW,
        ),
        ("INSTALL_SCRIPT",) if decision is PolicyDecisionKind.REQUIRE_APPROVAL else (),
    )


def plan(*, online: bool = True, approval: bool = False, plan_id: str | None = None):
    found = detection(online=online)
    selected = selection(online=online, approval=approval)
    assessed = analysis(
        PolicyDecisionKind.REQUIRE_APPROVAL if approval else PolicyDecisionKind.ALLOW
    )
    return BuildPlanGenerator().generate(
        BuildPlanRequest(
            plan_id or "bpl_" + "3" * 32,
            SOURCE_DIGEST,
            COMMIT,
            found,
            selected,
            assessed,
            "1.24",
            TrustedBuildImage(
                BuildRuntime.GO,
                "golang:1.24-bookworm",
                IMAGE_DIGEST,
                "amd64",
            ),
            ("proxy.golang.org", "sum.golang.org"),
            ("github.com",),
            (
                ("cpu_millis", 1000),
                ("memory_bytes", 1024 * 1024 * 1024),
                ("pids", 128),
            ),
            "0.1.0",
            "amd64",
        )
    )


def tool(status: ToolLifecycleStatus = ToolLifecycleStatus.APPROVED_FOR_BUILD) -> RegisteredTool:
    return RegisteredTool(
        ToolId(TOOL_ID),
        ToolName("tool"),
        "description",
        RepositoryUrl("https://github.com/example/tool"),
        RepositoryOwner("example"),
        RepositoryName("tool"),
        CommitSha(COMMIT),
        "Go",
        LicenseIdentifier("MIT"),
        ContentDigest(SOURCE_DIGEST),
        NOW,
        NOW,
        CorrelationId("cor_" + "4" * 32),
        status=status,
    )


def build_job(
    build_plan=None,
    *,
    state: BuildState = BuildState.AWAITING_APPROVAL,
    job_id: str = JOB_ID,
    updated_at: Timestamp = NOW,
) -> BuildJob:
    item = BuildJob(
        job_id,
        TOOL_ID,
        "src_" + "5" * 32,
        "ir_" + "6" * 32,
        COMMIT,
        SOURCE_DIGEST,
        BuildState.REQUESTED,
        1,
        f"idempotency-{job_id}",
        "fingerprint",
        "tester",
        CorrelationId("cor_" + "4" * 32),
        updated_at,
        updated_at,
    )
    if state is BuildState.REQUESTED:
        return item
    item.transition(BuildState.VALIDATING_SOURCE, updated_at)
    item.transition(BuildState.ANALYZING, updated_at)
    item.transition(BuildState.PLANNING, updated_at)
    if build_plan is None:
        build_plan = plan()
    item.attach_plan(build_plan)
    item.transition(BuildState.AWAITING_APPROVAL, updated_at)
    if state is BuildState.AWAITING_APPROVAL:
        return item
    item.approve(
        BuildApproval("APPROVED", (), "build-policy-v1", "tester", updated_at, "SINGLE_BUILD"),
        updated_at,
    )
    if state is BuildState.PREPARING_SANDBOX:
        return item
    for target in (
        BuildState.INSTALLING_DEPENDENCIES,
        BuildState.BUILDING,
        BuildState.VERIFYING_ARTIFACTS,
        BuildState.SUCCEEDED,
    ):
        if state is target:
            item.transition(target, updated_at)
            break
        item.transition(target, updated_at)
    return item


def seed_plan(store: Store, item: BuildJob, build_plan, *, online: bool = True) -> None:
    store.jobs.add(item)
    store.plans.add(build_plan, NOW)
    store.plans.add_runtime_detection(build_plan.plan_id, detection(online=online), NOW)
    store.plans.record_policy_decision(
        item.job_id,
        build_plan.plan_id,
        analysis(
            PolicyDecisionKind.REQUIRE_APPROVAL
            if build_plan.approval_required
            else PolicyDecisionKind.ALLOW
        ).decision,
        NOW,
    )


def execution_result(
    *, exit_code: int | None = 0, timed_out: bool = False, oom: bool = False
) -> RuntimeExecutionResult:
    return RuntimeExecutionResult(
        "runtime-1",
        "runtime-execution",
        exit_code,
        b"token=topsecret\nbuild output",
        b"",
        NOW,
        NOW,
        0.2,
        timed_out,
        False,
        RuntimeResourceEvidence("exited", oom, 10, 20, 100, 30, 2, 4, 5, 0, 0),
    )


@dataclass
class ExecutionFixture:
    handler: ExecuteBuildHandler
    store: Store
    runtime: Runtime
    network: Network
    sandboxes: SandboxOperations
    cache: CacheStore
    create: CreateSandbox
    artifacts: Artifacts
    build_plan: object


def execution_fixture(
    tmp_path: Path,
    results,
    *,
    online: bool = True,
    network_fail: bool = False,
    artifact_fail: bool = False,
    cleanup_fail: bool = False,
) -> ExecutionFixture:
    store = Store()
    store.tool.item = tool()
    build_plan = plan(online=online)
    item = build_job(build_plan, state=BuildState.AWAITING_APPROVAL)
    seed_plan(store, item, build_plan, online=online)
    ids = Ids()
    clock = Clock()
    sandboxes = SandboxOperations(cleanup_fail)
    operations = BuildOperationsHandler(lambda: Uow(store), clock, ids, sandboxes)
    runtime = Runtime(results)
    network = Network(network_fail)
    cache = CacheStore()
    create = CreateSandbox()
    artifacts = Artifacts(artifact_fail)
    handler = ExecuteBuildHandler(
        lambda: Uow(store),
        create,
        sandboxes,
        operations,
        runtime,
        Workspaces(tmp_path),
        network,
        artifacts,
        cache,
        TrustedCommandCatalog(),
        LogSanitizer(maximum_bytes=1024, maximum_lines=100, maximum_line_bytes=512),
        clock,
        ids,
        BuildSettings(),
        SandboxSettings(),
        "static-v1",
    )
    return ExecutionFixture(
        handler,
        store,
        runtime,
        network,
        sandboxes,
        cache,
        create,
        artifacts,
        build_plan,
    )


def request_fixture(
    tmp_path: Path,
    *,
    selected: StrategySelection | None = None,
    assessed: DependencyAnalysis | None = None,
    runtime_status: RuntimeHealthStatus = RuntimeHealthStatus.HEALTHY,
):
    store = Store()
    store.tool.item = tool()
    store.source.item = SimpleNamespace(
        artifact_id="src_" + "5" * 32,
        snapshot_id="snap_1",
        content_digest=ContentDigest(SOURCE_DIGEST),
        relative_source_path="source",
    )
    store.report.item = SimpleNamespace(report_id="ir_" + "6" * 32)
    store.snapshot.item = SimpleNamespace(resolved_commit_sha=CommitSha(COMMIT))
    ids = Ids()
    handler = RequestBuildHandler(
        lambda: Uow(store),
        SourceStore(tmp_path),
        lambda *_args: None,
        ApprovalGuard(),
        Runtime(status=runtime_status),
        FixedDetector(detection()),
        FixedSelector(selected or selection()),
        FixedDependencyPolicy(assessed or analysis()),
        BuildPlanGenerator(),
        Clock(),
        ids,
        BuildSettings(),
        SandboxSettings(),
    )
    command = RequestBuildCommand(
        TOOL_ID,
        "tester",
        "cor_" + "4" * 32,
        "build-request-key",
    )
    return handler, command, store


def test_request_build_persists_plan_and_is_idempotent(tmp_path: Path) -> None:
    handler, command, store = request_fixture(tmp_path)

    result = handler(command)
    repeated = handler(command)

    assert result.state == BuildState.AWAITING_APPROVAL.value
    assert repeated == result
    assert result.runtime == BuildRuntime.GO.value
    assert result.strategy == BuildStrategy.GO_MODULE_BUILD.value
    assert result.plan_digest and result.plan_digest.startswith("sha256:")
    assert store.plans.get_runtime_detection(result.plan_id) == detection()
    assert store.plans.list_policy_decisions(result.job_id)[-1].decision is PolicyDecisionKind.ALLOW
    assert store.commits >= 6
    assert any(event.name == "BuildApprovalRequired" for event in store.events.items)
    with pytest.raises(BuildIdempotencyConflict):
        handler(
            RequestBuildCommand(
                TOOL_ID,
                "tester",
                "cor_" + "4" * 32,
                command.idempotency_key,
                "src_" + "9" * 32,
            )
        )


@pytest.mark.parametrize(
    ("selected", "assessed", "runtime_status", "expected_state", "failure_code"),
    [
        (
            StrategySelection(None, None, ("NO_SUPPORTED_RUNTIME",), False),
            analysis(),
            RuntimeHealthStatus.HEALTHY,
            BuildState.UNSUPPORTED,
            "UNSUPPORTED_BUILD_STRATEGY",
        ),
        (
            selection(),
            analysis(PolicyDecisionKind.REJECT),
            RuntimeHealthStatus.HEALTHY,
            BuildState.POLICY_BLOCKED,
            "DEPENDENCY_POLICY_REJECTED",
        ),
        (
            selection(),
            analysis(),
            RuntimeHealthStatus.UNAVAILABLE,
            BuildState.FAILED,
            "SANDBOX_RUNTIME_UNAVAILABLE",
        ),
    ],
)
def test_request_build_maps_fail_closed_outcomes(
    tmp_path: Path,
    selected: StrategySelection,
    assessed: DependencyAnalysis,
    runtime_status: RuntimeHealthStatus,
    expected_state: BuildState,
    failure_code: str,
) -> None:
    handler, command, store = request_fixture(
        tmp_path,
        selected=selected,
        assessed=assessed,
        runtime_status=runtime_status,
    )

    result = handler(command)

    assert result.state == expected_state.value
    assert result.failure_code == failure_code
    assert store.evidence.failures[-1].failure_code == failure_code
    assert store.jobs.get_by_id(result.job_id).completed_at == NOW


def test_build_operations_queries_approve_reject_cancel_and_missing() -> None:
    store = Store()
    ids = Ids()
    operations = BuildOperationsHandler(lambda: Uow(store), Clock(), ids, SandboxOperations())
    approved_plan = plan(plan_id="bpl_" + "a" * 32)
    approved = build_job(
        approved_plan,
        job_id="bld_" + "a" * 32,
        state=BuildState.AWAITING_APPROVAL,
    )
    seed_plan(store, approved, approved_plan)
    artifact = BuildArtifact(
        "bar_" + "a" * 32,
        approved.job_id,
        "tool",
        approved_plan.artifacts[0].kind,
        ARTIFACT_DIGEST,
        1,
        "application/octet-stream",
        True,
        NOW,
    )
    store.artifacts.add(artifact)

    result = operations.decide(
        BuildDecisionCommand(approved.job_id, "reviewer", True, ("safe", "safe"))
    )

    assert result.state == BuildState.PREPARING_SANDBOX.value
    assert operations.get(approved.job_id) is approved
    assert operations.plan(approved.job_id) is approved_plan
    assert operations.artifacts(approved.job_id) == (artifact,)
    assert operations.logs(approved.job_id) == ()
    assert operations.list(BuildState.PREPARING_SANDBOX) == (approved,)
    assert store.plans.decisions[f"{approved.job_id}:approvals"][-1].reasons == ("safe",)
    with pytest.raises(BuildPolicyError):
        operations.decide(BuildDecisionCommand(approved.job_id, "reviewer", True))

    rejected_plan = plan(plan_id="bpl_" + "b" * 32)
    rejected = build_job(
        rejected_plan,
        job_id="bld_" + "b" * 32,
        state=BuildState.AWAITING_APPROVAL,
    )
    seed_plan(store, rejected, rejected_plan)
    denied = operations.decide(BuildDecisionCommand(rejected.job_id, "reviewer", False, ("risk",)))
    assert denied.state == BuildState.POLICY_BLOCKED.value
    assert store.evidence.failures[-1].failure_code == "APPROVAL_REJECTED"

    cancellable = build_job(state=BuildState.REQUESTED, job_id="bld_" + "c" * 32)
    store.jobs.add(cancellable)
    cancelled = operations.cancel(BuildOperationCommand(cancellable.job_id, "operator"))
    assert cancelled.state == BuildState.CANCELLED.value
    assert operations.cancel(BuildOperationCommand(cancellable.job_id)).state == cancelled.state
    assert store.evidence.cleanups[-1].outcome == "SUCCESS"
    assert operations.plan(cancellable.job_id) is None
    with pytest.raises(BuildNotFoundError):
        operations.get("bld_" + "f" * 32)


def test_cancel_owns_sandbox_cleanup_and_fails_closed_for_untrusted_resources() -> None:
    store = Store()
    store.tool.item = tool(ToolLifecycleStatus.BUILDING)
    sandboxes = SandboxOperations()
    operations = BuildOperationsHandler(lambda: Uow(store), Clock(), Ids(), sandboxes)
    owned = build_job(state=BuildState.REQUESTED, job_id="bld_" + "d" * 32)
    owned.sandbox_id = "sbx_" + "d" * 32
    store.jobs.add(owned)
    store.sandboxes.items[owned.sandbox_id] = build_sandbox(owned.job_id, owned.sandbox_id)

    result = operations.cancel(BuildOperationCommand(owned.job_id, "operator"))

    assert result.state == BuildState.CANCELLED.value
    assert sandboxes.destroyed == [owned.sandbox_id]
    assert store.evidence.cleanups[-1].sandbox_removed
    assert any(event.name == "BuildCleanupCompleted" for event in store.events.items)
    assert store.tool.item.status is ToolLifecycleStatus.BUILD_FAILED

    terminal_plan = plan(plan_id="bpl_" + "d" * 32)
    terminal = build_job(
        terminal_plan,
        state=BuildState.SUCCEEDED,
        job_id="bld_" + "7" * 32,
    )
    terminal.sandbox_id = "sbx_" + "7" * 32
    seed_plan(store, terminal, terminal_plan)
    store.sandboxes.items[terminal.sandbox_id] = build_sandbox(terminal.job_id, terminal.sandbox_id)

    destroyed = operations.destroy_sandbox(BuildOperationCommand(terminal.job_id, "operator"))

    assert destroyed.state == BuildState.SUCCEEDED.value
    assert sandboxes.destroyed[-1] == terminal.sandbox_id
    assert store.evidence.cleanups[-1].outcome == "SUCCESS"

    failed_store = Store()
    failing_sandboxes = SandboxOperations(fail_destroy=True)
    failed_operations = BuildOperationsHandler(
        lambda: Uow(failed_store), Clock(), Ids(), failing_sandboxes
    )
    failed = build_job(state=BuildState.REQUESTED, job_id="bld_" + "e" * 32)
    failed.sandbox_id = "sbx_" + "e" * 32
    failed_store.jobs.add(failed)
    failed_store.sandboxes.items[failed.sandbox_id] = build_sandbox(
        failed.job_id, failed.sandbox_id
    )

    cleanup_failed = failed_operations.cancel(BuildOperationCommand(failed.job_id))

    assert cleanup_failed.state == BuildState.CLEANUP_FAILED.value
    assert cleanup_failed.failure_code == "BUILD_RUNTIME_ERROR"
    assert failed_store.evidence.cleanups[-1].outcome == "FAILED"
    assert failed.retryable

    unsafe_store = Store()
    untouched = SandboxOperations()
    unsafe_operations = BuildOperationsHandler(lambda: Uow(unsafe_store), Clock(), Ids(), untouched)
    unsafe = build_job(state=BuildState.REQUESTED, job_id="bld_" + "f" * 32)
    unsafe.sandbox_id = "sbx_" + "f" * 32
    unsafe_store.jobs.add(unsafe)
    unsafe_store.sandboxes.items[unsafe.sandbox_id] = build_sandbox(
        unsafe.job_id, unsafe.sandbox_id, managed=False
    )

    blocked = unsafe_operations.cancel(BuildOperationCommand(unsafe.job_id))

    assert blocked.state == BuildState.CLEANUP_FAILED.value
    assert blocked.failure_code == "BUILD_SANDBOX_OWNERSHIP_INVALID"
    assert untouched.destroyed == []


def test_execute_build_success_records_bounded_evidence_and_seals_cache(
    tmp_path: Path,
) -> None:
    fixture = execution_fixture(
        tmp_path,
        (execution_result(), execution_result()),
    )

    result = fixture.handler(ExecuteBuildCommand(JOB_ID, "builder"))

    assert result.state == BuildState.SUCCEEDED.value
    assert result.tool_activated is False
    assert fixture.store.tool.item.status is ToolLifecycleStatus.PENDING_VERIFICATION
    assert len(fixture.runtime.requests) == 2
    assert all(request.user != "0:0" for request in fixture.runtime.requests)
    assert fixture.network.prepared == [BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY]
    assert fixture.network.disabled == 1
    assert len(fixture.store.evidence.steps) == 2
    assert len(fixture.store.evidence.resources) == 2
    assert "topsecret" not in "".join(item.sanitized_text for item in fixture.store.evidence.logs)
    assert fixture.store.artifacts.list_by_job(JOB_ID)[0].structurally_verified
    assert fixture.cache.sealed and fixture.store.cache.list_all()
    assert fixture.sandboxes.stopped == ["sbx_" + "8" * 32]
    assert fixture.sandboxes.destroyed == ["sbx_" + "8" * 32]
    assert fixture.store.evidence.cleanups[-1].outcome == "SUCCESS"


@pytest.mark.parametrize(
    ("results", "state", "failure_code", "retryable"),
    [
        (
            (execution_result(exit_code=2),),
            BuildState.DEPENDENCY_FAILED,
            "DEPENDENCY_STEP_FAILED",
            False,
        ),
        (
            (execution_result(exit_code=None, timed_out=True),),
            BuildState.TIMED_OUT,
            "STEP_TIMEOUT",
            True,
        ),
        (
            (execution_result(exit_code=137, oom=True),),
            BuildState.RESOURCE_EXHAUSTED,
            "STEP_OOM_KILLED",
            True,
        ),
        (
            (execution_result(), execution_result(exit_code=1)),
            BuildState.BUILD_FAILED,
            "BUILD_STEP_FAILED",
            False,
        ),
    ],
)
def test_execute_build_maps_step_failures_and_cleans_up(
    tmp_path: Path,
    results: tuple[RuntimeExecutionResult, ...],
    state: BuildState,
    failure_code: str,
    retryable: bool,
) -> None:
    fixture = execution_fixture(tmp_path, results)

    result = fixture.handler(ExecuteBuildCommand(JOB_ID))

    job = fixture.store.jobs.get_by_id(JOB_ID)
    assert result.state == state.value
    assert result.failure_code == failure_code
    assert job.retryable is retryable
    assert fixture.store.evidence.failures[-1].failure_code == failure_code
    assert fixture.store.evidence.cleanups[-1].outcome == "SUCCESS"
    assert fixture.store.tool.item.status is ToolLifecycleStatus.BUILD_FAILED


@pytest.mark.parametrize(
    ("options", "state", "code"),
    [
        ({"network_fail": True}, BuildState.NETWORK_BLOCKED, "BUILD_RUNTIME_ERROR"),
        ({"artifact_fail": True}, BuildState.ARTIFACT_INVALID, "BUILD_ARTIFACT_ERROR"),
        ({"cleanup_fail": True}, BuildState.CLEANUP_FAILED, "BUILD_CLEANUP_FAILED"),
    ],
)
def test_execute_build_maps_network_artifact_and_cleanup_failures(
    tmp_path: Path,
    options: dict[str, bool],
    state: BuildState,
    code: str,
) -> None:
    fixture = execution_fixture(
        tmp_path,
        (execution_result(), execution_result()),
        **options,
    )

    result = fixture.handler(ExecuteBuildCommand(JOB_ID))

    assert result.state == state.value
    assert result.failure_code == code
    if state is BuildState.CLEANUP_FAILED:
        assert fixture.store.evidence.cleanups[-1].outcome == "FAILED"
    else:
        assert fixture.store.evidence.failures[-1].failure_code == code


def test_execute_build_requires_approval_and_reuses_verified_cache(tmp_path: Path) -> None:
    approval_store = Store()
    approval_store.tool.item = tool()
    approval_plan = plan(approval=True)
    approval_job = build_job(approval_plan)
    seed_plan(approval_store, approval_job, approval_plan)
    operations = BuildOperationsHandler(
        lambda: Uow(approval_store), Clock(), Ids(), SandboxOperations()
    )
    guarded = ExecuteBuildHandler(
        lambda: Uow(approval_store),
        CreateSandbox(),
        SandboxOperations(),
        operations,
        Runtime(()),
        Workspaces(tmp_path),
        Network(),
        Artifacts(),
        CacheStore(),
        TrustedCommandCatalog(),
        LogSanitizer(),
        Clock(),
        Ids(),
        BuildSettings(),
        SandboxSettings(),
        "static-v1",
    )
    with pytest.raises(BuildPolicyError, match="explicit approval"):
        guarded(ExecuteBuildCommand(approval_job.job_id))

    fixture = execution_fixture(tmp_path / "cache", (), online=False)
    source_plan = fixture.build_plan
    source_job = build_job(
        source_plan,
        state=BuildState.SUCCEEDED,
        job_id="bld_" + "e" * 32,
    )
    fixture.store.jobs.add(source_job)
    fixture.store.artifacts.add(
        BuildArtifact(
            "bar_" + "e" * 32,
            source_job.job_id,
            "tool",
            source_plan.artifacts[0].kind,
            ARTIFACT_DIGEST,
            12,
            "application/octet-stream",
            True,
            NOW,
            True,
            "ELF",
        )
    )
    cache_key = deterministic_cache_key(
        source_digest=source_plan.source_digest,
        commit_sha=source_plan.commit_sha,
        inspection_version="static-v1",
        plan_digest=source_plan.digest,
        image_digest=source_plan.base_image_digest,
        runtime_version=source_plan.runtime_version,
        lockfile_digests={"vendor/modules.txt": ARTIFACT_DIGEST},
        policy_version=source_plan.policy_version,
        agent_version=source_plan.agent_version,
        architecture=source_plan.architecture,
        schema_version=source_plan.schema_version,
    )
    fixture.store.cache.add(
        BuildCacheEntry(
            "bce_" + "e" * 32,
            cache_key,
            BuildCacheKind.FINAL_RESULT,
            ARTIFACT_DIGEST,
            12,
            SOURCE_DIGEST,
            source_plan.digest,
            IMAGE_DIGEST,
            source_job.job_id,
            source_plan.policy_version,
            source_plan.architecture,
            f"cache-{cache_key[7:]}",
            CacheVerificationState.VERIFIED,
            NOW,
            NOW,
        )
    )

    result = fixture.handler(ExecuteBuildCommand(JOB_ID))

    assert result.state == BuildState.SUCCEEDED.value
    cache_path = f"cache-{cache_key[7:]}"
    assert len(fixture.create.calls) == 1
    assert fixture.create.calls[0].idempotency_key == f"build-sandbox-{JOB_ID}"
    assert fixture.create.calls[0].owner_build_job_id == JOB_ID
    assert fixture.cache.verified == [(cache_path, ARTIFACT_DIGEST)]
    assert fixture.cache.restored[0][:2] == (cache_path, ARTIFACT_DIGEST)
    assert fixture.cache.restored[0][2].name == "output"
    assert fixture.artifacts.calls[0][0:2] == (JOB_ID, "sbx_" + "8" * 32)
    assert fixture.sandboxes.started == []
    assert fixture.sandboxes.destroyed == ["sbx_" + "8" * 32]
    assert len(fixture.store.artifacts.list_by_job(JOB_ID)) == 1
    cache_evidence = next(
        evidence
        for evidence in fixture.store.evidence.list_evidence(JOB_ID)
        if evidence.evidence_type == "cache_hit"
    )
    assert "cache_entry_id=bce_" in cache_evidence.value
    assert f"source_job_id={source_job.job_id}" in cache_evidence.value
    assert "materialized_workspace_id=sbx_" in cache_evidence.value


def test_execute_build_rejects_plan_drift_before_sandbox_work(tmp_path: Path) -> None:
    fixture = execution_fixture(tmp_path, ())
    fixture.handler.build_settings = BuildSettings(policy_version="build-policy-v2")

    with pytest.raises(BuildPolicyError, match="no longer satisfies current policy"):
        fixture.handler(ExecuteBuildCommand(JOB_ID))

    assert fixture.create.calls == []
    assert fixture.runtime.requests == []


def reconciliation_job(
    job_id: str,
    state: BuildState,
    updated_at: Timestamp,
    sandbox_id: str | None = None,
) -> BuildJob:
    return BuildJob(
        job_id,
        TOOL_ID,
        "src_" + "5" * 32,
        "ir_" + "6" * 32,
        COMMIT,
        SOURCE_DIGEST,
        state,
        1,
        f"key-{job_id}",
        "fingerprint",
        "tester",
        CorrelationId("cor_" + "4" * 32),
        updated_at,
        updated_at,
        sandbox_id=sandbox_id,
    )


def build_sandbox(
    job_id: str,
    sandbox_id: str,
    *,
    runtime_id: str | None = "runtime-1",
    state=SandboxState.RUNNING,
    managed: bool = True,
):
    return SimpleNamespace(
        sandbox_id=sandbox_id,
        runtime_instance_id=runtime_id,
        state=state,
        idempotency_key=f"build-sandbox-{job_id}",
        labels={
            "github-tool-agent.managed": "true" if managed else "false",
            "github-tool-agent.build-job-id": job_id,
        },
    )


def test_reconciler_reports_dry_run_then_repairs_stale_builds() -> None:
    store = Store()
    old = Timestamp(NOW.value - timedelta(hours=2))
    expired = reconciliation_job(
        "bld_" + "a" * 32,
        BuildState.BUILDING,
        old,
        "sbx_" + "a" * 32,
    )
    missing_sandbox = reconciliation_job(
        "bld_" + "b" * 32,
        BuildState.INSTALLING_DEPENDENCIES,
        NOW,
    )
    missing_sandbox.source_artifact_id = "src_" + "b" * 32
    incomplete = reconciliation_job("bld_" + "c" * 32, BuildState.SUCCEEDED, NOW)
    for item in (expired, missing_sandbox, incomplete):
        store.jobs.add(item)
    store.sandboxes.items[expired.sandbox_id] = build_sandbox(
        expired.job_id,
        expired.sandbox_id,
        runtime_id="missing-runtime",
    )
    sandboxes = SandboxOperations()
    reconciler = BuildReconciler(
        lambda: Uow(store), Runtime(()), sandboxes, Clock(), maximum_duration_seconds=3600
    )

    dry = reconciler.reconcile(dry_run=True)

    assert dry.expired_jobs == (expired.job_id,)
    assert dry.missing_sandboxes == (missing_sandbox.job_id,)
    assert dry.missing_runtimes == (expired.job_id,)
    assert dry.incomplete_artifacts == (incomplete.job_id,)
    assert expired.state is BuildState.BUILDING

    repaired = reconciler.reconcile(dry_run=False)

    assert repaired.dry_run is False and repaired.cleanup_failures == ()
    assert expired.state is BuildState.FAILED
    assert expired.failure_code == "BUILD_EXPIRED"
    assert missing_sandbox.state is BuildState.FAILED
    assert missing_sandbox.failure_code == "BUILD_SANDBOX_MISSING"
    assert sandboxes.destroyed == ["sbx_" + "a" * 32]
    assert len(store.evidence.failures) == 3
    assert len(store.evidence.cleanups) == 2
    assert any(
        item.failure_code == "INCOMPLETE_ARTIFACT_EXPORT" for item in store.evidence.failures
    )
    assert store.evidence.list_evidence(incomplete.job_id)[-1].evidence_type == (
        "reconciliation_action_required"
    )


def test_reconciler_records_cleanup_failure() -> None:
    store = Store()
    stale = reconciliation_job(
        "bld_" + "d" * 32,
        BuildState.BUILDING,
        Timestamp(NOW.value - timedelta(hours=2)),
        "sbx_" + "d" * 32,
    )
    store.jobs.add(stale)
    store.sandboxes.items[stale.sandbox_id] = build_sandbox(
        stale.job_id,
        stale.sandbox_id,
        runtime_id="gone",
    )
    reconciler = BuildReconciler(
        lambda: Uow(store),
        Runtime(()),
        SandboxOperations(fail_destroy=True),
        Clock(),
        maximum_duration_seconds=60,
    )

    result = reconciler.reconcile(dry_run=False)

    assert result.cleanup_failures == (stale.job_id,)
    assert stale.state is BuildState.CLEANUP_FAILED
    assert stale.failure_code == "BUILD_RUNTIME_ERROR"
    assert store.evidence.cleanups[-1].outcome == "FAILED"


def test_reconciler_handles_stopped_duplicate_orphan_and_single_job_scope() -> None:
    store = Store()
    first = reconciliation_job("bld_" + "1" * 32, BuildState.ANALYZING, NOW)
    duplicate = reconciliation_job("bld_" + "2" * 32, BuildState.ANALYZING, NOW)
    stopped = reconciliation_job(
        "bld_" + "3" * 32,
        BuildState.BUILDING,
        NOW,
        "sbx_" + "3" * 32,
    )
    stopped.source_artifact_id = "src_" + "3" * 32
    incomplete = reconciliation_job("bld_" + "4" * 32, BuildState.SUCCEEDED, NOW)
    for item in (first, duplicate, stopped, incomplete):
        store.jobs.add(item)
    stopped_sandbox = build_sandbox(
        stopped.job_id,
        stopped.sandbox_id,
        runtime_id="stopped-runtime",
        state=SandboxState.STOPPED,
    )
    orphan_id = "sbx_" + "5" * 32
    orphan = build_sandbox("bld_" + "5" * 32, orphan_id, state=SandboxState.READY)
    non_build_id = "sbx_" + "6" * 32
    non_build = SimpleNamespace(
        sandbox_id=non_build_id,
        runtime_instance_id="non-build-runtime",
        state=SandboxState.READY,
        idempotency_key="ordinary-sandbox",
        labels={"github-tool-agent.managed": "true"},
    )
    store.sandboxes.items.update(
        {
            stopped.sandbox_id: stopped_sandbox,
            orphan_id: orphan,
            non_build_id: non_build,
        }
    )
    runtime = Runtime(())
    runtime.managed = [
        SimpleNamespace(runtime_id="stopped-runtime", state="stopped"),
        SimpleNamespace(runtime_id="non-build-runtime", state="running"),
    ]
    sandboxes = SandboxOperations()
    reconciler = BuildReconciler(
        lambda: Uow(store), runtime, sandboxes, Clock(), maximum_duration_seconds=3600
    )

    scoped = reconciler.reconcile(dry_run=True, job_id=stopped.job_id)

    assert scoped.scoped_job_id == stopped.job_id
    assert scoped.stopped_sandboxes == (stopped.job_id,)
    assert scoped.duplicate_active_jobs == ()
    assert scoped.orphaned_sandboxes == ()
    with pytest.raises(BuildNotFoundError):
        reconciler.reconcile(job_id="bld_" + "9" * 32)

    dry = reconciler.reconcile(dry_run=True)

    assert dry.stopped_sandboxes == (stopped.job_id,)
    assert dry.duplicate_active_jobs == (duplicate.job_id,)
    assert dry.orphaned_sandboxes == (orphan_id,)
    assert dry.incomplete_artifacts == (incomplete.job_id,)

    applied = reconciler.reconcile(dry_run=False)

    assert applied.cleanup_failures == ()
    assert stopped.state is BuildState.FAILED
    assert stopped.failure_code == "BUILD_SANDBOX_STOPPED"
    assert duplicate.state is BuildState.FAILED
    assert duplicate.failure_code == "DUPLICATE_ACTIVE_BUILD"
    assert stopped.sandbox_id in sandboxes.destroyed
    assert orphan_id in sandboxes.destroyed
    assert non_build_id not in sandboxes.destroyed
    assert any(
        event.name == "BuildCleanupCompleted" and event.aggregate_id == stopped.job_id
        for event in store.events.items
    )
    assert any(
        item.failure_code == "INCOMPLETE_ARTIFACT_EXPORT"
        for item in store.evidence.list_failures(incomplete.job_id)
    )
