from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from github_tool_agent.application.commands.create_sandbox import (
    CreateSandboxCommand,
    CreateSandboxHandler,
)
from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.application.services.sandbox import (
    RuntimeVerifier,
    SandboxApprovalGuard,
    SandboxPolicyResolver,
)
from github_tool_agent.application.services.sandbox_reconciler import SandboxReconciler
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.acquisition.source_models import (
    IntegrityStatus,
    SourceArtifact,
    SourceInventorySummary,
)
from github_tool_agent.domain.inspection.models import (
    FindingSeverity,
    InspectionFinding,
    InspectionReport,
    PermissionRequirements,
    Recommendation,
    RiskAssessment,
    ToolClassification,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import (
    ImageDigest,
    RuntimeHealth,
    RuntimeHealthStatus,
    RuntimeImage,
    RuntimeInstanceId,
    RuntimeSandbox,
    RuntimeSandboxState,
)
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.errors import (
    SandboxPolicyBlocked,
    SandboxRuntimeUnavailable,
    WorkspaceSafetyError,
)
from github_tool_agent.domain.shared.value_objects import (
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
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore

NOW = Timestamp(datetime.now(UTC))
DIGEST = ContentDigest("sha256:" + "d" * 64)


class Clock:
    def now(self):
        return NOW


class Ids:
    count = 0

    def new_sandbox_id(self):
        self.count += 1
        return f"sbx_{self.count:032x}"

    def new_audit_event_id(self):
        from github_tool_agent.domain.shared.value_objects import AuditEventId

        self.count += 1
        return AuditEventId(f"aud_{self.count:032x}")

    def new_correlation_id(self):
        from github_tool_agent.domain.shared.value_objects import CorrelationId

        self.count += 1
        return CorrelationId(f"cor_{self.count:032x}")


class SingleRepo:
    def __init__(self, item=None):
        self.item = item

    def get_by_id(self, _):
        return self.item

    def get_by_content_digest(self, _):
        return self.item

    def get_by_source_version(self, *_):
        return self.item


class SandboxRepo:
    def __init__(self):
        self.items = {}
        self.evidence_items = {}

    def add(self, item):
        self.items[str(item.sandbox_id)] = item

    save = add

    def get_by_id(self, key):
        return self.items.get(key)

    def get_by_idempotency_key(self, key):
        return next((x for x in self.items.values() if x.idempotency_key == key), None)

    def list_all(self):
        return list(self.items.values())

    def list_active(self):
        return [
            x
            for x in self.items.values()
            if x.state not in {SandboxState.DESTROYED, SandboxState.POLICY_BLOCKED}
        ]

    def add_evidence(self, sandbox_id, evidence):
        self.evidence_items.setdefault(sandbox_id, []).append(evidence)

    def list_evidence(self, sandbox_id):
        return self.evidence_items.get(sandbox_id, [])


class Collector:
    def __init__(self):
        self.items = []

    def append(self, item):
        self.items.append(item)

    def append_many(self, items):
        self.items.extend(items)


class ImageRepo:
    def __init__(self):
        self.items = []

    def get(self, reference, architecture):
        return next(
            (
                item
                for item in self.items
                if str(item.reference) == reference and item.architecture == architecture
            ),
            None,
        )

    def add(self, image, policy_version):
        self.items.append(image)

    def list_all(self):
        return list(self.items)


class Uow:
    def __init__(self, tool, artifact, report, sandboxes):
        self.registered_tools = SingleRepo(tool)
        self.source_artifacts = SingleRepo(artifact)
        self.inspections = SingleRepo(report)
        self.sandboxes = sandboxes
        self.sandbox_images = ImageRepo()
        self.audit_events = Collector()
        self.domain_events = Collector()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def commit(self):
        return None


class SourceStore:
    def __init__(self, path):
        self.path = path

    def source_path(self, _):
        return self.path


class FakeRuntime:
    def __init__(self):
        self.health = RuntimeHealth(RuntimeHealthStatus.HEALTHY, "1.47", "amd64", {})
        self.spec = None
        self.runtime_id = RuntimeInstanceId("runtime-1")
        self.removed = []
        self.started = 0
        self.stopped = 0
        self.drift = False
        self.image_hex = "a"
        self.orphans = []
        self.fail_operation = None
        self.create_calls = 0

    def doctor(self):
        return self.health

    def ensure_base_image(self, request):
        return RuntimeImage(
            request.reference,
            ImageDigest("sha256:" + self.image_hex * 64),
            "amd64",
            "linux",
            NOW,
        )

    def create(self, specification):
        self.create_calls += 1
        if self.fail_operation == "create":
            raise SandboxRuntimeUnavailable("runtime unavailable")
        self.spec = specification
        return RuntimeSandbox(
            self.runtime_id,
            __import__(
                "github_tool_agent.domain.sandbox.models", fromlist=["SandboxSessionId"]
            ).SandboxSessionId(specification.labels["github-tool-agent.sandbox-id"]),
            "created",
        )

    def inspect(self, runtime_id):
        spec = self.spec
        assert spec is not None
        return RuntimeSandboxState(
            RuntimeInstanceId(runtime_id),
            "created",
            str(spec.image.digest),
            False,
            str(spec.user),
            not self.drift,
            "none",
            ("ALL",),
            (),
            True,
            int(spec.memory.value),
            float(spec.cpu.value),
            int(spec.pids.value),
            int(spec.file_descriptors.value),
            tuple((x.destination, x.read_only) for x in spec.mounts),
            True,
            tuple(spec.tmpfs),
            False,
            tuple(spec.environment),
            spec.labels,
            spec.seccomp_profile,
            spec.apparmor_profile,
            "no",
            False,
            "private",
            "private",
        )

    def start(self, runtime_id):
        if self.fail_operation == "start":
            raise SandboxRuntimeUnavailable("runtime unavailable")
        self.started += 1
        return self.inspect(runtime_id)

    def stop(self, runtime_id, timeout):
        if self.fail_operation == "stop":
            raise SandboxRuntimeUnavailable("runtime unavailable")
        self.stopped += 1
        return self.inspect(runtime_id)

    def remove(self, runtime_id, force):
        if self.fail_operation == "remove":
            raise SandboxRuntimeUnavailable("runtime unavailable")
        self.removed.append(runtime_id)

    def list_managed(self):
        managed = (
            []
            if self.removed
            else [
                RuntimeSandbox(
                    self.runtime_id,
                    __import__(
                        "github_tool_agent.domain.sandbox.models", fromlist=["SandboxSessionId"]
                    ).SandboxSessionId("sbx_" + "0" * 31 + "1"),
                    "created",
                )
            ]
        )
        return tuple([*managed, *self.orphans])


def fixtures(tmp_path: Path, recommendation=Recommendation.APPROVED_FOR_SANDBOX_BUILD):
    source = tmp_path / "source"
    source.mkdir()
    (source / "main.py").write_text("print('repository code is never invoked')")
    tool = RegisteredTool(
        ToolId("tool_" + "1" * 32),
        ToolName("tool"),
        "description",
        RepositoryUrl("https://github.com/owner/repo"),
        RepositoryOwner("owner"),
        RepositoryName("repo"),
        CommitSha("a" * 40),
        "Python",
        LicenseIdentifier("MIT"),
        DIGEST,
        NOW,
        NOW,
        CorrelationId("cor_" + "2" * 32),
        status=ToolLifecycleStatus.APPROVED_FOR_BUILD,
    )
    artifact = SourceArtifact(
        "src_test",
        "snap_test",
        ContentDigest("sha256:" + "b" * 64),
        1,
        DIGEST,
        "sha256-canonical-tree",
        1,
        SourceInventorySummary(1, 0, 0, 1, 1, 1, {".py": 1}, 0),
        "relative",
        "provenance",
        "inventory",
        NOW,
        IntegrityStatus.VERIFIED,
    )
    report = InspectionReport(
        "ir_test",
        artifact.artifact_id,
        "static-v1",
        NOW,
        "Python",
        (),
        1.0,
        ("pyproject.toml",),
        (),
        (),
        (),
        ToolClassification.CLI_TOOL,
        (),
        (),
        PermissionRequirements("NONE"),
        RiskAssessment(RiskLevel.LOW, 0, {}, (), 1.0, (), "risk-v1"),
        recommendation,
        ("safe",),
        (),
        {"source_content_digest": str(DIGEST)},
    )
    return source, tool, artifact, report


def build(tmp_path, recommendation=Recommendation.APPROVED_FOR_SANDBOX_BUILD):
    source, tool, artifact, report = fixtures(tmp_path, recommendation)
    repo = SandboxRepo()
    uow = Uow(tool, artifact, report, repo)
    runtime = FakeRuntime()
    workspaces = FileSystemWorkspaceStore(tmp_path / "workspaces")
    settings = SandboxSettings(workspace_root=tmp_path / "workspaces")
    handler = CreateSandboxHandler(
        lambda: uow,
        runtime,
        SourceStore(source),
        workspaces,
        lambda artifact_id, actor, correlation: None,
        SandboxPolicyResolver(settings),
        SandboxApprovalGuard("static-v1"),
        RuntimeVerifier(),
        Clock(),
        Ids(),
        settings,
    )
    command = CreateSandboxCommand(str(tool.tool_id), "tester", str(tool.correlation_id), "key")
    return handler, command, repo, runtime, workspaces, uow


def test_success_idempotency_start_stop_destroy(tmp_path) -> None:
    handler, command, repo, runtime, workspaces, uow = build(tmp_path)
    result = handler(command)
    assert result.state == "READY" and not result.repository_code_executed
    assert handler(command).sandbox_id == result.sandbox_id
    with pytest.raises(SandboxPolicyBlocked):
        handler(replace(command, idempotency_key="another-key"))
    assert len(repo.items) == 1 and len(uow.audit_events.items) >= 2
    operations = SandboxOperationsHandler(lambda: uow, runtime, workspaces, Clock(), 10, Ids())
    assert operations.evidence(result.sandbox_id)
    assert operations.start(SandboxOperationCommand(result.sandbox_id)).state == "RUNNING"
    assert operations.stop(SandboxOperationCommand(result.sandbox_id)).state == "STOPPED"
    assert operations.destroy(SandboxOperationCommand(result.sandbox_id)).state == "DESTROYED"
    assert operations.destroy(SandboxOperationCommand(result.sandbox_id)).state == "DESTROYED"
    assert runtime.started == runtime.stopped == 1 and runtime.removed
    runtime.image_hex = "b"
    drifted = handler(replace(command, idempotency_key="tag-drift"))
    assert drifted.state == "POLICY_BLOCKED"


def test_quarantined_and_runtime_drift_fail_closed(tmp_path) -> None:
    handler, command, _, runtime, _, _ = build(tmp_path, Recommendation.QUARANTINED)
    blocked = handler(command)
    assert blocked.state == "POLICY_BLOCKED" and runtime.spec is None
    other = tmp_path / "other"
    other.mkdir()
    handler, command, _, runtime, _, _ = build(other)
    runtime.drift = True
    blocked = handler(command)
    assert blocked.state == "POLICY_BLOCKED" and runtime.removed == ["runtime-1"]


def test_runtime_unavailable_records_retryable_failure(tmp_path) -> None:
    handler, command, repo, runtime, _, _ = build(tmp_path)
    runtime.health = RuntimeHealth(RuntimeHealthStatus.UNAVAILABLE, None, None, {})
    result = handler(command)
    item = repo.get_by_id(result.sandbox_id)
    assert result.state == "FAILED" and item.retryable


def test_prepared_reservation_reuses_workspace_and_releases_on_create_failure(tmp_path) -> None:
    handler, command, repo, runtime, workspaces, _ = build(tmp_path)
    reservation = workspaces.reserve("verification_1", "runtime_test")
    workspaces.prepare_reserved(reservation)

    result = handler(
        replace(
            command,
            prepared_workspace=reservation,
            owner_verification_session_id="ver_1",
            verification_plan_digest="sha256:" + "a" * 64,
            verification_pack_id="CSV_TO_JSON",
            verification_pack_version="v1",
        )
    )

    assert result.state == "READY"
    assert runtime.create_calls == 1
    assert all(
        mount.source_identifier == str(reservation.workspace_id) for mount in runtime.spec.mounts
    )
    build_mount = next(
        mount for mount in runtime.spec.mounts if mount.destination == "/workspace/build"
    )
    assert build_mount.read_only
    expected_labels = {
        "github-tool-agent.workspace-id": str(reservation.workspace_id),
        "github-tool-agent.workspace-reservation-id": reservation.reservation_id,
        "github-tool-agent.workspace-owner-id": "verification_1",
        "github-tool-agent.workspace-purpose": "runtime_test",
        "github-tool-agent.workspace-version": "1",
    }
    labels = dict(repo.get_by_id(result.sandbox_id).labels)
    assert all(labels[key] == value for key, value in expected_labels.items())
    assert str(tmp_path) not in " ".join(dict(runtime.spec.labels).values())

    failing_root = tmp_path / "failing"
    failing_root.mkdir()
    handler, command, _, runtime, workspaces, _ = build(failing_root)
    reservation = workspaces.reserve("verification_1", "runtime_test")
    workspaces.prepare_reserved(reservation)
    runtime.fail_operation = "create"
    failed = handler(replace(command, prepared_workspace=reservation))
    assert failed.state == "FAILED" and runtime.create_calls == 1
    assert workspaces._reservations[reservation.reservation_id][1] == "RELEASED"
    assert not (failing_root / "workspaces" / str(reservation.workspace_id)).exists()


def test_invalid_or_released_reservation_never_creates_a_runtime(tmp_path) -> None:
    handler, command, _, runtime, workspaces, _ = build(tmp_path)
    reservation = workspaces.reserve("verification_1", "runtime_test")
    workspaces.prepare_reserved(reservation)
    invalid = replace(reservation, owner_id="verification_2")
    with pytest.raises(WorkspaceSafetyError):
        handler(replace(command, prepared_workspace=invalid))
    assert runtime.create_calls == 0

    workspaces.release_reservation(reservation)
    with pytest.raises(WorkspaceSafetyError):
        handler(replace(command, prepared_workspace=reservation, idempotency_key="released"))
    assert runtime.create_calls == 0


def test_reservation_destroy_validates_owned_labels_and_preserves_workspace(tmp_path) -> None:
    handler, command, repo, runtime, workspaces, uow = build(tmp_path)
    reservation = workspaces.reserve("verification_1", "runtime_test")
    workspaces.prepare_reserved(reservation)
    result = handler(replace(command, prepared_workspace=reservation))
    operations = SandboxOperationsHandler(lambda: uow, runtime, workspaces, Clock(), 10, Ids())
    assert operations.destroy(SandboxOperationCommand(result.sandbox_id)).state == "DESTROYED"
    assert runtime.removed == ["runtime-1"]
    assert workspaces._reservations[reservation.reservation_id][1] == "RELEASED"

    second = workspaces.reserve("verification_1", "runtime_test")
    workspaces.prepare_reserved(second)
    next_result = handler(
        replace(command, prepared_workspace=second, idempotency_key="second-reservation")
    )
    other = workspaces.reserve("verification_2", "runtime_test")
    workspaces.prepare_reserved(other)
    session = repo.get_by_id(next_result.sandbox_id)
    session.labels = {
        **dict(session.labels),
        "github-tool-agent.workspace-reservation-id": other.reservation_id,
    }
    with pytest.raises(WorkspaceSafetyError):
        operations.destroy(SandboxOperationCommand(next_result.sandbox_id))
    assert (tmp_path / "workspaces" / str(other.workspace_id)).exists()


def test_operation_failures_record_domain_states(tmp_path) -> None:
    handler, command, repo, runtime, workspaces, uow = build(tmp_path)
    result = handler(command)
    operations = SandboxOperationsHandler(lambda: uow, runtime, workspaces, Clock(), 10, Ids())
    runtime.fail_operation = "start"
    with pytest.raises(SandboxRuntimeUnavailable):
        operations.start(SandboxOperationCommand(result.sandbox_id))
    assert repo.get_by_id(result.sandbox_id).state is SandboxState.FAILED

    other = tmp_path / "cleanup"
    other.mkdir()
    handler, command, repo, runtime, workspaces, uow = build(other)
    result = handler(command)
    operations = SandboxOperationsHandler(lambda: uow, runtime, workspaces, Clock(), 10, Ids())
    runtime.fail_operation = "remove"
    with pytest.raises(SandboxRuntimeUnavailable):
        operations.destroy(SandboxOperationCommand(result.sandbox_id))
    assert repo.get_by_id(result.sandbox_id).state is SandboxState.CLEANUP_FAILED


def test_guard_rejects_integrity_stale_critical_and_network(tmp_path) -> None:
    handler, command, repo, runtime, _, uow = build(tmp_path)
    uow.source_artifacts.item = replace(
        uow.source_artifacts.item, integrity_status=IntegrityStatus.FAILED
    )
    uow.inspections.item = replace(
        uow.inspections.item,
        permissions=PermissionRequirements("REQUIRED"),
        findings=(
            InspectionFinding(
                "critical", "critical", FindingSeverity.CRITICAL, 1, "x", 1, "redacted", "remove"
            ),
        ),
        metadata={"source_content_digest": "sha256:" + "0" * 64},
    )
    assert handler(command).state == "POLICY_BLOCKED"
    assert runtime.spec is None and len(repo.items) == 1


def test_verified_execution_allows_post_build_tool_status(tmp_path) -> None:
    handler, command, _, _, _, uow = build(tmp_path)
    uow.registered_tools.item = replace(
        uow.registered_tools.item, status=ToolLifecycleStatus.PENDING_VERIFICATION
    )
    assert handler(command).state == "POLICY_BLOCKED"

    other = tmp_path / "verified"
    other.mkdir()
    handler, command, _, _, _, uow = build(other)
    uow.registered_tools.item = replace(
        uow.registered_tools.item, status=ToolLifecycleStatus.VERIFIED
    )
    assert handler(replace(command, allow_verified_execution=True)).state == "READY"


def test_reconciler_dry_run_orphan_missing_and_stale_workspace(tmp_path) -> None:
    handler, command, repo, runtime, workspaces, uow = build(tmp_path)
    result = handler(command)
    item = repo.get_by_id(result.sandbox_id)
    runtime.orphans = [RuntimeSandbox(RuntimeInstanceId("orphan"), item.sandbox_id, "created")]
    stale = workspaces.root / "stale"
    stale.mkdir()
    reconciler = SandboxReconciler(lambda: uow, runtime, workspaces, Clock(), Ids())
    dry = reconciler.reconcile(True)
    assert dry.removed_orphans == ("orphan",) and dry.stale_workspaces == ("stale",)
    runtime.removed.append("runtime-1")
    item.created_at = Timestamp(NOW.value - timedelta(hours=1))
    live = reconciler.reconcile(False)
    assert result.sandbox_id in live.expired or result.sandbox_id in live.missing_runtime
