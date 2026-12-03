from dataclasses import replace
from datetime import UTC, datetime

import pytest

from github_tool_agent.application.services.sandbox import (
    SandboxPolicyResolver,
    build_specification,
)
from github_tool_agent.config.settings import SandboxSettings, Settings
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    CpuLimit,
    FailureCode,
    FileDescriptorLimit,
    ImageDigest,
    MemoryLimit,
    MountSpecification,
    PidLimit,
    RuntimeImage,
    RuntimeInstanceId,
    SandboxLifetime,
    SandboxSession,
    SandboxSessionId,
    SandboxUser,
    TemporaryStorageLimit,
    WorkspaceIdentifier,
)
from github_tool_agent.domain.shared.errors import (
    ConfigurationError,
    InvalidSandboxTransition,
    SandboxPolicyError,
)
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp


def now() -> Timestamp:
    return Timestamp(datetime.now(UTC))


@pytest.mark.parametrize(
    ("factory", "value"),
    [
        (SandboxSessionId, "bad"),
        (RuntimeInstanceId, "bad value"),
        (WorkspaceIdentifier, "../escape"),
        (WorkspaceIdentifier, "/absolute"),
        (ImageDigest, "sha256:bad"),
        (BaseImageReference, "bad image"),
        (CpuLimit, 0),
        (MemoryLimit, -1),
        (PidLimit, 0),
        (FileDescriptorLimit, 0),
        (TemporaryStorageLimit, -1),
        (SandboxLifetime, 0),
    ],
)
def test_value_objects_reject_invalid_values(factory, value) -> None:
    with pytest.raises(SandboxPolicyError):
        factory(value)


def test_user_and_mount_validation_fail_closed() -> None:
    with pytest.raises(SandboxPolicyError):
        SandboxUser(0, 1000)
    with pytest.raises(SandboxPolicyError):
        SandboxUser(1000, 0)
    for destination in ("/", "/home", "/etc", "/var/run/docker.sock", "/workspace/../../etc"):
        with pytest.raises(SandboxPolicyError):
            MountSpecification("sbx_" + "1" * 32, destination, False)


@pytest.mark.parametrize(
    "change",
    [
        {"effective_uid": 0},
        {"network_mode": "FUTURE_ALLOWLISTED"},
        {"require_image_digest": False},
        {"default_memory_bytes": 0},
        {"default_pids": 0},
        {"default_memory_swap_bytes": 99},
        {"workspace_root": "/"},
        {"allowed_images": ()},
        {"allowed_registries": ()},
        {"stop_timeout_seconds": 10},
    ],
)
def test_settings_reject_unsafe_combinations(change) -> None:
    with pytest.raises(ConfigurationError):
        SandboxSettings(**change)


def test_workspace_cannot_overlap_source_store(tmp_path) -> None:
    with pytest.raises(ConfigurationError):
        Settings(
            acquisition={"source_storage_root": tmp_path},
            sandbox={"workspace_root": tmp_path / "sandboxes"},
        )


def session() -> SandboxSession:
    timestamp = now()
    settings = SandboxSettings()
    policy = SandboxPolicyResolver(settings).resolve()
    return SandboxSession(
        SandboxSessionId("sbx_" + "1" * 32),
        "tool_" + "2" * 32,
        "src_test",
        "ir_test",
        policy.backend,
        BaseImageReference("debian:bookworm-slim"),
        ImageDigest("sha256:" + "a" * 64),
        policy.policy_id,
        policy.version,
        WorkspaceIdentifier("sbx_" + "1" * 32),
        policy.network_mode,
        policy.root_filesystem_mode,
        policy.user,
        policy.cpu,
        policy.memory,
        policy.pids,
        policy.file_descriptors,
        policy.temporary_storage,
        policy.maximum_lifetime,
        "key",
        "fingerprint",
        CorrelationId("cor_" + "3" * 32),
        timestamp,
        timestamp,
    )


def test_full_sandbox_lifecycle_and_events() -> None:
    item = session()
    with pytest.raises(InvalidSandboxTransition):
        item.transition(SandboxState.READY, now())
    for state in (
        SandboxState.VALIDATING,
        SandboxState.PREPARING_WORKSPACE,
        SandboxState.CREATING,
    ):
        item.transition(state, now())
    item.attach_runtime(RuntimeInstanceId("runtime-1"))
    for state in (
        SandboxState.CREATED,
        SandboxState.VERIFYING,
        SandboxState.READY,
        SandboxState.STARTING,
        SandboxState.RUNNING,
        SandboxState.STOPPING,
        SandboxState.STOPPED,
        SandboxState.DESTROYING,
        SandboxState.DESTROYED,
    ):
        item.transition(state, now())
    assert item.ready_at and item.stopped_at and item.destroyed_at
    assert {event.name for event in item.pull_events()} >= {
        "SandboxReady",
        "SandboxStarted",
        "SandboxDestroyed",
    }
    with pytest.raises(InvalidSandboxTransition):
        item.transition(SandboxState.RUNNING, now())


def test_failure_retry_and_policy_block_are_guarded() -> None:
    item = session()
    item.transition(SandboxState.VALIDATING, now())
    item.fail(now(), "RUNTIME_DOWN", "safe", True)
    assert item.state is SandboxState.FAILED and item.retryable
    item.transition(SandboxState.VALIDATING, now())
    item.block(now(), "POLICY_DENIED", "blocked")
    assert item.failure_code == FailureCode("POLICY_DENIED")
    with pytest.raises(InvalidSandboxTransition):
        item.transition(SandboxState.READY, now())


def test_specification_rejects_every_security_weakening() -> None:
    settings = SandboxSettings()
    policy = SandboxPolicyResolver(settings).resolve()
    timestamp = now()
    image = RuntimeImage(
        BaseImageReference("debian:bookworm-slim"),
        ImageDigest("sha256:" + "a" * 64),
        "amd64",
        "linux",
        timestamp,
    )
    identifier = WorkspaceIdentifier("sbx_" + "1" * 32)
    mounts = tuple(
        MountSpecification(str(identifier), f"/workspace/{name}", name in {"source", "input"})
        for name in ("source", "input", "output", "cache", "logs")
    )
    spec = build_specification(
        policy,
        image,
        identifier,
        mounts,
        {"managed": "true"},
        10,
        settings.idle_commands["debian:bookworm-slim"],
    )
    assert image.pinned_reference.endswith(str(image.digest))
    for changes in (
        {"privileged": True},
        {"network_mode": "FUTURE_ALLOWLISTED"},
        {"capabilities": ("SYS_ADMIN",)},
        {"no_new_privileges": False},
        {"pid_mode": "host"},
        {"ipc_mode": "host"},
        {"devices": ("/dev/sda",)},
        {"environment": {"SECRET": "value"}},
    ):
        with pytest.raises((SandboxPolicyError, ValueError)):
            replace(spec, **changes)
