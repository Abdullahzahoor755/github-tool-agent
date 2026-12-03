from dataclasses import replace
from datetime import UTC, datetime
from stat import S_IMODE

import pytest

from github_tool_agent.application.services.sandbox import (
    RuntimeVerifier,
    SandboxPolicyResolver,
    build_specification,
)
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    ImageDigest,
    RuntimeImage,
    RuntimeInstanceId,
    RuntimeSandboxState,
    WorkspaceIdentifier,
)
from github_tool_agent.domain.shared.errors import SandboxVerificationError, WorkspaceSafetyError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore


def timestamp() -> Timestamp:
    return Timestamp(datetime.now(UTC))


def test_workspace_is_atomic_isolated_and_removable(tmp_path) -> None:
    source = tmp_path / "immutable" / "source"
    source.mkdir(parents=True)
    (source / "main.py").write_text("print('never executed')")
    store = FileSystemWorkspaceStore(tmp_path / "sandboxes")
    identifier = WorkspaceIdentifier("sbx_" + "1" * 32)
    store.prepare(identifier, source)
    store.prepare(identifier, source)
    assert store.host_path(identifier, "source").joinpath("main.py").read_text()
    assert S_IMODE(store.host_path(identifier, "source").stat().st_mode) == 0o555
    assert (
        S_IMODE(store.host_path(identifier, "source").joinpath("main.py").stat().st_mode) == 0o444
    )
    assert S_IMODE(store.host_path(identifier, "output").stat().st_mode) == 0o777
    assert {str(item) for item in store.list_identifiers()} == {str(identifier)}
    with pytest.raises(WorkspaceSafetyError):
        store.host_path(identifier, "unknown")
    store.remove(identifier)
    store.remove(identifier)
    assert store.list_identifiers() == ()


def test_workspace_rejects_symlink_and_unsafe_roots(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "secret"
    outside.write_text("secret")
    (source / "escape").symlink_to(outside)
    store = FileSystemWorkspaceStore(tmp_path / "work")
    with pytest.raises(WorkspaceSafetyError):
        store.prepare(WorkspaceIdentifier("safe"), source)
    with pytest.raises(WorkspaceSafetyError):
        FileSystemWorkspaceStore(__import__("pathlib").Path("/"))


def specification():
    settings = SandboxSettings()
    policy = SandboxPolicyResolver(settings).resolve()
    image = RuntimeImage(
        BaseImageReference("debian:bookworm-slim"),
        ImageDigest("sha256:" + "a" * 64),
        "amd64",
        "linux",
        timestamp(),
    )
    identifier = WorkspaceIdentifier("sbx_" + "1" * 32)
    mounts = tuple(
        __import__(
            "github_tool_agent.domain.sandbox.models", fromlist=["MountSpecification"]
        ).MountSpecification(str(identifier), f"/workspace/{name}", name in {"source", "input"})
        for name in ("source", "input", "output", "cache", "logs")
    )
    return build_specification(
        policy,
        image,
        identifier,
        mounts,
        {
            "github-tool-agent.managed": "true",
            "github-tool-agent.sandbox-id": str(identifier),
        },
        10,
        settings.idle_commands["debian:bookworm-slim"],
    )


def matching_state(spec) -> RuntimeSandboxState:
    return RuntimeSandboxState(
        RuntimeInstanceId("runtime-1"),
        "created",
        str(spec.image.digest),
        False,
        str(spec.user),
        True,
        "none",
        ("ALL",),
        (),
        True,
        int(spec.memory.value),
        float(spec.cpu.value),
        int(spec.pids.value),
        int(spec.file_descriptors.value),
        tuple((item.destination, item.read_only) for item in spec.mounts),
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


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("privileged", True),
        ("user", "0:0"),
        ("read_only_root", False),
        ("network_mode", "host"),
        ("cap_add", ("SYS_ADMIN",)),
        ("no_new_privileges", False),
        ("memory_bytes", 0),
        ("pids_limit", 0),
        ("file_descriptor_limit", 0),
        ("mounts", (("/var/run/docker.sock", False),)),
        ("mount_sources_managed", False),
        ("tmpfs_mounts", ("/unexpected",)),
        ("devices_present", True),
        ("environment_names", ("HOME", "SECRET")),
        ("restart_policy", "always"),
        ("pid_mode", "host"),
        ("ipc_mode", "host"),
    ],
)
def test_runtime_configuration_drift_fails_closed(field, value) -> None:
    spec = specification()
    actual = replace(matching_state(spec), **{field: value})
    with pytest.raises(SandboxVerificationError):
        RuntimeVerifier().verify(spec, actual, timestamp())


def test_runtime_verification_allows_trusted_image_environment_defaults() -> None:
    spec = specification()
    actual = replace(
        matching_state(spec),
        environment_names=(*spec.environment, "PATH", "GOPATH", "GOROOT"),
    )

    result = RuntimeVerifier().verify(spec, actual, timestamp())

    assert result.passed


def test_runtime_verification_records_normalized_evidence() -> None:
    spec = specification()
    result = RuntimeVerifier().verify(spec, matching_state(spec), timestamp())
    assert result.passed and all(item.passed for item in result.evidence)
    assert {item.evidence_type for item in result.evidence} >= {
        "mounts",
        "labels",
        "no_new_privileges",
    }
