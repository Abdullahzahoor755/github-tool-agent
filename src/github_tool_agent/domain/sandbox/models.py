from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import ClassVar

from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.sandbox.lifecycle import SandboxState, ensure_sandbox_transition
from github_tool_agent.domain.shared.errors import SandboxPolicyError
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


@dataclass(frozen=True, slots=True)
class ValidatedString:
    value: str
    prefix: ClassVar[str | None] = None

    def __post_init__(self) -> None:
        if _SAFE_ID.fullmatch(self.value) is None or (
            self.prefix is not None and not self.value.startswith(self.prefix)
        ):
            raise SandboxPolicyError(f"Invalid {type(self).__name__}.")

    def __str__(self) -> str:
        return self.value


class SandboxSessionId(ValidatedString):
    prefix = "sbx_"


class RuntimeInstanceId(ValidatedString):
    pass


class SandboxPolicyId(ValidatedString):
    pass


class SandboxPolicyVersion(ValidatedString):
    pass


class RuntimeLabel(ValidatedString):
    pass


class FailureCode(ValidatedString):
    pass


@dataclass(frozen=True, slots=True)
class WorkspaceIdentifier:
    value: str

    def __post_init__(self) -> None:
        from pathlib import PurePosixPath

        path = PurePosixPath(self.value)
        if (
            path.is_absolute()
            or ".." in path.parts
            or len(path.parts) != 1
            or self.value in {"", "."}
        ):
            raise SandboxPolicyError("Workspace identifier must be one safe relative component.")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class WorkspaceReservation:
    workspace_id: WorkspaceIdentifier
    reservation_id: str
    owner_id: str
    purpose: str
    version: int

    def __post_init__(self) -> None:
        if (
            _SAFE_ID.fullmatch(self.reservation_id) is None
            or _SAFE_ID.fullmatch(self.owner_id) is None
            or _SAFE_ID.fullmatch(self.purpose) is None
            or self.version < 1
        ):
            raise SandboxPolicyError("Workspace reservation is invalid.")


class RuntimeBackend(StrEnum):
    DOCKER = "DOCKER"


class NetworkMode(StrEnum):
    NONE = "NONE"
    FUTURE_ALLOWLISTED = "FUTURE_ALLOWLISTED"


class RootFilesystemMode(StrEnum):
    READ_ONLY = "READ_ONLY"


class ProtectionMode(StrEnum):
    REQUIRED = "REQUIRED"
    PREFERRED = "PREFERRED"
    DISABLED_BY_PLATFORM = "DISABLED_BY_PLATFORM"


class RuntimeHealthStatus(StrEnum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNSAFE = "UNSAFE"
    UNAVAILABLE = "UNAVAILABLE"


class CleanupBehavior(StrEnum):
    DESTROY_IMMEDIATELY = "DESTROY_IMMEDIATELY"
    RETAIN_WORKSPACE_ON_FAILURE = "RETAIN_WORKSPACE_ON_FAILURE"
    RETAIN_FOR_DEBUGGING = "RETAIN_FOR_DEBUGGING"
    TIME_BASED_RETENTION = "TIME_BASED_RETENTION"


@dataclass(frozen=True, slots=True)
class BaseImageReference:
    value: str

    def __post_init__(self) -> None:
        if (
            not self.value
            or any(char.isspace() for char in self.value)
            or self.value.startswith("/")
        ):
            raise SandboxPolicyError("Invalid base image reference.")

    @property
    def registry(self) -> str:
        if "/" not in self.value:
            return "docker.io"
        first = self.value.split("/", 1)[0]
        return first if "." in first or ":" in first or first == "localhost" else "docker.io"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class ImageDigest:
    value: str

    def __post_init__(self) -> None:
        if _DIGEST.fullmatch(self.value) is None:
            raise SandboxPolicyError("Image digest must be an immutable sha256 digest.")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class PositiveLimit:
    value: int | float

    def __post_init__(self) -> None:
        if isinstance(self.value, bool) or self.value <= 0:
            raise SandboxPolicyError(f"{type(self).__name__} must be positive and bounded.")


class CpuLimit(PositiveLimit):
    value: float


class MemoryLimit(PositiveLimit):
    value: int


class PidLimit(PositiveLimit):
    value: int


class FileDescriptorLimit(PositiveLimit):
    value: int


class TemporaryStorageLimit(PositiveLimit):
    value: int


class SandboxLifetime(PositiveLimit):
    value: int


@dataclass(frozen=True, slots=True)
class SandboxUser:
    uid: int
    gid: int

    def __post_init__(self) -> None:
        if self.uid <= 0 or self.gid <= 0:
            raise SandboxPolicyError("Sandbox UID and GID must be non-root.")

    def __str__(self) -> str:
        return f"{self.uid}:{self.gid}"


@dataclass(frozen=True, slots=True)
class RuntimeHealth:
    status: RuntimeHealthStatus
    api_version: str | None
    architecture: str | None
    checks: dict[str, bool]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RuntimeImage:
    reference: BaseImageReference
    digest: ImageDigest
    architecture: str
    operating_system: str
    resolved_at: Timestamp

    @property
    def pinned_reference(self) -> str:
        unpinned = self.reference.value.split("@", 1)[0]
        slash = unpinned.rfind("/")
        colon = unpinned.rfind(":")
        repository = unpinned[:colon] if colon > slash else unpinned
        return f"{repository}@{self.digest}"


@dataclass(frozen=True, slots=True)
class MountSpecification:
    source_identifier: str
    destination: str
    read_only: bool

    def __post_init__(self) -> None:
        from pathlib import PurePosixPath

        allowed = {
            "/workspace/source",
            "/workspace/build",
            "/workspace/input",
            "/workspace/output",
            "/workspace/cache",
            "/workspace/logs",
        }
        if self.destination not in allowed or ".." in PurePosixPath(self.destination).parts:
            raise SandboxPolicyError("Sandbox mount destination is not allowed.")
        WorkspaceIdentifier(self.source_identifier)


@dataclass(frozen=True, slots=True)
class SandboxSpecification:
    image: RuntimeImage
    command: tuple[str, ...]
    entrypoint: tuple[str, ...]
    user: SandboxUser
    working_directory: str
    environment: dict[str, str]
    mounts: tuple[MountSpecification, ...]
    tmpfs: dict[str, str]
    network_mode: NetworkMode
    cpu: CpuLimit
    memory: MemoryLimit
    memory_swap_bytes: int
    pids: PidLimit
    file_descriptors: FileDescriptorLimit
    root_filesystem: RootFilesystemMode
    capabilities: tuple[str, ...]
    no_new_privileges: bool
    seccomp_profile: str
    apparmor_profile: str | None
    labels: dict[str, str]
    hostname: str
    stop_timeout_seconds: int
    auto_remove: bool = False
    privileged: bool = False
    pid_mode: str = "private"
    ipc_mode: str = "private"
    devices: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.privileged
            or self.network_mode is not NetworkMode.NONE
            or self.root_filesystem is not RootFilesystemMode.READ_ONLY
            or self.capabilities
            or not self.no_new_privileges
            or self.pid_mode == "host"
            or self.ipc_mode == "host"
            or self.devices
        ):
            raise SandboxPolicyError("Sandbox specification weakens mandatory isolation.")
        if any(key not in {"HOME", "TMPDIR", "LANG", "LC_ALL"} for key in self.environment):
            raise SandboxPolicyError("Sandbox environment contains an unapproved variable.")
        if any(m.destination == "/var/run/docker.sock" for m in self.mounts):
            raise SandboxPolicyError("Docker socket mounts are forbidden.")


@dataclass(frozen=True, slots=True)
class RuntimeSandbox:
    runtime_id: RuntimeInstanceId
    sandbox_id: SandboxSessionId
    state: str


@dataclass(frozen=True, slots=True)
class RuntimeSandboxState:
    runtime_id: RuntimeInstanceId
    status: str
    image_digest: str
    privileged: bool
    user: str
    read_only_root: bool
    network_mode: str
    cap_drop: tuple[str, ...]
    cap_add: tuple[str, ...]
    no_new_privileges: bool
    memory_bytes: int
    cpu_quota: float
    pids_limit: int
    file_descriptor_limit: int
    mounts: tuple[tuple[str, bool], ...]
    mount_sources_managed: bool
    tmpfs_mounts: tuple[str, ...]
    devices_present: bool
    environment_names: tuple[str, ...]
    labels: dict[str, str]
    seccomp_profile: str
    apparmor_profile: str | None
    restart_policy: str
    auto_remove: bool
    pid_mode: str
    ipc_mode: str


@dataclass(frozen=True, slots=True)
class RuntimeEvidence:
    evidence_type: str
    expected_value: str
    actual_value: str
    passed: bool
    captured_at: Timestamp
    schema_version: int = 1


@dataclass(slots=True)
class SandboxSession:
    sandbox_id: SandboxSessionId
    tool_id: str
    source_artifact_id: str
    inspection_report_id: str
    runtime_backend: RuntimeBackend
    base_image_reference: BaseImageReference
    base_image_digest: ImageDigest
    policy_id: SandboxPolicyId
    policy_version: SandboxPolicyVersion
    workspace_identifier: WorkspaceIdentifier
    network_mode: NetworkMode
    root_filesystem_mode: RootFilesystemMode
    effective_user: SandboxUser
    cpu_limit: CpuLimit
    memory_limit: MemoryLimit
    process_limit: PidLimit
    file_descriptor_limit: FileDescriptorLimit
    temporary_storage_limit: TemporaryStorageLimit
    lifetime: SandboxLifetime
    idempotency_key: str
    request_fingerprint: str
    correlation_id: CorrelationId
    created_at: Timestamp
    updated_at: Timestamp
    state: SandboxState = SandboxState.REQUESTED
    runtime_instance_id: RuntimeInstanceId | None = None
    labels: dict[str, str] = field(default_factory=dict)
    failure_code: FailureCode | None = None
    failure_stage: str | None = None
    failure_message: str | None = None
    retryable: bool = False
    ready_at: Timestamp | None = None
    stopped_at: Timestamp | None = None
    destroyed_at: Timestamp | None = None
    revision: int = 1
    events: list[DomainEvent] = field(default_factory=list, repr=False)

    def transition(self, target: SandboxState, at: Timestamp) -> None:
        ensure_sandbox_transition(self.state, target)
        self.state, self.updated_at = target, at
        if target is SandboxState.READY:
            self.ready_at = at
        elif target is SandboxState.STOPPED:
            self.stopped_at = at
        elif target is SandboxState.DESTROYED:
            self.destroyed_at = at
        self.events.append(
            DomainEvent(
                _EVENT_NAMES[target],
                "SandboxSession",
                str(self.sandbox_id),
                at,
                self.correlation_id,
                {"state": target.value, "tool_id": self.tool_id},
            )
        )

    def block(self, at: Timestamp, code: str, message: str) -> None:
        self.failure_code = FailureCode(code)
        self.failure_stage = self.state.value
        self.failure_message = message[:500]
        self.retryable = False
        self.transition(SandboxState.POLICY_BLOCKED, at)

    def fail(self, at: Timestamp, code: str, message: str, retryable: bool) -> None:
        self.failure_code = FailureCode(code)
        self.failure_stage = self.state.value
        self.failure_message = message[:500]
        self.retryable = retryable
        self.transition(SandboxState.FAILED, at)

    def attach_runtime(self, runtime_id: RuntimeInstanceId) -> None:
        if self.state is not SandboxState.CREATING:
            raise SandboxPolicyError("Runtime may only be attached while creating.")
        self.runtime_instance_id = runtime_id

    def pull_events(self) -> tuple[DomainEvent, ...]:
        result, self.events = tuple(self.events), []
        return result


_EVENT_NAMES = {
    SandboxState.VALIDATING: "SandboxValidationStarted",
    SandboxState.PREPARING_WORKSPACE: "SandboxWorkspacePrepared",
    SandboxState.CREATING: "SandboxCreationRequested",
    SandboxState.CREATED: "SandboxRuntimeCreated",
    SandboxState.VERIFYING: "SandboxVerificationStarted",
    SandboxState.READY: "SandboxReady",
    SandboxState.STARTING: "SandboxStartRequested",
    SandboxState.RUNNING: "SandboxStarted",
    SandboxState.STOPPING: "SandboxStopRequested",
    SandboxState.STOPPED: "SandboxStopped",
    SandboxState.DESTROYING: "SandboxDestructionStarted",
    SandboxState.DESTROYED: "SandboxDestroyed",
    SandboxState.FAILED: "SandboxCreationFailed",
    SandboxState.CLEANUP_FAILED: "SandboxCleanupFailed",
    SandboxState.POLICY_BLOCKED: "SandboxPolicyBlocked",
    SandboxState.REQUESTED: "SandboxCreationRequested",
}
