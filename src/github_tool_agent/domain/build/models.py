from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from github_tool_agent.domain.build.lifecycle import (
    TERMINAL_BUILD_STATES,
    BuildState,
    ensure_build_transition,
)
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.errors import BuildPolicyError
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp

_SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_CONTAINER_ROOTS = ("/workspace/", "/tmp/")


class BuildRuntime(StrEnum):
    PYTHON = "PYTHON"
    NODE = "NODE"
    GO = "GO"
    RUST = "RUST"
    JAVA = "JAVA"


class BuildStrategy(StrEnum):
    PYTHON_PIP_LOCKED = "PYTHON_PIP_LOCKED"
    PYTHON_UV_LOCKED = "PYTHON_UV_LOCKED"
    PYTHON_POETRY_LOCKED = "PYTHON_POETRY_LOCKED"
    NODE_NPM_CI = "NODE_NPM_CI"
    NODE_PNPM_FROZEN = "NODE_PNPM_FROZEN"
    NODE_YARN_IMMUTABLE = "NODE_YARN_IMMUTABLE"
    GO_MODULE_BUILD = "GO_MODULE_BUILD"
    GO_VENDOR_BUILD = "GO_VENDOR_BUILD"
    RUST_CARGO_LOCKED = "RUST_CARGO_LOCKED"
    JAVA_MAVEN_PACKAGE = "JAVA_MAVEN_PACKAGE"
    JAVA_GRADLE_BUILD = "JAVA_GRADLE_BUILD"


class BuildNetworkMode(StrEnum):
    NONE = "NONE"
    DEPENDENCY_REGISTRIES_ONLY = "DEPENDENCY_REGISTRIES_ONLY"
    APPROVED_GIT_HOSTS = "APPROVED_GIT_HOSTS"
    FULLY_DISABLED_AFTER_INSTALL = "FULLY_DISABLED_AFTER_INSTALL"


class PolicyDecisionKind(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_WARNING = "ALLOW_WITH_WARNING"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    REJECT = "REJECT"


class ReproducibilityClass(StrEnum):
    LOCKED = "LOCKED"
    LOCKED_WITH_RISK = "LOCKED_WITH_RISK"
    UNSUPPORTED = "UNSUPPORTED"


class ArtifactKind(StrEnum):
    PYTHON_WHEEL = "PYTHON_WHEEL"
    NODE_DISTRIBUTION = "NODE_DISTRIBUTION"
    NATIVE_BINARY = "NATIVE_BINARY"
    JAVA_ARCHIVE = "JAVA_ARCHIVE"
    DIRECTORY = "DIRECTORY"
    FILE = "FILE"


class BuildCacheKind(StrEnum):
    DEPENDENCY = "DEPENDENCY"
    BUILD = "BUILD"
    FINAL_RESULT = "FINAL_RESULT"


class CacheVerificationState(StrEnum):
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    INVALID = "INVALID"


class ArtifactVerificationState(StrEnum):
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    INVALID = "INVALID"


def _validate_identifier(value: str, name: str, prefix: str | None = None) -> None:
    if _SAFE_IDENTIFIER.fullmatch(value) is None or (prefix and not value.startswith(prefix)):
        raise BuildPolicyError(f"Invalid {name}.")


def _validate_digest(value: str, name: str = "digest") -> None:
    if _DIGEST.fullmatch(value) is None:
        raise BuildPolicyError(f"{name} must be an immutable sha256 digest.")


def _validate_relative_path(value: str, name: str) -> None:
    path = PurePosixPath(value)
    if value in {"", "."} or path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise BuildPolicyError(f"{name} must be a normalized relative path.")


def _validate_container_path(value: str, name: str) -> None:
    path = PurePosixPath(value)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or "\x00" in value
        or not value.startswith(_CONTAINER_ROOTS)
    ):
        raise BuildPolicyError(f"{name} must be a controlled container path.")


@dataclass(frozen=True, slots=True)
class BuildStep:
    step_id: str
    executable_id: str
    argv: tuple[str, ...]
    working_directory: str
    environment_names: tuple[str, ...]
    network_mode: BuildNetworkMode
    timeout_seconds: int
    declared_outputs: tuple[str, ...] = ()
    step_type: str = "BUILD"
    filesystem_permissions: tuple[str, ...] = (
        "READ_BUILD",
        "WRITE_CACHE",
        "WRITE_OUTPUT",
    )
    expected_exit_codes: tuple[int, ...] = (0,)
    log_policy: str = "BOUNDED_REDACTED"
    retry_policy: str = "NEVER_AUTOMATIC"

    def __post_init__(self) -> None:
        _validate_identifier(self.step_id, "build step identifier", "step_")
        _validate_identifier(self.executable_id, "trusted executable identifier")
        _validate_container_path(self.working_directory, "working directory")
        if (
            not self.argv
            or self.timeout_seconds <= 0
            or any(not item or "\x00" in item or "\n" in item for item in self.argv)
            or len(set(self.environment_names)) != len(self.environment_names)
            or self.step_type not in {"PREPARE", "DEPENDENCY_INSTALL", "BUILD"}
            or tuple(sorted(set(self.filesystem_permissions))) != self.filesystem_permissions
            or not self.expected_exit_codes
            or any(code < 0 or code > 255 for code in self.expected_exit_codes)
            or self.log_policy != "BOUNDED_REDACTED"
            or self.retry_policy != "NEVER_AUTOMATIC"
        ):
            raise BuildPolicyError("Build step is not bounded structured execution data.")
        for path in self.declared_outputs:
            _validate_container_path(path, "declared output")


@dataclass(frozen=True, slots=True)
class ArtifactDeclaration:
    path: str
    kind: ArtifactKind
    required: bool = True

    def __post_init__(self) -> None:
        _validate_container_path(self.path, "artifact declaration")
        if not self.path.startswith("/workspace/output/"):
            raise BuildPolicyError("Artifacts may only be declared below /workspace/output.")


@dataclass(frozen=True, slots=True)
class RuntimeDetection:
    primary_runtime: BuildRuntime | None
    detected_runtimes: tuple[BuildRuntime, ...]
    manifest_paths: tuple[str, ...]
    lockfile_paths: tuple[str, ...]
    manifest_digests: tuple[tuple[str, str], ...]
    reasons: tuple[str, ...]
    ambiguous: bool
    detector_version: str
    runtime_constraints: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if tuple(sorted(set(self.detected_runtimes))) != self.detected_runtimes:
            raise BuildPolicyError(
                "Detected runtimes must be unique and deterministically ordered."
            )
        for path in (*self.manifest_paths, *self.lockfile_paths):
            _validate_relative_path(path, "manifest path")
        for path, digest in self.manifest_digests:
            _validate_relative_path(path, "manifest digest path")
            _validate_digest(digest, "manifest digest")
        if self.primary_runtime not in self.detected_runtimes and self.primary_runtime is not None:
            raise BuildPolicyError("Primary runtime was not detected.")
        if tuple(sorted(set(self.runtime_constraints))) != self.runtime_constraints or any(
            _SAFE_IDENTIFIER.fullmatch(name) is None
            or not value
            or len(value) > 200
            or "\x00" in value
            for name, value in self.runtime_constraints
        ):
            raise BuildPolicyError("Runtime constraints must be normalized and bounded.")


@dataclass(frozen=True, slots=True)
class DependencyRecord:
    ecosystem: str
    name: str
    version: str | None
    source: str
    direct: bool
    risk_flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name or len(self.name) > 300 or "\x00" in self.name:
            raise BuildPolicyError("Invalid normalized dependency record.")


@dataclass(frozen=True, slots=True)
class BuildPolicyDecision:
    decision: PolicyDecisionKind
    reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    policy_version: str
    requires_approval: bool
    decided_at: Timestamp | None = None

    def __post_init__(self) -> None:
        _validate_identifier(self.policy_version, "build policy version")
        if self.decision is PolicyDecisionKind.REJECT and not self.reasons:
            raise BuildPolicyError("Rejected policy decisions require normalized reasons.")
        if self.requires_approval != (self.decision is PolicyDecisionKind.REQUIRE_APPROVAL):
            raise BuildPolicyError("Approval requirement contradicts the policy decision.")


@dataclass(frozen=True, slots=True)
class BuildPlan:
    plan_id: str
    source_digest: str
    commit_sha: str
    runtime: BuildRuntime
    runtime_version: str
    base_image: str
    base_image_digest: str
    strategy: BuildStrategy
    ecosystem: str
    manifests: tuple[str, ...]
    lockfiles: tuple[str, ...]
    steps: tuple[BuildStep, ...]
    source_directory: str
    build_directory: str
    input_directory: str
    output_directory: str
    cache_directory: str
    log_directory: str
    allowed_registries: tuple[str, ...]
    allowed_git_hosts: tuple[str, ...]
    environment_names: tuple[str, ...]
    secret_references: tuple[str, ...]
    artifacts: tuple[ArtifactDeclaration, ...]
    reproducibility: ReproducibilityClass
    risk_flags: tuple[str, ...]
    approval_required: bool
    schema_version: int
    policy_version: str
    detector_version: str
    agent_version: str
    architecture: str
    resource_limits: tuple[tuple[str, int], ...]
    digest: str = field(init=False)

    def __post_init__(self) -> None:
        _validate_identifier(self.plan_id, "build plan identifier", "bpl_")
        _validate_digest(self.source_digest, "source digest")
        _validate_digest(self.base_image_digest, "base image digest")
        if _COMMIT.fullmatch(self.commit_sha) is None:
            raise BuildPolicyError("Build plan requires an immutable commit SHA.")
        for path in (*self.manifests, *self.lockfiles):
            _validate_relative_path(path, "build input path")
        for value, name in (
            (self.source_directory, "source directory"),
            (self.build_directory, "build directory"),
            (self.input_directory, "input directory"),
            (self.output_directory, "output directory"),
            (self.cache_directory, "cache directory"),
            (self.log_directory, "log directory"),
        ):
            _validate_container_path(value, name)
        if (
            self.schema_version <= 0
            or not self.steps
            or not self.artifacts
            or not self.allowed_registries
            or any("*" in item or "://" in item for item in self.allowed_registries)
            or any(value <= 0 for _, value in self.resource_limits)
            or len(dict(self.resource_limits)) != len(self.resource_limits)
            or len({step.step_id for step in self.steps}) != len(self.steps)
        ):
            raise BuildPolicyError("Build plan is incomplete or unbounded.")
        object.__setattr__(self, "digest", self.calculate_digest())

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "agent_version": self.agent_version,
            "allowed_git_hosts": list(self.allowed_git_hosts),
            "allowed_registries": list(self.allowed_registries),
            "architecture": self.architecture,
            "artifacts": [
                {"kind": item.kind.value, "path": item.path, "required": item.required}
                for item in self.artifacts
            ],
            "approval_required": self.approval_required,
            "base_image": self.base_image,
            "base_image_digest": self.base_image_digest,
            "build_directory": self.build_directory,
            "cache_directory": self.cache_directory,
            "commit_sha": self.commit_sha,
            "detector_version": self.detector_version,
            "ecosystem": self.ecosystem,
            "environment_names": list(self.environment_names),
            "input_directory": self.input_directory,
            "lockfiles": list(self.lockfiles),
            "log_directory": self.log_directory,
            "manifests": list(self.manifests),
            "output_directory": self.output_directory,
            "policy_version": self.policy_version,
            "reproducibility": self.reproducibility.value,
            "resource_limits": dict(self.resource_limits),
            "risk_flags": list(self.risk_flags),
            "runtime": self.runtime.value,
            "runtime_version": self.runtime_version,
            "schema_version": self.schema_version,
            "secret_references": list(self.secret_references),
            "source_digest": self.source_digest,
            "source_directory": self.source_directory,
            "steps": [
                {
                    "argv": list(step.argv),
                    "declared_outputs": list(step.declared_outputs),
                    "environment_names": list(step.environment_names),
                    "executable_id": step.executable_id,
                    "network_mode": step.network_mode.value,
                    "step_type": step.step_type,
                    "filesystem_permissions": list(step.filesystem_permissions),
                    "expected_exit_codes": list(step.expected_exit_codes),
                    "log_policy": step.log_policy,
                    "retry_policy": step.retry_policy,
                    "step_id": step.step_id,
                    "timeout_seconds": step.timeout_seconds,
                    "working_directory": step.working_directory,
                }
                for step in self.steps
            ],
            "strategy": self.strategy.value,
        }

    def calculate_digest(self) -> str:
        encoded = json.dumps(
            self.canonical_payload(), sort_keys=True, separators=(",", ":")
        ).encode()
        return "sha256:" + hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class BuildArtifact:
    artifact_id: str
    job_id: str
    relative_path: str
    kind: ArtifactKind
    digest: str
    size_bytes: int
    media_type: str
    structurally_verified: bool
    created_at: Timestamp
    executable: bool = False
    detected_format: str | None = None
    verification_state: ArtifactVerificationState = ArtifactVerificationState.VERIFIED
    provenance: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        _validate_identifier(self.artifact_id, "build artifact identifier", "bar_")
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        _validate_relative_path(self.relative_path, "artifact path")
        _validate_digest(self.digest, "artifact digest")
        if (
            self.size_bytes < 0
            or not self.media_type
            or self.structurally_verified
            != (self.verification_state is ArtifactVerificationState.VERIFIED)
            or tuple(sorted(set(self.provenance))) != self.provenance
        ):
            raise BuildPolicyError("Artifact metadata is invalid.")
        for name, value in self.provenance:
            _validate_identifier(name, "artifact provenance key")
            if name.endswith("digest"):
                _validate_digest(value, "artifact provenance digest")
            elif not value or len(value) > 500 or "\x00" in value:
                raise BuildPolicyError("Artifact provenance is invalid.")


@dataclass(frozen=True, slots=True)
class BuildStepExecution:
    execution_id: str
    job_id: str
    step_id: str
    attempt: int
    state: str
    started_at: Timestamp
    completed_at: Timestamp | None = None
    exit_code: int | None = None
    duration_ms: int | None = None
    stdout_digest: str | None = None
    stderr_digest: str | None = None
    output_truncated: bool = False
    timed_out: bool = False
    oom_killed: bool = False
    failure_code: str | None = None

    def __post_init__(self) -> None:
        _validate_identifier(self.execution_id, "build step execution identifier", "bse_")
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        _validate_identifier(self.step_id, "build step identifier", "step_")
        _validate_identifier(self.state, "build step execution state")
        if self.attempt <= 0 or (self.duration_ms is not None and self.duration_ms < 0):
            raise BuildPolicyError("Build step execution metadata is invalid.")
        for digest in (self.stdout_digest, self.stderr_digest):
            if digest is not None:
                _validate_digest(digest, "build output digest")


@dataclass(frozen=True, slots=True)
class BuildLogRecord:
    job_id: str
    step_execution_id: str | None
    stream: str
    sequence: int
    sanitized_text: str
    raw_digest: str
    sanitized_digest: str
    byte_count: int
    truncated: bool
    created_at: Timestamp

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        if self.step_execution_id is not None:
            _validate_identifier(
                self.step_execution_id,
                "build step execution identifier",
                "bse_",
            )
        if self.stream not in {"STDOUT", "STDERR", "SYSTEM"}:
            raise BuildPolicyError("Build log stream is invalid.")
        _validate_digest(self.raw_digest, "raw log digest")
        _validate_digest(self.sanitized_digest, "sanitized log digest")
        if self.sequence < 0 or self.byte_count < 0 or len(self.sanitized_text) > 1_000_000:
            raise BuildPolicyError("Build log metadata is invalid or unbounded.")


@dataclass(frozen=True, slots=True)
class BuildResourceEvidence:
    job_id: str
    step_execution_id: str | None
    peak_memory_bytes: int
    cpu_time_ms: int
    wall_time_ms: int
    process_count: int
    disk_written_bytes: int
    network_bytes: int
    exit_code: int | None
    oom_killed: bool
    timed_out: bool
    captured_at: Timestamp
    schema_version: int = 1

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        if self.step_execution_id is not None:
            _validate_identifier(
                self.step_execution_id,
                "build step execution identifier",
                "bse_",
            )
        values = (
            self.peak_memory_bytes,
            self.cpu_time_ms,
            self.wall_time_ms,
            self.process_count,
            self.disk_written_bytes,
            self.network_bytes,
        )
        if self.schema_version <= 0 or any(value < 0 for value in values):
            raise BuildPolicyError("Build resource evidence is invalid.")


@dataclass(frozen=True, slots=True)
class BuildFailureRecord:
    job_id: str
    failure_code: str
    failure_stage: str
    sanitized_message: str
    retryable: bool
    occurred_at: Timestamp

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        if (
            not self.failure_code
            or not self.failure_stage
            or not self.sanitized_message
            or len(self.sanitized_message) > 500
        ):
            raise BuildPolicyError("Build failure evidence is invalid.")


@dataclass(frozen=True, slots=True)
class BuildCleanupRecord:
    job_id: str
    sandbox_removed: bool
    workspace_removed: bool
    artifacts_sealed: bool
    cache_released: bool
    outcome: str
    occurred_at: Timestamp
    error_code: str | None = None

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        _validate_identifier(self.outcome, "build cleanup outcome")


@dataclass(slots=True)
class BuildCacheEntry:
    cache_id: str
    cache_key: str
    cache_kind: BuildCacheKind
    content_digest: str
    size_bytes: int
    source_digest: str
    plan_digest: str
    image_digest: str
    source_key: str
    policy_version: str
    architecture: str
    relative_path: str
    verification_state: CacheVerificationState
    created_at: Timestamp
    last_used_at: Timestamp
    revision: int = 1

    def __post_init__(self) -> None:
        _validate_identifier(self.cache_id, "build cache identifier", "bce_")
        for value, name in (
            (self.cache_key, "cache key"),
            (self.content_digest, "cache content digest"),
            (self.source_digest, "cache source digest"),
            (self.plan_digest, "cache plan digest"),
            (self.image_digest, "cache image digest"),
        ):
            _validate_digest(value, name)
        _validate_relative_path(self.relative_path, "cache path")
        if self.size_bytes < 0 or not self.source_key or not self.policy_version:
            raise BuildPolicyError("Build cache metadata is invalid.")


@dataclass(frozen=True, slots=True)
class BuildEvidence:
    evidence_type: str
    value: str
    captured_at: Timestamp
    schema_version: int = 1

    def __post_init__(self) -> None:
        _validate_identifier(self.evidence_type, "build evidence type")
        if self.schema_version <= 0 or len(self.value) > 2000 or "\x00" in self.value:
            raise BuildPolicyError("Build evidence must be bounded and normalized.")


@dataclass(frozen=True, slots=True)
class BuildApproval:
    decision: str
    reasons: tuple[str, ...]
    policy_version: str
    approver: str
    decided_at: Timestamp
    scope: str
    expires_at: Timestamp | None = None

    def __post_init__(self) -> None:
        if self.decision not in {"APPROVED", "REJECTED"} or not self.approver:
            raise BuildPolicyError("Invalid build approval record.")


@dataclass(slots=True)
class BuildJob:
    job_id: str
    tool_id: str
    source_artifact_id: str
    inspection_report_id: str
    commit_sha: str
    source_digest: str
    state: BuildState
    attempt: int
    idempotency_key: str
    request_fingerprint: str
    creator: str
    correlation_id: CorrelationId
    created_at: Timestamp
    updated_at: Timestamp
    plan_id: str | None = None
    sandbox_id: str | None = None
    policy_decision: PolicyDecisionKind | None = None
    failure_code: str | None = None
    failure_stage: str | None = None
    failure_message: str | None = None
    retryable: bool = False
    started_at: Timestamp | None = None
    completed_at: Timestamp | None = None
    parent_job_id: str | None = None
    repository_snapshot_id: str | None = None
    revision: int = 1
    events: list[DomainEvent] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, "build job identifier", "bld_")
        _validate_digest(self.source_digest, "source digest")
        if _COMMIT.fullmatch(self.commit_sha) is None or self.attempt <= 0:
            raise BuildPolicyError("Build job source or attempt is invalid.")
        if self.repository_snapshot_id is not None:
            _validate_identifier(
                self.repository_snapshot_id, "repository snapshot identifier", "snap_"
            )

    def transition(self, target: BuildState, at: Timestamp) -> None:
        ensure_build_transition(self.state, target)
        self.state, self.updated_at = target, at
        if target is BuildState.PREPARING_SANDBOX and self.started_at is None:
            self.started_at = at
        if target in TERMINAL_BUILD_STATES:
            self.completed_at = at
        self.events.append(
            DomainEvent(
                _BUILD_EVENTS[target],
                "BuildJob",
                self.job_id,
                at,
                self.correlation_id,
                {"state": target.value, "tool_id": self.tool_id},
            )
        )

    def record_event(
        self,
        name: str,
        at: Timestamp,
        payload: dict[str, Any] | None = None,
    ) -> None:
        """Record a normalized build milestone that is not itself a state change."""
        if name not in BUILD_EVENT_NAMES:
            raise BuildPolicyError("Unknown normalized build event.")
        normalized_payload: dict[str, Any] = {
            "state": self.state.value,
            "tool_id": self.tool_id,
        }
        if payload:
            normalized_payload.update(payload)
        self.events.append(
            DomainEvent(
                name,
                "BuildJob",
                self.job_id,
                at,
                self.correlation_id,
                normalized_payload,
            )
        )

    def attach_plan(self, plan: BuildPlan) -> None:
        if self.state is not BuildState.PLANNING or plan.source_digest != self.source_digest:
            raise BuildPolicyError("Build plan does not match the job's validated source.")
        self.plan_id = plan.plan_id

    def approve(self, approval: BuildApproval, at: Timestamp) -> None:
        if self.state is not BuildState.AWAITING_APPROVAL:
            raise BuildPolicyError("Build is not awaiting an approval decision.")
        if approval.decision == "REJECTED":
            self.fail(BuildState.POLICY_BLOCKED, at, "APPROVAL_REJECTED", "Build rejected", False)
            return
        self.transition(BuildState.PREPARING_SANDBOX, at)

    def fail(
        self,
        state: BuildState,
        at: Timestamp,
        code: str,
        message: str,
        retryable: bool,
    ) -> None:
        if state not in TERMINAL_BUILD_STATES or state is BuildState.SUCCEEDED:
            raise BuildPolicyError("Failure must map to a terminal failure state.")
        self.failure_code = code[:100]
        self.failure_stage = self.state.value
        self.failure_message = message[:500]
        self.retryable = retryable
        self.transition(state, at)

    def retry(
        self,
        new_job_id: str,
        idempotency_key: str,
        correlation_id: CorrelationId,
        at: Timestamp,
    ) -> BuildJob:
        if self.state not in TERMINAL_BUILD_STATES or not self.retryable:
            raise BuildPolicyError("Only retryable terminal builds may create another attempt.")
        return BuildJob(
            new_job_id,
            self.tool_id,
            self.source_artifact_id,
            self.inspection_report_id,
            self.commit_sha,
            self.source_digest,
            BuildState.REQUESTED,
            self.attempt + 1,
            idempotency_key,
            self.request_fingerprint,
            self.creator,
            correlation_id,
            at,
            at,
            parent_job_id=self.job_id,
            repository_snapshot_id=self.repository_snapshot_id,
        )

    def pull_events(self) -> tuple[DomainEvent, ...]:
        events, self.events = tuple(self.events), []
        return events


_BUILD_EVENTS = {
    BuildState.REQUESTED: "BuildRequested",
    BuildState.VALIDATING_SOURCE: "BuildSourceValidationStarted",
    BuildState.ANALYZING: "BuildAnalysisStarted",
    BuildState.PLANNING: "BuildPlanningStarted",
    BuildState.AWAITING_APPROVAL: "BuildApprovalRequired",
    BuildState.PREPARING_SANDBOX: "BuildSandboxPreparationStarted",
    BuildState.INSTALLING_DEPENDENCIES: "DependencyInstallationStarted",
    BuildState.BUILDING: "BuildExecutionStarted",
    BuildState.VERIFYING_ARTIFACTS: "ArtifactVerificationStarted",
    BuildState.SUCCEEDED: "BuildSucceeded",
    BuildState.POLICY_BLOCKED: "BuildPolicyBlocked",
    BuildState.UNSUPPORTED: "BuildUnsupported",
    BuildState.FAILED: "BuildFailed",
    BuildState.TIMED_OUT: "BuildTimedOut",
    BuildState.RESOURCE_EXHAUSTED: "BuildResourceExhausted",
    BuildState.NETWORK_BLOCKED: "BuildNetworkBlocked",
    BuildState.DEPENDENCY_FAILED: "DependencyInstallationFailed",
    BuildState.BUILD_FAILED: "BuildExecutionFailed",
    BuildState.ARTIFACT_INVALID: "BuildArtifactInvalid",
    BuildState.CANCELLED: "BuildCancelled",
    BuildState.CLEANUP_FAILED: "BuildCleanupFailed",
}

BUILD_EVENT_NAMES = frozenset(
    {
        *_BUILD_EVENTS.values(),
        "BuildSourceValidated",
        "BuildAnalysisCompleted",
        "BuildPlanGenerated",
        "BuildApproved",
        "BuildSandboxPrepared",
        "DependencyInstallationCompleted",
        "BuildExecutionCompleted",
        "ArtifactRecorded",
        "BuildRetryRequested",
        "BuildCleanupCompleted",
    }
)
