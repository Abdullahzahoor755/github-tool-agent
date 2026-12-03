from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any, cast

from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.lifecycle import (
    TERMINAL_VERIFICATION_STATES,
    VerificationState,
    ensure_verification_transition,
)

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


class VerificationRecommendation(StrEnum):
    VERIFIED = "VERIFIED"
    CONDITIONALLY_VERIFIED = "CONDITIONALLY_VERIFIED"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"
    QUARANTINED = "QUARANTINED"
    UNSUPPORTED = "UNSUPPORTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"


class VerificationInterface(StrEnum):
    CLI = "CLI"
    PYTHON_MODULE = "PYTHON_MODULE"
    PYTHON_CONSOLE_SCRIPT = "PYTHON_CONSOLE_SCRIPT"
    NODE_CLI = "NODE_CLI"
    JAVA_EXECUTABLE_JAR = "JAVA_EXECUTABLE_JAR"
    NATIVE_EXECUTABLE = "NATIVE_EXECUTABLE"
    STDIN_STDOUT_PROCESS = "STDIN_STDOUT_PROCESS"
    LOCAL_HTTP_SERVICE = "LOCAL_HTTP_SERVICE"
    TRUSTED_LIBRARY_HARNESS = "TRUSTED_LIBRARY_HARNESS"


class VerificationStepType(StrEnum):
    INTERFACE_PROBE = "INTERFACE_PROBE"
    HELP_PROBE = "HELP_PROBE"
    VERSION_PROBE = "VERSION_PROBE"
    STARTUP_PROBE = "STARTUP_PROBE"
    CAPABILITY_TEST = "CAPABILITY_TEST"
    NEGATIVE_TEST = "NEGATIVE_TEST"
    DETERMINISM_TEST = "DETERMINISM_TEST"
    OUTPUT_VALIDATION = "OUTPUT_VALIDATION"
    SECURITY_OBSERVATION = "SECURITY_OBSERVATION"
    CLEANUP = "CLEANUP"


class FindingSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _identifier(value: str, name: str) -> None:
    if _ID.fullmatch(value) is None:
        raise VerificationPolicyError(f"Invalid {name}.")


def _digest(value: str, name: str) -> None:
    if _DIGEST.fullmatch(value) is None:
        raise VerificationPolicyError(f"{name} must be an immutable sha256 digest.")


def _relative(value: str, name: str) -> None:
    path = PurePosixPath(value)
    if not value or path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise VerificationPolicyError(f"{name} must be a managed relative path.")


@dataclass(frozen=True, slots=True)
class CapabilityClaim:
    capability_id: str
    category: str
    input_media_types: tuple[str, ...]
    output_media_types: tuple[str, ...]
    interface_evidence: tuple[str, ...]
    entry_point_evidence: tuple[str, ...]
    required_parameters: tuple[str, ...]
    optional_parameters: tuple[str, ...]
    expected_behavior: tuple[tuple[str, str], ...]
    source_evidence: tuple[str, ...]
    confidence: int
    inspection_version: str

    def __post_init__(self) -> None:
        _identifier(self.capability_id, "capability identifier")
        _identifier(self.category, "capability category")
        _identifier(self.inspection_version, "inspection version")
        if not 0 <= self.confidence <= 100 or not self.source_evidence:
            raise VerificationPolicyError(
                "Capability claims require evidence and bounded confidence."
            )


@dataclass(frozen=True, slots=True)
class InterfaceDetection:
    interface: VerificationInterface | None
    confidence: int
    evidence: tuple[str, ...]
    invocation_identities: tuple[str, ...]
    ambiguities: tuple[str, ...] = ()
    rejection_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not 0 <= self.confidence <= 100:
            raise VerificationPolicyError("Interface confidence must be between zero and 100.")
        for identity in self.invocation_identities:
            _identifier(identity, "trusted invocation identity")


@dataclass(frozen=True, slots=True)
class VerificationFixture:
    fixture_id: str
    version: str
    capability_category: str
    relative_path: str
    media_type: str
    detected_format: str
    size_bytes: int
    digest: str
    expected_properties: tuple[tuple[str, str], ...]
    generator_identity: str
    generator_version: str
    sensitivity: str
    created_at: Timestamp

    def __post_init__(self) -> None:
        _identifier(self.fixture_id, "fixture identifier")
        _identifier(self.version, "fixture version")
        _relative(self.relative_path, "fixture path")
        _digest(self.digest, "fixture digest")
        if self.size_bytes < 0 or self.sensitivity != "SYNTHETIC":
            raise VerificationPolicyError("Fixtures must be bounded synthetic platform data.")


@dataclass(frozen=True, slots=True)
class VerificationStep:
    step_id: str
    step_type: VerificationStepType
    invocation_identity: str
    argv: tuple[str, ...]
    working_directory: str
    fixture_ids: tuple[str, ...]
    expected_outputs: tuple[str, ...]
    environment_names: tuple[str, ...]
    network_mode: str
    filesystem_mode: str
    child_process_policy: str
    cpu_limit: int
    memory_limit_bytes: int
    pid_limit: int
    disk_output_limit_bytes: int
    log_limit_bytes: int
    timeout_seconds: int
    idle_timeout_seconds: int
    expected_exit_codes: tuple[int, ...]
    validators: tuple[str, ...]
    failure_policy: str
    retry_policy: str = "NEVER_AUTOMATIC"

    def __post_init__(self) -> None:
        _identifier(self.step_id, "verification step identifier")
        _identifier(self.invocation_identity, "trusted invocation identity")
        if (
            not self.argv
            or any(not arg or "\x00" in arg or "\n" in arg for arg in self.argv)
            or not self.working_directory.startswith("/workspace/")
            or self.network_mode not in {"NONE", "LOCAL_LOOPBACK_ONLY"}
            or min(
                self.cpu_limit,
                self.memory_limit_bytes,
                self.pid_limit,
                self.disk_output_limit_bytes,
                self.log_limit_bytes,
                self.timeout_seconds,
                self.idle_timeout_seconds,
            )
            <= 0
            or not self.expected_exit_codes
            or self.retry_policy != "NEVER_AUTOMATIC"
        ):
            raise VerificationPolicyError("Verification step is not bounded structured execution.")


@dataclass(frozen=True, slots=True)
class VerificationPlan:
    plan_id: str
    schema_version: int
    tool_id: str
    build_job_id: str
    build_plan_digest: str
    build_artifact_digests: tuple[str, ...]
    source_digest: str
    inspection_version: str
    capability_claim_ids: tuple[str, ...]
    detected_interface: VerificationInterface
    invocation_adapter: str
    executable_identity: str
    pack_id: str
    pack_version: str
    fixture_versions: tuple[tuple[str, str], ...]
    steps: tuple[VerificationStep, ...]
    expected_outputs: tuple[str, ...]
    structural_validators: tuple[str, ...]
    semantic_validators: tuple[str, ...]
    security_observations: tuple[str, ...]
    filesystem_policy: str
    process_policy: str
    network_policy: str
    resource_limits: tuple[tuple[str, int], ...]
    total_timeout_seconds: int
    determinism_run_count: int
    scoring_policy_version: str
    runtime_image_digest: str
    security_policy_version: str
    agent_version: str
    architecture: str
    approval_required: bool
    risk_flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _identifier(self.plan_id, "verification plan identifier")
        for name, value in (
            ("build plan digest", self.build_plan_digest),
            ("source digest", self.source_digest),
            ("runtime image digest", self.runtime_image_digest),
        ):
            _digest(value, name)
        for value in self.build_artifact_digests:
            _digest(value, "build artifact digest")
        if (
            self.schema_version <= 0
            or self.total_timeout_seconds <= 0
            or self.determinism_run_count < 1
        ):
            raise VerificationPolicyError("Verification plan limits and versions must be positive.")

    def canonical_payload(self) -> dict[str, Any]:
        def encode(value: Any) -> Any:
            if isinstance(value, StrEnum):
                return value.value
            if hasattr(value, "__dataclass_fields__"):
                return {
                    key: encode(getattr(value, key))
                    for key in value.__dataclass_fields__
                    if key != "plan_id"
                }
            if isinstance(value, tuple):
                return [encode(item) for item in value]
            return value

        return cast(dict[str, Any], encode(self))

    @property
    def digest(self) -> str:
        encoded = json.dumps(self.canonical_payload(), sort_keys=True, separators=(",", ":"))
        return f"sha256:{hashlib.sha256(encoded.encode()).hexdigest()}"


@dataclass(frozen=True, slots=True)
class RuntimeFinding:
    finding_id: str
    category: str
    severity: FindingSeverity
    summary: str
    evidence_digest: str
    occurred_at: Timestamp

    def __post_init__(self) -> None:
        _identifier(self.finding_id, "finding identifier")
        _digest(self.evidence_digest, "finding evidence digest")
        if not self.summary or len(self.summary) > 500:
            raise VerificationPolicyError("Runtime finding summary must be bounded.")


@dataclass(frozen=True, slots=True)
class VerificationStepExecution:
    execution_id: str
    session_id: str
    step_id: str
    invocation_id: str
    fixture_ids: tuple[str, ...]
    started_at: Timestamp
    completed_at: Timestamp
    duration_ms: int
    exit_code: int | None
    timed_out: bool
    oom_killed: bool
    stdout_digest: str
    stderr_digest: str
    output_truncated: bool
    runtime_image_digest: str
    plan_digest: str
    failure_category: str | None = None

    def __post_init__(self) -> None:
        _identifier(self.execution_id, "verification execution identifier")
        _identifier(self.session_id, "verification session identifier")
        _identifier(self.step_id, "verification step identifier")
        _identifier(self.invocation_id, "verification invocation identifier")
        for digest, label in (
            (self.stdout_digest, "stdout digest"),
            (self.stderr_digest, "stderr digest"),
            (self.runtime_image_digest, "runtime image digest"),
            (self.plan_digest, "verification plan digest"),
        ):
            _digest(digest, label)
        if self.duration_ms < 0:
            raise VerificationPolicyError("Verification execution duration cannot be negative.")


@dataclass(frozen=True, slots=True)
class VerificationOutputEvidence:
    output_id: str
    session_id: str
    step_id: str
    relative_path: str
    digest: str
    size_bytes: int
    media_type: str
    plan_digest: str
    provenance: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        _identifier(self.output_id, "verification output identifier")
        _identifier(self.session_id, "verification session identifier")
        _identifier(self.step_id, "verification step identifier")
        _relative(self.relative_path, "verification output path")
        _digest(self.digest, "verification output digest")
        _digest(self.plan_digest, "verification plan digest")
        if self.size_bytes < 0:
            raise VerificationPolicyError("Verification output size cannot be negative.")


@dataclass(slots=True)
class VerificationSession:
    session_id: str
    tool_id: str
    repository_snapshot_id: str
    source_artifact_id: str
    inspection_report_id: str
    build_job_id: str
    build_plan_id: str
    build_artifact_ids: tuple[str, ...]
    capability_claim_ids: tuple[str, ...]
    idempotency_key: str
    requested_by: str
    correlation_id: CorrelationId
    requested_at: Timestamp
    updated_at: Timestamp
    state: VerificationState = VerificationState.REQUESTED
    attempt: int = 1
    parent_attempt_id: str | None = None
    verification_plan_id: str | None = None
    sandbox_session_id: str | None = None
    started_at: Timestamp | None = None
    completed_at: Timestamp | None = None
    recommendation: VerificationRecommendation | None = None
    verification_score: int | None = None
    confidence_score: int | None = None
    policy_decision: str | None = None
    failure_code: str | None = None
    failure_message: str | None = None
    revision: int = 1
    events: list[DomainEvent] = field(default_factory=list, compare=False)

    def __post_init__(self) -> None:
        _identifier(self.session_id, "verification session identifier")
        if self.attempt < 1 or self.revision < 1:
            raise VerificationPolicyError("Verification attempt and revision must be positive.")

    def transition(self, target: VerificationState, now: Timestamp, event: str) -> None:
        ensure_verification_transition(self.state, target)
        self.state = target
        self.updated_at = now
        if self.started_at is None and target is VerificationState.VALIDATING_BUILD:
            self.started_at = now
        if target in TERMINAL_VERIFICATION_STATES:
            self.completed_at = now
        self.events.append(
            DomainEvent(event, "VerificationSession", self.session_id, now, self.correlation_id)
        )

    def attach_plan(self, plan_id: str) -> None:
        if self.state is not VerificationState.PLANNING:
            raise VerificationPolicyError(
                "A verification plan may only be attached while planning."
            )
        _identifier(plan_id, "verification plan identifier")
        self.verification_plan_id = plan_id

    def attach_sandbox(self, sandbox_id: str) -> None:
        if self.state is not VerificationState.PREPARING_SANDBOX:
            raise VerificationPolicyError("A sandbox may only be attached during preparation.")
        _identifier(sandbox_id, "sandbox identifier")
        self.sandbox_session_id = sandbox_id

    def complete(
        self,
        recommendation: VerificationRecommendation,
        score: int,
        confidence: int,
        now: Timestamp,
    ) -> None:
        if (
            self.state is not VerificationState.SCORING
            or not 0 <= score <= 100
            or not 0 <= confidence <= 100
        ):
            raise VerificationPolicyError(
                "Verification can only complete from scoring with bounded scores."
            )
        target = VerificationState(recommendation.value)
        self.verification_score = score
        self.confidence_score = confidence
        self.recommendation = recommendation
        self.transition(target, now, f"Tool{recommendation.value.title().replace('_', '')}")

    def fail(self, target: VerificationState, code: str, message: str, now: Timestamp) -> None:
        if target not in TERMINAL_VERIFICATION_STATES:
            raise VerificationPolicyError("Verification failures require a terminal state.")
        self.failure_code = code
        self.failure_message = message[:500]
        self.transition(target, now, "ToolVerificationFailed")

    def pull_events(self) -> list[DomainEvent]:
        events, self.events = self.events, []
        return events
