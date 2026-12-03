from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.models import VerificationInterface


class ObservationKind(StrEnum):
    FILESYSTEM = "FILESYSTEM"
    PROCESS = "PROCESS"
    NETWORK = "NETWORK"
    RESOURCE = "RESOURCE"


class ValidatorKind(StrEnum):
    STRUCTURAL = "STRUCTURAL"
    SEMANTIC = "SEMANTIC"


def _identifier(value: str, label: str) -> None:
    if not value or len(value) > 200 or "\x00" in value or any(c.isspace() for c in value):
        raise VerificationPolicyError(f"Invalid {label}.")


def _version(value: str, label: str) -> None:
    _identifier(value, label)
    if value.lower() in {"latest", "current", "unversioned"}:
        raise VerificationPolicyError(f"{label} must be immutable and versioned.")


@dataclass(frozen=True, slots=True)
class InvocationDefinition:
    invocation_id: str
    interface: VerificationInterface
    executable_identity: str
    argv_template: tuple[str, ...]
    working_directory: str
    allowed_environment_names: tuple[str, ...]
    expected_outputs: tuple[str, ...]
    timeout_seconds: int
    filesystem_permissions: tuple[str, ...]
    expected_exit_codes: tuple[int, ...]
    observations: tuple[ObservationKind, ...]

    def __post_init__(self) -> None:
        _identifier(self.invocation_id, "invocation identifier")
        _identifier(self.executable_identity, "executable identity")
        if (
            not self.argv_template
            or not self.working_directory.startswith("/workspace/")
            or self.timeout_seconds <= 0
            or not self.expected_exit_codes
            or any(
                not item
                or "\x00" in item
                or "\n" in item
                or item in {"|", "&&", ";", ">", "<", "$()"}
                for item in self.argv_template
            )
        ):
            raise VerificationPolicyError(
                "Invocation must be bounded structured platform metadata."
            )


@dataclass(frozen=True, slots=True)
class FixtureDefinition:
    fixture_id: str
    version: str
    content_digest: str
    media_type: str
    logical_purpose: str
    expected_size_bytes: int
    platform_owner: str = "github-tool-agent"

    def __post_init__(self) -> None:
        _identifier(self.fixture_id, "fixture identifier")
        _version(self.version, "fixture version")
        if (
            not self.content_digest.startswith("sha256:")
            or len(self.content_digest) != 71
            or self.expected_size_bytes < 0
            or self.platform_owner != "github-tool-agent"
        ):
            raise VerificationPolicyError(
                "Fixtures must be immutable platform-owned synthetic data."
            )


@dataclass(frozen=True, slots=True)
class HarnessDefinition:
    harness_id: str
    version: str
    interface: VerificationInterface
    invocation_id: str
    readiness_probe: str
    shutdown_strategy: str
    expected_observations: tuple[ObservationKind, ...]
    timeout_seconds: int

    def __post_init__(self) -> None:
        _identifier(self.harness_id, "harness identifier")
        _version(self.version, "harness version")
        _identifier(self.invocation_id, "harness invocation identifier")
        if not self.readiness_probe or not self.shutdown_strategy or self.timeout_seconds <= 0:
            raise VerificationPolicyError("Harness definition is incomplete.")


@dataclass(frozen=True, slots=True)
class ValidatorDefinition:
    validator_id: str
    version: str
    kind: ValidatorKind
    rule: str
    supported_media_types: tuple[str, ...]
    configuration_schema: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _identifier(self.validator_id, "validator identifier")
        _version(self.version, "validator version")
        if not self.rule:
            raise VerificationPolicyError("Validator definitions require a deterministic rule.")


@dataclass(frozen=True, slots=True)
class NegativeTestDefinition:
    test_id: str
    version: str
    category: str
    fixture_id: str
    expected_outcome: str
    expected_exit_codes: tuple[int, ...]

    def __post_init__(self) -> None:
        _identifier(self.test_id, "negative test identifier")
        _version(self.version, "negative test version")
        _identifier(self.fixture_id, "negative test fixture identifier")
        if not self.expected_outcome or not self.expected_exit_codes:
            raise VerificationPolicyError("Negative tests require a bounded expected safe outcome.")


@dataclass(frozen=True, slots=True)
class SmokeTestDefinition:
    test_id: str
    version: str
    invocation_id: str
    purpose: str
    expected_exit_codes: tuple[int, ...]
    timeout_seconds: int

    def __post_init__(self) -> None:
        _identifier(self.test_id, "smoke test identifier")
        _version(self.version, "smoke test version")
        _identifier(self.invocation_id, "smoke invocation identifier")
        if not self.purpose or not self.expected_exit_codes or self.timeout_seconds <= 0:
            raise VerificationPolicyError("Smoke tests require bounded platform-owned metadata.")


@dataclass(frozen=True, slots=True)
class VerificationPackDefinition:
    pack_id: str
    version: str
    capability_category: str
    supported_interfaces: tuple[VerificationInterface, ...]
    required_fixture_ids: tuple[str, ...]
    harness_id: str
    expected_outputs: tuple[str, ...]
    structural_validator_ids: tuple[str, ...]
    semantic_validator_ids: tuple[str, ...]
    negative_test_ids: tuple[str, ...]
    smoke_test_ids: tuple[str, ...]
    resource_expectations: tuple[tuple[str, int], ...]
    observations: tuple[ObservationKind, ...]
    network_policy: str
    child_process_policy: str
    minimum_score: int
    minimum_confidence: int
    smoke_only: bool = False
    smoke_argv_candidates: tuple[tuple[str, ...], ...] = ()
    smoke_expected_exit_codes: tuple[int, ...] = (0,)

    def __post_init__(self) -> None:
        _identifier(self.pack_id, "verification pack identifier")
        _version(self.version, "verification pack version")
        _identifier(self.capability_category, "capability category")
        _identifier(self.harness_id, "pack harness identifier")
        if (
            not self.supported_interfaces
            or not self.required_fixture_ids
            or not self.structural_validator_ids
            or not self.semantic_validator_ids
            or self.network_policy not in {"NONE", "LOCAL_LOOPBACK_ONLY"}
            or not 0 <= self.minimum_score <= 100
            or not 0 <= self.minimum_confidence <= 100
            or any(value <= 0 for _, value in self.resource_expectations)
        ):
            raise VerificationPolicyError("Verification packs must be complete, bounded metadata.")
        if self.smoke_only and not self.smoke_argv_candidates:
            raise VerificationPolicyError("Smoke-only packs require a bounded argv candidate.")
        for candidate in self.smoke_argv_candidates:
            if not candidate or any(
                not item or "\x00" in item or "\n" in item or item in {"|", "&&", ";", ">", "<"}
                for item in candidate
            ):
                raise VerificationPolicyError(
                    "Smoke candidates must be safe, non-interactive argv vectors."
                )
        if not self.smoke_expected_exit_codes:
            raise VerificationPolicyError("Smoke expectations require exit codes.")
