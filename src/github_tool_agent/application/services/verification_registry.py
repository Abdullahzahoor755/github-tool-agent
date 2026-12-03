from __future__ import annotations

from dataclasses import dataclass

from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.models import VerificationInterface
from github_tool_agent.domain.verification.registry import (
    FixtureDefinition,
    HarnessDefinition,
    InvocationDefinition,
    NegativeTestDefinition,
    ObservationKind,
    SmokeTestDefinition,
    ValidatorDefinition,
    ValidatorKind,
    VerificationPackDefinition,
)

_DIGEST = "sha256:9bed0ac183c5ce2fa38ce0ac2322f4cf0a717a942ff20b043e14ab15fb798f18"
_EMPTY_DIGEST = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

GENERAL_CLI_CATEGORY = "GENERAL_CLI"
GENERAL_CLI_PACK_ID = "CLI_SMOKE"
SMOKE_ARGV_CANDIDATES = (("--help",), ("-h",), ("--version",))


def golden_verification_registry() -> VerificationRegistry:
    """The built-in, immutable Fly 2 registry. It contains metadata only."""
    invocation = InvocationDefinition(
        "STDIN_STDOUT_RUN",
        VerificationInterface.CLI,
        "TRUSTED_RUNTIME_LAUNCHER",
        ("{artifact}", "{input}", "{output}"),
        "/workspace/run",
        ("LANG", "TZ"),
        ("output",),
        30,
        ("READ_ARTIFACTS", "READ_FIXTURES", "WRITE_OUTPUTS"),
        (0,),
        (
            ObservationKind.FILESYSTEM,
            ObservationKind.PROCESS,
            ObservationKind.NETWORK,
            ObservationKind.RESOURCE,
        ),
    )
    smoke_invocation = InvocationDefinition(
        "SMOKE_ARGS_RUN",
        VerificationInterface.CLI,
        "TRUSTED_RUNTIME_LAUNCHER",
        ("--help",),
        "/workspace/run",
        ("LANG", "TZ"),
        (),
        30,
        ("READ_ARTIFACTS", "READ_FIXTURES"),
        (0,),
        (
            ObservationKind.FILESYSTEM,
            ObservationKind.PROCESS,
            ObservationKind.NETWORK,
            ObservationKind.RESOURCE,
        ),
    )
    fixture = FixtureDefinition(
        "fixture_csv_edge_cases",
        "v1",
        _DIGEST,
        "text/csv",
        "synthetic csv with quoted commas, unicode, empty and numeric-looking fields",
        53,
    )
    malformed = FixtureDefinition(
        "fixture_csv_malformed",
        "v1",
        "sha256:1078a1e0197bdc456d959c541abf6a64fb21c8ee338e44af4884903cda876a16",
        "text/csv",
        "synthetic malformed csv",
        28,
    )
    smoke_fixture = FixtureDefinition(
        "fixture_cli_smoke",
        "v1",
        _EMPTY_DIGEST,
        "text/plain",
        "empty synthetic marker for fixture-less cli smoke verification",
        0,
    )
    harness = HarnessDefinition(
        "harness_cli",
        "v1",
        VerificationInterface.CLI,
        invocation.invocation_id,
        "exit-code-and-declared-output",
        "terminate-primary-process",
        invocation.observations,
        30,
    )
    structural = ValidatorDefinition(
        "JSON_PARSE",
        "v1",
        ValidatorKind.STRUCTURAL,
        "parse JSON without extension-based trust",
        ("application/json",),
    )
    semantic = ValidatorDefinition(
        "CSV_JSON_RECORDS",
        "v1",
        ValidatorKind.SEMANTIC,
        "preserve records, keys, unicode and string values deterministically",
        ("application/json",),
    )
    smoke_structural = ValidatorDefinition(
        "CLI_HELP_BOUNDED",
        "v1",
        ValidatorKind.STRUCTURAL,
        "help/version output is bounded text without interpreter tracebacks",
        ("text/plain",),
    )
    smoke_semantic = ValidatorDefinition(
        "CLI_USAGE_TEXT",
        "v1",
        ValidatorKind.SEMANTIC,
        "tool prints non-empty usage or version text without external side effects",
        ("text/plain",),
    )
    harness_smoke = HarnessDefinition(
        "harness_cli_smoke",
        "v1",
        VerificationInterface.CLI,
        smoke_invocation.invocation_id,
        "safe-help-args",
        "terminate-primary-process",
        smoke_invocation.observations,
        30,
    )
    negative = NegativeTestDefinition(
        "negative_malformed_csv",
        "v1",
        "MALFORMED_CSV",
        malformed.fixture_id,
        "SAFE_FAILURE_WITHOUT_OUTPUT",
        (1, 2),
    )
    smoke = SmokeTestDefinition(
        "smoke_cli_help",
        "v1",
        invocation.invocation_id,
        "tool interface starts and returns a bounded help response",
        (0,),
        10,
    )
    smoke_general = SmokeTestDefinition(
        "smoke_general_cli_help",
        "v1",
        smoke_invocation.invocation_id,
        "generic cli starts and prints usage/version text for safe help arguments",
        (0,),
        10,
    )
    pack = VerificationPackDefinition(
        "CSV_TO_JSON",
        "v1",
        "DATA_CSV_TO_JSON",
        (VerificationInterface.CLI,),
        (fixture.fixture_id,),
        harness.harness_id,
        ("output",),
        (structural.validator_id,),
        (semantic.validator_id,),
        (negative.test_id,),
        (smoke.test_id,),
        (("memory_bytes", 64 * 1024 * 1024), ("output_bytes", 1024 * 1024)),
        invocation.observations,
        "NONE",
        "NO_CHILDREN",
        80,
        70,
    )
    general_pack = VerificationPackDefinition(
        GENERAL_CLI_PACK_ID,
        "v1",
        GENERAL_CLI_CATEGORY,
        (VerificationInterface.CLI,),
        (smoke_fixture.fixture_id,),
        harness_smoke.harness_id,
        (),
        (smoke_structural.validator_id,),
        (smoke_semantic.validator_id,),
        (),
        (smoke_general.test_id,),
        (("memory_bytes", 64 * 1024 * 1024), ("output_bytes", 1024 * 1024)),
        smoke_invocation.observations,
        "NONE",
        "NO_CHILDREN",
        60,
        60,
        smoke_only=True,
        smoke_argv_candidates=SMOKE_ARGV_CANDIDATES,
        smoke_expected_exit_codes=(0,),
    )
    return VerificationRegistry(
        (invocation, smoke_invocation),
        (fixture, malformed, smoke_fixture),
        (harness, harness_smoke),
        (structural, semantic, smoke_structural, smoke_semantic),
        (negative,),
        (smoke, smoke_general),
        (pack, general_pack),
    )


@dataclass(frozen=True, slots=True)
class VerificationRegistry:
    invocations: tuple[InvocationDefinition, ...]
    fixtures: tuple[FixtureDefinition, ...]
    harnesses: tuple[HarnessDefinition, ...]
    validators: tuple[ValidatorDefinition, ...]
    negative_tests: tuple[NegativeTestDefinition, ...]
    smoke_tests: tuple[SmokeTestDefinition, ...]
    packs: tuple[VerificationPackDefinition, ...]

    def __post_init__(self) -> None:
        for values, label in (
            (self.invocations, "invocation"),
            (self.fixtures, "fixture"),
            (self.harnesses, "harness"),
            (self.validators, "validator"),
            (self.negative_tests, "negative test"),
            (self.smoke_tests, "smoke test"),
            (self.packs, "pack"),
        ):
            identifiers = [getattr(item, next(iter(item.__dataclass_fields__))) for item in values]
            if len(identifiers) != len(set(identifiers)):
                raise VerificationPolicyError(
                    f"Duplicate trusted {label} identifiers are forbidden."
                )
        self._validate_references()

    def _validate_references(self) -> None:
        invocation_ids = {item.invocation_id for item in self.invocations}
        fixture_ids = {item.fixture_id for item in self.fixtures}
        harnesses = {item.harness_id: item for item in self.harnesses}
        validators = {item.validator_id for item in self.validators}
        negatives = {item.test_id for item in self.negative_tests}
        smokes = {item.test_id for item in self.smoke_tests}
        if any(item.invocation_id not in invocation_ids for item in self.harnesses):
            raise VerificationPolicyError("Harness references an unknown trusted invocation.")
        for pack in self.packs:
            harness = harnesses.get(pack.harness_id)
            if harness is None or harness.interface not in pack.supported_interfaces:
                raise VerificationPolicyError("Pack harness is incompatible with its interface.")
            if (
                not set(pack.required_fixture_ids).issubset(fixture_ids)
                or not set(pack.structural_validator_ids).issubset(validators)
                or not set(pack.semantic_validator_ids).issubset(validators)
                or not set(pack.negative_test_ids).issubset(negatives)
                or not set(pack.smoke_test_ids).issubset(smokes)
            ):
                raise VerificationPolicyError(
                    "Verification pack references unknown trusted metadata."
                )

    def resolve_pack(
        self, capability_category: str, interface: VerificationInterface
    ) -> VerificationPackDefinition:
        matches = tuple(
            pack
            for pack in self.packs
            if pack.capability_category == capability_category
            and interface in pack.supported_interfaces
        )
        if len(matches) > 1:
            raise VerificationPolicyError("Ambiguous trusted verification packs are not permitted.")
        if len(matches) == 1:
            return matches[0]
        fallbacks = tuple(
            pack
            for pack in self.packs
            if pack.capability_category == GENERAL_CLI_CATEGORY
            and interface in pack.supported_interfaces
        )
        if len(fallbacks) > 1:
            raise VerificationPolicyError("Ambiguous trusted verification packs are not permitted.")
        if len(fallbacks) == 1:
            return fallbacks[0]
        raise VerificationPolicyError("No unambiguous trusted verification pack is available.")

    def resolve_validator(self, validator_id: str, kind: ValidatorKind) -> ValidatorDefinition:
        matches = tuple(
            item
            for item in self.validators
            if item.validator_id == validator_id and item.kind is kind
        )
        if len(matches) != 1:
            raise VerificationPolicyError("Trusted validator is unavailable or has the wrong kind.")
        return matches[0]


class VerificationRegistryResolver:
    """Application-only resolver; it performs no I/O or runtime execution."""

    def __init__(self, registry: VerificationRegistry) -> None:
        self.registry = registry

    def resolve(
        self, capability_category: str, interface: VerificationInterface
    ) -> tuple[VerificationPackDefinition, tuple[FixtureDefinition, ...], HarnessDefinition]:
        pack = self.registry.resolve_pack(capability_category, interface)
        fixtures = tuple(
            item for item in self.registry.fixtures if item.fixture_id in pack.required_fixture_ids
        )
        harness = next(
            item for item in self.registry.harnesses if item.harness_id == pack.harness_id
        )
        return pack, fixtures, harness
