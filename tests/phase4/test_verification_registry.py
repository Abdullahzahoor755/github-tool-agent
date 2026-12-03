from dataclasses import replace

import pytest

from github_tool_agent.application.services.verification_registry import (
    VerificationRegistry,
    VerificationRegistryResolver,
    golden_verification_registry,
)
from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.models import VerificationInterface
from github_tool_agent.domain.verification.registry import (
    FixtureDefinition,
    InvocationDefinition,
    ObservationKind,
)


def test_golden_registry_resolves_only_platform_owned_csv_pack() -> None:
    registry = golden_verification_registry()
    pack, fixtures, harness = VerificationRegistryResolver(registry).resolve(
        "DATA_CSV_TO_JSON", VerificationInterface.CLI
    )
    assert pack.pack_id == "CSV_TO_JSON"
    assert [fixture.fixture_id for fixture in fixtures] == ["fixture_csv_edge_cases"]
    assert harness.harness_id == "harness_cli"
    assert pack.network_policy == "NONE"


def test_specialized_pack_takes_precedence_over_general_cli_fallback() -> None:
    registry = golden_verification_registry()
    pack = registry.resolve_pack("DATA_CSV_TO_JSON", VerificationInterface.CLI)
    assert pack.pack_id == "CSV_TO_JSON"
    assert not pack.smoke_only


def test_unlisted_cli_capability_falls_back_to_general_smoke_pack() -> None:
    registry = golden_verification_registry()
    pack = registry.resolve_pack("OCR_TEXT_EXTRACTION", VerificationInterface.CLI)
    assert pack.pack_id == "CLI_SMOKE"
    assert pack.capability_category == "GENERAL_CLI"
    assert pack.smoke_only
    assert pack.smoke_argv_candidates == (("--help",), ("-h",), ("--version",))


def test_non_cli_capability_without_pack_fails_closed() -> None:
    registry = golden_verification_registry()
    with pytest.raises(VerificationPolicyError, match="No unambiguous"):
        registry.resolve_pack("OCR_TEXT_EXTRACTION", VerificationInterface.LOCAL_HTTP_SERVICE)


def test_ambiguous_specialized_packs_are_rejected() -> None:
    registry = golden_verification_registry()
    csv = registry.resolve_pack("DATA_CSV_TO_JSON", VerificationInterface.CLI)
    ambiguous = VerificationRegistry(
        registry.invocations,
        registry.fixtures,
        registry.harnesses,
        registry.validators,
        registry.negative_tests,
        registry.smoke_tests,
        (csv, replace(csv, pack_id="CSV_TO_JSON_SHADOW")),
    )
    with pytest.raises(VerificationPolicyError, match="Ambiguous"):
        ambiguous.resolve_pack("DATA_CSV_TO_JSON", VerificationInterface.CLI)


def test_fixtures_are_immutable_and_platform_owned() -> None:
    with pytest.raises(VerificationPolicyError):
        FixtureDefinition(
            "repo_fixture",
            "latest",
            "sha256:" + "0" * 64,
            "text/plain",
            "repository supplied data",
            1,
            "repository",
        )


def test_invocation_rejects_shell_metacharacters() -> None:
    with pytest.raises(VerificationPolicyError):
        InvocationDefinition(
            "bad_invocation",
            VerificationInterface.CLI,
            "TRUSTED_RUNTIME_LAUNCHER",
            ("/bin/sh", "|"),
            "/workspace/run",
            (),
            (),
            1,
            ("READ_ARTIFACTS",),
            (0,),
            (ObservationKind.PROCESS,),
        )


def test_duplicate_registry_ids_are_rejected() -> None:
    registry = golden_verification_registry()
    with pytest.raises(VerificationPolicyError, match="Duplicate trusted invocation"):
        VerificationRegistry(
            registry.invocations + registry.invocations,
            registry.fixtures,
            registry.harnesses,
            registry.validators,
            registry.negative_tests,
            registry.smoke_tests,
            registry.packs,
        )


def test_smoke_pack_requires_bounded_candidate_metadata() -> None:
    registry = golden_verification_registry()
    general = registry.resolve_pack("OCR_TEXT_EXTRACTION", VerificationInterface.CLI)
    with pytest.raises(VerificationPolicyError, match="bounded argv candidate"):
        replace(general, smoke_argv_candidates=())
    with pytest.raises(VerificationPolicyError, match="safe, non-interactive"):
        replace(general, smoke_argv_candidates=((";",),))
    with pytest.raises(VerificationPolicyError, match="safe, non-interactive"):
        replace(general, smoke_argv_candidates=((),))
    with pytest.raises(VerificationPolicyError, match="require exit codes"):
        replace(general, smoke_expected_exit_codes=())


def test_ambiguous_general_cli_fallbacks_are_rejected() -> None:
    registry = golden_verification_registry()
    general = registry.resolve_pack("OCR_TEXT_EXTRACTION", VerificationInterface.CLI)
    ambiguous = VerificationRegistry(
        registry.invocations,
        registry.fixtures,
        registry.harnesses,
        registry.validators,
        registry.negative_tests,
        registry.smoke_tests,
        (general, replace(general, pack_id="CLI_SMOKE_SHADOW")),
    )
    with pytest.raises(VerificationPolicyError, match="Ambiguous"):
        ambiguous.resolve_pack("OCR_TEXT_EXTRACTION", VerificationInterface.CLI)
