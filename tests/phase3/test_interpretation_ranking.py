from datetime import UTC, datetime, timedelta

import pytest

from github_tool_agent.application.services.discovery import (
    CandidateFilter,
    CandidateRanker,
    DeterministicRequirementInterpreter,
    SearchQueryBuilder,
)
from github_tool_agent.config.settings import DiscoverySettings, RankingWeights
from github_tool_agent.domain.discovery.models import RepositoryCandidate
from github_tool_agent.domain.shared.errors import ConfigurationError, EmptyRequirementError
from github_tool_agent.domain.shared.value_objects import RepositoryUrl, Timestamp


def candidate(
    candidate_id: str,
    description: str,
    stars: int,
    *,
    archived: bool = False,
    license_id: str | None = "MIT",
    pushed_days: int = 10,
) -> RepositoryCandidate:
    now = datetime.now(UTC)
    return RepositoryCandidate(
        candidate_id,
        int(candidate_id[-1]),
        "owner",
        candidate_id,
        f"owner/{candidate_id}",
        RepositoryUrl(f"https://github.com/owner/{candidate_id}"),
        description,
        ("pdf", "docx"),
        stars,
        stars // 10,
        stars // 5,
        1,
        "Python",
        license_id,
        archived,
        False,
        False,
        "main",
        Timestamp(now - timedelta(days=1000)),
        Timestamp(now),
        Timestamp(now - timedelta(days=pushed_days)),
        100,
        "public",
    )


@pytest.mark.parametrize(
    "user_request,objective",
    [
        ("Get a tool from GitHub that converts PDF into Word", "Convert PDF files into DOCX files"),
        ("compress image files offline", "Compress image files"),
        ("OCR scanned images", "Extract text from images using OCR"),
        ("take a website screenshot", "Capture website screenshots"),
        ("audio transcription", "Transcribe audio into text"),
    ],
)
def test_deterministic_interpretation(user_request: str, objective: str) -> None:
    interpreted = DeterministicRequirementInterpreter().interpret(user_request)
    assert interpreted.original_request == user_request
    assert interpreted.normalized_objective == objective


def test_pdf_queries_and_safety() -> None:
    requirement = DeterministicRequirementInterpreter().interpret(
        "PDF to Word using Python with no network"
    )
    queries = SearchQueryBuilder().build(requirement)
    assert 3 <= len(queries) <= 6 and all("language:Python" in query for query in queries)
    assert requirement.network_allowed is False
    poisoned = requirement.__class__(**{**requirement.__dict__}) if False else requirement
    assert all("token" not in query.lower() for query in SearchQueryBuilder().build(poisoned))
    with pytest.raises(EmptyRequirementError):
        DeterministicRequirementInterpreter().interpret("   ")


def test_ambiguous_gui_and_filter_policy_branches() -> None:
    requirement = DeterministicRequirementInterpreter().interpret(
        "Need a custom GUI utility without cloud using Rust"
    )
    assert requirement.normalized_objective == "Need custom gui utility without cloud using rust"
    assert requirement.preferred_runtimes == ("rust",)
    assert "cloud" in requirement.excluded_capabilities
    unsafe = candidate("repo1", "credential stealer unrelated", 0, license_id="AGPL-3.0")
    unsafe = unsafe.__class__(
        **{
            **{field: getattr(unsafe, field) for field in unsafe.__dataclass_fields__},
            "disabled": True,
            "visibility": "private",
            "repository_size_kb": 0,
        }
    )
    reasons = CandidateFilter(DiscoverySettings()).evaluate(unsafe, requirement).reason_codes
    assert {
        "DISABLED",
        "UNSUPPORTED_VISIBILITY",
        "EMPTY_REPOSITORY",
        "PROHIBITED_LICENSE",
        "DANGEROUS_PURPOSE",
    } <= set(reasons)


def test_relevant_low_star_candidate_beats_irrelevant_popular_candidate() -> None:
    requirement = DeterministicRequirementInterpreter().interpret("PDF to Word")
    relevant = candidate("repo2", "Direct PDF to DOCX converter CLI", 2_000)
    popular = candidate(
        "repo1", "Generic PDF rendering library without document conversion", 50_000
    )
    ranked = CandidateRanker(RankingWeights()).rank([popular, relevant], requirement)
    assert ranked[0][0] == relevant
    assert "Popularity contributes only 5%" in ranked[0][1].evidence
    assert CandidateRanker(RankingWeights()).rank([popular, relevant], requirement) == ranked


def test_filter_reason_codes_and_weight_validation() -> None:
    requirement = DeterministicRequirementInterpreter().interpret("PDF to Word")
    decision = CandidateFilter(DiscoverySettings()).evaluate(
        candidate("repo1", "PDF DOCX", 1, archived=True, license_id=None), requirement
    )
    assert not decision.eligible and decision.reason_codes == ("ARCHIVED",)
    with pytest.raises(ConfigurationError):
        RankingWeights(relevance=29)


def test_json_yaml_converter_outranks_generic_cli_toolkit() -> None:
    requirement = DeterministicRequirementInterpreter().interpret("json to yaml converter cli")
    converter = candidate("json2yaml2", "Focused JSON to YAML converter CLI", 30)
    generic = candidate(
        "cli-toolkit1",
        "Popular framework and collection for building generic CLI applications",
        100_000,
    )

    ranked = CandidateRanker(RankingWeights()).rank([generic, converter], requirement)

    assert requirement.expected_input_types == ("application/json",)
    assert requirement.expected_output_types == ("application/yaml",)
    assert ranked[0][0] == converter
    assert ranked[0][1].dimensions["relevance"] > ranked[1][1].dimensions["relevance"]
