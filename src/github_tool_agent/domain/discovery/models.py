from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.errors import EmptyRequirementError, InvalidDiscoveryTransition
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CorrelationId,
    RepositoryUrl,
    Timestamp,
)


class InterfacePreference(StrEnum):
    CLI = "CLI"
    LIBRARY = "LIBRARY"
    API = "API"
    GUI = "GUI"
    UNSPECIFIED = "UNSPECIFIED"


@dataclass(frozen=True, slots=True)
class ToolRequirement:
    original_request: str
    normalized_objective: str
    required_capabilities: tuple[str, ...]
    optional_capabilities: tuple[str, ...] = ()
    excluded_capabilities: tuple[str, ...] = ()
    expected_input_types: tuple[str, ...] = ()
    expected_output_types: tuple[str, ...] = ()
    preferred_interface_type: InterfacePreference = InterfacePreference.CLI
    preferred_runtimes: tuple[str, ...] = ()
    prohibited_runtimes: tuple[str, ...] = ()
    network_allowed: bool = False
    local_only_preference: bool = True
    license_constraints: tuple[str, ...] = ()
    operating_system_constraints: tuple[str, ...] = ()
    maturity_preference: str = "stable"
    maintenance_preference: str = "maintained"
    minimum_confidence: float = 0.6
    extracted_keywords: tuple[str, ...] = ()
    generated_search_terms: tuple[str, ...] = ()
    ambiguity_notes: tuple[str, ...] = ()
    interpretation_confidence: float = 0.0
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not self.original_request.strip() or not self.normalized_objective.strip():
            raise EmptyRequirementError("Tool requirement must not be empty.")
        if not 0 <= self.interpretation_confidence <= 1:
            raise EmptyRequirementError("Interpretation confidence must be between zero and one.")


@dataclass(frozen=True, slots=True)
class RepositoryCandidate:
    candidate_id: str
    repository_id: int
    owner: str
    repository_name: str
    full_name: str
    canonical_url: RepositoryUrl
    description: str
    topics: tuple[str, ...]
    stars: int
    forks: int
    watchers: int
    open_issue_count: int
    primary_language: str | None
    license_identifier: str | None
    archived: bool
    disabled: bool
    fork: bool
    default_branch: str
    created_at: Timestamp
    updated_at: Timestamp
    pushed_at: Timestamp
    repository_size_kb: int
    visibility: str
    github_score: float | None = None


@dataclass(frozen=True, slots=True)
class CandidateScore:
    candidate_id: str
    total_score: float
    dimensions: dict[str, float]
    penalties: tuple[str, ...]
    evidence: tuple[str, ...]
    confidence: float
    ranking_version: str = "metadata-v1"


@dataclass(frozen=True, slots=True)
class CandidateDecision:
    candidate_id: str
    eligible: bool
    reason_codes: tuple[str, ...] = ()


class DiscoveryState(StrEnum):
    REQUESTED = "REQUESTED"
    INTERPRETING = "INTERPRETING"
    SEARCHING = "SEARCHING"
    RANKING = "RANKING"
    SHORTLISTED = "SHORTLISTED"
    ACQUIRING_CANDIDATES = "ACQUIRING_CANDIDATES"
    INSPECTING_CANDIDATES = "INSPECTING_CANDIDATES"
    SELECTED = "SELECTED"
    NO_SUITABLE_CANDIDATE = "NO_SUITABLE_CANDIDATE"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    COMPLETED = "COMPLETED"


_DISCOVERY_TRANSITIONS: dict[DiscoveryState, frozenset[DiscoveryState]] = {
    DiscoveryState.REQUESTED: frozenset(
        {DiscoveryState.INTERPRETING, DiscoveryState.CANCELLED, DiscoveryState.FAILED}
    ),
    DiscoveryState.INTERPRETING: frozenset({DiscoveryState.SEARCHING, DiscoveryState.FAILED}),
    DiscoveryState.SEARCHING: frozenset(
        {DiscoveryState.RANKING, DiscoveryState.NO_SUITABLE_CANDIDATE, DiscoveryState.FAILED}
    ),
    DiscoveryState.RANKING: frozenset(
        {DiscoveryState.SHORTLISTED, DiscoveryState.NO_SUITABLE_CANDIDATE, DiscoveryState.FAILED}
    ),
    DiscoveryState.SHORTLISTED: frozenset(
        {DiscoveryState.ACQUIRING_CANDIDATES, DiscoveryState.COMPLETED, DiscoveryState.FAILED}
    ),
    DiscoveryState.ACQUIRING_CANDIDATES: frozenset(
        {
            DiscoveryState.INSPECTING_CANDIDATES,
            DiscoveryState.NO_SUITABLE_CANDIDATE,
            DiscoveryState.FAILED,
        }
    ),
    DiscoveryState.INSPECTING_CANDIDATES: frozenset(
        {DiscoveryState.SELECTED, DiscoveryState.NO_SUITABLE_CANDIDATE, DiscoveryState.FAILED}
    ),
    DiscoveryState.SELECTED: frozenset({DiscoveryState.COMPLETED}),
    DiscoveryState.NO_SUITABLE_CANDIDATE: frozenset({DiscoveryState.COMPLETED}),
    DiscoveryState.FAILED: frozenset(),
    DiscoveryState.CANCELLED: frozenset(),
    DiscoveryState.COMPLETED: frozenset(),
}


@dataclass(slots=True)
class DiscoverySession:
    discovery_id: str
    original_request: str
    requester: str
    correlation_id: CorrelationId
    created_at: Timestamp
    updated_at: Timestamp
    requirement: ToolRequirement | None = None
    state: DiscoveryState = DiscoveryState.REQUESTED
    generated_queries: tuple[str, ...] = ()
    discovered_candidate_count: int = 0
    shortlisted_candidate_ids: tuple[str, ...] = ()
    selected_candidate_id: str | None = None
    linked_acquisition_id: AcquisitionId | None = None
    linked_source_artifact_id: str | None = None
    final_recommendation: str | None = None
    confidence: float = 0.0
    failure_code: str | None = None
    completed_at: Timestamp | None = None
    revision: int = 1
    events: list[DomainEvent] = field(default_factory=list, repr=False)

    def transition(self, target: DiscoveryState, at: Timestamp) -> None:
        if target not in _DISCOVERY_TRANSITIONS[self.state]:
            raise InvalidDiscoveryTransition(
                f"Transition from {self.state} to {target} is not allowed."
            )
        self.state = target
        self.updated_at = at
        if target is DiscoveryState.COMPLETED:
            self.completed_at = at

    def pull_events(self) -> tuple[DomainEvent, ...]:
        events, self.events = tuple(self.events), []
        return events
