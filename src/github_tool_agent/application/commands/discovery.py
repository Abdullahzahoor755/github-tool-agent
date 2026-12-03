from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionHandler
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryHandler,
    ResolveRepositoryHandler,
    VerifySourceCommand,
    VerifySourceIntegrityHandler,
)
from github_tool_agent.application.ports.acquisition import SourceStorePort
from github_tool_agent.application.ports.discovery import (
    RepositoryInspectorPort,
    RepositorySearchPort,
    RequirementInterpreter,
)
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.services.discovery import (
    CandidateFilter,
    CandidateRanker,
    SearchQueryBuilder,
)
from github_tool_agent.config.settings import DiscoverySettings
from github_tool_agent.domain.discovery.models import (
    DiscoverySession,
    DiscoveryState,
    RepositoryCandidate,
)
from github_tool_agent.domain.inspection.models import InspectionReport, Recommendation
from github_tool_agent.domain.shared.errors import InspectionError
from github_tool_agent.domain.shared.value_objects import CorrelationId


@dataclass(frozen=True, slots=True)
class InspectSourceCommand:
    source_artifact_id: str
    actor: str
    correlation_id: str


class InspectSourceHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        verifier: VerifySourceIntegrityHandler,
        store: SourceStorePort,
        inspector: RepositoryInspectorPort,
        scanner_version: str,
    ) -> None:
        self.uow_factory, self.verifier, self.store, self.inspector = (
            uow_factory,
            verifier,
            store,
            inspector,
        )
        self.scanner_version = scanner_version

    def __call__(self, command: InspectSourceCommand) -> InspectionReport:
        with self.uow_factory() as uow:
            existing = uow.inspections.get_by_source_version(
                command.source_artifact_id, self.scanner_version
            )
            if existing:
                return existing
            artifact = uow.source_artifacts.get_by_id(command.source_artifact_id)
            if artifact is None:
                raise InspectionError("Source artifact was not found.")
        self.verifier(
            VerifySourceCommand(command.source_artifact_id, command.actor, command.correlation_id)
        )
        report = self.inspector.inspect(
            command.source_artifact_id, self.store.source_path(artifact.relative_source_path)
        )
        report = replace(
            report,
            metadata={**report.metadata, "source_content_digest": str(artifact.content_digest)},
        )
        with self.uow_factory() as uow:
            uow.inspections.add(report)
            uow.commit()
        return report


@dataclass(frozen=True, slots=True)
class DiscoverAcquireInspectToolCommand:
    requirement: str
    requester: str
    correlation_id: str | None = None
    maximum_candidates: int | None = None
    shortlist_size: int | None = None


@dataclass(frozen=True, slots=True)
class DiscoveryCandidate:
    candidate_id: str
    full_name: str
    repo_url: str
    description: str
    stars: int
    reviews: int
    forks: int
    open_issues: int
    score: float
    ranking_reason: str
    license: str | None


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    discovery_id: str
    state: str
    normalized_objective: str
    candidates_evaluated: int
    selected_repository: str | None
    resolved_commit_sha: str | None
    inspection_report_id: str | None
    risk: str | None
    recommendation: str
    explanation: tuple[str, ...]
    candidates: tuple[DiscoveryCandidate, ...] = ()


class DiscoverAcquireInspectToolHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        interpreter: RequirementInterpreter,
        queries: SearchQueryBuilder,
        search: RepositorySearchPort,
        candidate_filter: CandidateFilter,
        ranker: CandidateRanker,
        initialize: InitializeAcquisitionHandler,
        resolve: ResolveRepositoryHandler,
        acquire: AcquireRepositoryHandler,
        inspect: InspectSourceHandler,
        clock: Clock,
        ids: IdentifierGenerator,
        settings: DiscoverySettings,
    ) -> None:
        self.uow_factory, self.interpreter, self.queries, self.search = (
            uow_factory,
            interpreter,
            queries,
            search,
        )
        self.filter, self.ranker, self.initialize, self.resolve = (
            candidate_filter,
            ranker,
            initialize,
            resolve,
        )
        self.acquire, self.inspect, self.clock, self.ids, self.settings = (
            acquire,
            inspect,
            clock,
            ids,
            settings,
        )

    def __call__(self, command: DiscoverAcquireInspectToolCommand) -> DiscoveryResult:
        now = self.clock.now()
        correlation = (
            CorrelationId(command.correlation_id)
            if command.correlation_id
            else self.ids.new_correlation_id()
        )
        session = DiscoverySession(
            self.ids.new_discovery_id(),
            command.requirement,
            command.requester,
            correlation,
            now,
            now,
        )
        with self.uow_factory() as uow:
            uow.discoveries.add(session)
            uow.commit()
        requirement = self.interpreter.interpret(command.requirement)
        session.requirement = requirement
        session.transition(DiscoveryState.INTERPRETING, now)
        generated = self.queries.build(requirement)
        session.generated_queries = generated
        session.transition(DiscoveryState.SEARCHING, now)
        discovered: dict[int, RepositoryCandidate] = {}
        limit = min(
            command.maximum_candidates or self.settings.maximum_candidates,
            self.settings.maximum_candidates,
        )
        for query in generated[: self.settings.maximum_queries]:
            for page in range(1, self.settings.maximum_search_pages + 1):
                for candidate in self.search.search_repositories(query, page, min(100, limit)):
                    discovered.setdefault(candidate.repository_id, candidate)
                    if len(discovered) >= limit:
                        break
                if len(discovered) >= limit:
                    break
            if len(discovered) >= limit:
                break
        session.discovered_candidate_count = len(discovered)
        eligible = [
            candidate
            for candidate in discovered.values()
            if self.filter.evaluate(candidate, requirement).eligible
        ]
        if not eligible:
            return self._no_suitable(session, requirement.normalized_objective)
        session.transition(DiscoveryState.RANKING, now)
        ranked = self.ranker.rank(eligible, requirement)
        # Discovery is intentionally search-only.  The user sees every eligible result and
        # explicitly chooses the one that may be downloaded and security inspected.
        shortlist = ranked
        session.shortlisted_candidate_ids = tuple(item[0].candidate_id for item in shortlist)
        session.transition(DiscoveryState.SHORTLISTED, now)
        with self.uow_factory() as uow:
            for candidate in discovered.values():
                uow.discoveries.add_candidate(session.discovery_id, candidate)
            for _, score in ranked:
                uow.discoveries.add_score(session.discovery_id, score)
            uow.discoveries.save(session)
            uow.commit()
        session.final_recommendation = "USER_SELECTION_REQUIRED"
        session.confidence = requirement.interpretation_confidence
        session.transition(DiscoveryState.COMPLETED, now)
        with self.uow_factory() as uow:
            uow.discoveries.save(session)
            uow.commit()
        return DiscoveryResult(
            session.discovery_id,
            session.state.value,
            requirement.normalized_objective,
            len(discovered),
            None,
            None,
            None,
            None,
            "USER_SELECTION_REQUIRED",
            ("Select a repository to run commit-pinned acquisition and security verification.",),
            tuple(
                DiscoveryCandidate(
                    candidate.candidate_id,
                    candidate.full_name,
                    str(candidate.canonical_url),
                    candidate.description,
                    candidate.stars,
                    candidate.watchers,
                    candidate.forks,
                    candidate.open_issue_count,
                    score.total_score,
                    "; ".join(score.evidence),
                    candidate.license_identifier,
                )
                for candidate, score in shortlist
            ),
        )

    def _no_suitable(self, session: DiscoverySession, objective: str) -> DiscoveryResult:
        now = self.clock.now()
        if session.state in {
            DiscoveryState.SEARCHING,
            DiscoveryState.RANKING,
            DiscoveryState.ACQUIRING_CANDIDATES,
            DiscoveryState.INSPECTING_CANDIDATES,
        }:
            session.transition(DiscoveryState.NO_SUITABLE_CANDIDATE, now)
        session.final_recommendation = Recommendation.NO_SUITABLE_REPOSITORY.value
        session.transition(DiscoveryState.COMPLETED, now)
        with self.uow_factory() as uow:
            uow.discoveries.save(session)
            uow.commit()
        return DiscoveryResult(
            session.discovery_id,
            session.state.value,
            objective,
            session.discovered_candidate_count,
            None,
            None,
            None,
            None,
            Recommendation.NO_SUITABLE_REPOSITORY.value,
            ("No candidate passed relevance and static-security policy.",),
        )
