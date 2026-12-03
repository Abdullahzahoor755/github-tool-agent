from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.services.discovery import (
    CandidateRanker,
    DeterministicRequirementInterpreter,
)
from github_tool_agent.config.settings import InspectionSettings, RankingWeights
from github_tool_agent.domain.discovery.models import DiscoverySession, DiscoveryState
from github_tool_agent.domain.shared.errors import InvalidDiscoveryTransition
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.infrastructure.inspection.engine import StaticRepositoryInspector
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionSessionModel,
    Base,
    RepositorySnapshotModel,
    SourceArtifactModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
    SqlAlchemyDiscoveryRepository,
    SqlAlchemyInspectionRepository,
)
from tests.phase3.test_interpretation_ranking import candidate


def test_discovery_and_inspection_round_trip(tmp_path: Path) -> None:
    engine = create_database_engine(f"sqlite:///{tmp_path / 'phase3.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    now = Timestamp(datetime.now(UTC))
    requirement = DeterministicRequirementInterpreter().interpret("PDF to Word")
    discovery = DiscoverySession(
        "dis_" + "1" * 32,
        requirement.original_request,
        "test",
        CorrelationId("cor_" + "2" * 32),
        now,
        now,
        requirement,
    )
    discovery.transition(DiscoveryState.INTERPRETING, now)
    discovery.transition(DiscoveryState.SEARCHING, now)
    discovery.generated_queries = ("pdf docx CLI",)
    repository = candidate("repo3", "PDF to DOCX CLI", 100)
    score = CandidateRanker(RankingWeights()).score(repository, requirement)
    with factory() as session:
        repo = SqlAlchemyDiscoveryRepository(session)
        repo.add(discovery)
        session.flush()
        repo.add_candidate(discovery.discovery_id, repository)
        repo.add_score(discovery.discovery_id, score)
        discovery.discovered_candidate_count = 1
        repo.save(discovery)
        session.commit()
        loaded = repo.get_by_id(discovery.discovery_id)
        assert loaded is not None and loaded.requirement == requirement
        assert repo.list_candidates(discovery.discovery_id) == [repository]

        acquisition_id = "acq_" + "3" * 32
        snapshot_id = "snap_" + "4" * 32
        session.add(
            AcquisitionSessionModel(
                id=acquisition_id,
                requested_repository_url="https://github.com/owner/repo3",
                requester_identity="test",
                requested_at=now.value,
                stage="ACQUIRED",
                started_at=now.value,
                correlation_id="cor_" + "2" * 32,
                revision=1,
            )
        )
        session.add(
            RepositorySnapshotModel(
                id=snapshot_id,
                acquisition_id=acquisition_id,
                provider_repository_id=3,
                owner="owner",
                repository_name="repo3",
                canonical_url="https://github.com/owner/repo3",
                requested_reference=None,
                reference_type="default",
                resolved_commit_sha="a" * 40,
                tree_sha="b" * 40,
                default_branch="main",
                visibility="public",
                archived=False,
                disabled=False,
                fork=False,
                reported_size_kb=1,
                commit_timestamp=now.value,
                metadata_fetched_at=now.value,
                snapshot_metadata={},
            )
        )
        session.add(
            SourceArtifactModel(
                id="src_test",
                snapshot_id=snapshot_id,
                archive_digest="sha256:" + "c" * 64,
                archive_size=1,
                content_digest="sha256:" + "d" * 64,
                digest_algorithm="sha256-canonical-tree",
                digest_version=1,
                file_count=1,
                directory_count=0,
                symlink_count=0,
                total_extracted_bytes=1,
                inventory_summary={},
                relative_source_path="x",
                relative_provenance_path="p",
                relative_inventory_path="i",
                created_at=now.value,
                integrity_status="VERIFIED",
                revision=1,
            )
        )
        session.commit()

        source = tmp_path / "source"
        source.mkdir()
        (source / "main.py").write_text('print("PDF DOCX")')
        report = StaticRepositoryInspector(InspectionSettings()).inspect("src_test", source)
        inspections = SqlAlchemyInspectionRepository(session)
        inspections.add(report)
        session.commit()
        assert inspections.get_by_id(report.report_id) == report
        assert inspections.get_by_source_version("src_test", report.scanner_version) == report
    engine.dispose()


def test_discovery_invalid_transition_and_completion() -> None:
    now = Timestamp(datetime.now(UTC))
    item = DiscoverySession(
        "dis_" + "1" * 32, "request", "test", CorrelationId("cor_" + "2" * 32), now, now
    )
    with pytest.raises(InvalidDiscoveryTransition):
        item.transition(DiscoveryState.COMPLETED, now)
    item.transition(DiscoveryState.INTERPRETING, now)
    item.transition(DiscoveryState.SEARCHING, now)
    item.transition(DiscoveryState.NO_SUITABLE_CANDIDATE, now)
    item.transition(DiscoveryState.COMPLETED, now)
    assert item.completed_at == now and item.pull_events() == ()
