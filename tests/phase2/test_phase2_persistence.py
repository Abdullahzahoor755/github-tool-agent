from datetime import UTC, datetime

from sqlalchemy.orm import sessionmaker

from github_tool_agent.domain.acquisition.source_models import (
    AcquisitionEvidence,
    FailureClass,
    ReferenceType,
    RepositorySnapshot,
    SourceArtifact,
    SourceInventorySummary,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    ContentDigest,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionSessionModel,
    Base,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.phase2_repositories import (
    SqlAlchemyAcquisitionEvidenceRepository,
    SqlAlchemyRepositorySnapshotRepository,
    SqlAlchemySourceArtifactRepository,
)


def test_phase2_repository_round_trips(tmp_path) -> None:
    engine = create_database_engine(f"sqlite:///{tmp_path / 'phase2.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    now = Timestamp(datetime.now(UTC))
    acquisition_id = AcquisitionId("acq_" + "1" * 32)
    with factory() as session:
        session.add(
            AcquisitionSessionModel(
                id=str(acquisition_id),
                requested_repository_url="https://github.com/a/b",
                requester_identity="test",
                requested_at=now.value,
                stage="RESOLVED",
                started_at=now.value,
                correlation_id="cor_" + "2" * 32,
                revision=1,
            )
        )
        session.commit()
        snapshots = SqlAlchemyRepositorySnapshotRepository(session)
        snapshot = RepositorySnapshot(
            "snap_" + "3" * 32,
            acquisition_id,
            1,
            RepositoryOwner("a"),
            RepositoryName("b"),
            RepositoryUrl("https://github.com/a/b"),
            "main",
            ReferenceType.BRANCH,
            CommitSha("a" * 40),
            CommitSha("b" * 40),
            "main",
            "public",
            False,
            False,
            False,
            1,
            now,
            now,
        )
        snapshots.add(snapshot)
        session.flush()
        assert snapshots.get_by_acquisition(acquisition_id) == snapshot
        assert snapshots.get_by_repository_commit(snapshot.canonical_url, "a" * 40) == snapshot
        summary = SourceInventorySummary(1, 0, 0, 1, 1, 1, {".py": 1}, 0)
        artifact = SourceArtifact(
            "src_" + "4" * 32,
            snapshot.snapshot_id,
            ContentDigest("sha256:" + "c" * 64),
            10,
            ContentDigest("sha256:" + "d" * 64),
            "sha256-canonical-tree",
            1,
            summary,
            "location",
            "p",
            "i",
            now,
        )
        artifacts = SqlAlchemySourceArtifactRepository(session)
        artifacts.add(artifact)
        session.flush()
        assert artifacts.get_by_id(artifact.artifact_id) == artifact
        assert artifacts.get_by_snapshot(snapshot.snapshot_id) == artifact
        assert artifacts.get_by_content_digest(artifact.content_digest) == artifact
        assert artifacts.list_all() == [artifact]
        evidence = AcquisitionEvidence(
            "evd_" + "5" * 32,
            acquisition_id,
            "download",
            "SUCCESS",
            now,
            {"bytes": 10},
            (),
            None,
            FailureClass.RETRYABLE,
        )
        evidence_repo = SqlAlchemyAcquisitionEvidenceRepository(session)
        evidence_repo.append(evidence)
        session.commit()
        assert evidence_repo.list_by_acquisition(acquisition_id) == [evidence]
    engine.dispose()
