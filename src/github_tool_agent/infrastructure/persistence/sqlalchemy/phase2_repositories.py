from __future__ import annotations

from dataclasses import asdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from github_tool_agent.domain.acquisition.source_models import (
    AcquisitionEvidence,
    FailureClass,
    IntegrityStatus,
    ReferenceType,
    RepositorySnapshot,
    SourceArtifact,
    SourceInventorySummary,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    ContentDigest,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionEvidenceModel,
    RepositorySnapshotModel,
    SourceArtifactModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import _required_ts


class SqlAlchemyRepositorySnapshotRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, s: RepositorySnapshot) -> None:
        self.session.add(
            RepositorySnapshotModel(
                id=s.snapshot_id,
                acquisition_id=str(s.acquisition_id),
                provider_repository_id=s.provider_repository_id,
                owner=str(s.owner),
                repository_name=str(s.repository_name),
                canonical_url=str(s.canonical_url),
                requested_reference=s.requested_reference,
                reference_type=s.reference_type.value,
                resolved_commit_sha=str(s.resolved_commit_sha),
                tree_sha=str(s.tree_sha),
                default_branch=s.default_branch,
                visibility=s.visibility,
                archived=s.archived,
                disabled=s.disabled,
                fork=s.fork,
                reported_size_kb=s.reported_size_kb,
                license_identifier=str(s.license_identifier) if s.license_identifier else None,
                primary_language=s.primary_language,
                commit_timestamp=s.commit_timestamp.value,
                metadata_fetched_at=s.metadata_fetched_at.value,
                etag=s.etag,
                snapshot_metadata=s.metadata,
            )
        )

    def get_by_id(self, snapshot_id: str) -> RepositorySnapshot | None:
        model = self.session.get(RepositorySnapshotModel, snapshot_id)
        return self._domain(model) if model else None

    def get_by_acquisition(self, acquisition_id: AcquisitionId) -> RepositorySnapshot | None:
        model = self.session.scalar(
            select(RepositorySnapshotModel).where(
                RepositorySnapshotModel.acquisition_id == str(acquisition_id)
            )
        )
        return self._domain(model) if model else None

    def get_by_repository_commit(
        self, url: RepositoryUrl, commit: str
    ) -> RepositorySnapshot | None:
        model = self.session.scalar(
            select(RepositorySnapshotModel).where(
                RepositorySnapshotModel.canonical_url == str(url),
                RepositorySnapshotModel.resolved_commit_sha == commit,
            )
        )
        return self._domain(model) if model else None

    @staticmethod
    def _domain(m: RepositorySnapshotModel) -> RepositorySnapshot:
        return RepositorySnapshot(
            m.id,
            AcquisitionId(m.acquisition_id),
            m.provider_repository_id,
            RepositoryOwner(m.owner),
            RepositoryName(m.repository_name),
            RepositoryUrl(m.canonical_url),
            m.requested_reference,
            ReferenceType(m.reference_type),
            CommitSha(m.resolved_commit_sha),
            CommitSha(m.tree_sha),
            m.default_branch,
            m.visibility,
            m.archived,
            m.disabled,
            m.fork,
            m.reported_size_kb,
            _required_ts(m.commit_timestamp),
            _required_ts(m.metadata_fetched_at),
            LicenseIdentifier(m.license_identifier) if m.license_identifier else None,
            m.primary_language,
            m.etag,
            m.snapshot_metadata,
        )


class SqlAlchemySourceArtifactRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, a: SourceArtifact) -> None:
        self.session.add(
            SourceArtifactModel(
                id=a.artifact_id,
                snapshot_id=a.snapshot_id,
                archive_digest=str(a.archive_digest),
                archive_size=a.archive_size,
                content_digest=str(a.content_digest),
                digest_algorithm=a.digest_algorithm,
                digest_version=a.digest_version,
                file_count=a.inventory.file_count,
                directory_count=a.inventory.directory_count,
                symlink_count=a.inventory.symlink_count,
                total_extracted_bytes=a.inventory.total_bytes,
                inventory_summary=asdict(a.inventory),
                relative_source_path=a.relative_source_path,
                relative_provenance_path=a.relative_provenance_path,
                relative_inventory_path=a.relative_inventory_path,
                created_at=a.created_at.value,
                integrity_status=a.integrity_status.value,
                revision=a.revision,
            )
        )

    def get_by_id(self, artifact_id: str) -> SourceArtifact | None:
        model = self.session.get(SourceArtifactModel, artifact_id)
        return self._domain(model) if model else None

    def get_by_snapshot(self, snapshot_id: str) -> SourceArtifact | None:
        model = self.session.scalar(
            select(SourceArtifactModel).where(SourceArtifactModel.snapshot_id == snapshot_id)
        )
        return self._domain(model) if model else None

    def get_by_content_digest(self, digest: ContentDigest) -> SourceArtifact | None:
        model = self.session.scalar(
            select(SourceArtifactModel).where(SourceArtifactModel.content_digest == str(digest))
        )
        return self._domain(model) if model else None

    def list_all(self) -> list[SourceArtifact]:
        return [self._domain(x) for x in self.session.scalars(select(SourceArtifactModel))]

    def save(self, artifact: SourceArtifact) -> None:
        model = self.session.get(SourceArtifactModel, artifact.artifact_id)
        if model is None:
            self.add(artifact)
        else:
            model.integrity_status = artifact.integrity_status.value

    @staticmethod
    def _domain(m: SourceArtifactModel) -> SourceArtifact:
        return SourceArtifact(
            m.id,
            m.snapshot_id,
            ContentDigest(m.archive_digest),
            m.archive_size,
            ContentDigest(m.content_digest),
            m.digest_algorithm,
            m.digest_version,
            SourceInventorySummary(**m.inventory_summary),
            m.relative_source_path,
            m.relative_provenance_path,
            m.relative_inventory_path,
            _required_ts(m.created_at),
            IntegrityStatus(m.integrity_status),
            m.revision,
        )


class SqlAlchemyAcquisitionEvidenceRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def append(self, e: AcquisitionEvidence) -> None:
        self.session.add(
            AcquisitionEvidenceModel(
                id=e.evidence_id,
                acquisition_id=str(e.acquisition_id),
                evidence_type=e.evidence_type,
                outcome=e.outcome,
                timestamp=e.timestamp.value,
                payload=e.payload,
                warning_codes=list(e.warning_codes),
                error_code=e.error_code,
                failure_class=e.failure_class.value if e.failure_class else None,
                revision=1,
            )
        )

    def list_by_acquisition(self, acquisition_id: AcquisitionId) -> list[AcquisitionEvidence]:
        rows = self.session.scalars(
            select(AcquisitionEvidenceModel)
            .where(AcquisitionEvidenceModel.acquisition_id == str(acquisition_id))
            .order_by(AcquisitionEvidenceModel.timestamp)
        )
        return [
            AcquisitionEvidence(
                x.id,
                AcquisitionId(x.acquisition_id),
                x.evidence_type,
                x.outcome,
                _required_ts(x.timestamp),
                x.payload,
                tuple(x.warning_codes),
                x.error_code,
                FailureClass(x.failure_class) if x.failure_class else None,
            )
            for x in rows
        ]
