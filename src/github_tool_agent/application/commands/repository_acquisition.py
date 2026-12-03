from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from github_tool_agent.application.ports.acquisition import (
    AcquisitionLockPort,
    ArchiveExtractorPort,
    ContentHasherPort,
    GitHubRepositoryPort,
    SourceStorePort,
)
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.config.settings import AcquisitionSettings
from github_tool_agent.domain.acquisition.lifecycle import AcquisitionStage
from github_tool_agent.domain.acquisition.models import AcquisitionSession
from github_tool_agent.domain.acquisition.source_models import (
    AcquisitionEvidence,
    FailureClass,
    IntegrityStatus,
    ProvenanceManifest,
    ReferenceType,
    RepositorySnapshot,
    SourceArtifact,
)
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.errors import (
    AcquisitionNotFoundError,
    GitHubToolAgentError,
    RepositoryArchivedError,
    RepositoryDisabledError,
    SourceIntegrityError,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
)


@dataclass(frozen=True, slots=True)
class ResolveRepositoryCommand:
    acquisition_id: str
    actor: str
    correlation_id: str
    requested_reference: str | None = None
    reference_type: ReferenceType | None = None


@dataclass(frozen=True, slots=True)
class RepositoryResolutionResult:
    acquisition_id: str
    snapshot_id: str
    repository_url: str
    resolved_commit_sha: str
    reference_type: str
    stage: str


class ResolveRepositoryHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        github: GitHubRepositoryPort,
        clock: Clock,
        ids: IdentifierGenerator,
        allowed_visibility: tuple[str, ...],
    ) -> None:
        self.uow_factory, self.github, self.clock, self.ids = uow_factory, github, clock, ids
        self.allowed_visibility = allowed_visibility

    def __call__(self, command: ResolveRepositoryCommand) -> RepositoryResolutionResult:
        acquisition_id = AcquisitionId(command.acquisition_id)
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(acquisition_id)
            if acquisition is None:
                raise AcquisitionNotFoundError("Acquisition was not found.")
            existing = uow.repository_snapshots.get_by_acquisition(acquisition_id)
            if existing:
                return self._result(acquisition.stage.value, existing)
            repository_url = acquisition.requested_repository_url
        now = self.clock.now()
        try:
            metadata = self.github.get_repository(
                str(repository_url.owner), str(repository_url.name)
            )
            if metadata.disabled:
                raise RepositoryDisabledError("Disabled repositories cannot be acquired.")
            if metadata.archived:
                raise RepositoryArchivedError("Archived repositories are rejected by policy.")
            if metadata.visibility not in self.allowed_visibility:
                raise RepositoryDisabledError("Repository visibility is not allowed.")
            ref_type = command.reference_type or (
                ReferenceType.DEFAULT_BRANCH
                if command.requested_reference is None
                else ReferenceType.BRANCH
            )
            requested = command.requested_reference or metadata.default_branch
            resolved = self.github.resolve_reference(metadata.owner, metadata.name, requested)
            commit = self.github.get_commit(metadata.owner, metadata.name, resolved)
            snapshot = RepositorySnapshot(
                self.ids.new_snapshot_id(),
                acquisition_id,
                metadata.repository_id,
                RepositoryOwner(metadata.owner),
                RepositoryName(metadata.name),
                RepositoryUrl(metadata.canonical_url),
                command.requested_reference,
                ref_type,
                commit.sha,
                commit.tree_sha,
                metadata.default_branch,
                metadata.visibility,
                metadata.archived,
                metadata.disabled,
                metadata.fork,
                metadata.reported_size_kb,
                commit.committed_at,
                now,
                LicenseIdentifier(metadata.license_identifier)
                if metadata.license_identifier
                else None,
                metadata.primary_language,
                metadata.etag,
            )
            with self.uow_factory() as uow:
                acquisition = uow.acquisitions.get_by_id(acquisition_id)
                if acquisition is None:
                    raise AcquisitionNotFoundError("Acquisition was not found.")
                acquisition.transition(AcquisitionStage.RESOLVING, now)
                acquisition.pinned_commit = commit.sha
                acquisition.transition(AcquisitionStage.RESOLVED, now)
                uow.acquisitions.save(acquisition)
                existing_snapshot = uow.repository_snapshots.get_by_repository_commit(
                    snapshot.canonical_url, str(commit.sha)
                )
                resolved_snapshot = existing_snapshot or snapshot
                if existing_snapshot is None:
                    uow.repository_snapshots.add(snapshot)
                self._evidence_and_audit(uow, acquisition, resolved_snapshot, command.actor, now)
                uow.domain_events.append_many(
                    (
                        DomainEvent(
                            "RepositoryResolved",
                            "AcquisitionSession",
                            command.acquisition_id,
                            now,
                            acquisition.correlation_id,
                            {"commit_sha": str(commit.sha)},
                        ),
                        *acquisition.pull_events(),
                    )
                )
                uow.commit()
            return self._result(
                AcquisitionStage.RESOLVED.value, resolved_snapshot, command.acquisition_id
            )
        except GitHubToolAgentError as error:
            self._record_failure(acquisition_id, error, now)
            raise

    def _record_failure(
        self, acquisition_id: AcquisitionId, error: GitHubToolAgentError, now: Timestamp
    ) -> None:
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(acquisition_id)
            if acquisition:
                acquisition.record_failure(
                    error.code, error.safe_message, retryable=error.retryable, at=now
                )
                uow.acquisitions.save(acquisition)
                uow.acquisition_evidence.append(
                    AcquisitionEvidence(
                        self.ids.new_evidence_id(),
                        acquisition_id,
                        "repository_resolution",
                        "FAILURE",
                        now,
                        error_code=error.code,
                        failure_class=FailureClass.RETRYABLE
                        if error.retryable
                        else FailureClass.NON_RETRYABLE,
                    )
                )
                uow.commit()

    def _evidence_and_audit(
        self,
        uow: UnitOfWork,
        acquisition: AcquisitionSession,
        snapshot: RepositorySnapshot,
        actor: str,
        now: Timestamp,
    ) -> None:
        uow.acquisition_evidence.append(
            AcquisitionEvidence(
                self.ids.new_evidence_id(),
                acquisition.acquisition_id,
                "repository_resolution",
                "SUCCESS",
                now,
                {
                    "snapshot_id": snapshot.snapshot_id,
                    "commit_sha": str(snapshot.resolved_commit_sha),
                },
            )
        )
        uow.audit_events.append(
            AuditEvent(
                self.ids.new_audit_event_id(),
                acquisition.correlation_id,
                ActorType.AGENT,
                actor,
                "repository.resolved",
                "RepositorySnapshot",
                snapshot.snapshot_id,
                now,
                AuditOutcome.SUCCESS,
                metadata={
                    "owner": str(snapshot.owner),
                    "repository": str(snapshot.repository_name),
                    "commit_sha": str(snapshot.resolved_commit_sha),
                },
            )
        )

    @staticmethod
    def _result(
        stage: str, snapshot: RepositorySnapshot, acquisition_id: str | None = None
    ) -> RepositoryResolutionResult:
        return RepositoryResolutionResult(
            acquisition_id or str(snapshot.acquisition_id),
            snapshot.snapshot_id,
            str(snapshot.canonical_url),
            str(snapshot.resolved_commit_sha),
            snapshot.reference_type.value,
            stage,
        )


@dataclass(frozen=True, slots=True)
class AcquireRepositoryCommand:
    acquisition_id: str
    actor: str
    correlation_id: str
    force_retry: bool = False


@dataclass(frozen=True, slots=True)
class RepositoryAcquisitionResult:
    acquisition_id: str
    artifact_id: str
    stage: str
    content_digest: str
    source_location: str
    reused: bool


class AcquireRepositoryHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        github: GitHubRepositoryPort,
        extractor: ArchiveExtractorPort,
        hasher: ContentHasherPort,
        store: SourceStorePort,
        lock: AcquisitionLockPort,
        clock: Clock,
        ids: IdentifierGenerator,
        settings: AcquisitionSettings,
    ) -> None:
        self.uow_factory, self.github, self.extractor, self.hasher = (
            uow_factory,
            github,
            extractor,
            hasher,
        )
        self.store, self.lock, self.clock, self.ids, self.settings = (
            store,
            lock,
            clock,
            ids,
            settings,
        )

    def __call__(self, command: AcquireRepositoryCommand) -> RepositoryAcquisitionResult:
        acquisition_id = AcquisitionId(command.acquisition_id)
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(acquisition_id)
            if acquisition is None:
                raise AcquisitionNotFoundError("Acquisition was not found.")
            snapshot = uow.repository_snapshots.get_by_acquisition(acquisition_id)
            if snapshot is None and acquisition.pinned_commit is not None:
                snapshot = uow.repository_snapshots.get_by_repository_commit(
                    acquisition.requested_repository_url, str(acquisition.pinned_commit)
                )
            if snapshot is None:
                raise AcquisitionNotFoundError("Resolved acquisition was not found.")
            existing = uow.source_artifacts.get_by_snapshot(snapshot.snapshot_id)
            if existing:
                return self._result(command.acquisition_id, existing, acquisition.stage.value, True)
        now = self.clock.now()
        with self.lock.acquire(
            str(snapshot.owner), str(snapshot.repository_name), str(snapshot.resolved_commit_sha)
        ):
            with self.uow_factory() as uow:
                winner = uow.source_artifacts.get_by_snapshot(snapshot.snapshot_id)
                if winner:
                    return self._result(
                        command.acquisition_id, winner, AcquisitionStage.ACQUIRED.value, True
                    )
            try:
                with self.store.staging_directory() as staging:
                    archive = staging / "archive.tar.gz"
                    archive_digest, archive_size = self.github.download_archive(
                        str(snapshot.owner),
                        str(snapshot.repository_name),
                        str(snapshot.resolved_commit_sha),
                        archive,
                    )
                    source = staging / "source"
                    self.extractor.extract(archive, source)
                    archive.unlink()
                    content_digest, inventory, summary = self.hasher.hash_tree(source)
                    relative = (
                        f"github/{str(snapshot.owner).lower()}/"
                        f"{str(snapshot.repository_name).lower()}/{snapshot.resolved_commit_sha}"
                    )
                    provenance = self._provenance(
                        acquisition,
                        snapshot,
                        archive_digest.value,
                        archive_size,
                        content_digest.value,
                        summary.file_count,
                        summary.total_bytes,
                        relative,
                        now,
                    )
                    finalized = self.store.finalize(
                        staging,
                        str(snapshot.owner),
                        str(snapshot.repository_name),
                        str(snapshot.resolved_commit_sha),
                        provenance,
                        inventory,
                    )
                artifact = SourceArtifact(
                    self.ids.new_source_artifact_id(),
                    snapshot.snapshot_id,
                    archive_digest,
                    archive_size,
                    content_digest,
                    "sha256-canonical-tree",
                    1,
                    summary,
                    finalized,
                    f"{finalized}/provenance.json",
                    f"{finalized}/inventory.json",
                    now,
                )
                with self.uow_factory() as uow:
                    acquisition = uow.acquisitions.get_by_id(acquisition_id)
                    if acquisition is None:
                        raise AcquisitionNotFoundError("Acquisition was not found.")
                    acquisition.transition(AcquisitionStage.ACQUIRING, now)
                    acquisition.transition(AcquisitionStage.ACQUIRED, now)
                    acquisition.attempt_count += 1
                    acquisition.last_attempt_at = now
                    uow.acquisitions.save(acquisition)
                    uow.source_artifacts.add(artifact)
                    uow.acquisition_evidence.append(
                        AcquisitionEvidence(
                            self.ids.new_evidence_id(),
                            acquisition_id,
                            "repository_acquisition",
                            "SUCCESS",
                            now,
                            {
                                "artifact_id": artifact.artifact_id,
                                "content_digest": str(content_digest),
                                "archive_size": archive_size,
                            },
                        )
                    )
                    uow.domain_events.append_many(
                        (
                            DomainEvent(
                                "RepositoryAcquired",
                                "AcquisitionSession",
                                command.acquisition_id,
                                now,
                                acquisition.correlation_id,
                                {"content_digest": str(content_digest)},
                            ),
                            *acquisition.pull_events(),
                        )
                    )
                    uow.commit()
                return self._result(
                    command.acquisition_id, artifact, AcquisitionStage.ACQUIRED.value, False
                )
            except GitHubToolAgentError as error:
                self._record_failure(acquisition_id, error, now)
                raise

    def _record_failure(
        self, acquisition_id: AcquisitionId, error: GitHubToolAgentError, now: Timestamp
    ) -> None:
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(acquisition_id)
            if acquisition:
                acquisition.record_failure(
                    error.code, error.safe_message, retryable=error.retryable, at=now
                )
                acquisition.attempt_count += 1
                uow.acquisitions.save(acquisition)
                uow.commit()

    def _provenance(
        self,
        acquisition: AcquisitionSession,
        snapshot: RepositorySnapshot,
        archive_digest: str,
        archive_size: int,
        content_digest: str,
        file_count: int,
        total_bytes: int,
        relative: str,
        now: Timestamp,
    ) -> ProvenanceManifest:
        return ProvenanceManifest(
            1,
            str(acquisition.acquisition_id),
            str(acquisition.correlation_id),
            "github",
            snapshot.provider_repository_id,
            str(snapshot.canonical_url),
            str(snapshot.owner),
            str(snapshot.repository_name),
            snapshot.requested_reference,
            snapshot.reference_type.value,
            str(snapshot.resolved_commit_sha),
            snapshot.commit_timestamp.isoformat(),
            str(snapshot.tree_sha),
            "github_commit_tarball",
            archive_digest,
            archive_size,
            content_digest,
            1,
            file_count,
            total_bytes,
            now.isoformat(),
            snapshot.metadata_fetched_at.isoformat(),
            snapshot.visibility,
            snapshot.archived,
            snapshot.fork,
            str(snapshot.license_identifier) if snapshot.license_identifier else None,
            snapshot.primary_language,
            "httpx-stream-v1",
            "safe-tar-v1",
            "acquisition-policy-v1",
            {
                "max_archive_bytes": self.settings.maximum_compressed_archive_bytes,
                "max_extracted_bytes": self.settings.maximum_extracted_total_bytes,
                "max_files": self.settings.maximum_file_count,
            },
            (),
            relative,
        )

    @staticmethod
    def _result(
        acquisition_id: str, a: SourceArtifact, stage: str, reused: bool
    ) -> RepositoryAcquisitionResult:
        return RepositoryAcquisitionResult(
            acquisition_id,
            a.artifact_id,
            stage,
            str(a.content_digest),
            a.relative_source_path,
            reused,
        )


@dataclass(frozen=True, slots=True)
class RetryAcquisitionCommand:
    acquisition_id: str
    actor: str
    force: bool = False


class RetryAcquisitionHandler:
    def __init__(self, uow_factory: Callable[[], UnitOfWork], clock: Clock) -> None:
        self.uow_factory, self.clock = uow_factory, clock

    def __call__(self, command: RetryAcquisitionCommand) -> str:
        with self.uow_factory() as uow:
            acquisition = uow.acquisitions.get_by_id(AcquisitionId(command.acquisition_id))
            if acquisition is None:
                raise AcquisitionNotFoundError("Acquisition was not found.")
            if not acquisition.retryable and not command.force:
                raise SourceIntegrityError("Acquisition failure is not retryable.")
            snapshot = uow.repository_snapshots.get_by_acquisition(acquisition.acquisition_id)
            target = AcquisitionStage.RESOLVED if snapshot else AcquisitionStage.RESOLVING
            acquisition.transition(target, self.clock.now())
            acquisition.failure_code = None
            acquisition.failure_message = None
            acquisition.failure_stage = None
            acquisition.retryable = False
            uow.acquisitions.save(acquisition)
            uow.commit()
            return acquisition.stage.value


@dataclass(frozen=True, slots=True)
class VerifySourceCommand:
    artifact_id: str
    actor: str
    correlation_id: str


class VerifySourceIntegrityHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        store: SourceStorePort,
        hasher: ContentHasherPort,
    ) -> None:
        self.uow_factory, self.store, self.hasher = uow_factory, store, hasher

    def __call__(self, command: VerifySourceCommand) -> bool:
        with self.uow_factory() as uow:
            artifact = uow.source_artifacts.get_by_id(command.artifact_id)
            if artifact is None:
                raise SourceIntegrityError("Source artifact was not found.")
            root = self.store.source_path(artifact.relative_source_path)
            version = root.parent
            if (
                not (version / "provenance.json").is_file()
                or not (version / "inventory.json").is_file()
            ):
                raise SourceIntegrityError("Source evidence files are missing.")
            digest, _, _ = self.hasher.hash_tree(root)
            if digest != artifact.content_digest:
                uow.source_artifacts.save(
                    replace(artifact, integrity_status=IntegrityStatus.FAILED)
                )
                uow.commit()
                raise SourceIntegrityError(
                    "Stored source content digest does not match provenance."
                )
            return True
