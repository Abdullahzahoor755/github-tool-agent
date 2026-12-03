from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolCommand,
    DiscoverAcquireInspectToolHandler,
    InspectSourceCommand,
    InspectSourceHandler,
)
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryCommand,
    AcquireRepositoryHandler,
    ResolveRepositoryCommand,
    ResolveRepositoryHandler,
    RetryAcquisitionCommand,
    RetryAcquisitionHandler,
    VerifySourceCommand,
    VerifySourceIntegrityHandler,
)
from github_tool_agent.application.commands.tools import (
    ChangeToolLifecycleCommand,
    ChangeToolLifecycleHandler,
    RegisterDiscoveredToolCommand,
    RegisterDiscoveredToolHandler,
)
from github_tool_agent.config.settings import AcquisitionSettings, DiscoverySettings
from github_tool_agent.domain.acquisition.lifecycle import AcquisitionStage
from github_tool_agent.domain.acquisition.models import AcquisitionSession
from github_tool_agent.domain.acquisition.source_models import (
    CommitMetadata,
    FailureClass,
    IntegrityStatus,
    InventoryEntry,
    ReferenceType,
    RepositoryMetadata,
    RepositorySnapshot,
    SourceArtifact,
    SourceInventorySummary,
)
from github_tool_agent.domain.discovery.models import (
    CandidateDecision,
    CandidateScore,
    RepositoryCandidate,
    ToolRequirement,
)
from github_tool_agent.domain.inspection.models import (
    InspectionReport,
    PermissionRequirements,
    Recommendation,
    RiskAssessment,
    ToolClassification,
)
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.errors import (
    AcquisitionNotFoundError,
    ArchiveDownloadError,
    DomainError,
    DuplicateToolError,
    GitHubServerError,
    InspectionError,
    RepositoryArchivedError,
    RepositoryDisabledError,
    SourceIntegrityError,
    ToolNotFoundError,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    AuditEventId,
    CommitSha,
    ContentDigest,
    CorrelationId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
    ToolId,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus

NOW = Timestamp(datetime(2026, 1, 2, 3, 4, tzinfo=UTC))
ACQUISITION_ID = AcquisitionId("acq_" + "1" * 32)
CORRELATION_ID = CorrelationId("cor_" + "2" * 32)
COMMIT = CommitSha("a" * 40)
TREE = CommitSha("b" * 40)
CONTENT_DIGEST = ContentDigest("sha256:" + "c" * 64)
ARCHIVE_DIGEST = ContentDigest("sha256:" + "d" * 64)


class FixedClock:
    def now(self) -> Timestamp:
        return NOW


class DeterministicIds:
    def __init__(self) -> None:
        self.value = 0

    def _next(self, prefix: str) -> str:
        self.value += 1
        return f"{prefix}_{self.value:032x}"

    def new_snapshot_id(self) -> str:
        return self._next("snap")

    def new_source_artifact_id(self) -> str:
        return self._next("src")

    def new_evidence_id(self) -> str:
        return self._next("evd")

    def new_discovery_id(self) -> str:
        return self._next("dis")

    def new_correlation_id(self) -> CorrelationId:
        return CorrelationId(self._next("cor"))

    def new_tool_id(self) -> ToolId:
        return ToolId(self._next("tool"))

    def new_audit_event_id(self) -> AuditEventId:
        return AuditEventId(self._next("aud"))


class AcquisitionRepository:
    def __init__(self, *items: AcquisitionSession) -> None:
        self.items = {str(item.acquisition_id): item for item in items}

    def add(self, item: AcquisitionSession) -> None:
        self.items[str(item.acquisition_id)] = item

    save = add

    def get_by_id(self, key: AcquisitionId) -> AcquisitionSession | None:
        return self.items.get(str(key))


class SnapshotRepository:
    def __init__(self, *items: RepositorySnapshot) -> None:
        self.items = {item.snapshot_id: item for item in items}

    def add(self, item: RepositorySnapshot) -> None:
        self.items[item.snapshot_id] = item

    def get_by_acquisition(self, key: AcquisitionId) -> RepositorySnapshot | None:
        return next((x for x in self.items.values() if x.acquisition_id == key), None)

    def get_by_repository_commit(
        self, url: RepositoryUrl, commit: str
    ) -> RepositorySnapshot | None:
        return next(
            (
                x
                for x in self.items.values()
                if x.canonical_url == url and str(x.resolved_commit_sha) == commit
            ),
            None,
        )


class ArtifactRepository:
    def __init__(self, *items: SourceArtifact) -> None:
        self.items = {item.artifact_id: item for item in items}
        self.deferred: SourceArtifact | None = None
        self.snapshot_lookups = 0

    def add(self, item: SourceArtifact) -> None:
        self.items[item.artifact_id] = item

    save = add

    def get_by_id(self, key: str) -> SourceArtifact | None:
        return self.items.get(key)

    def get_by_snapshot(self, key: str) -> SourceArtifact | None:
        self.snapshot_lookups += 1
        found = next((x for x in self.items.values() if x.snapshot_id == key), None)
        if found is None and self.deferred is not None and self.snapshot_lookups >= 2:
            return self.deferred
        return found


class InspectionRepository:
    def __init__(self, *items: InspectionReport) -> None:
        self.items = {item.report_id: item for item in items}

    def add(self, item: InspectionReport) -> None:
        self.items[item.report_id] = item

    def get_by_source_version(
        self, artifact_id: str, scanner_version: str
    ) -> InspectionReport | None:
        return next(
            (
                item
                for item in self.items.values()
                if item.source_artifact_id == artifact_id
                and item.scanner_version == scanner_version
            ),
            None,
        )


class DiscoveryRepository:
    def __init__(self) -> None:
        self.items = {}
        self.candidates = {}
        self.scores = {}

    def add(self, item) -> None:
        self.items[item.discovery_id] = item

    save = add

    def add_candidate(self, discovery_id: str, candidate: RepositoryCandidate) -> None:
        self.candidates.setdefault(discovery_id, []).append(candidate)

    def add_score(self, discovery_id: str, score: CandidateScore) -> None:
        self.scores.setdefault(discovery_id, []).append(score)


class ToolRepository:
    def __init__(self) -> None:
        self.items = {}

    def add(self, item) -> None:
        self.items[str(item.tool_id)] = item

    save = add

    def get_by_id(self, key: ToolId):
        return self.items.get(str(key))

    def get_by_repository_and_commit(self, url: RepositoryUrl, commit: str):
        return next(
            (
                item
                for item in self.items.values()
                if item.repository_url == url and str(item.commit_sha) == commit
            ),
            None,
        )

    def exists_by_content_digest(self, digest: ContentDigest) -> bool:
        return any(item.content_digest == digest for item in self.items.values())


class Collector:
    def __init__(self) -> None:
        self.items = []

    def append(self, item) -> None:
        self.items.append(item)

    def append_many(self, items) -> None:
        self.items.extend(items)


class MemoryUnitOfWork:
    def __init__(
        self,
        *acquisitions: AcquisitionSession,
        snapshots: tuple[RepositorySnapshot, ...] = (),
        artifacts: tuple[SourceArtifact, ...] = (),
        inspections: tuple[InspectionReport, ...] = (),
    ) -> None:
        self.acquisitions = AcquisitionRepository(*acquisitions)
        self.repository_snapshots = SnapshotRepository(*snapshots)
        self.source_artifacts = ArtifactRepository(*artifacts)
        self.inspections = InspectionRepository(*inspections)
        self.discoveries = DiscoveryRepository()
        self.registered_tools = ToolRepository()
        self.acquisition_evidence = Collector()
        self.audit_events = Collector()
        self.domain_events = Collector()
        self.commits = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def commit(self) -> None:
        self.commits += 1


def acquisition(stage: AcquisitionStage = AcquisitionStage.REQUESTED) -> AcquisitionSession:
    return AcquisitionSession(
        ACQUISITION_ID,
        RepositoryUrl("https://github.com/Owner/Repo"),
        "requester",
        NOW,
        NOW,
        CORRELATION_ID,
        stage=stage,
    )


def repository_snapshot() -> RepositorySnapshot:
    return RepositorySnapshot(
        "snap_" + "3" * 32,
        ACQUISITION_ID,
        42,
        RepositoryOwner("Owner"),
        RepositoryName("Repo"),
        RepositoryUrl("https://github.com/Owner/Repo"),
        None,
        ReferenceType.DEFAULT_BRANCH,
        COMMIT,
        TREE,
        "main",
        "public",
        False,
        False,
        False,
        123,
        NOW,
        NOW,
        LicenseIdentifier("MIT"),
        "Python",
        "etag-value",
    )


def source_artifact(*, digest: ContentDigest = CONTENT_DIGEST) -> SourceArtifact:
    return SourceArtifact(
        "src_" + "4" * 32,
        repository_snapshot().snapshot_id,
        ARCHIVE_DIGEST,
        11,
        digest,
        "sha256-canonical-tree",
        1,
        SourceInventorySummary(1, 1, 0, 12, 12, 1, {".py": 1}, 0),
        "github/owner/repo/" + str(COMMIT),
        "provenance.json",
        "inventory.json",
        NOW,
    )


def inspection_report(
    artifact_id: str = "src_" + "4" * 32,
    recommendation: Recommendation = Recommendation.APPROVED_FOR_SANDBOX_BUILD,
) -> InspectionReport:
    return InspectionReport(
        "report-1",
        artifact_id,
        "static-v1",
        NOW,
        "Python",
        (),
        1.0,
        ("pyproject.toml",),
        ("requirements.lock",),
        (),
        (),
        ToolClassification.CLI_TOOL,
        (),
        (),
        PermissionRequirements("NONE"),
        RiskAssessment(RiskLevel.LOW, 1, {}, (), 0.9, (), "risk-v1"),
        recommendation,
        ("static policy passed",),
        (),
        {"existing": "metadata"},
    )


class FakeGitHub:
    def __init__(self, metadata: RepositoryMetadata | None = None) -> None:
        self.metadata = metadata or repository_metadata()
        self.commit = CommitMetadata(COMMIT, NOW, TREE)
        self.get_error = None
        self.download_error = None
        self.repository_calls = 0
        self.resolve_calls = []
        self.download_calls = []

    def get_repository(self, owner: str, repository: str) -> RepositoryMetadata:
        self.repository_calls += 1
        if self.get_error:
            raise self.get_error
        assert (owner, repository) == ("Owner", "Repo")
        return self.metadata

    def resolve_reference(self, owner: str, repository: str, reference: str) -> str:
        self.resolve_calls.append((owner, repository, reference))
        return str(COMMIT)

    def get_commit(self, owner: str, repository: str, commit: str) -> CommitMetadata:
        assert (owner, repository, commit) == ("Owner", "Repo", str(COMMIT))
        return self.commit

    def download_archive(
        self, owner: str, repository: str, commit: str, destination: Path
    ) -> tuple[ContentDigest, int]:
        self.download_calls.append((owner, repository, commit))
        if self.download_error:
            raise self.download_error
        destination.write_bytes(b"immutable archive")
        return ARCHIVE_DIGEST, destination.stat().st_size


def repository_metadata(**changes) -> RepositoryMetadata:
    item = RepositoryMetadata(
        42,
        "Owner",
        "Repo",
        "Owner/Repo",
        "https://github.com/Owner/Repo",
        "main",
        "public",
        False,
        False,
        False,
        123,
        NOW,
        NOW,
        NOW,
        license_identifier="MIT",
        primary_language="Python",
        etag="etag-value",
    )
    return replace(item, **changes)


@pytest.mark.parametrize(
    ("requested_reference", "reference_type", "expected_type"),
    [(None, None, "default"), ("v1.0.0", ReferenceType.TAG, "tag")],
)
def test_resolve_repository_pins_commit_and_is_idempotent(
    requested_reference, reference_type, expected_type
) -> None:
    item = acquisition()
    uow = MemoryUnitOfWork(item)
    github = FakeGitHub()
    handler = ResolveRepositoryHandler(
        lambda: uow, github, FixedClock(), DeterministicIds(), ("public",)
    )

    result = handler(
        ResolveRepositoryCommand(
            str(ACQUISITION_ID),
            "agent",
            str(CORRELATION_ID),
            requested_reference,
            reference_type,
        )
    )

    assert result.stage == "RESOLVED" and result.reference_type == expected_type
    assert item.pinned_commit == COMMIT
    assert github.resolve_calls[-1][-1] == (requested_reference or "main")
    assert uow.acquisition_evidence.items[-1].payload["commit_sha"] == str(COMMIT)
    assert uow.audit_events.items[-1].metadata == {
        "owner": "Owner",
        "repository": "Repo",
        "commit_sha": str(COMMIT),
    }
    assert uow.domain_events.items[0].name == "RepositoryResolved"

    calls = github.repository_calls
    assert (
        handler(
            ResolveRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID))
        ).snapshot_id
        == result.snapshot_id
    )
    assert github.repository_calls == calls


@pytest.mark.parametrize(
    ("metadata_changes", "github_error", "error_type", "failure_class"),
    [
        ({"disabled": True}, None, RepositoryDisabledError, FailureClass.NON_RETRYABLE),
        ({"archived": True}, None, RepositoryArchivedError, FailureClass.NON_RETRYABLE),
        ({"visibility": "private"}, None, RepositoryDisabledError, FailureClass.NON_RETRYABLE),
        ({}, GitHubServerError("temporary outage"), GitHubServerError, FailureClass.RETRYABLE),
    ],
)
def test_resolve_repository_failures_are_fail_closed_and_evidenced(
    metadata_changes, github_error, error_type, failure_class
) -> None:
    item = acquisition()
    uow = MemoryUnitOfWork(item)
    github = FakeGitHub(repository_metadata(**metadata_changes))
    github.get_error = github_error
    handler = ResolveRepositoryHandler(
        lambda: uow, github, FixedClock(), DeterministicIds(), ("public",)
    )

    with pytest.raises(error_type):
        handler(ResolveRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))

    assert item.stage is AcquisitionStage.FAILED
    assert github.resolve_calls == []
    evidence = uow.acquisition_evidence.items[-1]
    assert evidence.outcome == "FAILURE" and evidence.failure_class is failure_class
    assert evidence.error_code == error_type.code


def test_resolve_repository_requires_an_acquisition() -> None:
    handler = ResolveRepositoryHandler(
        lambda: MemoryUnitOfWork(),
        FakeGitHub(),
        FixedClock(),
        DeterministicIds(),
        ("public",),
    )
    with pytest.raises(AcquisitionNotFoundError):
        handler(ResolveRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))


def test_resolve_repository_reuses_snapshot_for_same_repository_commit() -> None:
    existing_snapshot = repository_snapshot()
    second_id = AcquisitionId("acq_" + "9" * 32)
    second = replace(acquisition(), acquisition_id=second_id)
    uow = MemoryUnitOfWork(second, snapshots=(existing_snapshot,))
    handler = ResolveRepositoryHandler(
        lambda: uow, FakeGitHub(), FixedClock(), DeterministicIds(), ("public",)
    )

    result = handler(ResolveRepositoryCommand(str(second_id), "agent", str(CORRELATION_ID)))

    assert result.acquisition_id == str(second_id)
    assert result.snapshot_id == existing_snapshot.snapshot_id
    assert result.resolved_commit_sha == str(COMMIT)
    assert list(uow.repository_snapshots.items) == [existing_snapshot.snapshot_id]
    assert second.stage is AcquisitionStage.RESOLVED
    assert second.pinned_commit == COMMIT


class FakeExtractor:
    def extract(self, archive: Path, destination: Path) -> None:
        assert archive.read_bytes() == b"immutable archive"
        destination.mkdir()
        (destination / "main.py").write_text("print('never executed')")


class FakeHasher:
    def __init__(self, digest: ContentDigest = CONTENT_DIGEST) -> None:
        self.digest = digest
        self.roots = []

    def hash_tree(self, root: Path):
        self.roots.append(root)
        return (
            self.digest,
            (InventoryEntry("main.py", "file", 12, "e" * 64, extension=".py"),),
            SourceInventorySummary(1, 1, 0, 12, 12, 1, {".py": 1}, 0),
        )


class FakeStore:
    def __init__(self, root: Path, source_path: Path | None = None) -> None:
        self.root = root
        self._source_path = source_path or root / "stored" / "source"
        self.provenance = None
        self.inventory = None

    @contextmanager
    def staging_directory(self):
        staging = self.root / "staging"
        staging.mkdir(parents=True)
        yield staging

    def finalize(self, staging, owner, repository, commit, provenance, inventory):
        assert not (staging / "archive.tar.gz").exists()
        assert (owner, repository, commit) == ("Owner", "Repo", str(COMMIT))
        self.provenance, self.inventory = provenance, inventory
        return f"github/owner/repo/{commit}"

    def source_path(self, _relative: str) -> Path:
        return self._source_path


class FakeLock:
    def __init__(self) -> None:
        self.keys = []

    @contextmanager
    def acquire(self, owner: str, repository: str, commit: str):
        self.keys.append((owner, repository, commit))
        yield


def acquire_handler(tmp_path: Path, uow: MemoryUnitOfWork, github: FakeGitHub | None = None):
    store = FakeStore(tmp_path)
    lock = FakeLock()
    handler = AcquireRepositoryHandler(
        lambda: uow,
        github or FakeGitHub(),
        FakeExtractor(),
        FakeHasher(),
        store,
        lock,
        FixedClock(),
        DeterministicIds(),
        AcquisitionSettings(),
    )
    return handler, store, lock


def test_acquire_repository_records_content_addressed_provenance_without_execution(
    tmp_path: Path,
) -> None:
    item = acquisition(AcquisitionStage.RESOLVED)
    snapshot = repository_snapshot()
    uow = MemoryUnitOfWork(item, snapshots=(snapshot,))
    handler, store, lock = acquire_handler(tmp_path, uow)

    result = handler(AcquireRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))

    assert result.stage == "ACQUIRED" and not result.reused
    assert result.content_digest == str(CONTENT_DIGEST)
    assert lock.keys == [("Owner", "Repo", str(COMMIT))]
    assert store.provenance.resolved_commit_sha == str(COMMIT)
    assert store.provenance.content_sha256 == CONTENT_DIGEST.value
    assert store.provenance.source_storage_relative_location.endswith(str(COMMIT))
    assert store.provenance.applied_limits["max_files"] == 20_000
    assert next(iter(store.inventory)).path == "main.py"
    assert item.stage is AcquisitionStage.ACQUIRED and item.attempt_count == 1
    assert uow.domain_events.items[0].name == "RepositoryAcquired"


def test_acquire_repository_reuses_existing_and_lock_winner(tmp_path: Path) -> None:
    item = acquisition(AcquisitionStage.RESOLVED)
    snapshot = repository_snapshot()
    artifact = source_artifact()
    uow = MemoryUnitOfWork(item, snapshots=(snapshot,), artifacts=(artifact,))
    handler, _, lock = acquire_handler(tmp_path, uow)
    result = handler(AcquireRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))
    assert result.reused and lock.keys == []

    raced = MemoryUnitOfWork(item, snapshots=(snapshot,))
    raced.source_artifacts.deferred = artifact
    handler, _, lock = acquire_handler(tmp_path / "race", raced)
    result = handler(AcquireRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))
    assert result.reused and lock.keys == [("Owner", "Repo", str(COMMIT))]


def test_acquire_repository_reuses_snapshot_linked_by_pinned_commit(tmp_path: Path) -> None:
    second_id = AcquisitionId("acq_" + "9" * 32)
    second = replace(
        acquisition(AcquisitionStage.RESOLVED),
        acquisition_id=second_id,
        pinned_commit=COMMIT,
    )
    snapshot = repository_snapshot()
    artifact = source_artifact()
    uow = MemoryUnitOfWork(second, snapshots=(snapshot,), artifacts=(artifact,))
    handler, _, lock = acquire_handler(tmp_path, uow)

    result = handler(AcquireRepositoryCommand(str(second_id), "agent", str(CORRELATION_ID)))

    assert result.reused and result.stage == "RESOLVED"
    assert result.artifact_id == artifact.artifact_id
    assert lock.keys == []


def test_acquire_repository_records_retryable_download_failure(tmp_path: Path) -> None:
    item = acquisition(AcquisitionStage.RESOLVED)
    uow = MemoryUnitOfWork(item, snapshots=(repository_snapshot(),))
    github = FakeGitHub()
    github.download_error = ArchiveDownloadError("download failed")
    handler, _, _ = acquire_handler(tmp_path, uow, github)

    with pytest.raises(ArchiveDownloadError):
        handler(AcquireRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))

    assert item.stage is AcquisitionStage.FAILED
    assert item.retryable and item.attempt_count == 1
    assert item.failure_message == "download failed"


def test_acquire_repository_requires_resolved_state() -> None:
    handler, _, _ = acquire_handler(Path("unused"), MemoryUnitOfWork(acquisition()))
    with pytest.raises(AcquisitionNotFoundError):
        handler(AcquireRepositoryCommand(str(ACQUISITION_ID), "agent", str(CORRELATION_ID)))


def test_retry_acquisition_requires_retryable_failure_unless_forced() -> None:
    item = acquisition(AcquisitionStage.FAILED)
    item.failure_code = "PERMANENT"
    uow = MemoryUnitOfWork(item)
    handler = RetryAcquisitionHandler(lambda: uow, FixedClock())

    with pytest.raises(SourceIntegrityError):
        handler(RetryAcquisitionCommand(str(ACQUISITION_ID), "agent"))
    assert handler(RetryAcquisitionCommand(str(ACQUISITION_ID), "agent", force=True)) == "RESOLVING"
    assert item.failure_code is None and not item.retryable

    with_snapshot = acquisition(AcquisitionStage.FAILED)
    with_snapshot.retryable = True
    uow = MemoryUnitOfWork(with_snapshot, snapshots=(repository_snapshot(),))
    assert (
        RetryAcquisitionHandler(lambda: uow, FixedClock())(
            RetryAcquisitionCommand(str(ACQUISITION_ID), "agent")
        )
        == "RESOLVED"
    )

    with pytest.raises(AcquisitionNotFoundError):
        RetryAcquisitionHandler(lambda: MemoryUnitOfWork(), FixedClock())(
            RetryAcquisitionCommand(str(ACQUISITION_ID), "agent")
        )


def test_verify_source_rejects_missing_evidence_and_content_tampering(tmp_path: Path) -> None:
    artifact = source_artifact()
    source = tmp_path / "version" / "source"
    source.mkdir(parents=True)
    store = FakeStore(tmp_path, source)
    hasher = FakeHasher()
    uow = MemoryUnitOfWork(artifacts=(artifact,))
    handler = VerifySourceIntegrityHandler(lambda: uow, store, hasher)

    with pytest.raises(SourceIntegrityError, match="evidence files"):
        handler(VerifySourceCommand(artifact.artifact_id, "agent", str(CORRELATION_ID)))
    assert hasher.roots == []

    (source.parent / "provenance.json").write_text("{}")
    (source.parent / "inventory.json").write_text("[]")
    assert handler(VerifySourceCommand(artifact.artifact_id, "agent", str(CORRELATION_ID)))
    assert hasher.roots == [source]

    hasher.digest = ContentDigest("sha256:" + "f" * 64)
    with pytest.raises(SourceIntegrityError, match="does not match"):
        handler(VerifySourceCommand(artifact.artifact_id, "agent", str(CORRELATION_ID)))
    failed = uow.source_artifacts.get_by_id(artifact.artifact_id)
    assert failed is not None and failed.integrity_status is IntegrityStatus.FAILED

    with pytest.raises(SourceIntegrityError, match="not found"):
        VerifySourceIntegrityHandler(lambda: MemoryUnitOfWork(), store, hasher)(
            VerifySourceCommand("missing", "agent", str(CORRELATION_ID))
        )


class RecordingVerifier:
    def __init__(self) -> None:
        self.commands = []

    def __call__(self, command) -> bool:
        self.commands.append(command)
        return True


class RecordingInspector:
    def __init__(self, report: InspectionReport) -> None:
        self.report = report
        self.calls = []

    def inspect(self, artifact_id: str, source: Path) -> InspectionReport:
        self.calls.append((artifact_id, source))
        return self.report


def test_inspect_source_verifies_before_persisting_digest_bound_report(tmp_path: Path) -> None:
    artifact = source_artifact()
    source = tmp_path / "source"
    verifier = RecordingVerifier()
    inspector = RecordingInspector(inspection_report(artifact.artifact_id))
    uow = MemoryUnitOfWork(artifacts=(artifact,))
    handler = InspectSourceHandler(
        lambda: uow, verifier, FakeStore(tmp_path, source), inspector, "static-v1"
    )

    result = handler(InspectSourceCommand(artifact.artifact_id, "agent", str(CORRELATION_ID)))

    assert verifier.commands[0].artifact_id == artifact.artifact_id
    assert inspector.calls == [(artifact.artifact_id, source)]
    assert result.metadata == {
        "existing": "metadata",
        "source_content_digest": str(CONTENT_DIGEST),
    }
    assert uow.inspections.items[result.report_id] == result

    cached = handler(InspectSourceCommand(artifact.artifact_id, "agent", str(CORRELATION_ID)))
    assert cached is result
    assert len(verifier.commands) == 1

    with pytest.raises(InspectionError):
        InspectSourceHandler(
            lambda: MemoryUnitOfWork(), verifier, FakeStore(tmp_path), inspector, "static-v1"
        )(InspectSourceCommand("missing", "agent", str(CORRELATION_ID)))


def candidate(number: int) -> RepositoryCandidate:
    return RepositoryCandidate(
        f"candidate-{number}",
        number,
        "owner",
        f"repo{number}",
        f"owner/repo{number}",
        RepositoryUrl(f"https://github.com/owner/repo{number}"),
        "PDF to DOCX CLI",
        ("pdf", "docx"),
        100 - number,
        10,
        20,
        1,
        "Python",
        "MIT",
        False,
        False,
        False,
        "main",
        NOW,
        NOW,
        NOW,
        100,
        "public",
    )


class FakeInterpreter:
    def interpret(self, request: str) -> ToolRequirement:
        return ToolRequirement(
            request,
            "Convert PDF to DOCX",
            ("pdf-to-docx",),
            interpretation_confidence=0.8,
        )


class FakeQueries:
    def build(self, _requirement: ToolRequirement) -> tuple[str, ...]:
        return ("pdf docx", "converter cli", "ignored by query cap")


class FakeSearch:
    def __init__(self, candidates: tuple[RepositoryCandidate, ...]) -> None:
        self.candidates = candidates
        self.calls = []

    def search_repositories(self, query: str, page: int, per_page: int):
        self.calls.append((query, page, per_page))
        if page == 1:
            return (self.candidates[0], self.candidates[0])
        return self.candidates[1:] if len(self.candidates) > 1 else ()


class FakeFilter:
    def __init__(self, eligible: set[str]) -> None:
        self.eligible = eligible

    def evaluate(self, item: RepositoryCandidate, _requirement: ToolRequirement):
        return CandidateDecision(item.candidate_id, item.candidate_id in self.eligible)


class FakeRanker:
    def rank(self, candidates, _requirement):
        return [
            (
                item,
                CandidateScore(
                    item.candidate_id,
                    90 - position,
                    {"relevance": 90},
                    (),
                    (f"rank evidence {item.candidate_id}",),
                    0.9,
                ),
            )
            for position, item in enumerate(candidates)
        ]


class FakeDiscoveryPipeline:
    def __init__(self, report: InspectionReport, fail_first: bool = False) -> None:
        self.report = report
        self.fail_first = fail_first
        self.initialize_commands = []

    def initialize(self, command):
        self.initialize_commands.append(command)
        if self.fail_first and command.repository_url.endswith("repo1"):
            raise DomainError("candidate acquisition rejected")
        return SimpleNamespace(acquisition_id=str(ACQUISITION_ID))

    def resolve(self, _command):
        return SimpleNamespace(resolved_commit_sha=str(COMMIT))

    def acquire(self, _command):
        return SimpleNamespace(artifact_id=self.report.source_artifact_id)

    def inspect(self, _command):
        return self.report


def discovery_handler(
    uow: MemoryUnitOfWork,
    search: FakeSearch,
    pipeline: FakeDiscoveryPipeline,
    eligible: set[str],
) -> DiscoverAcquireInspectToolHandler:
    return DiscoverAcquireInspectToolHandler(
        lambda: uow,
        FakeInterpreter(),
        FakeQueries(),
        search,
        FakeFilter(eligible),
        FakeRanker(),
        pipeline.initialize,
        pipeline.resolve,
        pipeline.acquire,
        pipeline.inspect,
        FixedClock(),
        DeterministicIds(),
        DiscoverySettings(
            maximum_queries=2,
            maximum_search_pages=2,
            maximum_candidates=2,
            shortlist_size=2,
            maximum_candidates_acquired=2,
        ),
    )


def test_discovery_deduplicates_candidates_and_waits_for_user_selection() -> None:
    first, second = candidate(1), candidate(2)
    uow = MemoryUnitOfWork()
    search = FakeSearch((first, second))
    pipeline = FakeDiscoveryPipeline(inspection_report("artifact-selected"), fail_first=True)
    handler = discovery_handler(uow, search, pipeline, {first.candidate_id, second.candidate_id})

    result = handler(
        DiscoverAcquireInspectToolCommand(
            "PDF to Word",
            "requester",
            correlation_id=str(CORRELATION_ID),
            maximum_candidates=99,
            shortlist_size=99,
        )
    )

    assert result.state == "COMPLETED"
    assert result.selected_repository is None
    assert result.candidates_evaluated == 2
    assert result.recommendation == "USER_SELECTION_REQUIRED"
    assert [item.full_name for item in result.candidates] == [first.full_name, second.full_name]
    assert result.candidates[0].stars == first.stars
    assert search.calls == [("pdf docx", 1, 2), ("pdf docx", 2, 2)]
    assert len(uow.discoveries.candidates[result.discovery_id]) == 2
    assert len(uow.discoveries.scores[result.discovery_id]) == 2
    assert pipeline.initialize_commands == []


def test_discovery_returns_no_suitable_result_only_when_search_has_no_eligible_results() -> None:
    item = candidate(1)
    uow = MemoryUnitOfWork()
    search = FakeSearch((item,))
    pipeline = FakeDiscoveryPipeline(inspection_report())
    result = discovery_handler(uow, search, pipeline, set())(
        DiscoverAcquireInspectToolCommand("PDF to Word", "requester")
    )
    assert result.recommendation == "NO_SUITABLE_REPOSITORY"
    assert result.state == "COMPLETED" and pipeline.initialize_commands == []

    uow = MemoryUnitOfWork()
    pipeline = FakeDiscoveryPipeline(inspection_report())
    result = discovery_handler(uow, FakeSearch((item,)), pipeline, {item.candidate_id})(
        DiscoverAcquireInspectToolCommand("PDF to Word", "requester")
    )
    assert result.recommendation == "USER_SELECTION_REQUIRED"
    assert result.candidates[0].full_name == item.full_name
    assert pipeline.initialize_commands == []


def register_command(**changes) -> RegisterDiscoveredToolCommand:
    values = {
        "acquisition_id": str(ACQUISITION_ID),
        "tool_name": "PDF Converter",
        "description": "Converts PDF documents",
        "repository_url": "https://github.com/Owner/Repo",
        "owner": "Owner",
        "repository_name": "Repo",
        "commit_sha": str(COMMIT),
        "detected_runtime": "python",
        "license": "MIT",
        "content_digest": str(CONTENT_DIGEST),
        "metadata": {"scanner": "static-v1"},
    }
    values.update(changes)
    return RegisterDiscoveredToolCommand(**values)


def test_register_and_transition_tool_are_audited_and_duplicate_safe() -> None:
    item = acquisition(AcquisitionStage.RESOLVED)
    uow = MemoryUnitOfWork(item)
    ids = DeterministicIds()
    register = RegisterDiscoveredToolHandler(lambda: uow, FixedClock(), ids)

    result = register(register_command())

    assert result.name == "pdf-converter" and result.status == "DISCOVERED"
    assert item.associated_tool_id == ToolId(result.tool_id)
    assert uow.audit_events.items[-1].action == "tool.discover"
    assert uow.domain_events.items[-1].name == "ToolDiscovered"

    with pytest.raises(DuplicateToolError):
        register(register_command())
    with pytest.raises(DuplicateToolError):
        register(
            register_command(
                repository_url="https://github.com/other/repository",
                owner="other",
                repository_name="repository",
                commit_sha="e" * 40,
            )
        )

    change = ChangeToolLifecycleHandler(lambda: uow, FixedClock(), ids)
    changed = change(
        ChangeToolLifecycleCommand(
            result.tool_id,
            ToolLifecycleStatus.PENDING_INSPECTION,
            "review-agent",
            "static inspection queued",
            str(CORRELATION_ID),
        )
    )
    assert changed.status == "PENDING_INSPECTION"
    assert uow.audit_events.items[-1].actor_identifier == "review-agent"
    assert uow.audit_events.items[-1].metadata["reason"] == "static inspection queued"
    assert uow.domain_events.items[-1].name == "ToolInspectionRequested"


def test_tool_commands_reject_missing_records_and_credentialed_urls() -> None:
    empty = MemoryUnitOfWork()
    register = RegisterDiscoveredToolHandler(lambda: empty, FixedClock(), DeterministicIds())
    with pytest.raises(AcquisitionNotFoundError):
        register(register_command())

    item = acquisition(AcquisitionStage.RESOLVED)
    uow = MemoryUnitOfWork(item)
    with pytest.raises(DomainError, match="without credentials"):
        RegisterDiscoveredToolHandler(lambda: uow, FixedClock(), DeterministicIds())(
            register_command(repository_url="https://token@github.com/Owner/Repo")
        )
    assert uow.registered_tools.items == {} and uow.commits == 0

    with pytest.raises(ToolNotFoundError):
        ChangeToolLifecycleHandler(lambda: empty, FixedClock(), DeterministicIds())(
            ChangeToolLifecycleCommand(
                "tool_" + "9" * 32,
                ToolLifecycleStatus.PENDING_INSPECTION,
                "agent",
                "reason",
                str(CORRELATION_ID),
            )
        )
