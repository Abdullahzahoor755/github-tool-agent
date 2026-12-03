from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CommitSha,
    ContentDigest,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
)


class ReferenceType(StrEnum):
    DEFAULT_BRANCH = "default"
    BRANCH = "branch"
    TAG = "tag"
    COMMIT = "commit"


_REF = re.compile(r"(?![./])(?!.*(?:\.\.|//|@\{|\\))[A-Za-z0-9._/-]{1,255}(?<![./])")


@dataclass(frozen=True, slots=True)
class RepositoryReference:
    repository_url: RepositoryUrl
    owner: RepositoryOwner
    repository_name: RepositoryName
    requested_reference: str | None
    reference_type: ReferenceType
    resolved_commit_sha: CommitSha
    resolution_timestamp: Timestamp
    default_branch: str | None = None
    metadata_etag: str | None = None

    def __post_init__(self) -> None:
        if self.reference_type in {ReferenceType.BRANCH, ReferenceType.TAG} and (
            self.requested_reference is None or _REF.fullmatch(self.requested_reference) is None
        ):
            raise DomainError("Invalid branch or tag reference.")


@dataclass(frozen=True, slots=True)
class RepositoryMetadata:
    repository_id: int
    owner: str
    name: str
    full_name: str
    canonical_url: str
    default_branch: str
    visibility: str
    archived: bool
    disabled: bool
    fork: bool
    reported_size_kb: int
    created_at: Timestamp
    updated_at: Timestamp
    pushed_at: Timestamp
    node_id: str | None = None
    license_identifier: str | None = None
    primary_language: str | None = None
    etag: str | None = None


@dataclass(frozen=True, slots=True)
class CommitMetadata:
    sha: CommitSha
    committed_at: Timestamp
    tree_sha: CommitSha
    author_name: str | None = None
    committer_name: str | None = None
    verification_status: str | None = None
    verification_reason: str | None = None


@dataclass(frozen=True, slots=True)
class RepositorySnapshot:
    snapshot_id: str
    acquisition_id: AcquisitionId
    provider_repository_id: int
    owner: RepositoryOwner
    repository_name: RepositoryName
    canonical_url: RepositoryUrl
    requested_reference: str | None
    reference_type: ReferenceType
    resolved_commit_sha: CommitSha
    tree_sha: CommitSha
    default_branch: str
    visibility: str
    archived: bool
    disabled: bool
    fork: bool
    reported_size_kb: int
    commit_timestamp: Timestamp
    metadata_fetched_at: Timestamp
    license_identifier: LicenseIdentifier | None = None
    primary_language: str | None = None
    etag: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class InventoryEntry:
    path: str
    entry_type: str
    size: int
    sha256: str | None = None
    executable: bool = False
    symlink_target: str | None = None
    extension: str | None = None
    mime_type: str | None = None


@dataclass(frozen=True, slots=True)
class SourceInventorySummary:
    file_count: int
    directory_count: int
    symlink_count: int
    total_bytes: int
    largest_file: int
    deepest_path: int
    extension_distribution: dict[str, int]
    executable_file_count: int
    format_version: int = 1


class IntegrityStatus(StrEnum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class SourceArtifact:
    artifact_id: str
    snapshot_id: str
    archive_digest: ContentDigest
    archive_size: int
    content_digest: ContentDigest
    digest_algorithm: str
    digest_version: int
    inventory: SourceInventorySummary
    relative_source_path: str
    relative_provenance_path: str
    relative_inventory_path: str
    created_at: Timestamp
    integrity_status: IntegrityStatus = IntegrityStatus.VERIFIED
    revision: int = 1


class FailureClass(StrEnum):
    RETRYABLE = "RETRYABLE"
    NON_RETRYABLE = "NON_RETRYABLE"
    POLICY_REJECTED = "POLICY_REJECTED"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    RATE_LIMITED = "RATE_LIMITED"


@dataclass(frozen=True, slots=True)
class AcquisitionEvidence:
    evidence_id: str
    acquisition_id: AcquisitionId
    evidence_type: str
    outcome: str
    timestamp: Timestamp
    payload: dict[str, Any] = field(default_factory=dict)
    warning_codes: tuple[str, ...] = ()
    error_code: str | None = None
    failure_class: FailureClass | None = None


@dataclass(frozen=True, slots=True)
class ProvenanceManifest:
    schema_version: int
    acquisition_id: str
    correlation_id: str
    source_provider: str
    repository_id: int
    canonical_repository_url: str
    owner: str
    repository_name: str
    requested_reference: str | None
    reference_type: str
    resolved_commit_sha: str
    commit_timestamp: str
    tree_sha: str
    archive_url_category: str
    archive_sha256: str
    archive_size: int
    content_sha256: str
    content_digest_version: int
    extracted_file_count: int
    extracted_total_bytes: int
    acquisition_timestamp: str
    github_metadata_timestamp: str
    repository_visibility: str
    archived: bool
    fork: bool
    license_identifier: str | None
    primary_language: str | None
    downloader_version: str
    extractor_version: str
    acquisition_policy_version: str
    applied_limits: dict[str, int | float]
    warnings: tuple[str, ...]
    source_storage_relative_location: str
