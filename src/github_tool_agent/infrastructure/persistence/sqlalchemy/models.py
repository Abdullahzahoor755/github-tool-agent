from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class RegisteredToolModel(Base):
    __tablename__ = "registered_tools"
    __table_args__ = (
        UniqueConstraint("repository_url", "commit_sha", name="uq_tool_repository_commit"),
        UniqueConstraint("content_digest", name="uq_tool_content_digest"),
        Index("ix_tools_status", "status"),
        Index("ix_tools_name_status", "name", "status"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text)
    repository_url: Mapped[str] = mapped_column(String(500))
    owner: Mapped[str] = mapped_column(String(100))
    repository_name: Mapped[str] = mapped_column(String(100))
    commit_sha: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(40))
    detected_runtime: Mapped[str] = mapped_column(String(50))
    declared_version: Mapped[str | None] = mapped_column(String(100))
    license: Mapped[str] = mapped_column(String(80))
    content_digest: Mapped[str] = mapped_column(String(80))
    image_digest: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    verification_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    risk: Mapped[str] = mapped_column(String(20))
    failure_reason: Mapped[str | None] = mapped_column(Text)
    tool_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)
    correlation_id: Mapped[str] = mapped_column(String(40))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class AcquisitionSessionModel(Base):
    __tablename__ = "acquisition_sessions"
    __table_args__ = (Index("ix_acquisitions_stage", "stage"),)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    requested_repository_url: Mapped[str] = mapped_column(String(500))
    requested_capability: Mapped[str | None] = mapped_column(Text)
    requester_identity: Mapped[str] = mapped_column(String(200))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    stage: Mapped[str] = mapped_column(String(40))
    pinned_commit: Mapped[str | None] = mapped_column(String(40))
    associated_tool_id: Mapped[str | None] = mapped_column(String(40), index=True)
    failure_code: Mapped[str | None] = mapped_column(String(100))
    failure_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    correlation_id: Mapped[str] = mapped_column(String(40), index=True)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    failure_stage: Mapped[str | None] = mapped_column(String(50))
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __mapper_args__ = {"version_id_col": revision}


class AuditEventModel(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_correlation", "correlation_id"),
        Index("ix_audit_resource", "resource_type", "resource_identifier"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    correlation_id: Mapped[str] = mapped_column(String(40))
    causation_id: Mapped[str | None] = mapped_column(String(100))
    actor_type: Mapped[str] = mapped_column(String(20))
    actor_identifier: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100))
    resource_type: Mapped[str] = mapped_column(String(100))
    resource_identifier: Mapped[str] = mapped_column(String(200))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    outcome: Mapped[str] = mapped_column(String(20))
    event_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)
    error_code: Mapped[str | None] = mapped_column(String(100))
    error_message: Mapped[str | None] = mapped_column(Text)


class DomainEventModel(Base):
    __tablename__ = "domain_events"
    __table_args__ = (Index("ix_domain_events_unpublished", "published", "occurred_at"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    aggregate_type: Mapped[str] = mapped_column(String(100))
    aggregate_id: Mapped[str] = mapped_column(String(100))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    correlation_id: Mapped[str] = mapped_column(String(40))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    published: Mapped[bool] = mapped_column(Boolean, default=False)


class SchemaMetadataModel(Base):
    __tablename__ = "schema_metadata"
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class RepositorySnapshotModel(Base):
    __tablename__ = "repository_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "canonical_url", "resolved_commit_sha", name="uq_snapshot_repository_commit"
        ),
        UniqueConstraint("acquisition_id", name="uq_snapshot_acquisition"),
        Index("ix_snapshot_commit", "resolved_commit_sha"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    acquisition_id: Mapped[str] = mapped_column(
        ForeignKey("acquisition_sessions.id"), nullable=False
    )
    provider_repository_id: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(100))
    repository_name: Mapped[str] = mapped_column(String(100))
    canonical_url: Mapped[str] = mapped_column(String(500))
    requested_reference: Mapped[str | None] = mapped_column(String(255))
    reference_type: Mapped[str] = mapped_column(String(30))
    resolved_commit_sha: Mapped[str] = mapped_column(String(40))
    tree_sha: Mapped[str] = mapped_column(String(40))
    default_branch: Mapped[str] = mapped_column(String(255))
    visibility: Mapped[str] = mapped_column(String(30))
    archived: Mapped[bool] = mapped_column(Boolean)
    disabled: Mapped[bool] = mapped_column(Boolean)
    fork: Mapped[bool] = mapped_column(Boolean)
    reported_size_kb: Mapped[int] = mapped_column(Integer)
    license_identifier: Mapped[str | None] = mapped_column(String(80))
    primary_language: Mapped[str | None] = mapped_column(String(100))
    commit_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    metadata_fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    etag: Mapped[str | None] = mapped_column(String(255))
    snapshot_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)


class SourceArtifactModel(Base):
    __tablename__ = "source_artifacts"
    __table_args__ = (
        UniqueConstraint("snapshot_id", name="uq_artifact_snapshot"),
        UniqueConstraint("content_digest", name="uq_artifact_content_digest"),
        Index("ix_artifact_digest", "content_digest"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), nullable=False)
    archive_digest: Mapped[str] = mapped_column(String(80))
    archive_size: Mapped[int] = mapped_column(Integer)
    content_digest: Mapped[str] = mapped_column(String(80))
    digest_algorithm: Mapped[str] = mapped_column(String(30))
    digest_version: Mapped[int] = mapped_column(Integer)
    file_count: Mapped[int] = mapped_column(Integer)
    directory_count: Mapped[int] = mapped_column(Integer)
    symlink_count: Mapped[int] = mapped_column(Integer)
    total_extracted_bytes: Mapped[int] = mapped_column(Integer)
    inventory_summary: Mapped[dict[str, Any]] = mapped_column(JSON)
    relative_source_path: Mapped[str] = mapped_column(String(500))
    relative_provenance_path: Mapped[str] = mapped_column(String(500))
    relative_inventory_path: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    integrity_status: Mapped[str] = mapped_column(String(30))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class AcquisitionEvidenceModel(Base):
    __tablename__ = "acquisition_evidence"
    __table_args__ = (Index("ix_evidence_acquisition", "acquisition_id", "timestamp"),)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    acquisition_id: Mapped[str] = mapped_column(
        ForeignKey("acquisition_sessions.id"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(String(100))
    outcome: Mapped[str] = mapped_column(String(30))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    warning_codes: Mapped[list[str]] = mapped_column(JSON)
    error_code: Mapped[str | None] = mapped_column(String(100))
    failure_class: Mapped[str | None] = mapped_column(String(40))
    revision: Mapped[int] = mapped_column(Integer, default=1)


class DiscoverySessionModel(Base):
    __tablename__ = "discovery_sessions"
    __table_args__ = (
        Index("ix_discovery_state", "state"),
        Index("ix_discovery_selected", "selected_candidate_id"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    original_request: Mapped[str] = mapped_column(Text)
    requirement: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    requester: Mapped[str] = mapped_column(String(200))
    correlation_id: Mapped[str] = mapped_column(String(40), index=True)
    state: Mapped[str] = mapped_column(String(40))
    generated_queries: Mapped[list[str]] = mapped_column(JSON)
    discovered_candidate_count: Mapped[int] = mapped_column(Integer)
    shortlisted_candidate_ids: Mapped[list[str]] = mapped_column(JSON)
    selected_candidate_id: Mapped[str | None] = mapped_column(String(40))
    linked_acquisition_id: Mapped[str | None] = mapped_column(String(40))
    linked_source_artifact_id: Mapped[str | None] = mapped_column(String(40))
    final_recommendation: Mapped[str | None] = mapped_column(String(50))
    confidence: Mapped[float] = mapped_column()
    failure_code: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class DiscoveryQueryModel(Base):
    __tablename__ = "discovery_queries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    discovery_id: Mapped[str] = mapped_column(ForeignKey("discovery_sessions.id"), index=True)
    position: Mapped[int] = mapped_column(Integer)
    query: Mapped[str] = mapped_column(String(500))


class RepositoryCandidateModel(Base):
    __tablename__ = "repository_candidates"
    __table_args__ = (
        UniqueConstraint("discovery_id", "repository_id", name="uq_discovery_repository"),
        Index("ix_candidate_identity", "owner", "repository_name"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    discovery_id: Mapped[str] = mapped_column(ForeignKey("discovery_sessions.id"))
    repository_id: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(100))
    repository_name: Mapped[str] = mapped_column(String(100))
    full_name: Mapped[str] = mapped_column(String(220))
    canonical_url: Mapped[str] = mapped_column(String(500))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class CandidateScoreModel(Base):
    __tablename__ = "candidate_scores"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    discovery_id: Mapped[str] = mapped_column(ForeignKey("discovery_sessions.id"), index=True)
    candidate_id: Mapped[str] = mapped_column(ForeignKey("repository_candidates.id"))
    total_score: Mapped[float] = mapped_column(index=True)
    ranking_version: Mapped[str] = mapped_column(String(50))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class InspectionReportModel(Base):
    __tablename__ = "inspection_reports"
    __table_args__ = (
        UniqueConstraint(
            "source_artifact_id", "scanner_version", name="uq_inspection_source_version"
        ),
        Index("ix_inspection_risk_recommendation", "risk_level", "recommendation"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    source_artifact_id: Mapped[str] = mapped_column(ForeignKey("source_artifacts.id"))
    scanner_version: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    risk_level: Mapped[str] = mapped_column(String(20))
    recommendation: Mapped[str] = mapped_column(String(50))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class InspectionFindingModel(Base):
    __tablename__ = "inspection_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("inspection_reports.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class DetectedDependencyModel(Base):
    __tablename__ = "detected_dependencies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("inspection_reports.id"), index=True)
    package_name: Mapped[str] = mapped_column(String(300))
    ecosystem: Mapped[str] = mapped_column(String(50))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class DetectedEntrypointModel(Base):
    __tablename__ = "detected_entrypoints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("inspection_reports.id"), index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class DetectedCapabilityModel(Base):
    __tablename__ = "detected_capabilities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("inspection_reports.id"), index=True)
    capability_id: Mapped[str] = mapped_column(String(200), index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class InspectionEvidenceModel(Base):
    __tablename__ = "inspection_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(ForeignKey("inspection_reports.id"), index=True)
    evidence_type: Mapped[str] = mapped_column(String(100))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class SandboxPolicyModel(Base):
    __tablename__ = "sandbox_policies"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    version: Mapped[str] = mapped_column(String(100), primary_key=True)
    backend: Mapped[str] = mapped_column(String(30))
    policy: Mapped[dict[str, Any]] = mapped_column(JSON)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SandboxRuntimeImageModel(Base):
    __tablename__ = "sandbox_runtime_images"
    __table_args__ = (
        UniqueConstraint("digest", "architecture", name="uq_sandbox_image_digest_arch"),
        Index("ix_sandbox_image_reference", "registry", "repository", "tag"),
    )
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    registry_name: Mapped[str] = mapped_column("registry", String(255))
    repository: Mapped[str] = mapped_column(String(255))
    tag: Mapped[str] = mapped_column(String(255))
    digest: Mapped[str] = mapped_column(String(80))
    architecture: Mapped[str] = mapped_column(String(30))
    operating_system: Mapped[str] = mapped_column(String(30))
    trusted: Mapped[bool] = mapped_column(Boolean)
    policy_version: Mapped[str] = mapped_column(String(100))
    resolved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SandboxSessionModel(Base):
    __tablename__ = "sandbox_sessions"
    __table_args__ = (
        UniqueConstraint("runtime_instance_id", name="uq_sandbox_runtime_instance"),
        UniqueConstraint("idempotency_key", name="uq_sandbox_idempotency"),
        Index("ix_sandbox_state_created", "state", "created_at"),
        Index("ix_sandbox_tool", "tool_id"),
        Index("ix_sandbox_source", "source_artifact_id"),
        Index("ix_sandbox_backend", "runtime_backend"),
        Index(
            "uq_sandbox_active_tuple",
            "tool_id",
            "source_artifact_id",
            "policy_id",
            unique=True,
            sqlite_where=text(
                "state NOT IN ('DESTROYED','POLICY_BLOCKED','FAILED','CLEANUP_FAILED')"
            ),
            postgresql_where=text(
                "state NOT IN ('DESTROYED','POLICY_BLOCKED','FAILED','CLEANUP_FAILED')"
            ),
        ),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tool_id: Mapped[str] = mapped_column(ForeignKey("registered_tools.id"), nullable=False)
    source_artifact_id: Mapped[str] = mapped_column(
        ForeignKey("source_artifacts.id"), nullable=False
    )
    inspection_report_id: Mapped[str] = mapped_column(
        ForeignKey("inspection_reports.id"), nullable=False
    )
    policy_id: Mapped[str] = mapped_column(String(100))
    policy_version: Mapped[str] = mapped_column(String(100))
    runtime_backend: Mapped[str] = mapped_column(String(30))
    runtime_instance_id: Mapped[str | None] = mapped_column(String(200))
    base_image_reference: Mapped[str] = mapped_column(String(500))
    base_image_digest: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(40))
    network_mode: Mapped[str] = mapped_column(String(30))
    root_filesystem_mode: Mapped[str] = mapped_column(String(30))
    effective_uid: Mapped[int] = mapped_column(Integer)
    effective_gid: Mapped[int] = mapped_column(Integer)
    cpu_limit: Mapped[float] = mapped_column()
    memory_limit_bytes: Mapped[int] = mapped_column(Integer)
    pid_limit: Mapped[int] = mapped_column(Integer)
    file_descriptor_limit: Mapped[int] = mapped_column(Integer)
    temporary_storage_limit: Mapped[int] = mapped_column(Integer)
    lifetime_seconds: Mapped[int] = mapped_column(Integer)
    workspace_identifier: Mapped[str] = mapped_column(String(100))
    idempotency_key: Mapped[str] = mapped_column(String(200))
    request_fingerprint: Mapped[str] = mapped_column(String(80))
    correlation_id: Mapped[str] = mapped_column(String(40))
    labels: Mapped[dict[str, Any]] = mapped_column(JSON)
    failure_code: Mapped[str | None] = mapped_column(String(100))
    failure_stage: Mapped[str | None] = mapped_column(String(50))
    failure_message: Mapped[str | None] = mapped_column(Text)
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    destroyed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class SandboxWorkspaceModel(Base):
    __tablename__ = "sandbox_workspaces"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    sandbox_session_id: Mapped[str] = mapped_column(ForeignKey("sandbox_sessions.id"), unique=True)
    state: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SandboxRuntimeEvidenceModel(Base):
    __tablename__ = "sandbox_runtime_evidence"
    __table_args__ = (Index("ix_sandbox_evidence_session", "sandbox_session_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sandbox_session_id: Mapped[str] = mapped_column(ForeignKey("sandbox_sessions.id"))
    evidence_type: Mapped[str] = mapped_column(String(100))
    expected_value: Mapped[str] = mapped_column(String(500))
    actual_value: Mapped[str] = mapped_column(String(500))
    passed: Mapped[bool] = mapped_column(Boolean)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    schema_version: Mapped[int] = mapped_column(Integer)


class SandboxFailureModel(Base):
    __tablename__ = "sandbox_failures"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sandbox_session_id: Mapped[str] = mapped_column(ForeignKey("sandbox_sessions.id"), index=True)
    failure_code: Mapped[str] = mapped_column(String(100))
    failure_stage: Mapped[str] = mapped_column(String(50))
    sanitized_message: Mapped[str] = mapped_column(String(500))
    retryable: Mapped[bool] = mapped_column(Boolean)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SandboxCleanupRecordModel(Base):
    __tablename__ = "sandbox_cleanup_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sandbox_session_id: Mapped[str | None] = mapped_column(
        ForeignKey("sandbox_sessions.id"), index=True
    )
    runtime_removed: Mapped[bool] = mapped_column(Boolean)
    workspace_removed: Mapped[bool] = mapped_column(Boolean)
    outcome: Mapped[str] = mapped_column(String(30))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


_BUILD_TERMINAL_STATES_SQL = (
    "'SUCCEEDED','POLICY_BLOCKED','UNSUPPORTED','FAILED','TIMED_OUT',"
    "'RESOURCE_EXHAUSTED','NETWORK_BLOCKED','DEPENDENCY_FAILED','BUILD_FAILED',"
    "'ARTIFACT_INVALID','CANCELLED','CLEANUP_FAILED'"
)


class BuildPlanModel(Base):
    __tablename__ = "build_plans"
    __table_args__ = (
        UniqueConstraint("digest", name="uq_build_plan_digest"),
        Index("ix_build_plan_source_digest", "source_digest"),
        Index("ix_build_plan_image_digest", "base_image_digest"),
        Index("ix_build_plan_runtime_strategy", "runtime", "strategy"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    source_digest: Mapped[str] = mapped_column(String(80))
    commit_sha: Mapped[str] = mapped_column(String(40))
    runtime: Mapped[str] = mapped_column(String(30))
    runtime_version: Mapped[str] = mapped_column(String(100))
    base_image: Mapped[str] = mapped_column(String(500))
    base_image_digest: Mapped[str] = mapped_column(String(80))
    strategy: Mapped[str] = mapped_column(String(50))
    ecosystem: Mapped[str] = mapped_column(String(50))
    manifests: Mapped[list[str]] = mapped_column(JSON)
    lockfiles: Mapped[list[str]] = mapped_column(JSON)
    source_directory: Mapped[str] = mapped_column(String(255))
    build_directory: Mapped[str] = mapped_column(String(255))
    input_directory: Mapped[str] = mapped_column(String(255))
    output_directory: Mapped[str] = mapped_column(String(255))
    cache_directory: Mapped[str] = mapped_column(String(255))
    log_directory: Mapped[str] = mapped_column(String(255))
    allowed_registries: Mapped[list[str]] = mapped_column(JSON)
    allowed_git_hosts: Mapped[list[str]] = mapped_column(JSON)
    environment_names: Mapped[list[str]] = mapped_column(JSON)
    secret_references: Mapped[list[str]] = mapped_column(JSON)
    artifact_declarations: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    reproducibility: Mapped[str] = mapped_column(String(30))
    risk_flags: Mapped[list[str]] = mapped_column(JSON)
    approval_required: Mapped[bool] = mapped_column(Boolean)
    schema_version: Mapped[int] = mapped_column(Integer)
    policy_version: Mapped[str] = mapped_column(String(100))
    detector_version: Mapped[str] = mapped_column(String(100))
    agent_version: Mapped[str] = mapped_column(String(100))
    architecture: Mapped[str] = mapped_column(String(30))
    resource_limits: Mapped[dict[str, int]] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BuildJobModel(Base):
    __tablename__ = "build_jobs"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_build_job_idempotency"),
        Index("ix_build_job_state_updated", "state", "updated_at"),
        Index("ix_build_job_source_digest", "source_digest"),
        Index("ix_build_job_plan", "plan_id"),
        Index("ix_build_job_correlation", "correlation_id"),
        Index("ix_build_job_parent", "parent_job_id"),
        Index(
            "uq_build_active_tool_source",
            "tool_id",
            "source_artifact_id",
            unique=True,
            sqlite_where=text(f"state NOT IN ({_BUILD_TERMINAL_STATES_SQL})"),
            postgresql_where=text(f"state NOT IN ({_BUILD_TERMINAL_STATES_SQL})"),
        ),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tool_id: Mapped[str] = mapped_column(ForeignKey("registered_tools.id"), nullable=False)
    source_artifact_id: Mapped[str] = mapped_column(
        ForeignKey("source_artifacts.id"), nullable=False
    )
    inspection_report_id: Mapped[str] = mapped_column(
        ForeignKey("inspection_reports.id"), nullable=False
    )
    plan_id: Mapped[str | None] = mapped_column(ForeignKey("build_plans.id"))
    sandbox_id: Mapped[str | None] = mapped_column(ForeignKey("sandbox_sessions.id"))
    parent_job_id: Mapped[str | None] = mapped_column(ForeignKey("build_jobs.id"))
    repository_snapshot_id: Mapped[str | None] = mapped_column(
        ForeignKey("repository_snapshots.id")
    )
    commit_sha: Mapped[str] = mapped_column(String(40))
    source_digest: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(40))
    attempt: Mapped[int] = mapped_column(Integer)
    idempotency_key: Mapped[str] = mapped_column(String(200))
    request_fingerprint: Mapped[str] = mapped_column(String(80))
    creator: Mapped[str] = mapped_column(String(200))
    correlation_id: Mapped[str] = mapped_column(String(40))
    policy_decision: Mapped[str | None] = mapped_column(String(30))
    failure_code: Mapped[str | None] = mapped_column(String(100))
    failure_stage: Mapped[str | None] = mapped_column(String(50))
    failure_message: Mapped[str | None] = mapped_column(String(500))
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class BuildPlanStepModel(Base):
    __tablename__ = "build_plan_steps"
    __table_args__ = (
        UniqueConstraint("plan_id", "position", name="uq_build_plan_step_position"),
        UniqueConstraint("plan_id", "step_id", name="uq_build_plan_step_identifier"),
        Index("ix_build_plan_step_plan", "plan_id", "position"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("build_plans.id"), nullable=False)
    position: Mapped[int] = mapped_column(Integer)
    step_id: Mapped[str] = mapped_column(String(200))
    executable_id: Mapped[str] = mapped_column(String(200))
    argv: Mapped[list[str]] = mapped_column(JSON)
    working_directory: Mapped[str] = mapped_column(String(255))
    environment_names: Mapped[list[str]] = mapped_column(JSON)
    network_mode: Mapped[str] = mapped_column(String(40))
    timeout_seconds: Mapped[int] = mapped_column(Integer)
    declared_outputs: Mapped[list[str]] = mapped_column(JSON)
    step_type: Mapped[str] = mapped_column(String(40), default="BUILD")
    filesystem_permissions: Mapped[list[str]] = mapped_column(JSON, default=list)
    expected_exit_codes: Mapped[list[int]] = mapped_column(JSON, default=lambda: [0])
    log_policy: Mapped[str] = mapped_column(String(40), default="BOUNDED_REDACTED")
    retry_policy: Mapped[str] = mapped_column(String(40), default="NEVER_AUTOMATIC")


class BuildRuntimeDetectionModel(Base):
    __tablename__ = "build_runtime_detections"
    __table_args__ = (
        UniqueConstraint("plan_id", name="uq_build_runtime_detection_plan"),
        Index("ix_build_runtime_detection_primary", "primary_runtime"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("build_plans.id"), nullable=False)
    primary_runtime: Mapped[str | None] = mapped_column(String(30))
    detected_runtimes: Mapped[list[str]] = mapped_column(JSON)
    manifest_paths: Mapped[list[str]] = mapped_column(JSON)
    lockfile_paths: Mapped[list[str]] = mapped_column(JSON)
    manifest_digests: Mapped[list[list[str]]] = mapped_column(JSON)
    reasons: Mapped[list[str]] = mapped_column(JSON)
    ambiguous: Mapped[bool] = mapped_column(Boolean)
    detector_version: Mapped[str] = mapped_column(String(100))
    runtime_constraints: Mapped[list[list[str]]] = mapped_column(JSON, default=list)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BuildDependencyRecordModel(Base):
    __tablename__ = "build_dependency_records"
    __table_args__ = (
        UniqueConstraint("plan_id", "position", name="uq_build_dependency_position"),
        Index("ix_build_dependency_plan", "plan_id"),
        Index("ix_build_dependency_identity", "ecosystem", "name"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("build_plans.id"), nullable=False)
    position: Mapped[int] = mapped_column(Integer)
    ecosystem: Mapped[str] = mapped_column(String(50))
    name: Mapped[str] = mapped_column(String(300))
    version: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(500))
    direct: Mapped[bool] = mapped_column(Boolean)
    risk_flags: Mapped[list[str]] = mapped_column(JSON)


class BuildPolicyDecisionModel(Base):
    __tablename__ = "build_policy_decisions"
    __table_args__ = (
        Index("ix_build_policy_decision_job", "job_id", "decided_at"),
        Index("ix_build_policy_decision_plan", "plan_id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    plan_id: Mapped[str | None] = mapped_column(ForeignKey("build_plans.id"))
    decision: Mapped[str] = mapped_column(String(30))
    reasons: Mapped[list[str]] = mapped_column(JSON)
    warnings: Mapped[list[str]] = mapped_column(JSON)
    policy_version: Mapped[str] = mapped_column(String(100))
    requires_approval: Mapped[bool] = mapped_column(Boolean)
    approver: Mapped[str | None] = mapped_column(String(200))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    scope: Mapped[str | None] = mapped_column(String(200))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BuildStepExecutionModel(Base):
    __tablename__ = "build_step_executions"
    __table_args__ = (
        UniqueConstraint("job_id", "plan_step_id", "attempt", name="uq_build_step_attempt"),
        Index("ix_build_step_execution_job", "job_id", "started_at"),
        Index("ix_build_step_execution_state", "state"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    plan_step_id: Mapped[int] = mapped_column(ForeignKey("build_plan_steps.id"), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(30))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    exit_code: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int | None] = mapped_column(BigInteger)
    stdout_digest: Mapped[str | None] = mapped_column(String(80))
    stderr_digest: Mapped[str | None] = mapped_column(String(80))
    output_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    timed_out: Mapped[bool] = mapped_column(Boolean, default=False)
    oom_killed: Mapped[bool] = mapped_column(Boolean, default=False)
    failure_code: Mapped[str | None] = mapped_column(String(100))


class BuildLogModel(Base):
    __tablename__ = "build_logs"
    __table_args__ = (
        UniqueConstraint(
            "job_id",
            "step_execution_id",
            "stream",
            "sequence",
            name="uq_build_log_sequence",
        ),
        Index("ix_build_log_job", "job_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    step_execution_id: Mapped[str | None] = mapped_column(ForeignKey("build_step_executions.id"))
    stream: Mapped[str] = mapped_column(String(20))
    sequence: Mapped[int] = mapped_column(Integer)
    sanitized_text: Mapped[str] = mapped_column(Text)
    raw_digest: Mapped[str] = mapped_column(String(80))
    sanitized_digest: Mapped[str] = mapped_column(String(80))
    byte_count: Mapped[int] = mapped_column(BigInteger)
    truncated: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BuildResourceEvidenceModel(Base):
    __tablename__ = "build_resource_evidence"
    __table_args__ = (Index("ix_build_resource_evidence_job", "job_id", "captured_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    step_execution_id: Mapped[str | None] = mapped_column(ForeignKey("build_step_executions.id"))
    evidence_type: Mapped[str] = mapped_column(String(100))
    value: Mapped[str] = mapped_column(String(2000))
    peak_memory_bytes: Mapped[int | None] = mapped_column(BigInteger)
    cpu_time_ms: Mapped[int | None] = mapped_column(BigInteger)
    wall_time_ms: Mapped[int | None] = mapped_column(BigInteger)
    process_count: Mapped[int | None] = mapped_column(Integer)
    disk_written_bytes: Mapped[int | None] = mapped_column(BigInteger)
    network_bytes: Mapped[int | None] = mapped_column(BigInteger)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    oom_killed: Mapped[bool | None] = mapped_column(Boolean)
    timed_out: Mapped[bool | None] = mapped_column(Boolean)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    schema_version: Mapped[int] = mapped_column(Integer)


class BuildArtifactModel(Base):
    __tablename__ = "build_artifacts"
    __table_args__ = (
        UniqueConstraint("job_id", "relative_path", name="uq_build_artifact_job_path"),
        Index("ix_build_artifact_digest", "digest"),
        Index("ix_build_artifact_job", "job_id"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    relative_path: Mapped[str] = mapped_column(String(500))
    kind: Mapped[str] = mapped_column(String(40))
    digest: Mapped[str] = mapped_column(String(80))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    media_type: Mapped[str] = mapped_column(String(255))
    executable: Mapped[bool] = mapped_column(Boolean)
    detected_format: Mapped[str | None] = mapped_column(String(100))
    structurally_verified: Mapped[bool] = mapped_column(Boolean)
    verification_state: Mapped[str] = mapped_column(String(30), default="VERIFIED")
    provenance: Mapped[list[list[str]]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BuildFailureModel(Base):
    __tablename__ = "build_failures"
    __table_args__ = (Index("ix_build_failure_job", "job_id", "occurred_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    failure_code: Mapped[str] = mapped_column(String(100))
    failure_stage: Mapped[str] = mapped_column(String(50))
    sanitized_message: Mapped[str] = mapped_column(String(500))
    retryable: Mapped[bool] = mapped_column(Boolean)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BuildCacheEntryModel(Base):
    __tablename__ = "build_cache_entries"
    __table_args__ = (
        UniqueConstraint("cache_key", name="uq_build_cache_key"),
        Index("ix_build_cache_content_digest", "content_digest"),
        Index("ix_build_cache_source", "source_digest", "plan_digest"),
        Index("ix_build_cache_prune", "verification_state", "last_used_at"),
    )
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    cache_key: Mapped[str] = mapped_column(String(80))
    cache_kind: Mapped[str] = mapped_column(String(30))
    content_digest: Mapped[str] = mapped_column(String(80))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    source_digest: Mapped[str] = mapped_column(String(80))
    plan_digest: Mapped[str] = mapped_column(String(80))
    image_digest: Mapped[str] = mapped_column(String(80))
    source_key: Mapped[str] = mapped_column(String(500))
    policy_version: Mapped[str] = mapped_column(String(100))
    architecture: Mapped[str] = mapped_column(String(30))
    relative_path: Mapped[str] = mapped_column(String(500))
    verification_state: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    __mapper_args__ = {"version_id_col": revision}


class BuildCleanupRecordModel(Base):
    __tablename__ = "build_cleanup_records"
    __table_args__ = (Index("ix_build_cleanup_job", "job_id", "occurred_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("build_jobs.id"), nullable=False)
    sandbox_removed: Mapped[bool] = mapped_column(Boolean)
    workspace_removed: Mapped[bool] = mapped_column(Boolean)
    artifacts_sealed: Mapped[bool] = mapped_column(Boolean)
    cache_released: Mapped[bool] = mapped_column(Boolean)
    outcome: Mapped[str] = mapped_column(String(30))
    error_code: Mapped[str | None] = mapped_column(String(100))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
