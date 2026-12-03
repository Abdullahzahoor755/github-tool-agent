from __future__ import annotations

from typing import Protocol

from github_tool_agent.application.ports.repositories import (
    AcquisitionEvidenceRepository,
    AcquisitionRepository,
    AuditRepository,
    BuildArtifactRepository,
    BuildCacheRepository,
    BuildEvidenceRepository,
    BuildJobRepository,
    BuildPlanRepository,
    DiscoveryRepository,
    DomainEventRepository,
    InspectionRepository,
    RegisteredToolRepository,
    RepositorySnapshotRepository,
    SandboxImageRepository,
    SandboxRepository,
    SourceArtifactRepository,
)
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    AuditEventId,
    CorrelationId,
    ExecutionId,
    Timestamp,
    ToolId,
)


class Clock(Protocol):
    def now(self) -> Timestamp: ...


class IdentifierGenerator(Protocol):
    def new_tool_id(self) -> ToolId: ...
    def new_acquisition_id(self) -> AcquisitionId: ...
    def new_audit_event_id(self) -> AuditEventId: ...
    def new_execution_id(self) -> ExecutionId: ...
    def new_correlation_id(self) -> CorrelationId: ...
    def new_snapshot_id(self) -> str: ...
    def new_source_artifact_id(self) -> str: ...
    def new_evidence_id(self) -> str: ...
    def new_discovery_id(self) -> str: ...
    def new_sandbox_id(self) -> str: ...
    def new_build_id(self) -> str: ...
    def new_build_plan_id(self) -> str: ...
    def new_build_artifact_id(self) -> str: ...
    def new_build_cache_id(self) -> str: ...
    def new_build_step_execution_id(self) -> str: ...


class UnitOfWork(Protocol):
    registered_tools: RegisteredToolRepository
    acquisitions: AcquisitionRepository
    audit_events: AuditRepository
    domain_events: DomainEventRepository
    repository_snapshots: RepositorySnapshotRepository
    source_artifacts: SourceArtifactRepository
    acquisition_evidence: AcquisitionEvidenceRepository
    discoveries: DiscoveryRepository
    inspections: InspectionRepository
    sandboxes: SandboxRepository
    sandbox_images: SandboxImageRepository
    build_jobs: BuildJobRepository
    build_plans: BuildPlanRepository
    build_artifacts: BuildArtifactRepository
    build_evidence: BuildEvidenceRepository
    build_cache: BuildCacheRepository

    def __enter__(self) -> UnitOfWork: ...
    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None: ...
    def begin(self) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
