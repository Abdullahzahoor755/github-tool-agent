from __future__ import annotations

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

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
from github_tool_agent.domain.shared.errors import PersistenceError
from github_tool_agent.infrastructure.persistence.sqlalchemy.build_repositories import (
    SqlAlchemyBuildArtifactRepository,
    SqlAlchemyBuildCacheRepository,
    SqlAlchemyBuildEvidenceRepository,
    SqlAlchemyBuildJobRepository,
    SqlAlchemyBuildPlanRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.phase2_repositories import (
    SqlAlchemyAcquisitionEvidenceRepository,
    SqlAlchemyRepositorySnapshotRepository,
    SqlAlchemySourceArtifactRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
    SqlAlchemyDiscoveryRepository,
    SqlAlchemyInspectionRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import (
    SqlAlchemyAcquisitionRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyDomainEventRepository,
    SqlAlchemyRegisteredToolRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.sandbox_repositories import (
    SqlAlchemySandboxImageRepository,
    SqlAlchemySandboxRepository,
)


class SqlAlchemyUnitOfWork:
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

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self.session_factory = session_factory
        self.session: Session | None = None

    def __enter__(self) -> SqlAlchemyUnitOfWork:
        self.session = self.session_factory()
        self.registered_tools = SqlAlchemyRegisteredToolRepository(self.session)
        self.acquisitions = SqlAlchemyAcquisitionRepository(self.session)
        self.audit_events = SqlAlchemyAuditRepository(self.session)
        self.domain_events = SqlAlchemyDomainEventRepository(self.session)
        self.repository_snapshots = SqlAlchemyRepositorySnapshotRepository(self.session)
        self.source_artifacts = SqlAlchemySourceArtifactRepository(self.session)
        self.acquisition_evidence = SqlAlchemyAcquisitionEvidenceRepository(self.session)
        self.discoveries = SqlAlchemyDiscoveryRepository(self.session)
        self.inspections = SqlAlchemyInspectionRepository(self.session)
        self.sandboxes = SqlAlchemySandboxRepository(self.session)
        self.sandbox_images = SqlAlchemySandboxImageRepository(self.session)
        self.build_jobs = SqlAlchemyBuildJobRepository(self.session)
        self.build_plans = SqlAlchemyBuildPlanRepository(self.session)
        self.build_artifacts = SqlAlchemyBuildArtifactRepository(self.session)
        self.build_evidence = SqlAlchemyBuildEvidenceRepository(self.session)
        self.build_cache = SqlAlchemyBuildCacheRepository(self.session)
        self.begin()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self.session is None:
            return
        if exc_type is not None:
            self.rollback()
        self.session.close()

    def begin(self) -> None:
        if self.session is None:
            raise PersistenceError("Unit of work is not active.")

    def commit(self) -> None:
        if self.session is None:
            raise PersistenceError("Unit of work is not active.")
        try:
            self.session.commit()
        except SQLAlchemyError as error:
            self.session.rollback()
            raise PersistenceError(
                "Database transaction failed.", details={"type": type(error).__name__}
            ) from error

    def rollback(self) -> None:
        if self.session is not None:
            self.session.rollback()
