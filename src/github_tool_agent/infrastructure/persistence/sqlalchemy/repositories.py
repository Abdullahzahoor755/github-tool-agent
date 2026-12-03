from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from github_tool_agent.domain.acquisition.lifecycle import AcquisitionStage
from github_tool_agent.domain.acquisition.models import AcquisitionSession
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    AuditEventId,
    CommitSha,
    ContentDigest,
    CorrelationId,
    ImageDigest,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    SemanticVersion,
    Timestamp,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionSessionModel,
    AuditEventModel,
    DomainEventModel,
    RegisteredToolModel,
)


def _ts(value: datetime | None) -> Timestamp | None:
    return Timestamp(value.replace(tzinfo=value.tzinfo or UTC)) if value else None


def _required_ts(value: datetime) -> Timestamp:
    return Timestamp(value.replace(tzinfo=value.tzinfo or UTC))


class SqlAlchemyRegisteredToolRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, tool: RegisteredTool) -> None:
        self.session.add(self._to_model(tool))

    def get_by_id(self, tool_id: ToolId) -> RegisteredTool | None:
        model = self.session.get(RegisteredToolModel, str(tool_id))
        return self._to_domain(model) if model else None

    def get_by_repository_and_commit(
        self, url: RepositoryUrl, commit: str
    ) -> RegisteredTool | None:
        model = self.session.scalar(
            select(RegisteredToolModel).where(
                RegisteredToolModel.repository_url == str(url),
                RegisteredToolModel.commit_sha == commit,
            )
        )
        return self._to_domain(model) if model else None

    def get_active_by_name(self, name: str) -> RegisteredTool | None:
        model = self.session.scalar(
            select(RegisteredToolModel).where(
                RegisteredToolModel.name == name,
                RegisteredToolModel.status == ToolLifecycleStatus.ACTIVE.value,
            )
        )
        return self._to_domain(model) if model else None

    def list_by_status(self, status: ToolLifecycleStatus | None = None) -> Sequence[RegisteredTool]:
        stmt = select(RegisteredToolModel).order_by(RegisteredToolModel.created_at)
        if status:
            stmt = stmt.where(RegisteredToolModel.status == status.value)
        return [self._to_domain(row) for row in self.session.scalars(stmt)]

    def exists_by_content_digest(self, digest: ContentDigest) -> bool:
        return (
            self.session.scalar(
                select(RegisteredToolModel.id).where(
                    RegisteredToolModel.content_digest == str(digest)
                )
            )
            is not None
        )

    def save(self, tool: RegisteredTool) -> None:
        model = self.session.get(RegisteredToolModel, str(tool.tool_id))
        if model is None:
            self.add(tool)
            return
        for key, value in self._values(tool).items():
            setattr(model, key, value)

    @staticmethod
    def _values(t: RegisteredTool) -> dict[str, object]:
        return {
            "name": str(t.name),
            "description": t.description,
            "repository_url": str(t.repository_url),
            "owner": str(t.owner),
            "repository_name": str(t.repository_name),
            "commit_sha": str(t.commit_sha),
            "status": t.status.value,
            "detected_runtime": t.detected_runtime,
            "declared_version": str(t.declared_version) if t.declared_version else None,
            "license": str(t.license),
            "content_digest": str(t.content_digest),
            "image_digest": str(t.image_digest) if t.image_digest else None,
            "created_at": t.created_at.value,
            "updated_at": t.updated_at.value,
            "verification_at": t.verification_at.value if t.verification_at else None,
            "verification_expiry": t.verification_expiry.value if t.verification_expiry else None,
            "risk": t.risk.value,
            "failure_reason": t.failure_reason,
            "tool_metadata": t.metadata,
            "correlation_id": str(t.correlation_id),
        }

    @classmethod
    def _to_model(cls, t: RegisteredTool) -> RegisteredToolModel:
        return RegisteredToolModel(id=str(t.tool_id), revision=t.revision, **cls._values(t))

    @staticmethod
    def _to_domain(m: RegisteredToolModel) -> RegisteredTool:
        return RegisteredTool(
            tool_id=ToolId(m.id),
            name=ToolName(m.name),
            description=m.description,
            repository_url=RepositoryUrl(m.repository_url),
            owner=RepositoryOwner(m.owner),
            repository_name=RepositoryName(m.repository_name),
            commit_sha=CommitSha(m.commit_sha),
            status=ToolLifecycleStatus(m.status),
            detected_runtime=m.detected_runtime,
            declared_version=SemanticVersion(m.declared_version) if m.declared_version else None,
            license=LicenseIdentifier(m.license),
            content_digest=ContentDigest(m.content_digest),
            image_digest=ImageDigest(m.image_digest) if m.image_digest else None,
            created_at=_required_ts(m.created_at),
            updated_at=_required_ts(m.updated_at),
            verification_at=_ts(m.verification_at),
            verification_expiry=_ts(m.verification_expiry),
            risk=RiskLevel(m.risk),
            failure_reason=m.failure_reason,
            metadata=m.tool_metadata,
            correlation_id=CorrelationId(m.correlation_id),
            revision=m.revision,
        )


class SqlAlchemyAcquisitionRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, a: AcquisitionSession) -> None:
        self.session.add(self._to_model(a))

    def get_by_id(self, acquisition_id: AcquisitionId) -> AcquisitionSession | None:
        model = self.session.get(AcquisitionSessionModel, str(acquisition_id))
        return self._to_domain(model) if model else None

    def save(self, a: AcquisitionSession) -> None:
        model = self.session.get(AcquisitionSessionModel, str(a.acquisition_id))
        if model is None:
            self.add(a)
            return
        for key, value in self._values(a).items():
            setattr(model, key, value)

    def list_incomplete(self) -> Sequence[AcquisitionSession]:
        terminal = [
            x.value
            for x in (
                AcquisitionStage.COMPLETED,
                AcquisitionStage.FAILED,
                AcquisitionStage.CANCELLED,
            )
        ]
        return [
            self._to_domain(x)
            for x in self.session.scalars(
                select(AcquisitionSessionModel).where(
                    AcquisitionSessionModel.stage.not_in(terminal)
                )
            )
        ]

    @staticmethod
    def _values(a: AcquisitionSession) -> dict[str, object]:
        return {
            "requested_repository_url": str(a.requested_repository_url),
            "requested_capability": a.requested_capability,
            "requester_identity": a.requester_identity,
            "requested_at": a.requested_at.value,
            "stage": a.stage.value,
            "pinned_commit": str(a.pinned_commit) if a.pinned_commit else None,
            "associated_tool_id": str(a.associated_tool_id) if a.associated_tool_id else None,
            "failure_code": a.failure_code,
            "failure_message": a.failure_message,
            "started_at": a.started_at.value,
            "completed_at": a.completed_at.value if a.completed_at else None,
            "correlation_id": str(a.correlation_id),
            "attempt_count": a.attempt_count,
            "retryable": a.retryable,
            "failure_stage": a.failure_stage,
            "last_attempt_at": a.last_attempt_at.value if a.last_attempt_at else None,
        }

    @classmethod
    def _to_model(cls, a: AcquisitionSession) -> AcquisitionSessionModel:
        return AcquisitionSessionModel(
            id=str(a.acquisition_id), revision=a.revision, **cls._values(a)
        )

    @staticmethod
    def _to_domain(m: AcquisitionSessionModel) -> AcquisitionSession:
        return AcquisitionSession(
            acquisition_id=AcquisitionId(m.id),
            requested_repository_url=RepositoryUrl(m.requested_repository_url),
            requested_capability=m.requested_capability,
            requester_identity=m.requester_identity,
            requested_at=_required_ts(m.requested_at),
            stage=AcquisitionStage(m.stage),
            pinned_commit=CommitSha(m.pinned_commit) if m.pinned_commit else None,
            associated_tool_id=ToolId(m.associated_tool_id) if m.associated_tool_id else None,
            failure_code=m.failure_code,
            failure_message=m.failure_message,
            started_at=_required_ts(m.started_at),
            completed_at=_ts(m.completed_at),
            correlation_id=CorrelationId(m.correlation_id),
            revision=m.revision,
            attempt_count=m.attempt_count,
            retryable=m.retryable,
            failure_stage=m.failure_stage,
            last_attempt_at=_ts(m.last_attempt_at),
        )


class SqlAlchemyAuditRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def append(self, e: AuditEvent) -> None:
        self.session.add(
            AuditEventModel(
                id=str(e.event_id),
                correlation_id=str(e.correlation_id),
                causation_id=e.causation_id,
                actor_type=e.actor_type.value,
                actor_identifier=e.actor_identifier,
                action=e.action,
                resource_type=e.resource_type,
                resource_identifier=e.resource_identifier,
                timestamp=e.timestamp.value,
                outcome=e.outcome.value,
                event_metadata=e.metadata,
                error_code=e.error_code,
                error_message=e.error_message,
            )
        )

    def list_by_correlation_id(self, correlation_id: str) -> Sequence[AuditEvent]:
        return [
            self._domain(x)
            for x in self.session.scalars(
                select(AuditEventModel).where(AuditEventModel.correlation_id == correlation_id)
            )
        ]

    def list_by_resource(self, resource_type: str, resource_id: str) -> Sequence[AuditEvent]:
        return [
            self._domain(x)
            for x in self.session.scalars(
                select(AuditEventModel).where(
                    AuditEventModel.resource_type == resource_type,
                    AuditEventModel.resource_identifier == resource_id,
                )
            )
        ]

    @staticmethod
    def _domain(m: AuditEventModel) -> AuditEvent:
        return AuditEvent(
            AuditEventId(m.id),
            CorrelationId(m.correlation_id),
            ActorType(m.actor_type),
            m.actor_identifier,
            m.action,
            m.resource_type,
            m.resource_identifier,
            _required_ts(m.timestamp),
            AuditOutcome(m.outcome),
            m.causation_id,
            m.event_metadata,
            m.error_code,
            m.error_message,
        )


class SqlAlchemyDomainEventRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def append_many(self, events: Sequence[DomainEvent]) -> None:
        for e in events:
            self.session.add(
                DomainEventModel(
                    id=uuid4().hex,
                    name=e.name,
                    aggregate_type=e.aggregate_type,
                    aggregate_id=e.aggregate_id,
                    occurred_at=e.occurred_at.value,
                    correlation_id=str(e.correlation_id),
                    payload=e.payload,
                    published=False,
                )
            )

    def list_unpublished(self) -> Sequence[DomainEvent]:
        return [
            DomainEvent(
                m.name,
                m.aggregate_type,
                m.aggregate_id,
                _required_ts(m.occurred_at),
                CorrelationId(m.correlation_id),
                m.payload,
            )
            for m in self.session.scalars(
                select(DomainEventModel).where(DomainEventModel.published.is_(False))
            )
        ]

    def mark_published(self, event_ids: Sequence[str]) -> None:
        self.session.execute(
            update(DomainEventModel)
            .where(DomainEventModel.id.in_(event_ids))
            .values(published=True)
        )
