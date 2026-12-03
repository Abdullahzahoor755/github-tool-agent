from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    CpuLimit,
    FailureCode,
    FileDescriptorLimit,
    ImageDigest,
    MemoryLimit,
    NetworkMode,
    PidLimit,
    RootFilesystemMode,
    RuntimeBackend,
    RuntimeEvidence,
    RuntimeImage,
    RuntimeInstanceId,
    SandboxLifetime,
    SandboxPolicyId,
    SandboxPolicyVersion,
    SandboxSession,
    SandboxSessionId,
    SandboxUser,
    TemporaryStorageLimit,
    WorkspaceIdentifier,
)
from github_tool_agent.domain.shared.value_objects import CorrelationId
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    SandboxRuntimeEvidenceModel,
    SandboxRuntimeImageModel,
    SandboxSessionModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import _required_ts, _ts


class SqlAlchemySandboxRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, sandbox: SandboxSession) -> None:
        self.session.add(SandboxSessionModel(id=str(sandbox.sandbox_id), **self._values(sandbox)))

    def save(self, sandbox: SandboxSession) -> None:
        model = self.session.get(SandboxSessionModel, str(sandbox.sandbox_id))
        if model is None:
            self.add(sandbox)
            return
        for key, value in self._values(sandbox).items():
            setattr(model, key, value)

    def get_by_id(self, sandbox_id: str) -> SandboxSession | None:
        model = self.session.get(SandboxSessionModel, sandbox_id)
        return self._domain(model) if model else None

    def get_by_idempotency_key(self, key: str) -> SandboxSession | None:
        model = self.session.scalar(
            select(SandboxSessionModel).where(SandboxSessionModel.idempotency_key == key)
        )
        return self._domain(model) if model else None

    def list_all(self) -> list[SandboxSession]:
        return [self._domain(row) for row in self.session.scalars(select(SandboxSessionModel))]

    def list_active(self) -> list[SandboxSession]:
        terminal = (SandboxState.DESTROYED.value, SandboxState.POLICY_BLOCKED.value)
        return [
            self._domain(row)
            for row in self.session.scalars(
                select(SandboxSessionModel).where(SandboxSessionModel.state.not_in(terminal))
            )
        ]

    def add_evidence(self, sandbox_id: str, evidence: RuntimeEvidence) -> None:
        self.session.add(
            SandboxRuntimeEvidenceModel(
                sandbox_session_id=sandbox_id,
                evidence_type=evidence.evidence_type,
                expected_value=evidence.expected_value,
                actual_value=evidence.actual_value,
                passed=evidence.passed,
                captured_at=evidence.captured_at.value,
                schema_version=evidence.schema_version,
            )
        )

    def list_evidence(self, sandbox_id: str) -> list[RuntimeEvidence]:
        rows = self.session.scalars(
            select(SandboxRuntimeEvidenceModel).where(
                SandboxRuntimeEvidenceModel.sandbox_session_id == sandbox_id
            )
        )
        return [
            RuntimeEvidence(
                row.evidence_type,
                row.expected_value,
                row.actual_value,
                row.passed,
                _required_ts(row.captured_at),
                row.schema_version,
            )
            for row in rows
        ]

    @staticmethod
    def _values(s: SandboxSession) -> dict[str, object]:
        return {
            "tool_id": s.tool_id,
            "source_artifact_id": s.source_artifact_id,
            "inspection_report_id": s.inspection_report_id,
            "policy_id": str(s.policy_id),
            "policy_version": str(s.policy_version),
            "runtime_backend": s.runtime_backend.value,
            "runtime_instance_id": str(s.runtime_instance_id) if s.runtime_instance_id else None,
            "base_image_reference": str(s.base_image_reference),
            "base_image_digest": str(s.base_image_digest),
            "state": s.state.value,
            "network_mode": s.network_mode.value,
            "root_filesystem_mode": s.root_filesystem_mode.value,
            "effective_uid": s.effective_user.uid,
            "effective_gid": s.effective_user.gid,
            "cpu_limit": float(s.cpu_limit.value),
            "memory_limit_bytes": int(s.memory_limit.value),
            "pid_limit": int(s.process_limit.value),
            "file_descriptor_limit": int(s.file_descriptor_limit.value),
            "temporary_storage_limit": int(s.temporary_storage_limit.value),
            "lifetime_seconds": int(s.lifetime.value),
            "workspace_identifier": str(s.workspace_identifier),
            "idempotency_key": s.idempotency_key,
            "request_fingerprint": s.request_fingerprint,
            "correlation_id": str(s.correlation_id),
            "labels": s.labels,
            "failure_code": str(s.failure_code) if s.failure_code else None,
            "failure_stage": s.failure_stage,
            "failure_message": s.failure_message,
            "retryable": s.retryable,
            "created_at": s.created_at.value,
            "updated_at": s.updated_at.value,
            "ready_at": s.ready_at.value if s.ready_at else None,
            "stopped_at": s.stopped_at.value if s.stopped_at else None,
            "destroyed_at": s.destroyed_at.value if s.destroyed_at else None,
            "revision": s.revision,
        }

    @staticmethod
    def _domain(m: SandboxSessionModel) -> SandboxSession:
        return SandboxSession(
            sandbox_id=SandboxSessionId(m.id),
            tool_id=m.tool_id,
            source_artifact_id=m.source_artifact_id,
            inspection_report_id=m.inspection_report_id,
            runtime_backend=RuntimeBackend(m.runtime_backend),
            base_image_reference=BaseImageReference(m.base_image_reference),
            base_image_digest=ImageDigest(m.base_image_digest),
            policy_id=SandboxPolicyId(m.policy_id),
            policy_version=SandboxPolicyVersion(m.policy_version),
            workspace_identifier=WorkspaceIdentifier(m.workspace_identifier),
            network_mode=NetworkMode(m.network_mode),
            root_filesystem_mode=RootFilesystemMode(m.root_filesystem_mode),
            effective_user=SandboxUser(m.effective_uid, m.effective_gid),
            cpu_limit=CpuLimit(m.cpu_limit),
            memory_limit=MemoryLimit(m.memory_limit_bytes),
            process_limit=PidLimit(m.pid_limit),
            file_descriptor_limit=FileDescriptorLimit(m.file_descriptor_limit),
            temporary_storage_limit=TemporaryStorageLimit(m.temporary_storage_limit),
            lifetime=SandboxLifetime(m.lifetime_seconds),
            idempotency_key=m.idempotency_key,
            request_fingerprint=m.request_fingerprint,
            correlation_id=CorrelationId(m.correlation_id),
            created_at=_required_ts(m.created_at),
            updated_at=_required_ts(m.updated_at),
            state=SandboxState(m.state),
            runtime_instance_id=RuntimeInstanceId(m.runtime_instance_id)
            if m.runtime_instance_id
            else None,
            labels=m.labels,
            failure_code=FailureCode(m.failure_code) if m.failure_code else None,
            failure_stage=m.failure_stage,
            failure_message=m.failure_message,
            retryable=m.retryable,
            ready_at=_ts(m.ready_at),
            stopped_at=_ts(m.stopped_at),
            destroyed_at=_ts(m.destroyed_at),
            revision=m.revision,
        )


class SqlAlchemySandboxImageRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, image: RuntimeImage, policy_version: str) -> None:
        reference = image.reference.value
        registry = image.reference.registry
        without_registry = reference.split("/", 1)[1] if registry != "docker.io" else reference
        repository, separator, tag = without_registry.rpartition(":")
        if not separator:
            repository, tag = without_registry, "latest"
        identity = hashlib.sha256(
            f"{reference}:{image.architecture}:{image.digest}".encode()
        ).hexdigest()[:40]
        self.session.add(
            SandboxRuntimeImageModel(
                id=f"img_{identity}",
                registry_name=registry,
                repository=repository,
                tag=tag,
                digest=str(image.digest),
                architecture=image.architecture,
                operating_system=image.operating_system,
                trusted=True,
                policy_version=policy_version,
                resolved_at=image.resolved_at.value,
                last_verified_at=image.resolved_at.value,
            )
        )

    def get(self, reference: str, architecture: str) -> RuntimeImage | None:
        requested = BaseImageReference(reference)
        without_registry = (
            reference.split("/", 1)[1] if requested.registry != "docker.io" else reference
        )
        repository, separator, tag = without_registry.rpartition(":")
        if not separator:
            repository, tag = without_registry, "latest"
        model = self.session.scalar(
            select(SandboxRuntimeImageModel)
            .where(
                SandboxRuntimeImageModel.registry_name == requested.registry,
                SandboxRuntimeImageModel.repository == repository,
                SandboxRuntimeImageModel.tag == tag,
                SandboxRuntimeImageModel.architecture == architecture,
                SandboxRuntimeImageModel.trusted.is_(True),
            )
            .order_by(SandboxRuntimeImageModel.resolved_at.desc())
        )
        return self._domain(model, requested) if model else None

    def list_all(self) -> list[RuntimeImage]:
        return [
            self._domain(
                row,
                BaseImageReference(
                    f"{'' if row.registry_name == 'docker.io' else row.registry_name + '/'}"
                    f"{row.repository}:{row.tag}"
                ),
            )
            for row in self.session.scalars(select(SandboxRuntimeImageModel))
        ]

    @staticmethod
    def _domain(model: SandboxRuntimeImageModel, reference: BaseImageReference) -> RuntimeImage:
        return RuntimeImage(
            reference,
            ImageDigest(model.digest),
            model.architecture,
            model.operating_system,
            _required_ts(model.resolved_at),
        )
