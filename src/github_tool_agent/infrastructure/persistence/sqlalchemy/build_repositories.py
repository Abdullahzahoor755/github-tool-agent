from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from github_tool_agent.domain.build.lifecycle import TERMINAL_BUILD_STATES, BuildState
from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    ArtifactVerificationState,
    BuildApproval,
    BuildArtifact,
    BuildCacheEntry,
    BuildCacheKind,
    BuildCleanupRecord,
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
    BuildLogRecord,
    BuildNetworkMode,
    BuildPlan,
    BuildPolicyDecision,
    BuildResourceEvidence,
    BuildRuntime,
    BuildStep,
    BuildStepExecution,
    BuildStrategy,
    CacheVerificationState,
    DependencyRecord,
    PolicyDecisionKind,
    ReproducibilityClass,
    RuntimeDetection,
)
from github_tool_agent.domain.shared.errors import PersistenceError
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    BuildArtifactModel,
    BuildCacheEntryModel,
    BuildCleanupRecordModel,
    BuildDependencyRecordModel,
    BuildFailureModel,
    BuildJobModel,
    BuildLogModel,
    BuildPlanModel,
    BuildPlanStepModel,
    BuildPolicyDecisionModel,
    BuildResourceEvidenceModel,
    BuildRuntimeDetectionModel,
    BuildStepExecutionModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import _required_ts, _ts


class SqlAlchemyBuildJobRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, job: BuildJob) -> None:
        if job.revision != 1:
            raise PersistenceError("New build jobs must start at revision one.")
        self.session.add(BuildJobModel(id=job.job_id, **self._values(job)))

    def save(self, job: BuildJob) -> None:
        model = self.session.get(BuildJobModel, job.job_id)
        if model is None:
            self.add(job)
            return
        if job.revision != model.revision:
            raise PersistenceError("Build job was changed by another transaction.")
        for key, value in self._values(job).items():
            setattr(model, key, value)
        self.session.flush()
        job.revision = model.revision

    def get_by_id(self, job_id: str) -> BuildJob | None:
        model = self.session.get(BuildJobModel, job_id)
        return self._domain(model) if model else None

    def get_by_idempotency_key(self, key: str) -> BuildJob | None:
        model = self.session.scalar(
            select(BuildJobModel).where(BuildJobModel.idempotency_key == key)
        )
        return self._domain(model) if model else None

    def list_all(self) -> list[BuildJob]:
        statement = select(BuildJobModel).order_by(BuildJobModel.created_at)
        return [self._domain(row) for row in self.session.scalars(statement)]

    def list_by_state(self, state: BuildState | None = None) -> list[BuildJob]:
        statement = select(BuildJobModel).order_by(BuildJobModel.created_at)
        if state is not None:
            statement = statement.where(BuildJobModel.state == state.value)
        return [self._domain(row) for row in self.session.scalars(statement)]

    def list_active(self) -> list[BuildJob]:
        terminal = tuple(state.value for state in TERMINAL_BUILD_STATES)
        statement = (
            select(BuildJobModel)
            .where(BuildJobModel.state.not_in(terminal))
            .order_by(BuildJobModel.created_at)
        )
        return [self._domain(row) for row in self.session.scalars(statement)]

    @staticmethod
    def _values(job: BuildJob) -> dict[str, object]:
        return {
            "tool_id": job.tool_id,
            "source_artifact_id": job.source_artifact_id,
            "inspection_report_id": job.inspection_report_id,
            "repository_snapshot_id": job.repository_snapshot_id,
            "plan_id": job.plan_id,
            "sandbox_id": job.sandbox_id,
            "parent_job_id": job.parent_job_id,
            "commit_sha": job.commit_sha,
            "source_digest": job.source_digest,
            "state": job.state.value,
            "attempt": job.attempt,
            "idempotency_key": job.idempotency_key,
            "request_fingerprint": job.request_fingerprint,
            "creator": job.creator,
            "correlation_id": str(job.correlation_id),
            "policy_decision": job.policy_decision.value if job.policy_decision else None,
            "failure_code": job.failure_code,
            "failure_stage": job.failure_stage,
            "failure_message": job.failure_message,
            "retryable": job.retryable,
            "created_at": job.created_at.value,
            "updated_at": job.updated_at.value,
            "started_at": job.started_at.value if job.started_at else None,
            "completed_at": job.completed_at.value if job.completed_at else None,
            "revision": job.revision,
        }

    @staticmethod
    def _domain(model: BuildJobModel) -> BuildJob:
        return BuildJob(
            job_id=model.id,
            tool_id=model.tool_id,
            source_artifact_id=model.source_artifact_id,
            inspection_report_id=model.inspection_report_id,
            commit_sha=model.commit_sha,
            source_digest=model.source_digest,
            state=BuildState(model.state),
            attempt=model.attempt,
            idempotency_key=model.idempotency_key,
            request_fingerprint=model.request_fingerprint,
            creator=model.creator,
            correlation_id=CorrelationId(model.correlation_id),
            created_at=_required_ts(model.created_at),
            updated_at=_required_ts(model.updated_at),
            plan_id=model.plan_id,
            sandbox_id=model.sandbox_id,
            policy_decision=PolicyDecisionKind(model.policy_decision)
            if model.policy_decision
            else None,
            failure_code=model.failure_code,
            failure_stage=model.failure_stage,
            failure_message=model.failure_message,
            retryable=model.retryable,
            started_at=_ts(model.started_at),
            completed_at=_ts(model.completed_at),
            parent_job_id=model.parent_job_id,
            repository_snapshot_id=model.repository_snapshot_id,
            revision=model.revision,
        )


class SqlAlchemyBuildPlanRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, plan: BuildPlan, created_at: Timestamp | None = None) -> None:
        self.session.add(
            BuildPlanModel(
                id=plan.plan_id,
                source_digest=plan.source_digest,
                commit_sha=plan.commit_sha,
                runtime=plan.runtime.value,
                runtime_version=plan.runtime_version,
                base_image=plan.base_image,
                base_image_digest=plan.base_image_digest,
                strategy=plan.strategy.value,
                ecosystem=plan.ecosystem,
                manifests=list(plan.manifests),
                lockfiles=list(plan.lockfiles),
                source_directory=plan.source_directory,
                build_directory=plan.build_directory,
                input_directory=plan.input_directory,
                output_directory=plan.output_directory,
                cache_directory=plan.cache_directory,
                log_directory=plan.log_directory,
                allowed_registries=list(plan.allowed_registries),
                allowed_git_hosts=list(plan.allowed_git_hosts),
                environment_names=list(plan.environment_names),
                secret_references=list(plan.secret_references),
                artifact_declarations=[
                    {"path": item.path, "kind": item.kind.value, "required": item.required}
                    for item in plan.artifacts
                ],
                reproducibility=plan.reproducibility.value,
                risk_flags=list(plan.risk_flags),
                approval_required=plan.approval_required,
                schema_version=plan.schema_version,
                policy_version=plan.policy_version,
                detector_version=plan.detector_version,
                agent_version=plan.agent_version,
                architecture=plan.architecture,
                resource_limits=dict(plan.resource_limits),
                digest=plan.digest,
                created_at=(created_at.value if created_at else datetime.now(UTC)),
            )
        )
        self.session.flush()
        for position, step in enumerate(plan.steps):
            self.session.add(
                BuildPlanStepModel(
                    plan_id=plan.plan_id,
                    position=position,
                    step_id=step.step_id,
                    executable_id=step.executable_id,
                    argv=list(step.argv),
                    working_directory=step.working_directory,
                    environment_names=list(step.environment_names),
                    network_mode=step.network_mode.value,
                    timeout_seconds=step.timeout_seconds,
                    declared_outputs=list(step.declared_outputs),
                    step_type=step.step_type,
                    filesystem_permissions=list(step.filesystem_permissions),
                    expected_exit_codes=list(step.expected_exit_codes),
                    log_policy=step.log_policy,
                    retry_policy=step.retry_policy,
                )
            )

    def get_by_id(self, plan_id: str) -> BuildPlan | None:
        model = self.session.get(BuildPlanModel, plan_id)
        return self._domain(model) if model else None

    def get_by_digest(self, digest: str) -> BuildPlan | None:
        model = self.session.scalar(select(BuildPlanModel).where(BuildPlanModel.digest == digest))
        return self._domain(model) if model else None

    def add_runtime_detection(
        self, plan_id: str, detection: RuntimeDetection, captured_at: Timestamp
    ) -> None:
        self.session.add(
            BuildRuntimeDetectionModel(
                plan_id=plan_id,
                primary_runtime=detection.primary_runtime.value
                if detection.primary_runtime
                else None,
                detected_runtimes=[runtime.value for runtime in detection.detected_runtimes],
                manifest_paths=list(detection.manifest_paths),
                lockfile_paths=list(detection.lockfile_paths),
                manifest_digests=[list(item) for item in detection.manifest_digests],
                reasons=list(detection.reasons),
                ambiguous=detection.ambiguous,
                detector_version=detection.detector_version,
                runtime_constraints=[list(item) for item in detection.runtime_constraints],
                captured_at=captured_at.value,
            )
        )

    def get_runtime_detection(self, plan_id: str) -> RuntimeDetection | None:
        model = self.session.scalar(
            select(BuildRuntimeDetectionModel).where(BuildRuntimeDetectionModel.plan_id == plan_id)
        )
        if model is None:
            return None
        return RuntimeDetection(
            BuildRuntime(model.primary_runtime) if model.primary_runtime else None,
            tuple(BuildRuntime(item) for item in model.detected_runtimes),
            tuple(model.manifest_paths),
            tuple(model.lockfile_paths),
            tuple((str(item[0]), str(item[1])) for item in model.manifest_digests),
            tuple(model.reasons),
            model.ambiguous,
            model.detector_version,
            tuple((str(item[0]), str(item[1])) for item in model.runtime_constraints),
        )

    def add_dependencies(self, plan_id: str, dependencies: Sequence[DependencyRecord]) -> None:
        for position, dependency in enumerate(dependencies):
            self.session.add(
                BuildDependencyRecordModel(
                    plan_id=plan_id,
                    position=position,
                    ecosystem=dependency.ecosystem,
                    name=dependency.name,
                    version=dependency.version,
                    source=dependency.source,
                    direct=dependency.direct,
                    risk_flags=list(dependency.risk_flags),
                )
            )

    def list_dependencies(self, plan_id: str) -> list[DependencyRecord]:
        statement = (
            select(BuildDependencyRecordModel)
            .where(BuildDependencyRecordModel.plan_id == plan_id)
            .order_by(BuildDependencyRecordModel.position)
        )
        return [
            DependencyRecord(
                row.ecosystem,
                row.name,
                row.version,
                row.source,
                row.direct,
                tuple(row.risk_flags),
            )
            for row in self.session.scalars(statement)
        ]

    def record_policy_decision(
        self,
        job_id: str,
        plan_id: str | None,
        decision: BuildPolicyDecision,
        decided_at: Timestamp,
        approval: BuildApproval | None = None,
    ) -> None:
        self.session.add(
            BuildPolicyDecisionModel(
                job_id=job_id,
                plan_id=plan_id,
                decision=decision.decision.value,
                reasons=list(decision.reasons),
                warnings=list(decision.warnings),
                policy_version=decision.policy_version,
                requires_approval=decision.requires_approval,
                approver=approval.approver if approval else None,
                decided_at=(approval.decided_at.value if approval else decided_at.value),
                scope=approval.scope if approval else None,
                expires_at=approval.expires_at.value if approval and approval.expires_at else None,
            )
        )

    def list_policy_decisions(self, job_id: str) -> list[BuildPolicyDecision]:
        statement = (
            select(BuildPolicyDecisionModel)
            .where(BuildPolicyDecisionModel.job_id == job_id)
            .order_by(BuildPolicyDecisionModel.decided_at)
        )
        return [
            BuildPolicyDecision(
                PolicyDecisionKind(row.decision),
                tuple(row.reasons),
                tuple(row.warnings),
                row.policy_version,
                row.requires_approval,
                _required_ts(row.decided_at),
            )
            for row in self.session.scalars(statement)
        ]

    def _domain(self, model: BuildPlanModel) -> BuildPlan:
        step_statement = (
            select(BuildPlanStepModel)
            .where(BuildPlanStepModel.plan_id == model.id)
            .order_by(BuildPlanStepModel.position)
        )
        steps = tuple(
            BuildStep(
                row.step_id,
                row.executable_id,
                tuple(row.argv),
                row.working_directory,
                tuple(row.environment_names),
                BuildNetworkMode(row.network_mode),
                row.timeout_seconds,
                tuple(row.declared_outputs),
                row.step_type,
                tuple(row.filesystem_permissions),
                tuple(row.expected_exit_codes),
                row.log_policy,
                row.retry_policy,
            )
            for row in self.session.scalars(step_statement)
        )
        plan = BuildPlan(
            plan_id=model.id,
            source_digest=model.source_digest,
            commit_sha=model.commit_sha,
            runtime=BuildRuntime(model.runtime),
            runtime_version=model.runtime_version,
            base_image=model.base_image,
            base_image_digest=model.base_image_digest,
            strategy=BuildStrategy(model.strategy),
            ecosystem=model.ecosystem,
            manifests=tuple(model.manifests),
            lockfiles=tuple(model.lockfiles),
            steps=steps,
            source_directory=model.source_directory,
            build_directory=model.build_directory,
            input_directory=model.input_directory,
            output_directory=model.output_directory,
            cache_directory=model.cache_directory,
            log_directory=model.log_directory,
            allowed_registries=tuple(model.allowed_registries),
            allowed_git_hosts=tuple(model.allowed_git_hosts),
            environment_names=tuple(model.environment_names),
            secret_references=tuple(model.secret_references),
            artifacts=tuple(
                ArtifactDeclaration(
                    str(item["path"]),
                    ArtifactKind(str(item["kind"])),
                    bool(item["required"]),
                )
                for item in model.artifact_declarations
            ),
            reproducibility=ReproducibilityClass(model.reproducibility),
            risk_flags=tuple(model.risk_flags),
            approval_required=model.approval_required,
            schema_version=model.schema_version,
            policy_version=model.policy_version,
            detector_version=model.detector_version,
            agent_version=model.agent_version,
            architecture=model.architecture,
            resource_limits=tuple(sorted(model.resource_limits.items())),
        )
        if plan.digest != model.digest:
            raise PersistenceError("Persisted build plan digest does not match its contents.")
        return plan


class SqlAlchemyBuildArtifactRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, artifact: BuildArtifact) -> None:
        self.session.add(
            BuildArtifactModel(
                id=artifact.artifact_id,
                job_id=artifact.job_id,
                relative_path=artifact.relative_path,
                kind=artifact.kind.value,
                digest=artifact.digest,
                size_bytes=artifact.size_bytes,
                media_type=artifact.media_type,
                executable=artifact.executable,
                detected_format=artifact.detected_format,
                structurally_verified=artifact.structurally_verified,
                verification_state=artifact.verification_state.value,
                provenance=[list(item) for item in artifact.provenance],
                created_at=artifact.created_at.value,
            )
        )

    def get_by_id(self, artifact_id: str) -> BuildArtifact | None:
        model = self.session.get(BuildArtifactModel, artifact_id)
        return self._domain(model) if model else None

    def list_by_job(self, job_id: str) -> list[BuildArtifact]:
        statement = (
            select(BuildArtifactModel)
            .where(BuildArtifactModel.job_id == job_id)
            .order_by(BuildArtifactModel.relative_path)
        )
        return [self._domain(row) for row in self.session.scalars(statement)]

    @staticmethod
    def _domain(model: BuildArtifactModel) -> BuildArtifact:
        return BuildArtifact(
            model.id,
            model.job_id,
            model.relative_path,
            ArtifactKind(model.kind),
            model.digest,
            model.size_bytes,
            model.media_type,
            model.structurally_verified,
            _required_ts(model.created_at),
            model.executable,
            model.detected_format,
            ArtifactVerificationState(model.verification_state),
            tuple((str(key), str(value)) for key, value in model.provenance),
        )


class SqlAlchemyBuildEvidenceRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def append(self, job_id: str, evidence: BuildEvidence) -> None:
        self.session.add(
            BuildResourceEvidenceModel(
                job_id=job_id,
                step_execution_id=None,
                evidence_type=evidence.evidence_type,
                value=evidence.value,
                peak_memory_bytes=None,
                cpu_time_ms=None,
                wall_time_ms=None,
                process_count=None,
                disk_written_bytes=None,
                network_bytes=None,
                exit_code=None,
                oom_killed=None,
                timed_out=None,
                captured_at=evidence.captured_at.value,
                schema_version=evidence.schema_version,
            )
        )

    def list_by_job(self, job_id: str) -> list[BuildEvidence]:
        statement = (
            select(BuildResourceEvidenceModel)
            .where(
                BuildResourceEvidenceModel.job_id == job_id,
                BuildResourceEvidenceModel.peak_memory_bytes.is_(None),
            )
            .order_by(BuildResourceEvidenceModel.captured_at)
        )
        return [
            BuildEvidence(
                row.evidence_type,
                row.value,
                _required_ts(row.captured_at),
                row.schema_version,
            )
            for row in self.session.scalars(statement)
        ]

    def add_step_execution(self, execution: BuildStepExecution) -> None:
        step = self._plan_step(execution.job_id, execution.step_id)
        self.session.add(
            BuildStepExecutionModel(
                id=execution.execution_id,
                job_id=execution.job_id,
                plan_step_id=step.id,
                **self._step_values(execution),
            )
        )

    def save_step_execution(self, execution: BuildStepExecution) -> None:
        model = self.session.get(BuildStepExecutionModel, execution.execution_id)
        if model is None:
            self.add_step_execution(execution)
            return
        for key, value in self._step_values(execution).items():
            setattr(model, key, value)

    def list_step_executions(self, job_id: str) -> list[BuildStepExecution]:
        statement = (
            select(BuildStepExecutionModel)
            .where(BuildStepExecutionModel.job_id == job_id)
            .order_by(BuildStepExecutionModel.started_at)
        )
        return [self._step_domain(row) for row in self.session.scalars(statement)]

    def append_log(self, record: BuildLogRecord) -> None:
        self.session.add(
            BuildLogModel(
                job_id=record.job_id,
                step_execution_id=record.step_execution_id,
                stream=record.stream,
                sequence=record.sequence,
                sanitized_text=record.sanitized_text,
                raw_digest=record.raw_digest,
                sanitized_digest=record.sanitized_digest,
                byte_count=record.byte_count,
                truncated=record.truncated,
                created_at=record.created_at.value,
            )
        )

    def list_logs(self, job_id: str) -> list[BuildLogRecord]:
        statement = (
            select(BuildLogModel)
            .where(BuildLogModel.job_id == job_id)
            .order_by(BuildLogModel.created_at, BuildLogModel.sequence)
        )
        return [
            BuildLogRecord(
                row.job_id,
                row.step_execution_id,
                row.stream,
                row.sequence,
                row.sanitized_text,
                row.raw_digest,
                row.sanitized_digest,
                row.byte_count,
                row.truncated,
                _required_ts(row.created_at),
            )
            for row in self.session.scalars(statement)
        ]

    def append_resource_evidence(self, evidence: BuildResourceEvidence) -> None:
        self.session.add(
            BuildResourceEvidenceModel(
                job_id=evidence.job_id,
                step_execution_id=evidence.step_execution_id,
                evidence_type="RESOURCE_USAGE",
                value="normalized",
                peak_memory_bytes=evidence.peak_memory_bytes,
                cpu_time_ms=evidence.cpu_time_ms,
                wall_time_ms=evidence.wall_time_ms,
                process_count=evidence.process_count,
                disk_written_bytes=evidence.disk_written_bytes,
                network_bytes=evidence.network_bytes,
                exit_code=evidence.exit_code,
                oom_killed=evidence.oom_killed,
                timed_out=evidence.timed_out,
                captured_at=evidence.captured_at.value,
                schema_version=evidence.schema_version,
            )
        )

    def list_resource_evidence(self, job_id: str) -> list[BuildResourceEvidence]:
        statement = (
            select(BuildResourceEvidenceModel)
            .where(
                BuildResourceEvidenceModel.job_id == job_id,
                BuildResourceEvidenceModel.peak_memory_bytes.is_not(None),
            )
            .order_by(BuildResourceEvidenceModel.captured_at)
        )
        rows = self.session.scalars(statement)
        return [
            BuildResourceEvidence(
                row.job_id,
                row.step_execution_id,
                int(row.peak_memory_bytes or 0),
                int(row.cpu_time_ms or 0),
                int(row.wall_time_ms or 0),
                int(row.process_count or 0),
                int(row.disk_written_bytes or 0),
                int(row.network_bytes or 0),
                row.exit_code,
                bool(row.oom_killed),
                bool(row.timed_out),
                _required_ts(row.captured_at),
                row.schema_version,
            )
            for row in rows
        ]

    def append_failure(self, failure: BuildFailureRecord) -> None:
        self.session.add(
            BuildFailureModel(
                job_id=failure.job_id,
                failure_code=failure.failure_code,
                failure_stage=failure.failure_stage,
                sanitized_message=failure.sanitized_message,
                retryable=failure.retryable,
                occurred_at=failure.occurred_at.value,
            )
        )

    def list_failures(self, job_id: str) -> list[BuildFailureRecord]:
        statement = (
            select(BuildFailureModel)
            .where(BuildFailureModel.job_id == job_id)
            .order_by(BuildFailureModel.occurred_at)
        )
        return [
            BuildFailureRecord(
                row.job_id,
                row.failure_code,
                row.failure_stage,
                row.sanitized_message,
                row.retryable,
                _required_ts(row.occurred_at),
            )
            for row in self.session.scalars(statement)
        ]

    def append_cleanup(self, cleanup: BuildCleanupRecord) -> None:
        self.session.add(
            BuildCleanupRecordModel(
                job_id=cleanup.job_id,
                sandbox_removed=cleanup.sandbox_removed,
                workspace_removed=cleanup.workspace_removed,
                artifacts_sealed=cleanup.artifacts_sealed,
                cache_released=cleanup.cache_released,
                outcome=cleanup.outcome,
                error_code=cleanup.error_code,
                occurred_at=cleanup.occurred_at.value,
            )
        )

    def list_cleanup(self, job_id: str) -> list[BuildCleanupRecord]:
        statement = (
            select(BuildCleanupRecordModel)
            .where(BuildCleanupRecordModel.job_id == job_id)
            .order_by(BuildCleanupRecordModel.occurred_at)
        )
        return [
            BuildCleanupRecord(
                row.job_id,
                row.sandbox_removed,
                row.workspace_removed,
                row.artifacts_sealed,
                row.cache_released,
                row.outcome,
                _required_ts(row.occurred_at),
                row.error_code,
            )
            for row in self.session.scalars(statement)
        ]

    def _plan_step(self, job_id: str, step_id: str) -> BuildPlanStepModel:
        job = self.session.get(BuildJobModel, job_id)
        if job is None or job.plan_id is None:
            raise PersistenceError("Build step execution requires a persisted job plan.")
        step = self.session.scalar(
            select(BuildPlanStepModel).where(
                BuildPlanStepModel.plan_id == job.plan_id,
                BuildPlanStepModel.step_id == step_id,
            )
        )
        if step is None:
            raise PersistenceError("Build step execution references an unknown trusted step.")
        return step

    @staticmethod
    def _step_values(execution: BuildStepExecution) -> dict[str, object]:
        return {
            "attempt": execution.attempt,
            "state": execution.state,
            "started_at": execution.started_at.value,
            "completed_at": execution.completed_at.value if execution.completed_at else None,
            "exit_code": execution.exit_code,
            "duration_ms": execution.duration_ms,
            "stdout_digest": execution.stdout_digest,
            "stderr_digest": execution.stderr_digest,
            "output_truncated": execution.output_truncated,
            "timed_out": execution.timed_out,
            "oom_killed": execution.oom_killed,
            "failure_code": execution.failure_code,
        }

    def _step_domain(self, model: BuildStepExecutionModel) -> BuildStepExecution:
        plan_step = self.session.get(BuildPlanStepModel, model.plan_step_id)
        if plan_step is None:
            raise PersistenceError("Build step execution has no trusted plan step.")
        return BuildStepExecution(
            model.id,
            model.job_id,
            plan_step.step_id,
            model.attempt,
            model.state,
            _required_ts(model.started_at),
            _ts(model.completed_at),
            model.exit_code,
            model.duration_ms,
            model.stdout_digest,
            model.stderr_digest,
            model.output_truncated,
            model.timed_out,
            model.oom_killed,
            model.failure_code,
        )


class SqlAlchemyBuildCacheRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, entry: BuildCacheEntry) -> None:
        if entry.revision != 1:
            raise PersistenceError("New build cache entries must start at revision one.")
        self.session.add(BuildCacheEntryModel(id=entry.cache_id, **self._values(entry)))

    def save(self, entry: BuildCacheEntry) -> None:
        model = self.session.get(BuildCacheEntryModel, entry.cache_id)
        if model is None:
            self.add(entry)
            return
        if entry.revision != model.revision:
            raise PersistenceError("Build cache entry was changed by another transaction.")
        for key, value in self._values(entry).items():
            setattr(model, key, value)
        self.session.flush()
        entry.revision = model.revision

    def get_by_key(self, cache_key: str, verified_only: bool = False) -> BuildCacheEntry | None:
        statement = select(BuildCacheEntryModel).where(BuildCacheEntryModel.cache_key == cache_key)
        if verified_only:
            statement = statement.where(
                BuildCacheEntryModel.verification_state == CacheVerificationState.VERIFIED.value
            )
        model = self.session.scalar(statement)
        return self._domain(model) if model else None

    def list_all(self) -> list[BuildCacheEntry]:
        statement = select(BuildCacheEntryModel).order_by(BuildCacheEntryModel.last_used_at)
        return [self._domain(row) for row in self.session.scalars(statement)]

    def remove(self, cache_id: str) -> None:
        model = self.session.get(BuildCacheEntryModel, cache_id)
        if model is not None:
            self.session.delete(model)

    @staticmethod
    def _values(entry: BuildCacheEntry) -> dict[str, object]:
        return {
            "cache_key": entry.cache_key,
            "cache_kind": entry.cache_kind.value,
            "content_digest": entry.content_digest,
            "size_bytes": entry.size_bytes,
            "source_digest": entry.source_digest,
            "plan_digest": entry.plan_digest,
            "image_digest": entry.image_digest,
            "source_key": entry.source_key,
            "policy_version": entry.policy_version,
            "architecture": entry.architecture,
            "relative_path": entry.relative_path,
            "verification_state": entry.verification_state.value,
            "created_at": entry.created_at.value,
            "last_used_at": entry.last_used_at.value,
            "revision": entry.revision,
        }

    @staticmethod
    def _domain(model: BuildCacheEntryModel) -> BuildCacheEntry:
        return BuildCacheEntry(
            model.id,
            model.cache_key,
            BuildCacheKind(model.cache_kind),
            model.content_digest,
            model.size_bytes,
            model.source_digest,
            model.plan_digest,
            model.image_digest,
            model.source_key,
            model.policy_version,
            model.architecture,
            model.relative_path,
            CacheVerificationState(model.verification_state),
            _required_ts(model.created_at),
            _required_ts(model.last_used_at),
            model.revision,
        )
