from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace

from github_tool_agent.application.ports.acquisition import SourceStorePort
from github_tool_agent.application.ports.sandbox_runtime import BaseImageRequest, SandboxRuntime
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.services.build import (
    BuildPlanGenerator,
    BuildPlanRequest,
    DependencyPolicy,
    RuntimeDetector,
    StrategySelector,
    TrustedBuildImage,
    runtime_constraints_satisfied,
)
from github_tool_agent.application.services.sandbox import SandboxApprovalGuard
from github_tool_agent.config.settings import BuildSettings, SandboxSettings
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
    BuildPolicyDecision,
    BuildRuntime,
    BuildStrategy,
    PolicyDecisionKind,
)
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.sandbox.models import BaseImageReference, RuntimeHealthStatus
from github_tool_agent.domain.shared.errors import (
    BuildIdempotencyConflict,
    BuildNotFoundError,
    BuildPolicyBlocked,
    BuildPolicyError,
    GitHubToolAgentError,
    SandboxPolicyBlocked,
    SandboxRuntimeUnavailable,
    SandboxRuntimeUnsafe,
    SourceIntegrityError,
    ToolNotFoundError,
)
from github_tool_agent.domain.shared.value_objects import CorrelationId, ToolId
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus


@dataclass(frozen=True, slots=True)
class RequestBuildCommand:
    tool_id: str
    requester: str
    correlation_id: str
    idempotency_key: str
    source_artifact_id: str | None = None


@dataclass(frozen=True, slots=True)
class BuildResult:
    job_id: str
    tool_id: str
    source_artifact_id: str
    source_digest: str
    commit_sha: str
    state: str
    attempt: int
    plan_id: str | None
    plan_digest: str | None
    runtime: str | None
    strategy: str | None
    approval_required: bool | None
    sandbox_id: str | None
    failure_code: str | None
    tool_activated: bool = False


@dataclass(frozen=True, slots=True)
class RetryBuildCommand:
    job_id: str
    requester: str
    correlation_id: str
    idempotency_key: str


class RequestBuildHandler:
    """Validate immutable evidence and persist an inert, trusted build plan."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        source_store: SourceStorePort,
        source_verifier: Callable[[str, str, str], None],
        approval_guard: SandboxApprovalGuard,
        runtime: SandboxRuntime,
        detector: RuntimeDetector,
        selector: StrategySelector,
        dependency_policy: DependencyPolicy,
        plan_generator: BuildPlanGenerator,
        clock: Clock,
        ids: IdentifierGenerator,
        build_settings: BuildSettings,
        sandbox_settings: SandboxSettings,
    ) -> None:
        self.uow_factory = uow_factory
        self.source_store = source_store
        self.source_verifier = source_verifier
        self.approval_guard = approval_guard
        self.runtime = runtime
        self.detector = detector
        self.selector = selector
        self.dependency_policy = dependency_policy
        self.plan_generator = plan_generator
        self.clock = clock
        self.ids = ids
        self.build_settings = build_settings
        self.sandbox_settings = sandbox_settings

    def __call__(self, command: RequestBuildCommand) -> BuildResult:
        if not self.build_settings.enabled:
            raise BuildPolicyBlocked("Controlled build orchestration is disabled.")
        fingerprint = self._fingerprint(command)
        with self.uow_factory() as uow:
            duplicate = uow.build_jobs.get_by_idempotency_key(command.idempotency_key)
            if duplicate is not None:
                if duplicate.request_fingerprint != fingerprint:
                    raise BuildIdempotencyConflict(
                        "Build idempotency key was used with different parameters."
                    )
                return self._result(uow, duplicate)
            tool = uow.registered_tools.get_by_id(ToolId(command.tool_id))
            if tool is None:
                raise ToolNotFoundError("Tool was not found.")
            artifact = (
                uow.source_artifacts.get_by_id(command.source_artifact_id)
                if command.source_artifact_id
                else uow.source_artifacts.get_by_content_digest(tool.content_digest)
            )
            if artifact is None:
                raise BuildPolicyBlocked("Approved immutable source artifact was not found.")
            report = uow.inspections.get_by_source_version(
                artifact.artifact_id, self.approval_guard.accepted_scanner_version
            )
            snapshot = uow.repository_snapshots.get_by_id(artifact.snapshot_id)
            if report is None or snapshot is None:
                raise BuildPolicyBlocked("Build provenance or inspection evidence is missing.")
            if any(
                item.tool_id == command.tool_id and item.source_artifact_id == artifact.artifact_id
                for item in uow.build_jobs.list_active()
            ):
                raise BuildPolicyBlocked(
                    "An active build already exists for this immutable source."
                )
        now = self.clock.now()
        job = BuildJob(
            self.ids.new_build_id(),
            command.tool_id,
            artifact.artifact_id,
            report.report_id,
            str(snapshot.resolved_commit_sha),
            str(artifact.content_digest),
            BuildState.REQUESTED,
            1,
            command.idempotency_key,
            fingerprint,
            command.requester,
            CorrelationId(command.correlation_id),
            now,
            now,
            repository_snapshot_id=artifact.snapshot_id,
        )
        job.events.append(
            DomainEvent(
                "BuildRequested",
                "BuildJob",
                job.job_id,
                now,
                job.correlation_id,
                {"tool_id": job.tool_id},
            )
        )
        with self.uow_factory() as uow:
            uow.build_jobs.add(job)
            uow.domain_events.append_many(job.pull_events())
            self._audit(uow, job, command.requester, "build.requested", AuditOutcome.SUCCESS)
            uow.commit()
        try:
            self._transition(job, BuildState.VALIDATING_SOURCE)
            self.approval_guard.validate(tool, artifact, report)
            if str(snapshot.resolved_commit_sha) != str(tool.commit_sha):
                raise BuildPolicyBlocked("Tool and source provenance commits do not match.")
            self.source_verifier(artifact.artifact_id, command.requester, command.correlation_id)
            self._record_event(
                job,
                "BuildSourceValidated",
                {
                    "source_artifact_id": artifact.artifact_id,
                    "source_digest": job.source_digest,
                    "commit_sha": job.commit_sha,
                },
            )
            self._transition(job, BuildState.ANALYZING)
            source_path = self.source_store.source_path(artifact.relative_source_path)
            detection = self.detector.detect(source_path)
            selection = self.selector.select(detection)
            if not selection.supported or detection.primary_runtime is None:
                self._record_event(
                    job,
                    "BuildAnalysisCompleted",
                    {"supported": False, "reasons": list(selection.reasons)},
                )
                job.fail(
                    BuildState.UNSUPPORTED,
                    self.clock.now(),
                    "UNSUPPORTED_BUILD_STRATEGY",
                    "; ".join(selection.reasons),
                    False,
                )
                self._save_failure(job, command.requester)
                return self._result_without_plan(job)
            if (
                detection.primary_runtime not in self.build_settings.supported_runtimes
                or selection.strategy not in self.build_settings.allowed_strategies
            ):
                raise BuildPolicyError("Detected build strategy is disabled by policy.")
            configured_runtime = self.build_settings.runtime_versions[detection.primary_runtime]
            if not runtime_constraints_satisfied(configured_runtime, detection.runtime_constraints):
                raise BuildPolicyError(
                    "Source runtime constraints are incompatible with the trusted image policy."
                )
            analysis = self.dependency_policy.analyze(source_path, detection)
            if (
                detection.primary_runtime is BuildRuntime.GO
                and selection.strategy is BuildStrategy.GO_MODULE_BUILD
                and selection.lockfile_path is None
                and analysis.records
            ):
                job.fail(
                    BuildState.UNSUPPORTED,
                    self.clock.now(),
                    "UNSUPPORTED_BUILD_STRATEGY",
                    "Rejected Go build because go.sum is absent while external modules are "
                    "declared.",
                    False,
                )
                self._save_failure(job, command.requester)
                return self._result_without_plan(job)
            if selection.approval_required and not analysis.decision.requires_approval:
                analysis = replace(
                    analysis,
                    decision=BuildPolicyDecision(
                        PolicyDecisionKind.REQUIRE_APPROVAL,
                        tuple(
                            dict.fromkeys(
                                (*analysis.decision.reasons, "STRATEGY_REQUIRES_APPROVAL")
                            )
                        ),
                        analysis.decision.warnings,
                        analysis.decision.policy_version,
                        True,
                        self.clock.now(),
                    ),
                )
            job.policy_decision = analysis.decision.decision
            self._record_event(
                job,
                "BuildAnalysisCompleted",
                {
                    "supported": True,
                    "runtime": detection.primary_runtime.value,
                    "strategy": selection.strategy.value if selection.strategy else None,
                    "selection_reasons": list(selection.reasons),
                    "policy_decision": analysis.decision.decision.value,
                    "dependency_count": len(analysis.records),
                },
            )
            if analysis.decision.decision is PolicyDecisionKind.REJECT:
                with self.uow_factory() as uow:
                    uow.build_plans.record_policy_decision(
                        job.job_id, None, analysis.decision, self.clock.now()
                    )
                    uow.commit()
                job.fail(
                    BuildState.POLICY_BLOCKED,
                    self.clock.now(),
                    "DEPENDENCY_POLICY_REJECTED",
                    "; ".join(analysis.decision.reasons),
                    False,
                )
                self._save_failure(job, command.requester)
                return self._result_without_plan(job)
            self._transition(job, BuildState.PLANNING)
            health = self.runtime.doctor()
            if health.status is RuntimeHealthStatus.UNAVAILABLE:
                raise SandboxRuntimeUnavailable("Build sandbox runtime is unavailable.")
            if health.status is RuntimeHealthStatus.UNSAFE:
                raise SandboxRuntimeUnsafe("Build sandbox runtime failed security checks.")
            architecture = health.architecture or "amd64"
            image_reference = self.build_settings.trusted_base_images[selection.strategy]
            image = self.runtime.ensure_base_image(
                BaseImageRequest(BaseImageReference(image_reference), architecture)
            )
            candidate = self.plan_generator.generate(
                BuildPlanRequest(
                    self.ids.new_build_plan_id(),
                    job.source_digest,
                    job.commit_sha,
                    detection,
                    selection,
                    analysis,
                    configured_runtime,
                    TrustedBuildImage(
                        detection.primary_runtime,
                        image.reference.value,
                        str(image.digest),
                        image.architecture,
                    ),
                    self.build_settings.allowed_registries,
                    self.build_settings.allowed_git_hosts,
                    (
                        ("cpu_millis", int(self.sandbox_settings.default_cpu * 1000)),
                        ("memory_bytes", self.sandbox_settings.default_memory_bytes),
                        ("pids", self.sandbox_settings.default_pids),
                    ),
                    self.build_settings.agent_version,
                    architecture,
                    self.build_settings.maximum_dependency_duration_seconds,
                    self.build_settings.maximum_build_duration_seconds,
                    schema_version=self.build_settings.plan_schema_version,
                    force_approval=(self.build_settings.automatic_approval_threshold == "NONE"),
                )
            )
            with self.uow_factory() as uow:
                existing = uow.build_plans.get_by_digest(candidate.digest)
            plan = existing or candidate
            job.attach_plan(plan)
            job.record_event(
                "BuildPlanGenerated",
                self.clock.now(),
                {
                    "plan_id": plan.plan_id,
                    "plan_digest": plan.digest,
                    "reused": existing is not None,
                    "selection_reasons": list(selection.reasons),
                },
            )
            with self.uow_factory() as uow:
                if existing is None:
                    uow.build_plans.add(plan, self.clock.now())
                    uow.build_plans.add_runtime_detection(plan.plan_id, detection, self.clock.now())
                    uow.build_plans.add_dependencies(plan.plan_id, analysis.records)
                uow.build_plans.record_policy_decision(
                    job.job_id, plan.plan_id, analysis.decision, self.clock.now()
                )
                uow.build_evidence.append(
                    job.job_id,
                    BuildEvidence(
                        "strategy_selection",
                        "; ".join(selection.reasons),
                        self.clock.now(),
                    ),
                )
                uow.build_jobs.save(job)
                uow.domain_events.append_many(job.pull_events())
                uow.commit()
            self._transition(job, BuildState.AWAITING_APPROVAL)
            return BuildResult(
                job.job_id,
                job.tool_id,
                job.source_artifact_id,
                job.source_digest,
                job.commit_sha,
                job.state.value,
                job.attempt,
                plan.plan_id,
                plan.digest,
                plan.runtime.value,
                plan.strategy.value,
                plan.approval_required,
                None,
                None,
            )
        except GitHubToolAgentError as error:
            terminal = (
                BuildState.POLICY_BLOCKED
                if isinstance(
                    error,
                    (
                        BuildPolicyError,
                        BuildPolicyBlocked,
                        SandboxPolicyBlocked,
                        SourceIntegrityError,
                    ),
                )
                else BuildState.FAILED
            )
            message = error.safe_message
            reasons = error.details.get("reasons") if isinstance(error.details, dict) else None
            if isinstance(reasons, (list, tuple)) and reasons:
                message = f"{message} Reasons: {', '.join(str(item) for item in reasons)}."
            job.fail(terminal, self.clock.now(), error.code, message, error.retryable)
            self._save_failure(job, command.requester)
            return self._result_without_plan(job)

    def _transition(self, job: BuildJob, state: BuildState) -> None:
        job.transition(state, self.clock.now())
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            uow.domain_events.append_many(job.pull_events())
            uow.commit()

    def _record_event(
        self,
        job: BuildJob,
        name: str,
        payload: dict[str, object],
    ) -> None:
        job.record_event(name, self.clock.now(), payload)
        with self.uow_factory() as uow:
            uow.domain_events.append_many(job.pull_events())
            uow.commit()

    def _save_failure(self, job: BuildJob, actor: str) -> None:
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            uow.build_evidence.append_failure(
                BuildFailureRecord(
                    job.job_id,
                    job.failure_code or "BUILD_FAILED",
                    job.failure_stage or BuildState.REQUESTED.value,
                    job.failure_message or "Build failed safely.",
                    job.retryable,
                    self.clock.now(),
                )
            )
            uow.domain_events.append_many(job.pull_events())
            self._audit(uow, job, actor, "build.failed", AuditOutcome.FAILURE)
            uow.commit()

    def _result(self, uow: UnitOfWork, job: BuildJob) -> BuildResult:
        plan = uow.build_plans.get_by_id(job.plan_id) if job.plan_id else None
        return BuildResult(
            job.job_id,
            job.tool_id,
            job.source_artifact_id,
            job.source_digest,
            job.commit_sha,
            job.state.value,
            job.attempt,
            job.plan_id,
            plan.digest if plan else None,
            plan.runtime.value if plan else None,
            plan.strategy.value if plan else None,
            plan.approval_required if plan else None,
            job.sandbox_id,
            job.failure_code,
        )

    @staticmethod
    def _result_without_plan(job: BuildJob) -> BuildResult:
        return BuildResult(
            job.job_id,
            job.tool_id,
            job.source_artifact_id,
            job.source_digest,
            job.commit_sha,
            job.state.value,
            job.attempt,
            job.plan_id,
            None,
            None,
            None,
            None,
            job.sandbox_id,
            job.failure_code,
        )

    def _audit(
        self,
        uow: UnitOfWork,
        job: BuildJob,
        actor: str,
        action: str,
        outcome: AuditOutcome,
    ) -> None:
        uow.audit_events.append(
            AuditEvent(
                self.ids.new_audit_event_id(),
                job.correlation_id,
                ActorType.AGENT,
                actor,
                action,
                "BuildJob",
                job.job_id,
                self.clock.now(),
                outcome,
                metadata={
                    "tool_id": job.tool_id,
                    "source_digest": job.source_digest,
                    "plan_id": job.plan_id,
                    "policy_decision": job.policy_decision.value if job.policy_decision else None,
                    "state": job.state.value,
                },
                error_code=job.failure_code,
            )
        )

    @staticmethod
    def _fingerprint(command: RequestBuildCommand) -> str:
        value = "\0".join((command.tool_id, command.source_artifact_id or ""))
        return hashlib.sha256(value.encode()).hexdigest()


class RetryBuildHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        request_build: RequestBuildHandler,
        clock: Clock,
    ) -> None:
        self.uow_factory = uow_factory
        self.request_build = request_build
        self.clock = clock

    def __call__(self, command: RetryBuildCommand) -> BuildResult:
        with self.uow_factory() as uow:
            previous = uow.build_jobs.get_by_id(command.job_id)
            if previous is None:
                raise BuildNotFoundError("Build job was not found.")
            if (
                previous.state
                not in {
                    BuildState.FAILED,
                    BuildState.TIMED_OUT,
                    BuildState.RESOURCE_EXHAUSTED,
                    BuildState.NETWORK_BLOCKED,
                    BuildState.CLEANUP_FAILED,
                }
                or not previous.retryable
            ):
                raise BuildPolicyError("Build failure is not retryable.")
            tool = uow.registered_tools.get_by_id(ToolId(previous.tool_id))
            if tool is None:
                raise ToolNotFoundError("Tool was not found.")
            if tool.status is ToolLifecycleStatus.BUILD_FAILED:
                tool.approve_for_build(self.clock.now())
                uow.registered_tools.save(tool)
                uow.domain_events.append_many(tool.pull_events())
                uow.commit()
            elif tool.status is not ToolLifecycleStatus.APPROVED_FOR_BUILD:
                raise BuildPolicyError("Tool lifecycle does not permit a build retry.")
        result = self.request_build(
            RequestBuildCommand(
                previous.tool_id,
                command.requester,
                command.correlation_id,
                command.idempotency_key,
                previous.source_artifact_id,
            )
        )
        with self.uow_factory() as uow:
            current = uow.build_jobs.get_by_id(result.job_id)
            if current is None:
                raise BuildPolicyError("Retry build persistence failed.")
            current.attempt = previous.attempt + 1
            current.parent_job_id = previous.job_id
            current.record_event(
                "BuildRetryRequested",
                self.clock.now(),
                {"parent_job_id": previous.job_id, "attempt": current.attempt},
            )
            uow.build_jobs.save(current)
            uow.domain_events.append_many(current.pull_events())
            uow.commit()
        return replace(result, attempt=current.attempt)
