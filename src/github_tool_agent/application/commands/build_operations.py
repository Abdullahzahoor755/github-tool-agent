from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.commands.build import BuildResult
from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.build.lifecycle import TERMINAL_BUILD_STATES, BuildState
from github_tool_agent.domain.build.models import (
    BuildApproval,
    BuildArtifact,
    BuildCleanupRecord,
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
    BuildLogRecord,
    BuildPlan,
)
from github_tool_agent.domain.shared.errors import (
    BuildNotFoundError,
    BuildPolicyError,
    GitHubToolAgentError,
)
from github_tool_agent.domain.shared.value_objects import ToolId
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus


@dataclass(frozen=True, slots=True)
class BuildDecisionCommand:
    job_id: str
    actor: str
    approve: bool
    reasons: tuple[str, ...] = ()
    scope: str = "SINGLE_BUILD"


@dataclass(frozen=True, slots=True)
class BuildOperationCommand:
    job_id: str
    actor: str = "system"


class BuildOperationsHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        clock: Clock,
        ids: IdentifierGenerator,
        sandbox_operations: SandboxOperationsHandler,
    ) -> None:
        self.uow_factory = uow_factory
        self.clock = clock
        self.ids = ids
        self.sandbox_operations = sandbox_operations

    def get(self, job_id: str) -> BuildJob:
        with self.uow_factory() as uow:
            job = uow.build_jobs.get_by_id(job_id)
        if job is None:
            raise BuildNotFoundError("Build job was not found.")
        return job

    def list(self, state: BuildState | None = None) -> tuple[BuildJob, ...]:
        with self.uow_factory() as uow:
            return tuple(uow.build_jobs.list_by_state(state))

    def plan(self, job_id: str) -> BuildPlan | None:
        job = self.get(job_id)
        if job.plan_id is None:
            return None
        with self.uow_factory() as uow:
            return uow.build_plans.get_by_id(job.plan_id)

    def artifacts(self, job_id: str) -> tuple[BuildArtifact, ...]:
        self.get(job_id)
        with self.uow_factory() as uow:
            return tuple(uow.build_artifacts.list_by_job(job_id))

    def logs(self, job_id: str) -> tuple[BuildLogRecord, ...]:
        self.get(job_id)
        with self.uow_factory() as uow:
            return tuple(uow.build_evidence.list_logs(job_id))

    def evidence(self, job_id: str) -> tuple[BuildEvidence, ...]:
        self.get(job_id)
        with self.uow_factory() as uow:
            return tuple(uow.build_evidence.list_by_job(job_id))

    def decide(self, command: BuildDecisionCommand) -> BuildResult:
        job = self.get(command.job_id)
        if job.state is not BuildState.AWAITING_APPROVAL or job.plan_id is None:
            raise BuildPolicyError("Build is not awaiting a plan decision.")
        with self.uow_factory() as uow:
            plan = uow.build_plans.get_by_id(job.plan_id)
            decisions = tuple(uow.build_plans.list_policy_decisions(job.job_id))
        if plan is None or not decisions:
            raise BuildPolicyError("Build plan policy evidence is missing.")
        decision = decisions[-1]
        approval = BuildApproval(
            "APPROVED" if command.approve else "REJECTED",
            tuple(sorted(set(command.reasons))),
            decision.policy_version,
            command.actor,
            self.clock.now(),
            command.scope,
        )
        if command.approve:
            job.record_event(
                "BuildApproved",
                self.clock.now(),
                {
                    "plan_id": plan.plan_id,
                    "plan_digest": plan.digest,
                    "approver": command.actor,
                    "scope": command.scope,
                },
            )
        job.approve(approval, self.clock.now())
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            uow.build_plans.record_policy_decision(
                job.job_id,
                plan.plan_id,
                decision,
                self.clock.now(),
                approval,
            )
            if not command.approve:
                uow.build_evidence.append_failure(
                    BuildFailureRecord(
                        job.job_id,
                        job.failure_code or "APPROVAL_REJECTED",
                        job.failure_stage or BuildState.AWAITING_APPROVAL.value,
                        job.failure_message or "Build plan was rejected.",
                        False,
                        self.clock.now(),
                    )
                )
            uow.domain_events.append_many(job.pull_events())
            self._audit(
                uow,
                job,
                command.actor,
                "build.approved" if command.approve else "build.rejected",
                AuditOutcome.SUCCESS if command.approve else AuditOutcome.DENIED,
                plan,
            )
            uow.commit()
        return self._result(job, plan)

    def cancel(self, command: BuildOperationCommand) -> BuildResult:
        job = self.get(command.job_id)
        if job.state in TERMINAL_BUILD_STATES:
            return self._result(job, self.plan(job.job_id))
        plan = self.plan(job.job_id)
        removed, cleanup_error = self._cleanup_cancelled_build(job, command.actor)
        state = BuildState.CANCELLED if removed else BuildState.CLEANUP_FAILED
        code = "BUILD_CANCELLED" if removed else cleanup_error or "BUILD_CLEANUP_FAILED"
        message = (
            "Build was cancelled by policy actor."
            if removed
            else "Managed build sandbox cleanup failed during cancellation."
        )
        if removed:
            job.record_event(
                "BuildCleanupCompleted",
                self.clock.now(),
                {
                    "sandbox_id": job.sandbox_id,
                    "successful_build": False,
                    "artifacts_sealed": False,
                    "cache_sealed": False,
                },
            )
        job.fail(state, self.clock.now(), code, message, not removed)
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            tool = uow.registered_tools.get_by_id(ToolId(job.tool_id))
            if tool is not None and tool.status is ToolLifecycleStatus.BUILDING:
                tool.mark_build_failed(self.clock.now(), message)
                uow.registered_tools.save(tool)
                uow.domain_events.append_many(tool.pull_events())
            uow.build_evidence.append_failure(
                BuildFailureRecord(
                    job.job_id,
                    code,
                    job.failure_stage or BuildState.REQUESTED.value,
                    message,
                    not removed,
                    self.clock.now(),
                )
            )
            uow.build_evidence.append_cleanup(
                BuildCleanupRecord(
                    job.job_id,
                    removed,
                    removed,
                    False,
                    True,
                    "SUCCESS" if removed else "FAILED",
                    self.clock.now(),
                    cleanup_error,
                )
            )
            uow.domain_events.append_many(job.pull_events())
            self._audit(
                uow,
                job,
                command.actor,
                "build.cancelled" if removed else "build.cancel_cleanup_failed",
                AuditOutcome.SUCCESS if removed else AuditOutcome.FAILURE,
                plan,
            )
            uow.commit()
        return self._result(job, plan)

    def destroy_sandbox(self, command: BuildOperationCommand) -> BuildResult:
        """Destroy a build-owned sandbox while preserving terminal build immutability."""
        job = self.get(command.job_id)
        if job.state not in TERMINAL_BUILD_STATES:
            return self.cancel(command)
        plan = self.plan(job.job_id)
        removed, cleanup_error = self._cleanup_cancelled_build(job, command.actor)
        if removed:
            job.record_event(
                "BuildCleanupCompleted",
                self.clock.now(),
                {
                    "sandbox_id": job.sandbox_id,
                    "successful_build": job.state is BuildState.SUCCEEDED,
                    "terminal_cleanup_retry": True,
                },
            )
        with self.uow_factory() as uow:
            uow.build_evidence.append_cleanup(
                BuildCleanupRecord(
                    job.job_id,
                    removed,
                    removed,
                    job.state is BuildState.SUCCEEDED,
                    True,
                    "SUCCESS" if removed else "FAILED",
                    self.clock.now(),
                    cleanup_error,
                )
            )
            if not removed:
                uow.build_evidence.append_failure(
                    BuildFailureRecord(
                        job.job_id,
                        cleanup_error or "BUILD_CLEANUP_FAILED",
                        job.state.value,
                        "Managed terminal build sandbox cleanup retry failed.",
                        True,
                        self.clock.now(),
                    )
                )
            uow.domain_events.append_many(job.pull_events())
            self._audit(
                uow,
                job,
                command.actor,
                "build.sandbox_destroyed" if removed else "build.sandbox_destroy_failed",
                AuditOutcome.SUCCESS if removed else AuditOutcome.FAILURE,
                plan,
            )
            uow.commit()
        return self._result(job, plan)

    def _cleanup_cancelled_build(self, job: BuildJob, actor: str) -> tuple[bool, str | None]:
        if job.sandbox_id is None:
            return True, None
        with self.uow_factory() as uow:
            sandbox = uow.sandboxes.get_by_id(job.sandbox_id)
        if sandbox is None:
            return False, "BUILD_SANDBOX_MISSING"
        expected_key = f"build-sandbox-{job.job_id}"
        labels = sandbox.labels
        if labels.get("github-tool-agent.managed") != "true" or (
            sandbox.idempotency_key != expected_key
            and labels.get("github-tool-agent.build-job-id") != job.job_id
        ):
            return False, "BUILD_SANDBOX_OWNERSHIP_INVALID"
        try:
            self.sandbox_operations.destroy(SandboxOperationCommand(job.sandbox_id, actor))
        except GitHubToolAgentError as error:
            return False, error.code
        return True, None

    def _audit(
        self,
        uow: UnitOfWork,
        job: BuildJob,
        actor: str,
        action: str,
        outcome: AuditOutcome,
        plan: BuildPlan | None,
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
                    "plan_digest": plan.digest if plan else None,
                    "policy_decision": job.policy_decision.value if job.policy_decision else None,
                    "state": job.state.value,
                },
                error_code=job.failure_code,
            )
        )

    @staticmethod
    def _result(job: BuildJob, plan: BuildPlan | None) -> BuildResult:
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
