from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta

from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.application.ports.sandbox_runtime import SandboxRuntime
from github_tool_agent.application.ports.services import Clock, UnitOfWork
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    BuildCleanupRecord,
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.shared.errors import BuildNotFoundError, GitHubToolAgentError
from github_tool_agent.domain.shared.value_objects import ToolId
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus

_EXECUTION_STATES = frozenset(
    {
        BuildState.INSTALLING_DEPENDENCIES,
        BuildState.BUILDING,
        BuildState.VERIFYING_ARTIFACTS,
    }
)
_BUILD_SANDBOX_PREFIX = "build-sandbox-"


@dataclass(frozen=True, slots=True)
class BuildReconciliationResult:
    expired_jobs: tuple[str, ...]
    missing_sandboxes: tuple[str, ...]
    stopped_sandboxes: tuple[str, ...]
    missing_runtimes: tuple[str, ...]
    orphaned_sandboxes: tuple[str, ...]
    duplicate_active_jobs: tuple[str, ...]
    incomplete_artifacts: tuple[str, ...]
    cleanup_failures: tuple[str, ...]
    dry_run: bool
    scoped_job_id: str | None = None


class BuildReconciler:
    """Detect and repair persisted build drift without touching non-build resources."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        runtime: SandboxRuntime,
        sandbox_operations: SandboxOperationsHandler,
        clock: Clock,
        maximum_duration_seconds: int,
    ) -> None:
        self.uow_factory = uow_factory
        self.runtime = runtime
        self.sandbox_operations = sandbox_operations
        self.clock = clock
        self.maximum_duration_seconds = maximum_duration_seconds

    def reconcile(
        self, dry_run: bool = True, job_id: str | None = None
    ) -> BuildReconciliationResult:
        with self.uow_factory() as uow:
            all_active = tuple(uow.build_jobs.list_active())
            all_jobs = tuple(uow.build_jobs.list_by_state(None))
            succeeded = tuple(uow.build_jobs.list_by_state(BuildState.SUCCEEDED))
            selected = uow.build_jobs.get_by_id(job_id) if job_id else None
            sandboxes = {str(item.sandbox_id): item for item in uow.sandboxes.list_all()}
        if job_id is not None and selected is None:
            raise BuildNotFoundError("Build job was not found.")

        active = tuple(item for item in all_active if job_id is None or item.job_id == job_id)
        scoped_succeeded = tuple(
            item for item in succeeded if job_id is None or item.job_id == job_id
        )
        build_sandboxes = {
            sandbox_id: item
            for sandbox_id, item in sandboxes.items()
            if self._is_owned_build_sandbox(item)
        }
        managed = {str(item.runtime_id): item for item in self.runtime.list_managed()}
        cutoff = self.clock.now().value - timedelta(seconds=self.maximum_duration_seconds)

        expired = tuple(sorted(item.job_id for item in active if item.updated_at.value < cutoff))
        missing_sandbox = tuple(
            sorted(
                item.job_id
                for item in active
                if item.state in _EXECUTION_STATES
                and (
                    item.sandbox_id is None
                    or item.sandbox_id not in build_sandboxes
                    or self._sandbox_state(build_sandboxes[item.sandbox_id])
                    in {
                        SandboxState.DESTROYED.value,
                        SandboxState.FAILED.value,
                        SandboxState.POLICY_BLOCKED.value,
                    }
                )
            )
        )
        stopped_sandbox = tuple(
            sorted(
                item.job_id
                for item in active
                if item.state in _EXECUTION_STATES
                and item.sandbox_id in build_sandboxes
                and self._sandbox_stopped(build_sandboxes[item.sandbox_id], managed)
            )
        )
        missing_runtime = tuple(
            sorted(
                item.job_id
                for item in active
                if item.sandbox_id in build_sandboxes
                and build_sandboxes[item.sandbox_id].runtime_instance_id is not None
                and str(build_sandboxes[item.sandbox_id].runtime_instance_id) not in managed
                and self._sandbox_state(build_sandboxes[item.sandbox_id])
                != SandboxState.DESTROYED.value
            )
        )
        duplicate = self._duplicate_losers(all_active, job_id)
        incomplete = self._incomplete_artifacts(scoped_succeeded)
        orphaned = self._orphaned_sandboxes(
            build_sandboxes,
            all_active,
            all_jobs,
            job_id,
        )

        failures: list[str] = []
        if not dry_run:
            affected_ids = {
                *expired,
                *missing_sandbox,
                *stopped_sandbox,
                *missing_runtime,
                *duplicate,
            }
            affected = {item.job_id: item for item in active if item.job_id in affected_ids}
            cleaned_sandboxes: set[str] = set()
            for item in affected.values():
                removed, error_code = self._cleanup_job_sandbox(item, sandboxes, build_sandboxes)
                if item.sandbox_id and removed:
                    cleaned_sandboxes.add(item.sandbox_id)
                if not removed:
                    failures.append(item.job_id)
                self._fail_reconciled_job(
                    item,
                    removed,
                    error_code,
                    expired,
                    missing_sandbox,
                    stopped_sandbox,
                    duplicate,
                )

            for sandbox_id in orphaned:
                if sandbox_id in cleaned_sandboxes:
                    continue
                try:
                    self.sandbox_operations.destroy(
                        SandboxOperationCommand(sandbox_id, "build-reconciler")
                    )
                except GitHubToolAgentError:
                    failures.append(sandbox_id)

            self._record_incomplete_artifacts(incomplete)

        return BuildReconciliationResult(
            expired,
            missing_sandbox,
            stopped_sandbox,
            missing_runtime,
            orphaned,
            duplicate,
            incomplete,
            tuple(sorted(failures)),
            dry_run,
            job_id,
        )

    @staticmethod
    def _is_owned_build_sandbox(sandbox: object) -> bool:
        labels = getattr(sandbox, "labels", {})
        idempotency_key = getattr(sandbox, "idempotency_key", "")
        build_job_id = labels.get("github-tool-agent.build-job-id")
        return (
            labels.get("github-tool-agent.managed") == "true"
            and isinstance(build_job_id, str)
            and build_job_id.startswith("bld_")
            and idempotency_key == f"{_BUILD_SANDBOX_PREFIX}{build_job_id}"
        )

    @staticmethod
    def _sandbox_state(sandbox: object) -> str:
        state = getattr(sandbox, "state", "")
        return state.value if isinstance(state, SandboxState) else str(state).upper()

    @classmethod
    def _sandbox_stopped(cls, sandbox: object, managed: Mapping[str, object]) -> bool:
        if cls._sandbox_state(sandbox) == SandboxState.STOPPED.value:
            return True
        runtime_id = getattr(sandbox, "runtime_instance_id", None)
        runtime = managed.get(str(runtime_id)) if runtime_id is not None else None
        return getattr(runtime, "state", "").casefold() in {"dead", "exited", "stopped"}

    @staticmethod
    def _duplicate_losers(active: tuple[BuildJob, ...], job_id: str | None) -> tuple[str, ...]:
        groups: dict[tuple[str, str], list[BuildJob]] = defaultdict(list)
        for item in active:
            groups[(item.tool_id, item.source_artifact_id)].append(item)
        losers = {
            item.job_id
            for group in groups.values()
            for item in sorted(group, key=lambda row: (row.created_at.value, row.job_id))[1:]
        }
        if job_id is not None:
            losers &= {job_id}
        return tuple(sorted(losers))

    def _incomplete_artifacts(self, succeeded: tuple[BuildJob, ...]) -> tuple[str, ...]:
        incomplete: list[str] = []
        with self.uow_factory() as uow:
            for item in succeeded:
                artifacts = tuple(uow.build_artifacts.list_by_job(item.job_id))
                plan = uow.build_plans.get_by_id(item.plan_id) if item.plan_id else None
                required = (
                    sum(declaration.required for declaration in plan.artifacts) if plan else 1
                )
                if (
                    plan is None
                    or len(artifacts) < required
                    or any(not artifact.structurally_verified for artifact in artifacts)
                ):
                    incomplete.append(item.job_id)
        return tuple(sorted(incomplete))

    @classmethod
    def _orphaned_sandboxes(
        cls,
        build_sandboxes: Mapping[str, object],
        active: tuple[BuildJob, ...],
        all_jobs: tuple[BuildJob, ...],
        job_id: str | None,
    ) -> tuple[str, ...]:
        active_job_ids = {item.job_id for item in active}
        candidates: list[str] = []
        for sandbox_id, sandbox in build_sandboxes.items():
            if cls._sandbox_state(sandbox) in {
                SandboxState.DESTROYED.value,
                SandboxState.POLICY_BLOCKED.value,
            }:
                continue
            owner = cls._sandbox_owner_job_id(sandbox)
            if job_id is not None and owner != job_id:
                continue
            if owner not in active_job_ids:
                candidates.append(sandbox_id)
        return tuple(sorted(candidates))

    @staticmethod
    def _sandbox_owner_job_id(sandbox: object) -> str | None:
        labels = getattr(sandbox, "labels", {})
        explicit = labels.get("github-tool-agent.build-job-id")
        if isinstance(explicit, str) and explicit:
            return explicit
        return None

    def _cleanup_job_sandbox(
        self,
        job: BuildJob,
        sandboxes: Mapping[str, object],
        build_sandboxes: Mapping[str, object],
    ) -> tuple[bool, str | None]:
        if job.sandbox_id is None or job.sandbox_id not in sandboxes:
            return True, None
        if job.sandbox_id not in build_sandboxes:
            return False, "BUILD_SANDBOX_OWNERSHIP_INVALID"
        if self._sandbox_state(build_sandboxes[job.sandbox_id]) == SandboxState.DESTROYED.value:
            return True, None
        try:
            self.sandbox_operations.destroy(
                SandboxOperationCommand(job.sandbox_id, "build-reconciler")
            )
        except GitHubToolAgentError as error:
            return False, error.code
        return True, None

    def _fail_reconciled_job(
        self,
        job: BuildJob,
        removed: bool,
        error_code: str | None,
        expired: tuple[str, ...],
        missing_sandbox: tuple[str, ...],
        stopped_sandbox: tuple[str, ...],
        duplicate: tuple[str, ...],
    ) -> None:
        if not removed:
            state = BuildState.CLEANUP_FAILED
            code = error_code or "BUILD_CLEANUP_FAILED"
        elif job.job_id in duplicate:
            state, code = BuildState.FAILED, "DUPLICATE_ACTIVE_BUILD"
        elif job.job_id in expired:
            state, code = BuildState.FAILED, "BUILD_EXPIRED"
        elif job.job_id in stopped_sandbox:
            state, code = BuildState.FAILED, "BUILD_SANDBOX_STOPPED"
        elif job.job_id in missing_sandbox:
            state, code = BuildState.FAILED, "BUILD_SANDBOX_MISSING"
        else:
            state, code = BuildState.FAILED, "BUILD_RUNTIME_MISSING"
        message = "Build recovery reconciled stale state and preserved its evidence."
        if removed:
            job.record_event(
                "BuildCleanupCompleted",
                self.clock.now(),
                {
                    "sandbox_id": job.sandbox_id,
                    "successful_build": False,
                    "artifacts_sealed": False,
                    "cache_sealed": False,
                    "reconciled": True,
                },
            )
        job.fail(state, self.clock.now(), code, message, True)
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
                    True,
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
                    error_code,
                )
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()

    def _record_incomplete_artifacts(self, job_ids: tuple[str, ...]) -> None:
        for job_id in job_ids:
            with self.uow_factory() as uow:
                existing = {item.failure_code for item in uow.build_evidence.list_failures(job_id)}
                if "INCOMPLETE_ARTIFACT_EXPORT" in existing:
                    continue
                uow.build_evidence.append_failure(
                    BuildFailureRecord(
                        job_id,
                        "INCOMPLETE_ARTIFACT_EXPORT",
                        BuildState.SUCCEEDED.value,
                        "Successful build is missing complete verified artifact evidence.",
                        True,
                        self.clock.now(),
                    )
                )
                uow.build_evidence.append(
                    job_id,
                    BuildEvidence(
                        "reconciliation_action_required",
                        "code=INCOMPLETE_ARTIFACT_EXPORT;action=retry_build_with_new_attempt",
                        self.clock.now(),
                    ),
                )
                uow.commit()
