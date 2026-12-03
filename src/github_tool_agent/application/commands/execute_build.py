from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import PurePosixPath

from github_tool_agent.application.commands.build import BuildResult
from github_tool_agent.application.commands.build_operations import (
    BuildDecisionCommand,
    BuildOperationsHandler,
)
from github_tool_agent.application.commands.create_sandbox import (
    CreateSandboxCommand,
    CreateSandboxHandler,
)
from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.application.ports.build_cache import BuildCacheStore
from github_tool_agent.application.ports.build_runtime import (
    BuildArtifactCollector,
    BuildNetworkController,
    BuildNetworkEvidence,
)
from github_tool_agent.application.ports.sandbox_runtime import (
    RuntimeExecutionRequest,
    RuntimeExecutionResult,
    SandboxRuntime,
)
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.ports.workspace import BuildTreeLimits, WorkspaceStore
from github_tool_agent.application.services.build import (
    LogSanitizer,
    SanitizedLog,
    TrustedCommandCatalog,
    deterministic_cache_key,
    runtime_constraints_satisfied,
)
from github_tool_agent.config.settings import BuildSettings, SandboxSettings
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactVerificationState,
    BuildArtifact,
    BuildCacheEntry,
    BuildCacheKind,
    BuildCleanupRecord,
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
    BuildLogRecord,
    BuildPlan,
    BuildResourceEvidence,
    BuildStep,
    BuildStepExecution,
    CacheVerificationState,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import (
    BuildArtifactError,
    BuildPolicyError,
    BuildRuntimeError,
    GitHubToolAgentError,
    SandboxPolicyBlocked,
    WorkspaceSafetyError,
)
from github_tool_agent.domain.shared.value_objects import ToolId
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus


@dataclass(frozen=True, slots=True)
class ExecuteBuildCommand:
    job_id: str
    actor: str = "system"


class ExecuteBuildHandler:
    """Run a persisted trusted plan inside its Phase 4.1 managed sandbox only."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        create_sandbox: CreateSandboxHandler,
        sandbox_operations: SandboxOperationsHandler,
        build_operations: BuildOperationsHandler,
        runtime: SandboxRuntime,
        workspaces: WorkspaceStore,
        network: BuildNetworkController,
        artifacts: BuildArtifactCollector,
        cache_store: BuildCacheStore,
        catalog: TrustedCommandCatalog,
        sanitizer: LogSanitizer,
        clock: Clock,
        ids: IdentifierGenerator,
        build_settings: BuildSettings,
        sandbox_settings: SandboxSettings,
        inspection_version: str,
    ) -> None:
        self.uow_factory = uow_factory
        self.create_sandbox = create_sandbox
        self.sandbox_operations = sandbox_operations
        self.build_operations = build_operations
        self.runtime = runtime
        self.workspaces = workspaces
        self.network = network
        self.artifacts = artifacts
        self.cache_store = cache_store
        self.catalog = catalog
        self.sanitizer = sanitizer
        self.clock = clock
        self.ids = ids
        self.build_settings = build_settings
        self.sandbox_settings = sandbox_settings
        self.inspection_version = inspection_version

    def __call__(self, command: ExecuteBuildCommand) -> BuildResult:
        if not self.build_settings.enabled:
            raise BuildPolicyError("Controlled build orchestration is disabled.")
        job = self.build_operations.get(command.job_id)
        plan = self.build_operations.plan(job.job_id)
        if plan is None:
            raise BuildPolicyError("Build has no persisted trusted plan.")
        self._validate_current_policy(job, plan)
        if job.state is BuildState.AWAITING_APPROVAL:
            if plan.approval_required:
                raise BuildPolicyError("Build plan requires an explicit approval decision.")
            self.build_operations.decide(
                BuildDecisionCommand(
                    job.job_id,
                    command.actor,
                    True,
                    ("AUTO_APPROVED_BY_STRICT_POLICY",),
                )
            )
            job = self.build_operations.get(job.job_id)
        if job.state is not BuildState.PREPARING_SANDBOX:
            raise BuildPolicyError("Build is not ready for sandbox preparation.")
        cache_key = self._cache_key(plan)
        cache_sealed = False
        tool_started = False
        try:
            if self._reuse_cache(job, plan, cache_key, command.actor):
                return self._result(job, plan)
            sandbox = self.create_sandbox(
                CreateSandboxCommand(
                    job.tool_id,
                    command.actor,
                    str(job.correlation_id),
                    f"build-sandbox-{job.job_id}",
                    job.source_artifact_id,
                    base_image_override=plan.base_image,
                    owner_build_job_id=job.job_id,
                )
            )
            if sandbox.state != "READY" or sandbox.runtime_instance_id is None:
                raise SandboxPolicyBlocked("Build sandbox preparation did not pass verification.")
            if sandbox.image_digest != plan.base_image_digest:
                raise SandboxPolicyBlocked("Build plan image digest changed before execution.")
            job.sandbox_id = sandbox.sandbox_id
            identifier = WorkspaceIdentifier(sandbox.sandbox_id)
            copied = self.workspaces.copy_source_to_build(
                identifier,
                BuildTreeLimits(
                    self.build_settings.maximum_build_tree_files,
                    self.build_settings.maximum_build_tree_size_bytes,
                    min(
                        self.build_settings.maximum_artifact_size_bytes,
                        self.build_settings.maximum_build_tree_size_bytes,
                    ),
                    30,
                ),
            )
            if copied.content_digest != job.source_digest:
                raise SandboxPolicyBlocked("Trusted build-tree copy failed source revalidation.")
            prepared = self.workspaces.prepare_output_directories(
                identifier, self._output_directories(plan)
            )
            with self.uow_factory() as uow:
                uow.build_jobs.save(job)
                uow.build_evidence.append(
                    job.job_id,
                    BuildEvidence(
                        "build_tree_copy",
                        (
                            f"digest={copied.content_digest};files={copied.file_count};"
                            f"directories={copied.directory_count};bytes={copied.total_bytes};"
                            f"outputs={','.join(prepared)}"
                        ),
                        self.clock.now(),
                    ),
                )
                job.record_event(
                    "BuildSandboxPrepared",
                    self.clock.now(),
                    {
                        "sandbox_id": sandbox.sandbox_id,
                        "runtime_instance_id": sandbox.runtime_instance_id,
                        "image_digest": sandbox.image_digest,
                        "source_digest": copied.content_digest,
                    },
                )
                uow.domain_events.append_many(job.pull_events())
                uow.commit()
            self.sandbox_operations.start(
                SandboxOperationCommand(sandbox.sandbox_id, command.actor)
            )
            self._mark_tool(job.tool_id, "start", None)
            tool_started = True
            self._transition(job, BuildState.INSTALLING_DEPENDENCIES)
            dependencies = tuple(
                step for step in plan.steps if step.step_id.startswith("step_dependencies_")
            )
            builds = tuple(step for step in plan.steps if step.step_id.startswith("step_build_"))
            if len(dependencies) + len(builds) != len(plan.steps) or not builds:
                raise BuildPolicyError("Build plan contains an unknown execution phase.")
            elapsed_seconds = 0.0
            dependency_elapsed_seconds = 0.0
            for step in dependencies:
                network = self.network.prepare(
                    sandbox.runtime_instance_id,
                    step.network_mode,
                    plan.allowed_registries,
                    plan.allowed_git_hosts,
                )
                self._record_network(job, "dependency_network", network)
                remaining = min(
                    self.build_settings.maximum_dependency_duration_seconds
                    - dependency_elapsed_seconds,
                    self.build_settings.maximum_build_duration_seconds - elapsed_seconds,
                )
                if remaining <= 0:
                    return self._finish_failed(
                        job,
                        plan,
                        BuildState.TIMED_OUT,
                        "DEPENDENCY_DURATION_EXCEEDED",
                        "Dependency installation exceeded the aggregate build deadline.",
                        True,
                        command.actor,
                        tool_started,
                    )
                result = self._execute_step(
                    job,
                    plan,
                    step,
                    sandbox.runtime_instance_id,
                    max(1, min(step.timeout_seconds, int(remaining))),
                )
                elapsed_seconds += result.duration_seconds
                dependency_elapsed_seconds += result.duration_seconds
                failed = self._step_failure(result, dependency=True)
                if failed is not None:
                    return self._finish_failed(job, plan, *failed, command.actor, tool_started)
                if (
                    dependency_elapsed_seconds
                    > self.build_settings.maximum_dependency_duration_seconds
                    or elapsed_seconds > self.build_settings.maximum_build_duration_seconds
                ):
                    return self._finish_failed(
                        job,
                        plan,
                        BuildState.TIMED_OUT,
                        "DEPENDENCY_DURATION_EXCEEDED",
                        "Dependency installation exceeded the aggregate build deadline.",
                        True,
                        command.actor,
                        tool_started,
                    )
            disabled = self.network.disable(sandbox.runtime_instance_id)
            if not disabled.passed:
                raise BuildRuntimeError("Network could not be disabled after dependency install.")
            self._record_network(job, "network_disabled", disabled)
            self._record_event(
                job,
                "DependencyInstallationCompleted",
                {"step_count": len(dependencies), "network_disabled": True},
            )
            self._transition(job, BuildState.BUILDING)
            for step in builds:
                self.catalog.validate(step)
                remaining = self.build_settings.maximum_build_duration_seconds - elapsed_seconds
                if remaining <= 0:
                    return self._finish_failed(
                        job,
                        plan,
                        BuildState.TIMED_OUT,
                        "BUILD_DURATION_EXCEEDED",
                        "Build exceeded its aggregate execution deadline.",
                        True,
                        command.actor,
                        tool_started,
                    )
                result = self._execute_step(
                    job,
                    plan,
                    step,
                    sandbox.runtime_instance_id,
                    max(1, min(step.timeout_seconds, int(remaining))),
                )
                elapsed_seconds += result.duration_seconds
                failed = self._step_failure(result, dependency=False)
                if failed is not None:
                    return self._finish_failed(job, plan, *failed, command.actor, tool_started)
                if elapsed_seconds > self.build_settings.maximum_build_duration_seconds:
                    return self._finish_failed(
                        job,
                        plan,
                        BuildState.TIMED_OUT,
                        "BUILD_DURATION_EXCEEDED",
                        "Build exceeded its aggregate execution deadline.",
                        True,
                        command.actor,
                        tool_started,
                    )
            self._record_event(
                job,
                "BuildExecutionCompleted",
                {"step_count": len(builds)},
            )
            self.sandbox_operations.stop(SandboxOperationCommand(sandbox.sandbox_id, command.actor))
            with self.uow_factory() as uow:
                uow.build_evidence.append(
                    job.job_id,
                    BuildEvidence(
                        "artifact_export_isolation",
                        "sandbox_state=STOPPED;network=DISABLED;repository_processes=0",
                        self.clock.now(),
                    ),
                )
                uow.commit()
            self._transition(job, BuildState.VERIFYING_ARTIFACTS)
            collected = self.artifacts.collect(
                job.job_id, identifier, plan.artifacts, self.clock.now()
            )
            collected = self._attach_provenance(collected, job, plan)
            with self.uow_factory() as uow:
                for artifact in collected:
                    uow.build_artifacts.add(artifact)
                    job.record_event(
                        "ArtifactRecorded",
                        self.clock.now(),
                        {
                            "artifact_id": artifact.artifact_id,
                            "artifact_digest": artifact.digest,
                            "kind": artifact.kind.value,
                            "relative_path": artifact.relative_path,
                            "size_bytes": artifact.size_bytes,
                        },
                    )
                uow.domain_events.append_many(job.pull_events())
                uow.commit()
            stored = self.cache_store.seal(
                cache_key, self.workspaces.host_path(identifier, "output")
            )
            entry = BuildCacheEntry(
                self.ids.new_build_cache_id(),
                cache_key,
                BuildCacheKind.FINAL_RESULT,
                stored.digest,
                stored.size_bytes,
                job.source_digest,
                plan.digest,
                plan.base_image_digest,
                job.job_id,
                plan.policy_version,
                plan.architecture,
                stored.relative_path,
                CacheVerificationState.VERIFIED,
                self.clock.now(),
                self.clock.now(),
            )
            with self.uow_factory() as uow:
                existing = uow.build_cache.get_by_key(cache_key)
                if existing is None:
                    uow.build_cache.add(entry)
                else:
                    if (
                        existing.content_digest != entry.content_digest
                        or existing.size_bytes != entry.size_bytes
                        or existing.relative_path != entry.relative_path
                        or existing.source_digest != entry.source_digest
                        or existing.plan_digest != entry.plan_digest
                        or existing.image_digest != entry.image_digest
                        or existing.policy_version != entry.policy_version
                        or existing.architecture != entry.architecture
                    ):
                        raise BuildArtifactError(
                            "Existing cache metadata conflicts with verified build output."
                        )
                    existing.cache_kind = BuildCacheKind.FINAL_RESULT
                    existing.source_key = job.job_id
                    existing.verification_state = CacheVerificationState.VERIFIED
                    existing.last_used_at = self.clock.now()
                    uow.build_cache.save(existing)
                uow.commit()
            cache_sealed = True
            if not self._cleanup(job, command.actor, True, cache_sealed):
                return self._finish_cleanup_failed(job, plan, command.actor, tool_started)
            self._mark_tool(job.tool_id, "success", None)
            self._transition(job, BuildState.SUCCEEDED)
            self._audit(job, plan, command.actor, "build.succeeded", AuditOutcome.SUCCESS)
            return self._result(job, plan)
        except GitHubToolAgentError as error:
            state = self._exception_state(error)
            return self._finish_failed(
                job,
                plan,
                state,
                error.code,
                error.safe_message,
                error.retryable,
                command.actor,
                tool_started,
                cache_sealed,
            )

    def _execute_step(
        self,
        job: BuildJob,
        plan: BuildPlan,
        step: BuildStep,
        runtime_id: str,
        timeout_seconds: int | None = None,
    ) -> RuntimeExecutionResult:
        self.catalog.validate(step)
        execution_id = self.ids.new_build_step_execution_id()
        started = self.clock.now()
        with self.uow_factory() as uow:
            uow.build_evidence.add_step_execution(
                BuildStepExecution(
                    execution_id,
                    job.job_id,
                    step.step_id,
                    job.attempt,
                    "RUNNING",
                    started,
                )
            )
            uow.commit()
        result = self.runtime.execute(
            RuntimeExecutionRequest(
                runtime_id,
                step.executable_id,
                self.catalog.resolve(step.executable_id),
                step.argv,
                step.working_directory,
                self._environment(step),
                f"{self.sandbox_settings.effective_uid}:{self.sandbox_settings.effective_gid}",
                timeout_seconds or step.timeout_seconds,
                self.build_settings.log_size_limit_bytes,
            )
        )
        stdout = self.sanitizer.sanitize(result.stdout)
        stderr = self.sanitizer.sanitize(result.stderr)
        state = "SUCCEEDED"
        failure_code = None
        if result.timed_out:
            state, failure_code = "TIMED_OUT", "STEP_TIMEOUT"
        elif result.oom_killed:
            state, failure_code = "RESOURCE_EXHAUSTED", "STEP_OOM_KILLED"
        elif result.exit_code != 0:
            state, failure_code = "FAILED", "STEP_NONZERO_EXIT"
        completed = BuildStepExecution(
            execution_id,
            job.job_id,
            step.step_id,
            job.attempt,
            state,
            started,
            result.completed_at,
            result.exit_code,
            int(result.duration_seconds * 1000),
            stdout.raw_digest,
            stderr.raw_digest,
            result.output_truncated or stdout.truncated or stderr.truncated,
            result.timed_out,
            result.oom_killed,
            failure_code,
        )
        resources = result.resources
        with self.uow_factory() as uow:
            uow.build_evidence.save_step_execution(completed)
            self._append_logs(uow, job.job_id, execution_id, stdout, stderr)
            uow.build_evidence.append_resource_evidence(
                BuildResourceEvidence(
                    job.job_id,
                    execution_id,
                    resources.peak_memory_usage_bytes or resources.memory_usage_bytes or 0,
                    (resources.cpu_total_usage_ns or 0) // 1_000_000,
                    int(result.duration_seconds * 1000),
                    resources.process_count or 0,
                    resources.block_written_bytes or 0,
                    resources.network_received_bytes + resources.network_transmitted_bytes,
                    result.exit_code,
                    result.oom_killed,
                    result.timed_out,
                    result.completed_at,
                )
            )
            uow.build_evidence.append(
                job.job_id,
                BuildEvidence(
                    "runtime_execution",
                    f"step={step.step_id};runtime_execution={result.execution_id};state={state}",
                    result.completed_at,
                ),
            )
            uow.commit()
        return result

    def _append_logs(
        self,
        uow: UnitOfWork,
        job_id: str,
        execution_id: str,
        stdout: SanitizedLog,
        stderr: SanitizedLog,
    ) -> None:
        for stream, sanitized in (("STDOUT", stdout), ("STDERR", stderr)):
            chunks = tuple(
                sanitized.text[index : index + 900_000]
                for index in range(0, len(sanitized.text), 900_000)
            ) or ("",)
            for sequence, chunk in enumerate(chunks):
                encoded = chunk.encode()
                uow.build_evidence.append_log(
                    BuildLogRecord(
                        job_id,
                        execution_id,
                        stream,
                        sequence,
                        chunk,
                        sanitized.raw_digest,
                        "sha256:" + hashlib.sha256(encoded).hexdigest(),
                        len(encoded),
                        sanitized.truncated,
                        self.clock.now(),
                    )
                )

    @staticmethod
    def _step_failure(
        result: RuntimeExecutionResult, *, dependency: bool
    ) -> tuple[BuildState, str, str, bool] | None:
        if result.timed_out:
            return BuildState.TIMED_OUT, "STEP_TIMEOUT", "Build step timed out.", True
        if result.oom_killed:
            return (
                BuildState.RESOURCE_EXHAUSTED,
                "STEP_OOM_KILLED",
                "Build step exhausted its memory limit.",
                True,
            )
        if result.exit_code != 0:
            return (
                BuildState.DEPENDENCY_FAILED if dependency else BuildState.BUILD_FAILED,
                "DEPENDENCY_STEP_FAILED" if dependency else "BUILD_STEP_FAILED",
                "Controlled build step returned a non-zero exit code.",
                False,
            )
        return None

    def _finish_failed(
        self,
        job: BuildJob,
        plan: BuildPlan,
        state: BuildState,
        code: str,
        message: str,
        retryable: bool,
        actor: str,
        tool_started: bool,
        cache_sealed: bool = False,
    ) -> BuildResult:
        if not self._cleanup(job, actor, False, cache_sealed):
            return self._finish_cleanup_failed(job, plan, actor, tool_started)
        job.fail(state, self.clock.now(), code, message, retryable)
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            uow.build_evidence.append_failure(
                BuildFailureRecord(
                    job.job_id,
                    code,
                    job.failure_stage or BuildState.REQUESTED.value,
                    message[:500],
                    retryable,
                    self.clock.now(),
                )
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()
        if tool_started:
            self._mark_tool(job.tool_id, "failure", message)
        self._audit(job, plan, actor, "build.failed", AuditOutcome.FAILURE)
        return self._result(job, plan)

    def _finish_cleanup_failed(
        self,
        job: BuildJob,
        plan: BuildPlan,
        actor: str,
        tool_started: bool,
    ) -> BuildResult:
        job.fail(
            BuildState.CLEANUP_FAILED,
            self.clock.now(),
            "BUILD_CLEANUP_FAILED",
            "Managed build cleanup failed.",
            True,
        )
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            uow.build_evidence.append_failure(
                BuildFailureRecord(
                    job.job_id,
                    "BUILD_CLEANUP_FAILED",
                    job.failure_stage or BuildState.REQUESTED.value,
                    "Managed build cleanup failed.",
                    True,
                    self.clock.now(),
                )
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()
        if tool_started:
            self._mark_tool(job.tool_id, "failure", "Managed build cleanup failed.")
        self._audit(job, plan, actor, "build.cleanup_failed", AuditOutcome.FAILURE)
        return self._result(job, plan)

    def _cleanup(self, job: BuildJob, actor: str, success: bool, cache_sealed: bool) -> bool:
        removed = True
        error_code = None
        if job.sandbox_id:
            try:
                self.sandbox_operations.destroy(SandboxOperationCommand(job.sandbox_id, actor))
            except GitHubToolAgentError as error:
                removed, error_code = False, error.code
        with self.uow_factory() as uow:
            if removed:
                job.record_event(
                    "BuildCleanupCompleted",
                    self.clock.now(),
                    {
                        "sandbox_id": job.sandbox_id,
                        "successful_build": success,
                        "artifacts_sealed": success,
                        "cache_sealed": cache_sealed,
                    },
                )
            uow.build_evidence.append_cleanup(
                BuildCleanupRecord(
                    job.job_id,
                    removed,
                    removed,
                    success,
                    cache_sealed or not success,
                    "SUCCESS" if removed else "FAILED",
                    self.clock.now(),
                    error_code,
                )
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()
        return removed

    def _reuse_cache(self, job: BuildJob, plan: BuildPlan, cache_key: str, actor: str) -> bool:
        with self.uow_factory() as uow:
            entry = uow.build_cache.get_by_key(cache_key, verified_only=True)
            if entry is None:
                return False
            source_job = uow.build_jobs.get_by_id(entry.source_key)
            artifacts = tuple(uow.build_artifacts.list_by_job(entry.source_key))
        expired = self.clock.now().value - entry.last_used_at.value > timedelta(
            seconds=self.build_settings.cache_ttl_seconds
        )
        if (
            expired
            or source_job is None
            or source_job.state is not BuildState.SUCCEEDED
            or not artifacts
            or not all(item.structurally_verified for item in artifacts)
        ):
            return False
        if (
            entry.cache_kind is not BuildCacheKind.FINAL_RESULT
            or entry.source_digest != plan.source_digest
            or entry.plan_digest != plan.digest
            or entry.image_digest != plan.base_image_digest
            or entry.policy_version != plan.policy_version
            or entry.architecture != plan.architecture
            or source_job.source_digest != job.source_digest
            or source_job.commit_sha != job.commit_sha
        ):
            raise BuildArtifactError("Verified cache metadata does not match the build plan.")
        verified = self.cache_store.verify(entry.relative_path, entry.content_digest)
        if (
            verified.relative_path != entry.relative_path
            or verified.digest != entry.content_digest
            or verified.size_bytes != entry.size_bytes
        ):
            raise BuildArtifactError("Verified cache storage metadata is inconsistent.")
        sandbox = self.create_sandbox(
            CreateSandboxCommand(
                job.tool_id,
                actor,
                str(job.correlation_id),
                f"build-sandbox-{job.job_id}",
                job.source_artifact_id,
                base_image_override=plan.base_image,
                owner_build_job_id=job.job_id,
            )
        )
        if sandbox.state != "READY" or sandbox.runtime_instance_id is None:
            raise SandboxPolicyBlocked("Cache materialization sandbox did not pass verification.")
        if sandbox.image_digest != plan.base_image_digest:
            raise SandboxPolicyBlocked(
                "Build plan image digest changed before cache materialization."
            )
        job.sandbox_id = sandbox.sandbox_id
        identifier = WorkspaceIdentifier(sandbox.sandbox_id)
        with self.uow_factory() as uow:
            uow.build_jobs.save(job)
            job.record_event(
                "BuildSandboxPrepared",
                self.clock.now(),
                {
                    "sandbox_id": sandbox.sandbox_id,
                    "runtime_instance_id": sandbox.runtime_instance_id,
                    "image_digest": sandbox.image_digest,
                    "cache_reused": True,
                },
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()
        materialized = self.cache_store.restore(
            entry.relative_path,
            entry.content_digest,
            self.workspaces.host_path(identifier, "output"),
        )
        if (
            materialized.relative_path != entry.relative_path
            or materialized.digest != entry.content_digest
            or materialized.size_bytes != entry.size_bytes
        ):
            raise BuildArtifactError("Materialized cache storage metadata is inconsistent.")
        collected = self.artifacts.collect(
            job.job_id,
            identifier,
            plan.artifacts,
            self.clock.now(),
        )
        if self._artifact_evidence(collected) != self._artifact_evidence(artifacts):
            raise BuildArtifactError(
                "Materialized cache artifacts do not match the source build evidence."
            )
        collected = self._attach_provenance(collected, job, plan)
        self._mark_tool(job.tool_id, "start", None)
        self._transition(job, BuildState.INSTALLING_DEPENDENCIES)
        self._record_event(
            job,
            "DependencyInstallationCompleted",
            {"step_count": 0, "cache_reused": True},
        )
        self._transition(job, BuildState.BUILDING)
        self._record_event(
            job,
            "BuildExecutionCompleted",
            {"step_count": 0, "cache_reused": True},
        )
        self._transition(job, BuildState.VERIFYING_ARTIFACTS)
        with self.uow_factory() as uow:
            for artifact in collected:
                uow.build_artifacts.add(artifact)
                job.record_event(
                    "ArtifactRecorded",
                    self.clock.now(),
                    {
                        "artifact_id": artifact.artifact_id,
                        "artifact_digest": artifact.digest,
                        "kind": artifact.kind.value,
                        "relative_path": artifact.relative_path,
                        "size_bytes": artifact.size_bytes,
                        "cache_reused": True,
                    },
                )
            entry.last_used_at = self.clock.now()
            uow.build_cache.save(entry)
            uow.build_evidence.append(
                job.job_id,
                BuildEvidence(
                    "cache_hit",
                    (
                        f"cache_entry_id={entry.cache_id};cache_key={cache_key};"
                        f"content_digest={entry.content_digest};"
                        f"source_job_id={source_job.job_id};"
                        f"materialized_workspace_id={sandbox.sandbox_id};"
                        f"artifact_count={len(collected)}"
                    ),
                    self.clock.now(),
                ),
            )
            uow.domain_events.append_many(job.pull_events())
            uow.commit()
        if not self._cleanup(job, actor, True, True):
            self._finish_cleanup_failed(job, plan, actor, True)
            return True
        self._mark_tool(job.tool_id, "success", None)
        self._transition(job, BuildState.SUCCEEDED)
        self._audit(job, plan, actor, "build.cache_reused", AuditOutcome.SUCCESS)
        return True

    @staticmethod
    def _artifact_evidence(
        artifacts: tuple[BuildArtifact, ...],
    ) -> tuple[tuple[str, str, str, int, str, bool, str | None], ...]:
        return tuple(
            sorted(
                (
                    item.relative_path,
                    item.kind.value,
                    item.digest,
                    item.size_bytes,
                    item.media_type,
                    item.executable,
                    item.detected_format,
                )
                for item in artifacts
            )
        )

    @staticmethod
    def _attach_provenance(
        artifacts: tuple[BuildArtifact, ...], job: BuildJob, plan: BuildPlan
    ) -> tuple[BuildArtifact, ...]:
        provenance = tuple(
            sorted(
                (
                    ("base_image_digest", plan.base_image_digest),
                    ("plan_digest", plan.digest),
                    ("source_artifact_id", job.source_artifact_id),
                    ("source_digest", plan.source_digest),
                )
            )
        )
        return tuple(
            replace(
                artifact,
                verification_state=ArtifactVerificationState.VERIFIED,
                provenance=provenance,
            )
            for artifact in artifacts
        )

    def _cache_key(self, plan: BuildPlan) -> str:
        with self.uow_factory() as uow:
            detection = uow.build_plans.get_runtime_detection(plan.plan_id)
        if detection is None:
            raise BuildPolicyError("Build runtime detection evidence is missing.")
        digests = dict(detection.manifest_digests)
        lock_digests = {path: digests[path] for path in plan.lockfiles if path in digests}
        if len(lock_digests) != len(plan.lockfiles):
            raise BuildPolicyError("Build lockfile digest evidence is incomplete.")
        return deterministic_cache_key(
            source_digest=plan.source_digest,
            commit_sha=plan.commit_sha,
            inspection_version=self.inspection_version,
            plan_digest=plan.digest,
            image_digest=plan.base_image_digest,
            runtime_version=plan.runtime_version,
            lockfile_digests=lock_digests,
            policy_version=plan.policy_version,
            agent_version=plan.agent_version,
            architecture=plan.architecture,
            schema_version=plan.schema_version,
        )

    def _validate_current_policy(self, job: BuildJob, plan: BuildPlan) -> None:
        expected_limits = {
            "cpu_millis": int(self.sandbox_settings.default_cpu * 1000),
            "memory_bytes": self.sandbox_settings.default_memory_bytes,
            "pids": self.sandbox_settings.default_pids,
        }
        with self.uow_factory() as uow:
            detection = uow.build_plans.get_runtime_detection(plan.plan_id)
            dependencies = tuple(uow.build_plans.list_dependencies(plan.plan_id))
            decisions = tuple(uow.build_plans.list_policy_decisions(job.job_id))
        if detection is None:
            raise BuildPolicyError("Build runtime detection evidence is missing.")
        if not decisions:
            raise BuildPolicyError("Build policy decision evidence is missing.")
        risk_flags = set(plan.risk_flags)
        risk_flags.update(flag for item in dependencies for flag in item.risk_flags)
        package_keys = {
            re.sub(r"[-_.]+", "", item.name.casefold().strip()) for item in dependencies
        }
        denied = {
            re.sub(r"[-_.]+", "", item.casefold().strip())
            for item in self.build_settings.denied_packages
        }
        deprecated = {
            re.sub(r"[-_.]+", "", item.casefold().strip())
            for item in self.build_settings.deprecated_packages
        }
        protected = {
            re.sub(r"[-_.]+", "", item.casefold().strip())
            for item in self.build_settings.protected_package_names
        }
        if package_keys & denied:
            raise BuildPolicyError("Current dependency denylist blocks the persisted build plan.")
        if package_keys & deprecated:
            risk_flags.add("DEPRECATED_PACKAGE")
        if any(
            package != protected_name and self._edit_distance_at_most_one(package, protected_name)
            for package in package_keys
            for protected_name in protected
        ):
            risk_flags.add("TYPOSQUATTING_INDICATOR")
        rejected_by_current_policy = (
            (
                self.build_settings.direct_url_policy == "REJECT"
                and "DIRECT_URL_DEPENDENCY" in risk_flags
            )
            or (
                self.build_settings.install_script_policy == "REJECT"
                and "INSTALL_SCRIPT" in risk_flags
            )
            or (
                self.build_settings.native_build_policy == "REJECT" and "NATIVE_BUILD" in risk_flags
            )
        )
        approval_required_now = (
            self.build_settings.automatic_approval_threshold == "NONE"
            or bool(
                risk_flags
                & {
                    "DEPRECATED_PACKAGE",
                    "TYPOSQUATTING_INDICATOR",
                    "UNSIGNED_BINARY",
                }
            )
            or (
                self.build_settings.direct_url_policy == "REQUIRE_APPROVAL"
                and "DIRECT_URL_DEPENDENCY" in risk_flags
            )
            or (
                self.build_settings.install_script_policy == "REQUIRE_APPROVAL"
                and "INSTALL_SCRIPT" in risk_flags
            )
            or (
                self.build_settings.native_build_policy == "REQUIRE_APPROVAL"
                and "NATIVE_BUILD" in risk_flags
            )
        )
        if (
            decisions[-1].policy_version != self.build_settings.policy_version
            or (decisions[-1].requires_approval and not plan.approval_required)
            or job.plan_id != plan.plan_id
            or job.source_digest != plan.source_digest
            or job.commit_sha != plan.commit_sha
            or plan.digest != plan.calculate_digest()
            or plan.runtime not in self.build_settings.supported_runtimes
            or plan.strategy not in self.build_settings.allowed_strategies
            or self.build_settings.trusted_base_images.get(plan.strategy) != plan.base_image
            or self.build_settings.runtime_versions.get(plan.runtime) != plan.runtime_version
            or plan.policy_version != self.build_settings.policy_version
            or plan.detector_version != self.build_settings.detector_version
            or plan.agent_version != self.build_settings.agent_version
            or plan.schema_version != self.build_settings.plan_schema_version
            or not set(plan.allowed_registries) <= set(self.build_settings.allowed_registries)
            or not set(plan.allowed_git_hosts) <= set(self.build_settings.allowed_git_hosts)
            or not set(plan.environment_names) <= set(self.build_settings.environment_allowlist)
            or bool(plan.secret_references)
            or dict(plan.resource_limits) != expected_limits
            or rejected_by_current_policy
            or (approval_required_now and not plan.approval_required)
            or not runtime_constraints_satisfied(
                plan.runtime_version, getattr(detection, "runtime_constraints", ())
            )
            or any(
                step.timeout_seconds
                > (
                    self.build_settings.maximum_dependency_duration_seconds
                    if step.step_id.startswith("step_dependencies_")
                    else self.build_settings.maximum_build_duration_seconds
                )
                for step in plan.steps
            )
        ):
            raise BuildPolicyError("Persisted build plan no longer satisfies current policy.")
        for step in plan.steps:
            self.catalog.validate(step)

    @staticmethod
    def _edit_distance_at_most_one(left: str, right: str) -> bool:
        if left == right:
            return True
        if abs(len(left) - len(right)) > 1:
            return False
        if len(left) > len(right):
            left, right = right, left
        index_left = index_right = differences = 0
        while index_left < len(left) and index_right < len(right):
            if left[index_left] == right[index_right]:
                index_left += 1
                index_right += 1
                continue
            differences += 1
            if differences > 1:
                return False
            if len(left) == len(right):
                index_left += 1
            index_right += 1
        return differences + (len(right) - index_right) <= 1

    @staticmethod
    def _output_directories(plan: BuildPlan) -> tuple[str, ...]:
        directories: set[str] = set()
        for declaration in plan.artifacts:
            relative = declaration.path.removeprefix("/workspace/output/")
            path = PurePosixPath(relative)
            parent = path.parent
            if declaration.kind.value == "DIRECTORY":
                parent = path
            if str(parent) not in {"", "."}:
                directories.add(parent.as_posix())
        return tuple(sorted(directories))

    @staticmethod
    def _environment(step: BuildStep) -> tuple[tuple[str, str], ...]:
        values = {
            "CARGO_HOME": "/workspace/cache/cargo",
            "CARGO_TARGET_DIR": "/workspace/cache/cargo-target",
            "CGO_ENABLED": "0",
            "COREPACK_HOME": "/workspace/cache/corepack",
            "GOCACHE": "/workspace/cache/go-build",
            "GOMODCACHE": "/workspace/cache/go-mod",
            "GOPATH": "/workspace/cache/go-path",
            "GOPROXY": "https://proxy.golang.org",
            "GOSUMDB": "sum.golang.org",
            "GOTOOLCHAIN": "local",
            "GRADLE_USER_HOME": "/workspace/cache/gradle",
            "HOME": "/workspace/build",
            "MAVEN_OPTS": "-Duser.home=/workspace/build",
            "NPM_CONFIG_AUDIT": "false",
            "NPM_CONFIG_CACHE": "/workspace/cache/npm",
            "NPM_CONFIG_FUND": "false",
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            "PIP_CONFIG_FILE": "/dev/null",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_INPUT": "1",
            "PNPM_HOME": "/workspace/cache/pnpm",
            "POETRY_CACHE_DIR": "/workspace/cache/poetry",
            "POETRY_NO_INTERACTION": "1",
            "PYTHONNOUSERSITE": "1",
            "RUSTUP_HOME": "/usr/local/rustup",
            "UV_CACHE_DIR": "/workspace/cache/uv",
            "UV_NO_PROGRESS": "1",
            "YARN_CACHE_FOLDER": "/workspace/cache/yarn",
        }
        try:
            return tuple((name, values[name]) for name in step.environment_names)
        except KeyError as error:
            raise BuildPolicyError(
                "Build step requested an unconfigured environment name."
            ) from error

    @staticmethod
    def _exception_state(error: GitHubToolAgentError) -> BuildState:
        if isinstance(error, BuildArtifactError):
            return BuildState.ARTIFACT_INVALID
        if isinstance(error, BuildRuntimeError):
            return BuildState.NETWORK_BLOCKED
        if isinstance(error, (BuildPolicyError, SandboxPolicyBlocked, WorkspaceSafetyError)):
            return BuildState.POLICY_BLOCKED
        return BuildState.FAILED

    def _record_network(
        self, job: BuildJob, evidence_type: str, evidence: BuildNetworkEvidence
    ) -> None:
        with self.uow_factory() as uow:
            uow.build_evidence.append(
                job.job_id,
                BuildEvidence(
                    evidence_type,
                    (
                        f"mode={evidence.mode.value};enforcement={evidence.enforcement};"
                        f"registries={','.join(evidence.allowed_registries)};"
                        f"git_hosts={','.join(evidence.allowed_git_hosts)};passed={evidence.passed}"
                    ),
                    self.clock.now(),
                ),
            )
            uow.commit()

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

    def _mark_tool(self, tool_id: str, operation: str, reason: str | None) -> None:
        with self.uow_factory() as uow:
            tool = uow.registered_tools.get_by_id(ToolId(tool_id))
            if tool is None:
                raise BuildPolicyError("Build tool registration disappeared.")
            if operation == "start" and tool.status is ToolLifecycleStatus.APPROVED_FOR_BUILD:
                tool.mark_build_started(self.clock.now())
            elif operation == "success" and tool.status is ToolLifecycleStatus.BUILDING:
                tool.mark_pending_verification(self.clock.now())
            elif operation == "failure" and tool.status is ToolLifecycleStatus.BUILDING:
                tool.mark_build_failed(self.clock.now(), reason or "Build failed safely.")
            else:
                raise BuildPolicyError("Tool lifecycle is inconsistent with build execution.")
            uow.registered_tools.save(tool)
            uow.domain_events.append_many(tool.pull_events())
            uow.commit()

    def _audit(
        self,
        job: BuildJob,
        plan: BuildPlan,
        actor: str,
        action: str,
        outcome: AuditOutcome,
    ) -> None:
        with self.uow_factory() as uow:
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
                        "plan_digest": plan.digest,
                        "policy_decision": job.policy_decision.value
                        if job.policy_decision
                        else None,
                        "state": job.state.value,
                    },
                    error_code=job.failure_code,
                )
            )
            uow.commit()

    @staticmethod
    def _result(job: BuildJob, plan: BuildPlan) -> BuildResult:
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
            job.sandbox_id,
            job.failure_code,
        )
