from __future__ import annotations

import contextlib
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from github_tool_agent.application.commands.build import RequestBuildCommand
from github_tool_agent.application.commands.build_operations import BuildDecisionCommand
from github_tool_agent.application.commands.create_sandbox import (
    CreateSandboxCommand,
    CreateSandboxHandler,
    SandboxResult,
)
from github_tool_agent.application.commands.execute_build import (
    ExecuteBuildCommand,
    ExecuteBuildHandler,
)
from github_tool_agent.application.commands.sandbox_operations import (
    SandboxOperationCommand,
    SandboxOperationsHandler,
)
from github_tool_agent.application.ports.sandbox_runtime import (
    RuntimeExecutionRequest,
    SandboxRuntime,
)
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStager,
)
from github_tool_agent.application.ports.verification_execution import (
    VerificationExecutionContext,
)
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.application.queries.catalog import CatalogQueryHandler
from github_tool_agent.application.services.execution_attempts import (
    CreateExecutionAttemptHandler,
    CreateExecutionAttemptRequest,
)
from github_tool_agent.application.services.runtime_admission import (
    EvaluateRuntimeAdmissionCommand,
    EvaluateRuntimeAdmissionHandler,
)
from github_tool_agent.application.services.runtime_validation import (
    ExecuteVerificationRequest,
    RuntimeValidationOrchestrator,
)
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanHandler,
    PrepareToolExecutionPlanRequest,
)
from github_tool_agent.application.services.tool_registration import (
    RegisteredToolVersion,
    RegisterVerifiedToolHandler,
    RegisterVerifiedToolRequest,
)
from github_tool_agent.application.services.verification import (
    CapabilityClaimNormalizer,
    InterfaceDetector,
)
from github_tool_agent.application.services.verification_environment import (
    VerificationEnvironmentPreparer,
)
from github_tool_agent.application.services.verification_orchestrator import (
    VerificationPlanMaterializer,
)
from github_tool_agent.application.services.verification_registry import (
    GENERAL_CLI_CATEGORY,
    VerificationRegistryResolver,
)
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    VerificationSandboxLifecycle,
)
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import BuildArtifact, BuildCacheKind, BuildPlan
from github_tool_agent.domain.execution.admission import (
    AdmissionDecision,
    RuntimeAdmissionId,
)
from github_tool_agent.domain.inspection.models import Recommendation
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import (
    BuildNotFoundError,
    RecordedUpstreamError,
    SandboxPolicyBlocked,
    ToolNotFoundError,
    ToolSelectionError,
)
from github_tool_agent.domain.shared.value_objects import (
    ContentDigest,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.models import (
    CapabilityClaim,
    VerificationInterface,
    VerificationSession,
)
from github_tool_agent.domain.verification.validation import VerificationReport


@dataclass(frozen=True, slots=True)
class BuildPlanPreview:
    job_id: str
    tool_id: str
    source_id: str
    strategy: str
    approval_required: bool
    steps: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VerificationSummary:
    passed: bool
    outcome: str
    pack_id: str
    pack_version: str
    reasons: tuple[str, ...]
    session_id: str | None = None
    report_id: str | None = None


@dataclass(frozen=True, slots=True)
class CatalogRegistrationView:
    tool_id: str
    canonical_name: str
    tool_version_id: str
    version_number: int
    status: str


@dataclass(frozen=True, slots=True)
class ToolLifecycleResult:
    build: BuildPlanPreview
    verification: VerificationSummary
    registration: CatalogRegistrationView | None


@dataclass(frozen=True, slots=True)
class SandboxExecutionResult:
    tool_id: str
    sandbox_id: str | None
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    oom_killed: bool
    admission_decision: str
    isolated: bool


@dataclass(frozen=True, slots=True)
class _ArtifactLocation:
    root: Path
    sources: Mapping[str, Path]


class VerificationWorkflow:
    """Compose the trusted verification pipeline for one successful build job."""

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        registry: VerificationRegistryResolver,
        materializer: VerificationPlanMaterializer,
        workspaces: WorkspaceStore,
        fixtures: Any,
        sandboxes: VerificationSandboxLifecycle,
        store: Any,
        validator: RuntimeValidationOrchestrator,
        cache_root: Path,
        clock: Clock,
        agent_version: str,
    ) -> None:
        self.uow_factory = uow_factory
        self.registry = registry
        self.materializer = materializer
        self.workspaces = workspaces
        self.fixtures = fixtures
        self.sandboxes = sandboxes
        self.store = store
        self.validator = validator
        self.cache_root = cache_root
        self.clock = clock
        self.agent_version = agent_version

    def run(
        self,
        job_id: str,
        owner_id: str,
        capability_category: str | None = None,
    ) -> VerificationSummary:
        job, plan, artifacts, inspection, cache_entries = self._load(job_id)
        if plan is None:
            raise VerificationPolicyError("VERIFICATION_BUILD_PLAN_MISSING")
        if not artifacts:
            raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED")
        artifact = artifacts[0]
        claims = self._claims(inspection, capability_category)
        detection = InterfaceDetector().detect(claims)
        interface = detection.interface or VerificationInterface.CLI
        category = capability_category or (claims[0].category if claims else GENERAL_CLI_CATEGORY)
        pack, fixture_definitions, harness = self.registry.resolve(category, interface)
        invocation = next(
            item
            for item in self.registry.registry.invocations
            if item.invocation_id == harness.invocation_id
        )
        session = self._session(job, owner_id, artifacts)
        verification_plan = self.materializer.materialize(
            session,
            plan,
            artifacts,
            claims,
            pack,
            invocation.invocation_id,
            invocation.executable_identity,
            plan.base_image_digest,
            self.agent_version,
        )
        location = self._artifact_location(job_id, artifacts, cache_entries)
        stager = self._stager(location)
        preparer = VerificationEnvironmentPreparer(
            self.workspaces,
            self.fixtures,
            stager,
            self.sandboxes,
            self.clock.now,
        )
        environment = preparer.prepare(
            session,
            job,
            plan,
            artifact,
            verification_plan,
            fixture_definitions,
        )
        self.store.register_context(
            VerificationExecutionContext(session, environment, verification_plan, artifact.digest)
        )
        result = self.validator.execute(
            ExecuteVerificationRequest(
                session.session_id,
                environment.sandbox_session_id,
                verification_plan.plan_id,
                verification_plan.digest,
                owner_id,
            )
        )
        return self._summary(result.report)

    def _load(
        self, job_id: str
    ) -> tuple[Any, BuildPlan | None, tuple[BuildArtifact, ...], Any, Any]:
        with self.uow_factory() as uow:
            job = uow.build_jobs.get_by_id(job_id)
            if job is None:
                raise BuildNotFoundError("Build job was not found.")
            plan = uow.build_plans.get_by_id(job.plan_id) if job.plan_id else None
            artifacts = tuple(uow.build_artifacts.list_by_job(job_id))
            inspection = (
                uow.inspections.get_by_id(job.inspection_report_id)
                if job.inspection_report_id
                else None
            )
            if inspection is None:
                inspection = uow.inspections.get_latest_by_source(job.source_artifact_id)
                if inspection is not None:
                    job.inspection_report_id = inspection.report_id
            if job.repository_snapshot_id is None:
                source = uow.source_artifacts.get_by_id(job.source_artifact_id)
                if source is not None:
                    job.repository_snapshot_id = source.snapshot_id
            if inspection is None or job.repository_snapshot_id is None:
                raise VerificationIntegrityError("VERIFICATION_PROVENANCE_MISSING")
            uow.build_jobs.save(job)
            uow.commit()
            cache_entries = tuple(uow.build_cache.list_all())
        return job, plan, artifacts, inspection, cache_entries

    @staticmethod
    def _claims(inspection: Any, capability_category: str | None) -> tuple[CapabilityClaim, ...]:
        normalized = CapabilityClaimNormalizer().normalize(inspection) if inspection else ()
        if normalized:
            return normalized
        category = capability_category or GENERAL_CLI_CATEGORY
        inspection_version = getattr(inspection, "scanner_version", None) or "inspection-v1"
        return (
            CapabilityClaim(
                "cap_general_cli",
                category,
                (),
                (),
                ("CLI",),
                ("cli",),
                (),
                (),
                (("behavior", "execute safe help probe"),),
                ("smoke",),
                50,
                str(inspection_version),
            ),
        )

    def _session(
        self, job: Any, owner_id: str, artifacts: tuple[BuildArtifact, ...]
    ) -> VerificationSession:
        now = self.clock.now()
        return VerificationSession(
            f"ver_{uuid4().hex}",
            job.tool_id,
            job.repository_snapshot_id or "snap_true",
            job.source_artifact_id,
            job.inspection_report_id,
            job.job_id,
            job.plan_id or "bpl_true",
            tuple(item.artifact_id for item in artifacts),
            (),
            f"tui-verify-{job.job_id}",
            owner_id,
            job.correlation_id,
            now,
            now,
        )

    def _artifact_location(
        self,
        job_id: str,
        artifacts: tuple[BuildArtifact, ...],
        cache_entries: Any,
    ) -> _ArtifactLocation:
        matches = [
            entry
            for entry in cache_entries
            if entry.source_key == job_id and entry.cache_kind is BuildCacheKind.FINAL_RESULT
        ]
        if not matches:
            raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
        entry = max(matches, key=lambda item: item.last_used_at.value)
        root = self.cache_root / entry.relative_path
        sources = {artifact.artifact_id: root / artifact.relative_path for artifact in artifacts}
        return _ArtifactLocation(root, sources)

    def _stager(self, location: _ArtifactLocation) -> VerificationArtifactStager:
        from github_tool_agent.infrastructure.verification.artifact_stager import (
            FileSystemVerificationArtifactStager,
        )

        root = location.root if location.root.is_dir() else self.cache_root
        return FileSystemVerificationArtifactStager(self.workspaces, root, dict(location.sources))

    @staticmethod
    def _summary(report: VerificationReport) -> VerificationSummary:
        return VerificationSummary(
            report.outcome.value == "VERIFIED",
            report.outcome.value,
            report.pack_id,
            report.pack_version,
            tuple(report.reason_codes),
            report.session_id,
            report.report_id,
        )


class RegisteredToolSandboxRunner:
    """Admit and execute a verified catalog tool inside the hardened sandbox."""

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        prepare_plan: PrepareToolExecutionPlanHandler,
        create_attempt: CreateExecutionAttemptHandler,
        admission: EvaluateRuntimeAdmissionHandler,
        create_sandbox: CreateSandboxHandler,
        operations: SandboxOperationsHandler,
        runtime: SandboxRuntime,
        workspaces: WorkspaceStore,
        cache_root: Path,
        clock: Clock,
        user: str,
    ) -> None:
        self.uow_factory = uow_factory
        self.prepare_plan = prepare_plan
        self.create_attempt = create_attempt
        self.admission = admission
        self.create_sandbox = create_sandbox
        self.operations = operations
        self.runtime = runtime
        self.workspaces = workspaces
        self.cache_root = cache_root
        self.clock = clock
        self.user = user

    def run(self, tool_id: str, arguments: tuple[str, ...], actor: str) -> SandboxExecutionResult:
        request_id = f"tui-run-{tool_id}-{uuid4().hex[:12]}"
        try:
            plan = self.prepare_plan(
                PrepareToolExecutionPlanRequest(
                    request_id=request_id,
                    owner_id=actor,
                    tool_id=tool_id,
                )
            )
        except ToolSelectionError:
            raise
        attempt = self.create_attempt(
            CreateExecutionAttemptRequest(request_id, plan.owner_id, plan)
        )
        admission = self.admission(
            EvaluateRuntimeAdmissionCommand(
                attempt.execution_attempt.execution_attempt_id,
                RuntimeAdmissionId(f"adm_{uuid4().hex}"),
                self.clock.now(),
                owner_id=plan.owner_id,
            )
        )
        if admission.decision is not AdmissionDecision.ADMITTED:
            return SandboxExecutionResult(
                tool_id,
                None,
                None,
                "",
                "",
                False,
                False,
                admission.decision.value,
                False,
            )
        source_tool_id = self._source_tool_id(plan.artifact_id)
        sandbox = self.create_sandbox(
            CreateSandboxCommand(
                source_tool_id,
                actor,
                f"cor_{uuid4().hex}",
                f"tui-run-{uuid4().hex}",
                allow_verified_execution=True,
            )
        )
        if sandbox.state != "READY" or sandbox.runtime_instance_id is None:
            raise SandboxPolicyBlocked("Sandbox did not become ready for execution.")
        try:
            self.operations.start(SandboxOperationCommand(sandbox.sandbox_id, actor))
            executable = self._stage_artifact(sandbox, plan.artifact_id)
            result = self.runtime.execute(
                RuntimeExecutionRequest(
                    sandbox.runtime_instance_id,
                    "tool_artifact",
                    executable,
                    tuple(arguments),
                    "/workspace/build",
                    (("LANG", "C.UTF-8"),),
                    self.user,
                    30,
                    1024 * 1024,
                )
            )
            return SandboxExecutionResult(
                tool_id,
                sandbox.sandbox_id,
                result.exit_code,
                result.stdout.decode("utf-8", errors="replace"),
                result.stderr.decode("utf-8", errors="replace"),
                result.timed_out,
                result.oom_killed,
                admission.decision.value,
                True,
            )
        finally:
            with contextlib.suppress(Exception):
                self.operations.destroy(SandboxOperationCommand(sandbox.sandbox_id, actor))

    def _source_tool_id(self, artifact_id: str) -> str:
        with self.uow_factory() as uow:
            artifact = uow.build_artifacts.get_by_id(artifact_id)
            if artifact is None:
                raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
            job = uow.build_jobs.get_by_id(artifact.job_id)
            if job is None:
                raise VerificationIntegrityError("ARTIFACT_PROVENANCE_FAILED")
            return job.tool_id

    def _stage_artifact(self, sandbox: SandboxResult, artifact_id: str) -> str:
        with self.uow_factory() as uow:
            artifact = uow.build_artifacts.get_by_id(artifact_id)
            if artifact is None:
                raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
            entries = [
                entry
                for entry in uow.build_cache.list_all()
                if entry.source_key == artifact.job_id
                and entry.cache_kind is BuildCacheKind.FINAL_RESULT
            ]
        if not entries:
            raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
        entry = max(entries, key=lambda item: item.last_used_at.value)
        source = self.cache_root / entry.relative_path / artifact.relative_path
        if not source.is_file():
            raise VerificationIntegrityError("ARTIFACT_UNAVAILABLE")
        target_root = self.workspaces.host_path(WorkspaceIdentifier(sandbox.sandbox_id), "build")
        target = target_root / "tool-artifact"
        shutil.copyfile(source, target)
        target.chmod(0o555)
        return "/workspace/build/tool-artifact"


class ToolLifecycleCoordinator:
    """TUI-facing orchestration over the real build, verification, and catalog paths."""

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        request_build: Any,
        build_operations: Any,
        execute_build: ExecuteBuildHandler,
        verification: VerificationWorkflow,
        register_tool: RegisterVerifiedToolHandler,
        catalog: CatalogQueryHandler,
        sandbox_runner: RegisteredToolSandboxRunner,
        clock: Clock,
        ids: IdentifierGenerator,
    ) -> None:
        self.uow_factory = uow_factory
        self.request_build = request_build
        self.build_operations = build_operations
        self.execute_build = execute_build
        self.verification = verification
        self.register_tool = register_tool
        self.catalog = catalog
        self.sandbox_runner = sandbox_runner
        self.clock = clock
        self.ids = ids

    def preview(
        self, source_id: str, actor: str, canonical_name: str | None = None
    ) -> BuildPlanPreview:
        tool_id = self._tool_for_source(source_id, canonical_name=canonical_name)
        correlation_id = str(self.ids.new_correlation_id())
        result = self.request_build(
            RequestBuildCommand(
                tool_id,
                actor,
                correlation_id,
                f"tui-build-{source_id}-{tool_id}-{correlation_id}",
                source_id,
            )
        )
        plan = self.build_operations.plan(result.job_id)
        if plan is None:
            job = self.build_operations.get(result.job_id)
            failure_code = getattr(job, "failure_code", None) or getattr(
                result, "failure_code", None
            )
            if failure_code:
                raise RecordedUpstreamError(
                    str(failure_code),
                    str(getattr(job, "failure_message", None) or "Build planning failed safely."),
                )
            raise VerificationPolicyError("BUILD_PLAN_MISSING")
        return self._preview(result.job_id, tool_id, source_id, plan)

    def build_and_verify(
        self,
        source_id: str,
        *,
        canonical_name: str,
        owner_id: str,
        actor: str,
        capability_category: str | None = None,
        on_progress: Callable[[str], None] | None = None,
    ) -> ToolLifecycleResult:
        def report(stage: str) -> None:
            if on_progress is not None:
                on_progress(stage)

        report("Preparing build plan")
        preview = self.preview(source_id, actor, canonical_name=canonical_name)
        job = self.build_operations.get(preview.job_id)
        if job.state is BuildState.AWAITING_APPROVAL:
            self.build_operations.decide(
                BuildDecisionCommand(job.job_id, actor, True, ("tui approval",))
            )
            job = self.build_operations.get(job.job_id)
        if job.state is not BuildState.SUCCEEDED:
            report("Building in sandbox")
            result = self.execute_build(ExecuteBuildCommand(job.job_id, actor))
            if result.state != "SUCCEEDED":
                failed_job = self.build_operations.get(job.job_id)
                raise RecordedUpstreamError(
                    result.failure_code or "BUILD_FAILED",
                    str(
                        getattr(failed_job, "failure_message", None)
                        or result.failure_code
                        or "Build execution failed safely."
                    ),
                )
            job = self.build_operations.get(job.job_id)
        report("Verifying behavior")
        summary = self.verification.run(job.job_id, owner_id, capability_category)
        registration: CatalogRegistrationView | None = None
        if summary.passed and summary.session_id and summary.report_id:
            report("Registering catalog")
            registered = self.register_tool(
                RegisterVerifiedToolRequest(
                    summary.session_id,
                    summary.report_id,
                    canonical_name or job.tool_id,
                    owner_id,
                    f"tui-register-{summary.session_id}",
                )
            )
            registration = self._registration(registered)
        return ToolLifecycleResult(preview, summary, registration)

    def run_tool(
        self, tool_id: str, arguments: tuple[str, ...], actor: str
    ) -> SandboxExecutionResult:
        self._ensure_catalog_tool(tool_id, actor)
        return self.sandbox_runner.run(tool_id, arguments, actor)

    def verify_build(
        self, job_id: str, owner_id: str, capability_category: str | None = None
    ) -> VerificationSummary:
        """Run the same trusted verification workflow used by MCP and the TUI."""
        return self.verification.run(job_id, owner_id, capability_category)

    def register_verified(
        self,
        session_id: str,
        report_id: str,
        canonical_name: str,
        owner_id: str,
        idempotency_key: str,
    ) -> CatalogRegistrationView:
        """Register a verified result through the shared catalog service."""
        return self._registration(
            self.register_tool(
                RegisterVerifiedToolRequest(
                    session_id,
                    report_id,
                    canonical_name,
                    owner_id,
                    idempotency_key,
                )
            )
        )

    def _tool_for_source(self, source_id: str, canonical_name: str | None = None) -> str:
        with self.uow_factory() as uow:
            artifact = uow.source_artifacts.get_by_id(source_id)
            if artifact is not None:
                digest = ContentDigest(str(artifact.content_digest))
                inspection = uow.inspections.get_latest_by_source(artifact.artifact_id)
                for tool in uow.registered_tools.list_by_status():
                    if tool.content_digest == digest:
                        self._approve_inspected_tool(uow, tool, inspection)
                        return str(tool.tool_id)
            for job in uow.build_jobs.list_all():
                if job.source_artifact_id == source_id:
                    return job.tool_id
            if artifact is not None:
                from github_tool_agent.domain.shared.value_objects import (
                    CommitSha,
                    LicenseIdentifier,
                    RepositoryName,
                    RepositoryOwner,
                    RepositoryUrl,
                    ToolName,
                )
                from github_tool_agent.domain.tools.models import RegisteredTool

                tool_id = self.ids.new_tool_id()
                now = self.clock.now()
                snapshot = uow.repository_snapshots.get_by_id(artifact.snapshot_id)
                inspection = uow.inspections.get_latest_by_source(artifact.artifact_id)
                if snapshot is None or inspection is None:
                    raise ToolNotFoundError(
                        "No complete repository provenance and inspection are associated "
                        "with this source artifact."
                    )
                existing = uow.registered_tools.get_by_repository_and_commit(
                    snapshot.canonical_url, str(snapshot.resolved_commit_sha)
                )
                if existing is not None:
                    return str(existing.tool_id)
                repo_url = str(snapshot.canonical_url)
                owner = str(snapshot.owner)
                repo_name = str(snapshot.repository_name)
                commit_sha = str(snapshot.resolved_commit_sha)
                tool_name = (
                    canonical_name.strip()
                    if canonical_name and canonical_name.strip()
                    else repo_name
                )
                tool = RegisteredTool.discover(
                    tool_id=tool_id,
                    name=ToolName(tool_name),
                    description="",
                    repository_url=RepositoryUrl(repo_url),
                    owner=RepositoryOwner(owner),
                    repository_name=RepositoryName(repo_name),
                    commit_sha=CommitSha(commit_sha),
                    detected_runtime="unknown",
                    license=LicenseIdentifier(
                        str(snapshot.license_identifier)
                        if snapshot.license_identifier
                        else "UNKNOWN"
                    ),
                    content_digest=ContentDigest(str(artifact.content_digest)),
                    created_at=now,
                    updated_at=now,
                    correlation_id=str(self.ids.new_correlation_id()),
                )
                self._approve_inspected_tool(uow, tool, inspection, save=False)
                uow.registered_tools.add(tool)
                uow.commit()
                return str(tool_id)
        raise ToolNotFoundError("No tool is associated with this source artifact.")

    def _approve_inspected_tool(
        self, uow: UnitOfWork, tool: Any, inspection: Any, *, save: bool = True
    ) -> None:
        if (
            inspection is None
            or inspection.recommendation is not Recommendation.APPROVED_FOR_SANDBOX_BUILD
            or tool.status is not ToolLifecycleStatus.DISCOVERED
        ):
            return
        now = self.clock.now()
        tool.risk = inspection.risk.level
        tool.mark_pending_inspection(now)
        tool.transition(ToolLifecycleStatus.PENDING_APPROVAL, now)
        tool.approve_for_build(now)
        if save:
            uow.registered_tools.save(tool)
            uow.domain_events.append_many(tool.pull_events())
            uow.commit()

    @staticmethod
    def _preview(job_id: str, tool_id: str, source_id: str, plan: BuildPlan) -> BuildPlanPreview:
        steps = tuple(f"{step.executable_id}: {' '.join(step.argv)}" for step in plan.steps) or (
            "Run deterministic locked build",
        )
        return BuildPlanPreview(
            job_id,
            tool_id,
            source_id,
            plan.strategy.value,
            plan.approval_required,
            steps,
        )

    @staticmethod
    def _registration(item: RegisteredToolVersion) -> CatalogRegistrationView:
        return CatalogRegistrationView(
            item.tool_id,
            item.canonical_name,
            item.tool_version_id,
            item.version_number,
            item.status,
        )

    def _ensure_catalog_tool(self, tool_id: str, actor: str) -> None:
        try:
            self.catalog.latest_version(tool_id)
        except Exception as error:
            raise ToolNotFoundError("Tool is not registered in the verified catalog.") from error
