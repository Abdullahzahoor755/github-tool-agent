from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.util.exc import CommandError
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionHandler
from github_tool_agent.application.commands.build import RequestBuildHandler, RetryBuildHandler
from github_tool_agent.application.commands.build_operations import BuildOperationsHandler
from github_tool_agent.application.commands.create_sandbox import CreateSandboxHandler
from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolHandler,
    InspectSourceHandler,
)
from github_tool_agent.application.commands.execute_build import ExecuteBuildHandler
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryHandler,
    ResolveRepositoryHandler,
    VerifySourceCommand,
    VerifySourceIntegrityHandler,
)
from github_tool_agent.application.commands.sandbox_operations import SandboxOperationsHandler
from github_tool_agent.application.commands.tools import (
    ChangeToolLifecycleHandler,
    RegisterDiscoveredToolHandler,
)
from github_tool_agent.application.ports.services import UnitOfWork
from github_tool_agent.application.queries.catalog import CatalogQueryHandler
from github_tool_agent.application.queries.execution_attempts import ExecutionAttemptQueryHandler
from github_tool_agent.application.queries.tool_selection import (
    ResolvedToolSelection,
    ResolveToolSelectionHandler,
    ResolveToolSelectionRequest,
)
from github_tool_agent.application.queries.tool_status import ToolStatusQueryHandler
from github_tool_agent.application.services.build import (
    BuildPlanGenerator,
    DependencyPolicy,
    LogSanitizer,
    RuntimeDetector,
    StrategySelector,
    TrustedCommandCatalog,
)
from github_tool_agent.application.services.build_reconciler import BuildReconciler
from github_tool_agent.application.services.discovery import (
    CandidateFilter,
    CandidateRanker,
    SearchQueryBuilder,
)
from github_tool_agent.application.services.execution_attempts import (
    CreateExecutionAttemptHandler,
    CreateExecutionAttemptRequest,
    CreateExecutionAttemptResult,
    ExecutionAttempt,
    ExecutionPlanSnapshot,
    ExecutionRequest,
)
from github_tool_agent.application.services.runtime_admission import (
    EvaluateRuntimeAdmissionCommand,
    EvaluateRuntimeAdmissionHandler,
)
from github_tool_agent.application.services.runtime_validation import RuntimeValidationOrchestrator
from github_tool_agent.application.services.sandbox import (
    RuntimeVerifier,
    SandboxApprovalGuard,
    SandboxPolicyResolver,
)
from github_tool_agent.application.services.sandbox_reconciler import SandboxReconciler
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanHandler,
    PrepareToolExecutionPlanRequest,
    ToolExecutionPlan,
)
from github_tool_agent.application.services.tool_lifecycle import (
    RegisteredToolSandboxRunner,
    ToolLifecycleCoordinator,
    VerificationWorkflow,
)
from github_tool_agent.application.services.tool_registration import RegisterVerifiedToolHandler
from github_tool_agent.application.services.verification_orchestrator import (
    VerificationPlanMaterializer,
)
from github_tool_agent.application.services.verification_registry import (
    VerificationRegistryResolver,
    golden_verification_registry,
)
from github_tool_agent.application.services.verification_runtime_revalidator import (
    SandboxEnvironmentRevalidator,
)
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    VerificationSandboxLifecycle,
)
from github_tool_agent.config.settings import Settings, ensure_data_directory
from github_tool_agent.domain.build.models import PolicyDecisionKind
from github_tool_agent.domain.execution.admission import (
    RuntimeAdmissionEvaluator,
    RuntimeAdmissionEvidence,
)
from github_tool_agent.domain.shared.errors import PersistenceBootstrapError
from github_tool_agent.infrastructure.acquisition.content_hasher import CanonicalContentHasher
from github_tool_agent.infrastructure.acquisition.file_lock import FileAcquisitionLock
from github_tool_agent.infrastructure.acquisition.safe_extractor import (
    ExtractionLimits,
    SafeTarExtractor,
)
from github_tool_agent.infrastructure.acquisition.source_store import FileSystemSourceStore
from github_tool_agent.infrastructure.build.artifact_collector import (
    StructuralArtifactCollector,
)
from github_tool_agent.infrastructure.build.cache_store import FileSystemBuildCache
from github_tool_agent.infrastructure.build.network_policy import (
    DisabledBuildNetworkController,
)
from github_tool_agent.infrastructure.clock.system import SystemClock
from github_tool_agent.infrastructure.github.client import HttpxGitHubClient
from github_tool_agent.infrastructure.github.search_client import HttpxGitHubSearchClient
from github_tool_agent.infrastructure.ids.uuid_generator import UuidIdentifierGenerator
from github_tool_agent.infrastructure.inspection.engine import StaticRepositoryInspector
from github_tool_agent.infrastructure.intelligence.deterministic_interpreter import (
    DeterministicInterpreterAdapter,
)
from github_tool_agent.infrastructure.logging.configure import configure_logging
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.execution_attempt_store import (
    SqlAlchemyExecutionAttemptStore,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.verification_execution_store import (
    SqlAlchemyVerificationExecutionStore,
)
from github_tool_agent.infrastructure.sandbox.docker_client import DockerApiClient
from github_tool_agent.infrastructure.sandbox.docker_runtime import DockerSandboxRuntime
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore
from github_tool_agent.infrastructure.verification.fixture_store import (
    FileSystemTrustedFixtureMaterializer,
)
from github_tool_agent.infrastructure.verification.runtime_adapter import (
    ManagedVerificationSandbox,
    SandboxVerificationRuntimeAdapter,
)


@dataclass(slots=True)
class Container:
    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    initialize_acquisition: InitializeAcquisitionHandler
    register_discovered_tool: RegisterDiscoveredToolHandler
    change_tool_lifecycle: ChangeToolLifecycleHandler
    resolve_repository: ResolveRepositoryHandler
    acquire_repository: AcquireRepositoryHandler
    verify_source: VerifySourceIntegrityHandler
    inspect_source: InspectSourceHandler
    discover_tool: DiscoverAcquireInspectToolHandler
    create_sandbox: CreateSandboxHandler
    sandbox_operations: SandboxOperationsHandler
    sandbox_reconciler: SandboxReconciler
    sandbox_runtime: DockerSandboxRuntime
    request_build: RequestBuildHandler
    execute_build: ExecuteBuildHandler
    build_operations: BuildOperationsHandler
    build_reconciler: BuildReconciler
    retry_build: RetryBuildHandler
    build_cache_store: FileSystemBuildCache
    verification_execution_store: SqlAlchemyVerificationExecutionStore
    register_verified_tool: RegisterVerifiedToolHandler
    catalog_queries: CatalogQueryHandler
    tool_status_queries: ToolStatusQueryHandler
    resolve_tool_selection_handler: ResolveToolSelectionHandler
    prepare_tool_execution_plan_handler: PrepareToolExecutionPlanHandler
    create_execution_attempt_handler: CreateExecutionAttemptHandler
    execution_attempt_queries: ExecutionAttemptQueryHandler
    runtime_admission_handler: EvaluateRuntimeAdmissionHandler
    tool_lifecycle: ToolLifecycleCoordinator
    _closed: bool = field(default=False, init=False, repr=False)

    def close(self) -> None:
        if not self._closed:
            self.engine.dispose()
            self._closed = True

    def resolve_tool_selection(self, request: ResolveToolSelectionRequest) -> ResolvedToolSelection:
        return self.resolve_tool_selection_handler(request)

    def prepare_tool_execution_plan(
        self, request: PrepareToolExecutionPlanRequest
    ) -> ToolExecutionPlan:
        return self.prepare_tool_execution_plan_handler(request)

    def create_execution_attempt(
        self, request: CreateExecutionAttemptRequest
    ) -> CreateExecutionAttemptResult:
        return self.create_execution_attempt_handler(request)

    def get_execution_request(self, request_id: str) -> ExecutionRequest:
        return self.execution_attempt_queries.request(request_id)

    def get_execution_plan_snapshot(self, request_id: str) -> ExecutionPlanSnapshot:
        return self.execution_attempt_queries.snapshot(request_id)

    def get_execution_attempt(self, attempt_id: str) -> ExecutionAttempt:
        return self.execution_attempt_queries.attempt(attempt_id)

    def list_execution_attempts(self, request_id: str) -> tuple[ExecutionAttempt, ...]:
        return self.execution_attempt_queries.list_attempts(request_id)

    def evaluate_runtime_admission(
        self, command: EvaluateRuntimeAdmissionCommand
    ) -> RuntimeAdmissionEvidence:
        return self.runtime_admission_handler(command)

    def __enter__(self) -> Container:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


def build_container(settings: Settings | None = None) -> Container:
    settings = settings or Settings()
    ensure_data_directory(settings)
    configure_logging(settings.log_level, settings.log_format)
    if not settings.database_url.strip() or not settings.database_url.startswith("sqlite:"):
        raise PersistenceBootstrapError(
            "Persistence configuration must use a non-empty SQLite database URL.",
            details={"field": "database_url", "invariant": "supported_database_url"},
        )
    try:
        migration = Config("migrations.ini")
        migration.set_main_option("sqlalchemy.url", settings.database_url)
        command.upgrade(migration, "head")
        engine = create_database_engine(settings.database_url)
    except (CommandError, OSError, SQLAlchemyError, ValueError) as error:
        raise PersistenceBootstrapError(
            "Persistence bootstrap could not prepare the migrated database.",
            details={"field": "database_url", "invariant": "migrated_database_available"},
        ) from error
    factory = sessionmaker(engine, expire_on_commit=False)

    def uow_factory() -> UnitOfWork:
        return SqlAlchemyUnitOfWork(factory)

    clock, ids = SystemClock(), UuidIdentifierGenerator()
    github = HttpxGitHubClient(settings.github, settings.acquisition)
    github_search = HttpxGitHubSearchClient(settings.github, settings.acquisition)
    hasher = CanonicalContentHasher(settings.acquisition.hashing_chunk_bytes)
    store = FileSystemSourceStore(
        settings.acquisition.source_storage_root, settings.acquisition.temporary_download_root
    )
    extractor = SafeTarExtractor(
        ExtractionLimits(
            settings.acquisition.maximum_extracted_total_bytes,
            settings.acquisition.maximum_single_file_bytes,
            settings.acquisition.maximum_file_count,
            settings.acquisition.maximum_directory_depth,
            settings.acquisition.maximum_path_length,
            settings.acquisition.maximum_filename_length,
            settings.acquisition.maximum_archive_compression_ratio,
        )
    )
    lock = FileAcquisitionLock(
        settings.acquisition.temporary_download_root / "locks",
        settings.acquisition.acquisition_lock_timeout_seconds,
        settings.acquisition.stale_acquisition_seconds,
    )
    initialize = InitializeAcquisitionHandler(
        uow_factory, clock, ids, settings.security.allowed_repository_hosts
    )
    resolver = ResolveRepositoryHandler(
        uow_factory, github, clock, ids, settings.acquisition.allowed_repository_visibility
    )
    acquirer = AcquireRepositoryHandler(
        uow_factory, github, extractor, hasher, store, lock, clock, ids, settings.acquisition
    )
    verifier = VerifySourceIntegrityHandler(uow_factory, store, hasher)

    def verify_for_sandbox(artifact_id: str, actor: str, correlation: str) -> None:
        verifier(VerifySourceCommand(artifact_id, actor, correlation))

    inspect_source = InspectSourceHandler(
        uow_factory,
        verifier,
        store,
        StaticRepositoryInspector(settings.inspection),
        settings.inspection.scanner_version,
    )
    discover = DiscoverAcquireInspectToolHandler(
        uow_factory,
        DeterministicInterpreterAdapter(),
        SearchQueryBuilder(settings.discovery.maximum_queries),
        github_search,
        CandidateFilter(settings.discovery),
        CandidateRanker(settings.discovery.ranking_weights),
        initialize,
        resolver,
        acquirer,
        inspect_source,
        clock,
        ids,
        settings.discovery,
    )
    workspaces = FileSystemWorkspaceStore(settings.sandbox.workspace_root)
    sandbox_runtime = DockerSandboxRuntime(
        DockerApiClient(settings.sandbox.docker_base_url, settings.sandbox.docker_timeout_seconds),
        workspaces,
        settings.sandbox,
    )
    policy_resolver = SandboxPolicyResolver(settings.sandbox)
    sandbox_operations = SandboxOperationsHandler(
        uow_factory,
        sandbox_runtime,
        workspaces,
        clock,
        settings.sandbox.stop_timeout_seconds,
        ids,
    )
    create_sandbox = CreateSandboxHandler(
        uow_factory,
        sandbox_runtime,
        store,
        workspaces,
        verify_for_sandbox,
        policy_resolver,
        SandboxApprovalGuard(
            settings.inspection.scanner_version,
            settings.inspection.risk_model_version,
            settings.inspection.policy_version,
        ),
        RuntimeVerifier(),
        clock,
        ids,
        settings.sandbox,
    )
    catalog = TrustedCommandCatalog()
    build_operations = BuildOperationsHandler(uow_factory, clock, ids, sandbox_operations)
    dependency_policy = DependencyPolicy(
        allowed_registries=settings.build.allowed_registries,
        allowed_git_hosts=settings.build.allowed_git_hosts,
        denied_packages=settings.build.denied_packages,
        deprecated_packages=settings.build.deprecated_packages,
        protected_package_names=settings.build.protected_package_names,
        policy_version=settings.build.policy_version,
        direct_url_policy=PolicyDecisionKind(settings.build.direct_url_policy),
        install_script_policy=PolicyDecisionKind(settings.build.install_script_policy),
        native_build_policy=PolicyDecisionKind(settings.build.native_build_policy),
        maximum_manifest_bytes=settings.inspection.maximum_manifest_bytes,
        maximum_dependencies=settings.build.maximum_dependency_count,
    )
    request_build = RequestBuildHandler(
        uow_factory,
        store,
        verify_for_sandbox,
        SandboxApprovalGuard(
            settings.inspection.scanner_version,
            settings.inspection.risk_model_version,
            settings.inspection.policy_version,
        ),
        sandbox_runtime,
        RuntimeDetector(
            detector_version=settings.build.detector_version,
            maximum_files=settings.build.maximum_build_tree_files,
            maximum_manifest_bytes=settings.inspection.maximum_manifest_bytes,
        ),
        StrategySelector(),
        dependency_policy,
        BuildPlanGenerator(catalog),
        clock,
        ids,
        settings.build,
        settings.sandbox,
    )
    build_cache_store = FileSystemBuildCache(
        settings.build.cache_root, settings.build.maximum_cache_size_bytes
    )
    execute_build = ExecuteBuildHandler(
        uow_factory,
        create_sandbox,
        sandbox_operations,
        build_operations,
        sandbox_runtime,
        workspaces,
        DisabledBuildNetworkController(),
        StructuralArtifactCollector(
            workspaces,
            ids,
            settings.build.maximum_artifact_count,
            settings.build.maximum_artifact_size_bytes,
        ),
        build_cache_store,
        catalog,
        LogSanitizer(
            maximum_bytes=settings.build.log_size_limit_bytes,
            maximum_lines=settings.build.log_line_limit,
        ),
        clock,
        ids,
        settings.build,
        settings.sandbox,
        settings.inspection.scanner_version,
    )
    build_reconciler = BuildReconciler(
        uow_factory,
        sandbox_runtime,
        sandbox_operations,
        clock,
        settings.build.maximum_build_duration_seconds,
    )
    verification_execution_store = SqlAlchemyVerificationExecutionStore(factory)
    tool_catalog_store = SqlAlchemyToolCatalogStore(factory)
    catalog_queries = CatalogQueryHandler(tool_catalog_store)
    tool_status_queries = ToolStatusQueryHandler(uow_factory)
    resolve_tool_selection_handler = ResolveToolSelectionHandler(catalog_queries)
    prepare_tool_execution_plan_handler = PrepareToolExecutionPlanHandler(
        resolve_tool_selection_handler
    )
    execution_attempt_store = SqlAlchemyExecutionAttemptStore(factory)
    execution_attempt_queries = ExecutionAttemptQueryHandler(execution_attempt_store)
    create_execution_attempt_handler = CreateExecutionAttemptHandler(
        execution_attempt_store,
        clock,
        ids,
        catalog_queries,
    )
    runtime_admission_handler = EvaluateRuntimeAdmissionHandler(
        execution_attempt_queries,
        catalog_queries,
        RuntimeAdmissionEvaluator(),
    )
    register_verified_tool = RegisterVerifiedToolHandler(
        verification_execution_store,
        tool_catalog_store,
        uow_factory,
        clock,
        ids,
    )
    verification_sandboxes: dict[str, ManagedVerificationSandbox] = {}
    verification_registry = golden_verification_registry()
    verification_executable_paths = {
        invocation.executable_identity: "/workspace/build/verified-artifact"
        for invocation in verification_registry.invocations
    }
    verification_runtime_adapter = SandboxVerificationRuntimeAdapter(
        sandbox_runtime,
        verification_sandboxes,
        verification_executable_paths,
        f"{settings.sandbox.effective_uid}:{settings.sandbox.effective_gid}",
    )

    def _register_sandbox(sandbox: Any) -> None:
        verification_sandboxes[sandbox.sandbox_id] = ManagedVerificationSandbox(
            sandbox_id=sandbox.sandbox_id,
            runtime_id=sandbox.runtime_id,
            runtime_image_digest=sandbox.runtime_image_digest,
        )

    def _unregister_sandbox(sandbox_id: str) -> None:
        verification_sandboxes.pop(sandbox_id, None)

    verification_sandbox_lifecycle = VerificationSandboxLifecycle(
        create_sandbox,
        sandbox_operations,
        _register_sandbox,
        _unregister_sandbox,
    )
    runtime_validator = RuntimeValidationOrchestrator(
        verification_execution_store,
        SandboxEnvironmentRevalidator(sandbox_operations),
        verification_runtime_adapter,
        verification_sandbox_lifecycle,
        clock.now,
    )
    verification_workflow = VerificationWorkflow(
        uow_factory=uow_factory,
        registry=VerificationRegistryResolver(verification_registry),
        materializer=VerificationPlanMaterializer(),
        workspaces=workspaces,
        fixtures=FileSystemTrustedFixtureMaterializer(workspaces),
        sandboxes=verification_sandbox_lifecycle,
        store=verification_execution_store,
        validator=runtime_validator,
        cache_root=settings.build.cache_root,
        clock=clock,
        agent_version=settings.build.agent_version,
    )
    sandbox_runner = RegisteredToolSandboxRunner(
        uow_factory=uow_factory,
        prepare_plan=prepare_tool_execution_plan_handler,
        create_attempt=create_execution_attempt_handler,
        admission=runtime_admission_handler,
        create_sandbox=create_sandbox,
        operations=sandbox_operations,
        runtime=sandbox_runtime,
        workspaces=workspaces,
        cache_root=settings.build.cache_root,
        clock=clock,
        user=f"{settings.sandbox.effective_uid}:{settings.sandbox.effective_gid}",
    )
    tool_lifecycle = ToolLifecycleCoordinator(
        uow_factory=uow_factory,
        request_build=request_build,
        build_operations=build_operations,
        execute_build=execute_build,
        verification=verification_workflow,
        register_tool=register_verified_tool,
        catalog=catalog_queries,
        sandbox_runner=sandbox_runner,
        clock=clock,
        ids=ids,
    )
    return Container(
        settings=settings,
        engine=engine,
        session_factory=factory,
        initialize_acquisition=initialize,
        register_discovered_tool=RegisterDiscoveredToolHandler(uow_factory, clock, ids),
        change_tool_lifecycle=ChangeToolLifecycleHandler(uow_factory, clock, ids),
        resolve_repository=resolver,
        acquire_repository=acquirer,
        verify_source=verifier,
        inspect_source=inspect_source,
        discover_tool=discover,
        create_sandbox=create_sandbox,
        sandbox_operations=sandbox_operations,
        sandbox_reconciler=SandboxReconciler(uow_factory, sandbox_runtime, workspaces, clock, ids),
        sandbox_runtime=sandbox_runtime,
        request_build=request_build,
        execute_build=execute_build,
        build_operations=build_operations,
        build_reconciler=build_reconciler,
        retry_build=RetryBuildHandler(uow_factory, request_build, clock),
        build_cache_store=build_cache_store,
        verification_execution_store=verification_execution_store,
        register_verified_tool=register_verified_tool,
        catalog_queries=catalog_queries,
        tool_status_queries=tool_status_queries,
        resolve_tool_selection_handler=resolve_tool_selection_handler,
        prepare_tool_execution_plan_handler=prepare_tool_execution_plan_handler,
        create_execution_attempt_handler=create_execution_attempt_handler,
        execution_attempt_queries=execution_attempt_queries,
        runtime_admission_handler=runtime_admission_handler,
        tool_lifecycle=tool_lifecycle,
    )
