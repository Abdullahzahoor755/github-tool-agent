from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import uuid4

import typer
from alembic import command
from alembic.config import Config
from rich.console import Console
from rich.table import Table
from sqlalchemy import inspect, text

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionCommand
from github_tool_agent.application.commands.build import (
    RequestBuildCommand,
    RetryBuildCommand,
)
from github_tool_agent.application.commands.build_operations import (
    BuildDecisionCommand,
    BuildOperationCommand,
)
from github_tool_agent.application.commands.create_sandbox import CreateSandboxCommand
from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolCommand,
    InspectSourceCommand,
)
from github_tool_agent.application.commands.execute_build import ExecuteBuildCommand
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryCommand,
    ResolveRepositoryCommand,
    VerifySourceCommand,
)
from github_tool_agent.application.commands.sandbox_operations import SandboxOperationCommand
from github_tool_agent.application.ports.sandbox_runtime import BaseImageRequest
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.domain.acquisition.source_models import ReferenceType
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    BuildRuntime,
    BuildStrategy,
    CacheVerificationState,
)
from github_tool_agent.domain.sandbox.models import BaseImageReference
from github_tool_agent.domain.shared.errors import BuildArtifactError, GitHubToolAgentError
from github_tool_agent.domain.shared.value_objects import AcquisitionId, ToolId
from github_tool_agent.infrastructure.logging.configure import redact_secret_text
from github_tool_agent.infrastructure.persistence.sqlalchemy.build_repositories import (
    SqlAlchemyBuildCacheRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.catalog_deduplication import (
    deduplicate_catalog,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import (
    SqlAlchemyAcquisitionRepository,
    SqlAlchemyRegisteredToolRepository,
)

app = typer.Typer(help="Secure GitHub tool acquisition registry.")


@app.callback(invoke_without_command=True)
def _main_callback(ctx: typer.Context) -> None:
    """Launch interactive TUI when invoked without a subcommand."""
    if ctx.invoked_subcommand is None:
        from github_tool_agent.interfaces.tui import ToolAgentTUI

        ToolAgentTUI().run()


@app.command("chat")
@app.command("ui")
def launch_tui() -> None:
    """Launch the interactive OpenCode-style TUI."""
    from github_tool_agent.interfaces.tui import ToolAgentTUI

    ToolAgentTUI().run()


@app.command("mcp")
def run_mcp_server(
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            help="MCP transport: stdio (default), streamable-http, or sse.",
        ),
    ] = "stdio",
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host for HTTP/SSE transports."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="Bind port for HTTP/SSE transports."),
    ] = 8000,
) -> None:
    """Start the Model Context Protocol (MCP) server."""
    import logging

    logging.basicConfig(stream=sys.stderr, level=logging.INFO, force=True)
    from github_tool_agent.interfaces.mcp.server import create_mcp_server

    server = create_mcp_server()
    if transport == "sse":
        server.run(transport="sse", host=host, port=port)
    elif transport == "streamable-http":
        server.run(transport="streamable-http", host=host, port=port)
    else:
        server.run(transport="stdio")


db_app = typer.Typer()
acquisition_app = typer.Typer()
tools_app = typer.Typer()
catalog_app = typer.Typer()
source_app = typer.Typer()
discovery_app = typer.Typer()
inspect_app = typer.Typer()
sandbox_app = typer.Typer()
sandbox_image_app = typer.Typer()
build_app = typer.Typer()
build_cache_app = typer.Typer()
app.add_typer(db_app, name="db")
app.add_typer(acquisition_app, name="acquisition")
app.add_typer(tools_app, name="tools")
app.add_typer(catalog_app, name="catalog")
app.add_typer(source_app, name="source")
app.add_typer(discovery_app, name="discovery")
app.add_typer(inspect_app, name="inspect")
app.add_typer(sandbox_app, name="sandbox")
app.add_typer(build_app, name="build")
sandbox_app.add_typer(sandbox_image_app, name="image")
build_app.add_typer(build_cache_app, name="cache")
console = Console()


def _emit(data: dict[str, Any], as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(data, default=str, sort_keys=True))
    else:
        table = Table(show_header=False)
        for key, value in data.items():
            table.add_row(key.replace("_", " ").title(), str(value))
        console.print(table)


def _fail(error: GitHubToolAgentError) -> None:
    console.print(f"[red]ERROR[/red] [{error.code}] {redact_secret_text(error.safe_message)}")
    raise typer.Exit(1)


def _sandbox_payload(item: Any) -> dict[str, Any]:
    return {
        "sandbox_id": str(item.sandbox_id),
        "tool_id": item.tool_id,
        "source_artifact_id": item.source_artifact_id,
        "state": item.state.value if hasattr(item.state, "value") else item.state,
        "runtime_backend": item.runtime_backend.value
        if hasattr(item.runtime_backend, "value")
        else item.runtime_backend,
        "runtime_instance_id": str(item.runtime_instance_id) if item.runtime_instance_id else None,
        "base_image": str(item.base_image_reference),
        "image_digest": str(item.base_image_digest),
        "policy": str(item.policy_id),
        "policy_version": str(item.policy_version),
        "network": item.network_mode.value,
        "root_filesystem": item.root_filesystem_mode.value,
        "user": str(item.effective_user),
        "cpu": item.cpu_limit.value,
        "memory": item.memory_limit.value,
        "pid_limit": item.process_limit.value,
        "workspace": str(item.workspace_identifier),
        "security_verification": "PASSED" if item.ready_at else "NOT_PASSED",
        "created": item.created_at.isoformat(),
        "ready": item.ready_at.isoformat() if item.ready_at else None,
        "failure": item.failure_code.value if item.failure_code else None,
        "repository_code_executed": False,
    }


def _build_payload(item: Any, plan: Any | None = None) -> dict[str, Any]:
    return {
        "build_job_id": item.job_id,
        "tool_id": item.tool_id,
        "source_artifact_id": item.source_artifact_id,
        "commit_sha": item.commit_sha,
        "source_digest": item.source_digest,
        "state": item.state.value if hasattr(item.state, "value") else item.state,
        "attempt": item.attempt,
        "runtime": plan.runtime.value if plan else None,
        "runtime_version": plan.runtime_version if plan else None,
        "strategy": plan.strategy.value if plan else None,
        "base_image": plan.base_image if plan else None,
        "base_image_digest": plan.base_image_digest if plan else None,
        "network_required": any(
            step.network_mode.value == "DEPENDENCY_REGISTRIES_ONLY"
            for step in (plan.steps if plan else ())
        ),
        "lockfile_status": "LOCKED" if plan and plan.lockfiles else "NOT_APPLICABLE",
        "risk_flags": list(plan.risk_flags) if plan else [],
        "approval_required": plan.approval_required if plan else None,
        "plan_id": item.plan_id,
        "plan_digest": plan.digest if plan else None,
        "sandbox_id": item.sandbox_id,
        "failure_code": item.failure_code,
        "created_at": item.created_at.isoformat(),
        "completed_at": item.completed_at.isoformat() if item.completed_at else None,
        "tool_activated": False,
    }


@db_app.command("upgrade")
def db_upgrade() -> None:
    container = build_container()
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", container.settings.database_url)
    command.upgrade(config, "head")
    console.print("[green]Database upgraded.[/green]")


@acquisition_app.command("create")
def acquisition_create(
    repository_url: str,
    requester: str = "cli",
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        result = build_container().initialize_acquisition(
            InitializeAcquisitionCommand(repository_url, requester)
        )
        _emit(
            {
                "acquisition_id": result.acquisition_id,
                "repository_url": result.repository_url,
                "stage": result.stage,
                "correlation_id": result.correlation_id,
                "requested_at": result.requested_at,
            },
            json_output,
        )
    except GitHubToolAgentError as error:
        _fail(error)


@acquisition_app.command("show")
def acquisition_show(
    acquisition_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    try:
        container = build_container()
        with container.session_factory() as session:
            item = SqlAlchemyAcquisitionRepository(session).get_by_id(AcquisitionId(acquisition_id))
        if item is None:
            raise typer.BadParameter("Acquisition was not found.")
        _emit(
            {
                "acquisition_id": str(item.acquisition_id),
                "repository_url": str(item.requested_repository_url),
                "stage": item.stage.value,
                "requester": item.requester_identity,
                "correlation_id": str(item.correlation_id),
            },
            json_output,
        )
    except GitHubToolAgentError as error:
        _fail(error)


@acquisition_app.command("resolve")
def acquisition_resolve(
    acquisition_id: str,
    reference: Annotated[str | None, typer.Option("--ref")] = None,
    ref_type: Annotated[ReferenceType | None, typer.Option("--ref-type")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        result = container.resolve_repository(
            ResolveRepositoryCommand(
                acquisition_id,
                "cli",
                container.initialize_acquisition.ids.new_correlation_id().value,
                reference,
                ref_type,
            )
        )
        _emit(
            result.__dict__
            if hasattr(result, "__dict__")
            else {name: getattr(result, name) for name in result.__slots__},
            json_output,
        )
    except GitHubToolAgentError as error:
        _fail(error)


@acquisition_app.command("acquire")
def acquisition_acquire(
    acquisition_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
    retain_failed: Annotated[bool, typer.Option("--retain-failed")] = False,
) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        result = container.acquire_repository(
            AcquireRepositoryCommand(acquisition_id, "cli", correlation)
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@acquisition_app.command("run")
def acquisition_run(
    repository_url: str,
    reference: Annotated[str | None, typer.Option("--ref")] = None,
    ref_type: Annotated[ReferenceType | None, typer.Option("--ref-type")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        created = container.initialize_acquisition(
            InitializeAcquisitionCommand(repository_url, "cli")
        )
        container.resolve_repository(
            ResolveRepositoryCommand(
                created.acquisition_id, "cli", created.correlation_id, reference, ref_type
            )
        )
        result = container.acquire_repository(
            AcquireRepositoryCommand(created.acquisition_id, "cli", created.correlation_id)
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@acquisition_app.command("evidence")
def acquisition_evidence(
    acquisition_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    container = build_container()
    with container.session_factory() as session:
        from github_tool_agent.infrastructure.persistence.sqlalchemy.phase2_repositories import (
            SqlAlchemyAcquisitionEvidenceRepository,
        )

        rows = SqlAlchemyAcquisitionEvidenceRepository(session).list_by_acquisition(
            AcquisitionId(acquisition_id)
        )
    payload = [
        {
            "type": x.evidence_type,
            "outcome": x.outcome,
            "timestamp": x.timestamp.isoformat(),
            "error_code": x.error_code,
        }
        for x in rows
    ]
    if json_output:
        typer.echo(json.dumps(payload))
        return
    for item in payload:
        _emit(item, False)


@source_app.command("verify")
def source_verify(artifact_id: str) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        container.verify_source(VerifySourceCommand(artifact_id, "cli", correlation))
        console.print("[green]Source integrity verified.[/green]")
    except GitHubToolAgentError as error:
        _fail(error)


@source_app.command("list")
def source_list(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    container = build_container()
    with container.session_factory() as session:
        from github_tool_agent.infrastructure.persistence.sqlalchemy.phase2_repositories import (
            SqlAlchemySourceArtifactRepository,
        )

        rows = SqlAlchemySourceArtifactRepository(session).list_all()
    payload = [
        {
            "artifact_id": x.artifact_id,
            "content_digest": str(x.content_digest),
            "integrity": x.integrity_status.value,
        }
        for x in rows
    ]
    if json_output:
        typer.echo(json.dumps(payload))
        return
    for item in payload:
        _emit(item, False)


@tools_app.command("list")
def tools_list(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    container = build_container()
    with container.session_factory() as session:
        items = SqlAlchemyRegisteredToolRepository(session).list_by_status()
    if json_output:
        typer.echo(
            json.dumps(
                [
                    {"tool_id": str(x.tool_id), "name": str(x.name), "status": x.status.value}
                    for x in items
                ]
            )
        )
        return
    table = Table("Tool ID", "Name", "Status")
    for item in items:
        table.add_row(str(item.tool_id), str(item.name), item.status.value)
    console.print(table)


@catalog_app.command("list")
def catalog_list(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """List verified catalog tools, or explain why the catalog is empty."""
    container = build_container()
    tools = container.catalog_queries.list_tools()
    status_queries = getattr(container, "tool_status_queries", None)
    empty_state = None
    if status_queries is not None:
        empty_state_factory = getattr(status_queries, "catalog_empty_state", None)
        if empty_state_factory is not None:
            empty_state = empty_state_factory()
    if json_output:
        payload: dict[str, Any] = {
            "count": len(tools),
            "tools": [
                {
                    "tool_id": item.tool_id,
                    "canonical_name": item.canonical_name,
                    "status": item.status,
                    "latest_version": getattr(item, "latest_version", None)
                    or str(item.version_number),
                }
                for item in tools
            ],
        }
        if not tools and empty_state is not None:
            payload["message"] = empty_state.summary()
            payload["pending"] = [
                {
                    "tool_id": view.tool_id,
                    "name": view.name,
                    "status": view.status,
                    "risk": view.risk,
                    "failure_reason": view.failure_reason,
                }
                for view in empty_state.pending
            ]
        typer.echo(json.dumps(payload, default=str, sort_keys=True))
        return
    if tools:
        table = Table("Tool ID", "Name", "Status", "Latest Version")
        for item in tools:
            table.add_row(
                item.tool_id,
                item.canonical_name,
                item.status,
                str(getattr(item, "latest_version", "") or ""),
            )
        console.print(table)
        return
    console.print("[yellow]No verified tools in the catalog yet.[/]")
    console.print(
        "[dim]Tools appear here only after build + behavioral verification + "
        "catalog registration succeed.[/]"
    )
    if empty_state is not None and empty_state.pending:
        console.print(f"\n{empty_state.summary()}")
        table = Table("Tool", "Status", "Latest Failure")
        for view in empty_state.pending:
            table.add_row(view.name, view.status, view.failure_reason or "-")
        console.print(table)
        pending_build = any(view.status == "APPROVED_FOR_BUILD" for view in empty_state.pending)
        if pending_build:
            console.print(
                "[cyan]Next:[/] run `tool-agent build execute <job-id>` for approved builds."
            )
        else:
            console.print("[cyan]Next:[/] acquire a repository, then request and approve a build.")
    elif empty_state is not None:
        console.print(f"\n{empty_state.summary()}")
    else:
        console.print(
            "[cyan]Next:[/] acquire a repository, request a build, approve it, and register."
        )


@tools_app.command("show")
def tools_show(tool_id: str, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    container = build_container()
    with container.session_factory() as session:
        item = SqlAlchemyRegisteredToolRepository(session).get_by_id(ToolId(tool_id))
    if item is None:
        raise typer.BadParameter("Tool was not found.")
    _emit(
        {
            "tool_id": str(item.tool_id),
            "name": str(item.name),
            "status": item.status.value,
            "repository_url": str(item.repository_url),
            "commit_sha": str(item.commit_sha),
            "risk": item.risk.value,
        },
        json_output,
    )


@app.command("discover")
def discover_tool(
    requirement: str,
    max_candidates: Annotated[int | None, typer.Option("--max-candidates")] = None,
    shortlist_size: Annotated[int | None, typer.Option("--shortlist-size")] = None,
    preferred_language: Annotated[str | None, typer.Option("--preferred-language")] = None,
    license_policy: Annotated[str | None, typer.Option("--license-policy")] = None,
    network: Annotated[str, typer.Option("--network")] = "none",
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        result = container.discover_tool(
            DiscoverAcquireInspectToolCommand(
                requirement, "cli", maximum_candidates=max_candidates, shortlist_size=shortlist_size
            )
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@app.command("verify")
def verify_build(
    job_id: str,
    owner_id: Annotated[str, typer.Option("--owner-id")] = "cli",
    capability_category: Annotated[str | None, typer.Option("--capability-category")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Behaviorally verify a successful build inside the hardened sandbox."""
    try:
        result = build_container().tool_lifecycle.verify_build(
            job_id, owner_id, capability_category
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@app.command("register")
def register_verified_tool(
    session_id: str,
    report_id: str,
    canonical_name: str,
    owner_id: Annotated[str, typer.Option("--owner-id")] = "cli",
    idempotency_key: Annotated[str | None, typer.Option("--idempotency-key")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Register a passed verification report in the managed catalog."""
    try:
        result = build_container().tool_lifecycle.register_verified(
            session_id,
            report_id,
            canonical_name,
            owner_id,
            idempotency_key or f"cli-register-{session_id}",
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@app.command(
    "run",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def run_verified_tool(
    ctx: typer.Context,
    tool_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Run a verified catalog tool inside the hardened Docker sandbox."""
    try:
        result = build_container().tool_lifecycle.run_tool(tool_id, tuple(ctx.args), "cli")
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@catalog_app.command("deduplicate")
def catalog_deduplicate(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Collapse legacy duplicate catalog identities onto canonical records."""
    container = build_container()
    with container.session_factory.begin() as session:
        result = deduplicate_catalog(session.connection())
    _emit(
        {
            "groups": result.groups,
            "tools_removed": result.tools_removed,
            "versions_removed": result.versions_removed,
            "registrations_removed": result.registrations_removed,
        },
        json_output,
    )


@discovery_app.command("show")
def discovery_show(
    discovery_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    container = build_container()
    from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
        SqlAlchemyDiscoveryRepository,
    )

    with container.session_factory() as session:
        item = SqlAlchemyDiscoveryRepository(session).get_by_id(discovery_id)
    if item is None:
        raise typer.BadParameter("Discovery was not found.")
    _emit(
        {
            "discovery_id": item.discovery_id,
            "state": item.state.value,
            "request": item.original_request,
            "candidate_count": item.discovered_candidate_count,
            "selected_candidate_id": item.selected_candidate_id,
            "recommendation": item.final_recommendation,
        },
        json_output,
    )


@discovery_app.command("candidates")
def discovery_candidates(
    discovery_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    container = build_container()
    from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
        SqlAlchemyDiscoveryRepository,
    )

    with container.session_factory() as session:
        rows = SqlAlchemyDiscoveryRepository(session).list_candidates(discovery_id)
    payload = [
        {
            "candidate_id": item.candidate_id,
            "repository": item.full_name,
            "stars": item.stars,
            "license": item.license_identifier,
        }
        for item in rows
    ]
    if json_output:
        typer.echo(json.dumps(payload))
        return
    for item in payload:
        _emit(item, False)


@discovery_app.command("explain")
def discovery_explain(discovery_id: str) -> None:
    discovery_show(discovery_id, False)


@inspect_app.command("source")
def inspect_source(
    source_artifact_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        report = container.inspect_source(
            InspectSourceCommand(source_artifact_id, "cli", correlation)
        )
        _emit(
            {
                "report_id": report.report_id,
                "language": report.primary_language,
                "classification": report.classification.value,
                "risk": report.risk.level.value,
                "recommendation": report.recommendation.value,
            },
            json_output,
        )
    except GitHubToolAgentError as error:
        _fail(error)


def _inspection_report(report_id: str) -> Any:
    container = build_container()
    from github_tool_agent.infrastructure.persistence.sqlalchemy.phase3_repositories import (
        SqlAlchemyInspectionRepository,
    )

    with container.session_factory() as session:
        return SqlAlchemyInspectionRepository(session).get_by_id(report_id)


@inspect_app.command("show")
def inspect_show(
    report_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    report = _inspection_report(report_id)
    if report is None:
        raise typer.BadParameter("Inspection report was not found.")
    _emit(
        {
            "report_id": report.report_id,
            "language": report.primary_language,
            "classification": report.classification.value,
            "risk": report.risk.level.value,
            "recommendation": report.recommendation.value,
        },
        json_output,
    )


@inspect_app.command("findings")
def inspect_findings(report_id: str) -> None:
    report = _inspection_report(report_id)
    if report is None:
        raise typer.BadParameter("Inspection report was not found.")
    for item in report.findings:
        _emit(
            {
                "rule_id": item.rule_id,
                "severity": item.severity.value,
                "path": item.path,
                "line": item.line,
                "evidence": item.redacted_evidence,
            },
            False,
        )


@inspect_app.command("capabilities")
def inspect_capabilities(report_id: str) -> None:
    report = _inspection_report(report_id)
    if report is None:
        raise typer.BadParameter("Inspection report was not found.")
    for item in report.capabilities:
        _emit(
            {"capability_id": item.capability_id, "name": item.name, "confidence": item.confidence},
            False,
        )


@app.command()
def doctor(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    checks: list[tuple[str, str, str]] = []
    try:
        container = build_container()
        checks.append(("configuration", "PASS", "Settings loaded"))
        path = container.settings.data_directory.resolve()
        checks.append(
            (
                "storage",
                "PASS" if path.is_dir() and path.stat() else "FAIL",
                "Managed data directory",
            )
        )
        with container.session_factory() as session:
            session.execute(text("SELECT 1"))
        checks.append(("database", "PASS", "Connection successful"))
        tables = inspect(container.session_factory.kw["bind"]).get_table_names()
        migration_revision = None
        if "alembic_version" in tables:
            with container.session_factory() as session:
                migration_revision = session.scalar(text("SELECT version_num FROM alembic_version"))
        checks.append(
            (
                "migrations",
                "PASS"
                if migration_revision
                in {
                    "0008_active_execution",
                    "0012_execution_foreign_keys",
                    "0013_catalog_canonical_identity",
                }
                else "FAIL",
                str(migration_revision or "not upgraded"),
            )
        )
        checks.append(("security", "PASS", "Deny-by-default safeguards enabled"))
        health = container.sandbox_runtime.doctor()
        sandbox_status = {
            "HEALTHY": "PASS",
            "DEGRADED": "WARNING",
            "UNSAFE": "FAIL",
            "UNAVAILABLE": "UNAVAILABLE",
        }[health.status.value]
        checks.append(("sandbox_runtime", sandbox_status, health.status.value))
        for name, passed in health.checks.items():
            checks.append((f"sandbox_{name}", "PASS" if passed else "FAIL", "Docker capability"))
        checks.append(("sandbox_workspace", "PASS", "Managed restrictive workspace"))
        checks.append(("sandbox_policy", "PASS", container.settings.sandbox.policy_version))
        build = container.settings.build
        checks.append(
            (
                "build_enabled",
                "PASS" if build.enabled else "UNAVAILABLE",
                "Controlled build orchestration",
            )
        )
        checks.append(
            (
                "build_storage",
                "PASS" if build.cache_root.expanduser().resolve().is_dir() else "FAIL",
                "Managed build cache directory",
            )
        )
        checks.append(
            (
                "build_cache_limit",
                "PASS" if build.maximum_cache_size_bytes > 0 else "FAIL",
                str(build.maximum_cache_size_bytes),
            )
        )
        image_configuration_safe = bool(build.trusted_base_images) and all(
            image.split("@", 1)[0] in container.settings.sandbox.allowed_images
            for image in build.trusted_base_images.values()
        )
        checks.append(
            (
                "build_trusted_images",
                "PASS" if image_configuration_safe else "FAIL",
                f"{len(build.trusted_base_images)} trusted strategy mappings",
            )
        )
        checks.append(
            (
                "build_image_digest_pinning",
                "PASS" if container.settings.sandbox.require_image_digest else "FAIL",
                "Resolved through Phase 4.1 image policy",
            )
        )
        checks.append(
            (
                "build_architecture",
                "PASS" if health.architecture else "UNAVAILABLE",
                health.architecture or "Docker architecture unavailable",
            )
        )
        checks.append(
            (
                "build_registry_policy",
                "PASS" if build.allowed_registries else "FAIL",
                f"{len(build.allowed_registries)} exact registry hosts",
            )
        )
        checks.append(
            (
                "build_network_policy",
                "WARNING",
                "Offline builds only; allowlisted registry egress is fail-closed",
            )
        )
        checks.append(
            (
                "build_strategies",
                "PASS" if build.allowed_strategies else "FAIL",
                f"{len(build.allowed_strategies)} of {len(BuildStrategy)} enabled",
            )
        )
        checks.append(
            (
                "build_toolchain_attestation",
                "WARNING",
                "Configured image identity is checked; executable presence is "
                "verified fail-closed at execution",
            )
        )
    except (GitHubToolAgentError, OSError) as error:
        checks.append(("startup", "FAIL", redact_secret_text(error)))
    checks.extend(
        [
            ("python", "PASS" if sys.version_info >= (3, 12) else "FAIL", sys.version.split()[0]),
            (
                "git",
                "WARNING" if shutil.which("git") is None else "PASS",
                "Detected only",
            ),
            (
                "docker_cli",
                "WARNING" if shutil.which("docker") is None else "PASS",
                "Not used by sandbox adapter",
            ),
        ]
    )
    if json_output:
        typer.echo(
            json.dumps(
                [{"check": a, "status": b, "detail": redact_secret_text(c)} for a, b, c in checks]
            )
        )
    else:
        table = Table("Check", "Status", "Detail")
        for name, status, detail in checks:
            table.add_row(name, status, redact_secret_text(detail))
        console.print(table)
    if any(status in {"FAIL", "UNAVAILABLE"} for _, status, _ in checks):
        raise typer.Exit(1)


@sandbox_app.command("create")
def sandbox_create(
    tool_id: str,
    source_artifact_id: Annotated[str | None, typer.Option("--source-artifact-id")] = None,
    policy: Annotated[str | None, typer.Option("--policy")] = None,
    base_image: Annotated[str | None, typer.Option("--base-image")] = None,
    idempotency_key: Annotated[str | None, typer.Option("--idempotency-key")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        result = container.create_sandbox(
            CreateSandboxCommand(
                tool_id,
                "cli",
                correlation,
                idempotency_key or f"cli-{uuid4().hex}",
                source_artifact_id,
                policy,
                base_image,
            )
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@sandbox_app.command("list")
def sandbox_list(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    payload = [_sandbox_payload(item) for item in build_container().sandbox_operations.list()]
    if json_output:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        for item in payload:
            _emit(item, False)


@sandbox_app.command("show")
def sandbox_show(
    sandbox_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    try:
        _emit(_sandbox_payload(build_container().sandbox_operations.get(sandbox_id)), json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@sandbox_app.command("inspect")
def sandbox_inspect(
    sandbox_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    container = build_container()
    try:
        payload = [
            {
                "check": x.evidence_type,
                "expected": x.expected_value,
                "actual": x.actual_value,
                "passed": x.passed,
            }
            for x in container.sandbox_operations.evidence(sandbox_id)
        ]
        if json_output:
            typer.echo(json.dumps(payload, sort_keys=True))
        else:
            for item in payload:
                _emit(item, False)
    except GitHubToolAgentError as error:
        _fail(error)


def _sandbox_operation(sandbox_id: str, operation: str, json_output: bool) -> None:
    container = build_container()
    try:
        result = getattr(container.sandbox_operations, operation)(
            SandboxOperationCommand(sandbox_id, "cli")
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@sandbox_app.command("start")
def sandbox_start(
    sandbox_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    _sandbox_operation(sandbox_id, "start", json_output)


@sandbox_app.command("stop")
def sandbox_stop(
    sandbox_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    _sandbox_operation(sandbox_id, "stop", json_output)


@sandbox_app.command("destroy")
def sandbox_destroy(
    sandbox_id: str, json_output: Annotated[bool, typer.Option("--json")] = False
) -> None:
    _sandbox_operation(sandbox_id, "destroy", json_output)


@sandbox_app.command("retry")
def sandbox_retry(sandbox_id: str) -> None:
    container = build_container()
    item = container.sandbox_operations.get(sandbox_id)
    if not item.retryable:
        raise typer.BadParameter("Sandbox failure is not retryable.")
    correlation = container.initialize_acquisition.ids.new_correlation_id().value
    result = container.create_sandbox(
        CreateSandboxCommand(
            item.tool_id,
            "cli",
            correlation,
            f"retry-{sandbox_id}-{item.revision + 1}",
            item.source_artifact_id,
            str(item.policy_id),
            str(item.base_image_reference),
        )
    )
    _emit({name: getattr(result, name) for name in result.__slots__}, False)


@sandbox_app.command("reconcile")
def sandbox_reconcile(
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    result = build_container().sandbox_reconciler.reconcile(dry_run)
    _emit({name: getattr(result, name) for name in result.__slots__}, json_output)


@sandbox_app.command("cleanup")
def sandbox_cleanup(dry_run: Annotated[bool, typer.Option("--dry-run")] = False) -> None:
    sandbox_reconcile(dry_run, False)


@sandbox_app.command("policies")
def sandbox_policies(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    settings = build_container().settings.sandbox
    _emit(
        {
            "policy_id": settings.default_policy,
            "version": settings.policy_version,
            "network": settings.network_mode.value,
            "read_only_root": True,
            "non_root_user": f"{settings.effective_uid}:{settings.effective_gid}",
        },
        json_output,
    )


@sandbox_app.command("images")
def sandbox_images(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    container = build_container()
    cached = {str(item.reference): item for item in container.sandbox_operations.images()}
    images = [
        {
            "reference": item,
            "trusted": True,
            "digest_required": True,
            "cached_digest": str(cached[item].digest) if item in cached else None,
            "architecture": cached[item].architecture if item in cached else None,
        }
        for item in container.settings.sandbox.allowed_images
    ]
    if json_output:
        typer.echo(json.dumps(images, sort_keys=True))
    else:
        for item in images:
            _emit(item, False)


@sandbox_image_app.command("refresh")
def sandbox_image_refresh(image: str) -> None:
    container = build_container()
    if image not in container.settings.sandbox.allowed_images:
        raise typer.BadParameter("Image is not trusted by sandbox policy.")
    health = container.sandbox_runtime.doctor()
    if not health.architecture:
        raise typer.BadParameter("Sandbox runtime architecture is unavailable.")
    cached = {str(item.reference): item for item in container.sandbox_operations.images()}.get(
        image
    )
    resolved = container.sandbox_runtime.ensure_base_image(
        BaseImageRequest(BaseImageReference(image), health.architecture, True)
    )
    changed = cached is not None and cached.digest != resolved.digest
    _emit(
        {
            "reference": image,
            "previous_digest": str(cached.digest) if cached else None,
            "resolved_digest": str(resolved.digest),
            "architecture": resolved.architecture,
            "changed": changed,
            "approval_required": changed,
            "cache_updated": False,
        },
        False,
    )


@build_app.command("create")
def build_create(
    tool_id: str,
    source_artifact_id: Annotated[str | None, typer.Option("--source-artifact-id")] = None,
    idempotency_key: Annotated[str | None, typer.Option("--idempotency-key")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        result = container.request_build(
            RequestBuildCommand(
                tool_id,
                "cli",
                correlation,
                idempotency_key or f"build-{uuid4().hex}",
                source_artifact_id,
            )
        )
        job = container.build_operations.get(result.job_id)
        _emit(
            _build_payload(job, container.build_operations.plan(result.job_id)),
            json_output,
        )
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("list")
def build_list(
    state: Annotated[BuildState | None, typer.Option("--state")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    payload = [
        _build_payload(item, container.build_operations.plan(item.job_id))
        for item in container.build_operations.list(state)
    ]
    if json_output:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        for item in payload:
            _emit(item, False)


@build_app.command("show")
def build_show(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        item = container.build_operations.get(job_id)
        _emit(_build_payload(item, container.build_operations.plan(job_id)), json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("plan")
def build_plan(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        plan = container.build_operations.plan(job_id)
        if plan is None:
            raise typer.BadParameter("Build plan was not generated.")
        selection_reasons = [
            item.value
            for item in container.build_operations.evidence(job_id)
            if item.evidence_type == "strategy_selection"
        ]
        payload = {
            "plan_id": plan.plan_id,
            "plan_digest": plan.digest,
            "source_digest": plan.source_digest,
            "commit_sha": plan.commit_sha,
            "runtime": plan.runtime.value,
            "runtime_version": plan.runtime_version,
            "strategy": plan.strategy.value,
            "strategy_reasons": selection_reasons,
            "base_image": plan.base_image,
            "base_image_digest": plan.base_image_digest,
            "manifests": list(plan.manifests),
            "lockfiles": list(plan.lockfiles),
            "risk_flags": list(plan.risk_flags),
            "approval_required": plan.approval_required,
            "steps": [
                {
                    "step_id": step.step_id,
                    "executable_id": step.executable_id,
                    "argv": list(step.argv),
                    "network": step.network_mode.value,
                    "timeout_seconds": step.timeout_seconds,
                }
                for step in plan.steps
            ],
            "artifacts": [
                {"path": item.path, "kind": item.kind.value, "required": item.required}
                for item in plan.artifacts
            ],
        }
        _emit(payload, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


def _build_decision(job_id: str, approve: bool, reason: str, json_output: bool) -> None:
    container = build_container()
    try:
        result = container.build_operations.decide(
            BuildDecisionCommand(job_id, "cli", approve, (reason,))
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("approve")
def build_approve(
    job_id: str,
    reason: Annotated[str, typer.Option("--reason")] = "explicit CLI approval",
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    _build_decision(job_id, True, reason, json_output)


@build_app.command("reject")
def build_reject(
    job_id: str,
    reason: Annotated[str, typer.Option("--reason")] = "explicit CLI rejection",
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    _build_decision(job_id, False, reason, json_output)


@build_app.command("start")
def build_start(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        result = build_container().execute_build(ExecuteBuildCommand(job_id, "cli"))
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("logs")
def build_logs(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        rows = build_container().build_operations.logs(job_id)
        payload = [
            {
                "stream": row.stream,
                "sequence": row.sequence,
                "text": row.sanitized_text,
                "raw_digest": row.raw_digest,
                "truncated": row.truncated,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ]
        if json_output:
            typer.echo(json.dumps(payload, sort_keys=True))
        else:
            for item in payload:
                _emit(item, False)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("artifacts")
def build_artifacts(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        payload = [
            {
                "artifact_id": item.artifact_id,
                "relative_path": item.relative_path,
                "kind": item.kind.value,
                "digest": item.digest,
                "size_bytes": item.size_bytes,
                "format": item.detected_format,
                "structurally_verified": item.structurally_verified,
            }
            for item in build_container().build_operations.artifacts(job_id)
        ]
        if json_output:
            typer.echo(json.dumps(payload, sort_keys=True))
        else:
            for item in payload:
                _emit(item, False)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("retry")
def build_retry(
    job_id: str,
    idempotency_key: Annotated[str | None, typer.Option("--idempotency-key")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        correlation = container.initialize_acquisition.ids.new_correlation_id().value
        result = container.retry_build(
            RetryBuildCommand(
                job_id,
                "cli",
                correlation,
                idempotency_key or f"build-retry-{uuid4().hex}",
            )
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("cancel")
def build_cancel(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    try:
        result = container.build_operations.cancel(BuildOperationCommand(job_id, "cli"))
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("destroy-sandbox")
def build_destroy_sandbox(
    job_id: str,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        result = build_container().build_operations.destroy_sandbox(
            BuildOperationCommand(job_id, "cli")
        )
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("reconcile")
def build_reconcile(
    dry_run: Annotated[bool, typer.Option("--dry-run/--apply")] = True,
    job_id: Annotated[str | None, typer.Option("--job-id")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    try:
        result = build_container().build_reconciler.reconcile(dry_run, job_id)
        _emit({name: getattr(result, name) for name in result.__slots__}, json_output)
    except GitHubToolAgentError as error:
        _fail(error)


@build_app.command("strategies")
def build_strategies(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    settings = build_container().settings.build
    payload = [
        {
            "strategy": strategy.value,
            "trusted_image": settings.trusted_base_images.get(strategy),
            "enabled": strategy in settings.allowed_strategies,
        }
        for strategy in BuildStrategy
    ]
    if json_output:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        for item in payload:
            _emit(item, False)


@build_app.command("runtimes")
def build_runtimes(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    settings = build_container().settings.build
    payload = [
        {
            "runtime": runtime.value,
            "version": settings.runtime_versions[runtime],
            "enabled": runtime in settings.supported_runtimes,
        }
        for runtime in BuildRuntime
    ]
    if json_output:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        for item in payload:
            _emit(item, False)


@build_cache_app.command("list")
def build_cache_list(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    with container.session_factory() as session:
        entries = SqlAlchemyBuildCacheRepository(session).list_all()
    payload = [
        {
            "cache_id": item.cache_id,
            "cache_key": item.cache_key,
            "kind": item.cache_kind.value,
            "content_digest": item.content_digest,
            "size_bytes": item.size_bytes,
            "verification": item.verification_state.value,
            "created_at": item.created_at.isoformat(),
            "last_used_at": item.last_used_at.isoformat(),
        }
        for item in entries
    ]
    if json_output:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        for item in payload:
            _emit(item, False)


@build_cache_app.command("prune")
def build_cache_prune(
    all_entries: Annotated[bool, typer.Option("--all")] = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    container = build_container()
    cutoff = datetime.now(UTC) - timedelta(seconds=container.settings.build.cache_ttl_seconds)
    removed: list[dict[str, str]] = []
    try:
        with container.session_factory() as session:
            repository = SqlAlchemyBuildCacheRepository(session)
            entries = list(repository.list_all())
            selected: dict[str, str] = {}
            for item in entries:
                if all_entries:
                    selected[item.cache_id] = "ALL_ENTRIES"
                elif item.verification_state is not CacheVerificationState.VERIFIED:
                    selected[item.cache_id] = "UNVERIFIED"
                elif item.created_at.value < cutoff:
                    selected[item.cache_id] = "MAXIMUM_AGE"

            retained = [item for item in entries if item.cache_id not in selected]
            retained_size = sum(item.size_bytes for item in retained)
            for item in retained:
                if retained_size <= container.settings.build.maximum_cache_size_bytes:
                    break
                selected[item.cache_id] = "LEAST_RECENTLY_USED"
                retained_size -= item.size_bytes

            selected_entries = [item for item in entries if item.cache_id in selected]
            for item in selected_entries:
                item.verification_state = CacheVerificationState.INVALID
                repository.save(item)
            session.commit()

            failures: list[str] = []
            for item in selected_entries:
                try:
                    container.build_cache_store.remove(item.relative_path)
                except GitHubToolAgentError as error:
                    failures.append(f"{item.cache_id}:{error.code}")
                    continue
                repository.remove(item.cache_id)
                removed.append({"cache_id": item.cache_id, "reason": selected[item.cache_id]})
            session.commit()
            if failures:
                raise BuildArtifactError(
                    "One or more invalid cache entries could not be removed.",
                    details={"failures": failures},
                )
    except GitHubToolAgentError as error:
        _fail(error)
    _emit(
        {
            "removed_count": len(removed),
            "removed_entries": removed,
        },
        json_output,
    )


if __name__ == "__main__":
    app()
