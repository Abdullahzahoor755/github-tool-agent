from __future__ import annotations

from typing import Any
from uuid import uuid4

from sqlalchemy import text

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionCommand
from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolCommand,
    InspectSourceCommand,
)
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryCommand,
    ResolveRepositoryCommand,
)
from github_tool_agent.bootstrap.container import Container, build_container
from github_tool_agent.domain.acquisition.source_models import ReferenceType
from github_tool_agent.infrastructure.logging.configure import redact_secret_text
from mcp.server.mcpserver import MCPServer


def _error_payload(exc: Exception) -> dict[str, Any]:
    return {
        "ok": False,
        "error_code": str(getattr(exc, "code", type(exc).__name__)),
        "message": redact_secret_text(exc),
    }


def create_mcp_server(
    container: Container | None = None,
) -> MCPServer:
    """Create an MCPServer wired to the github-tool-agent Container."""
    mcp = MCPServer("github-tool-agent")
    state: dict[str, Container | None] = {"container": container}

    def _get_container() -> Container:
        if state["container"] is None:
            state["container"] = build_container()
        active = state["container"]
        assert active is not None
        return active

    @mcp.tool()
    async def discover_github_tools(query: str, limit: int = 5) -> dict[str, Any]:
        """Discover ranked GitHub repository candidates for a natural-language tool query."""
        try:
            active = _get_container()
            result: Any = active.discover_tool(
                DiscoverAcquireInspectToolCommand(
                    requirement=query,
                    requester="mcp-client",
                    maximum_candidates=limit,
                )
            )
            raw_candidates = getattr(result, "candidates", None)
            candidates: list[dict[str, Any]] = []
            if raw_candidates is not None:
                for item in raw_candidates:
                    candidates.append(
                        {
                            "full_name": str(
                                getattr(item, "full_name", getattr(item, "repo_url", ""))
                            ),
                            "html_url": str(getattr(item, "repo_url", "")),
                            "description": str(getattr(item, "description", "") or ""),
                            "stars": int(getattr(item, "stars", 0)),
                            "reviews": int(getattr(item, "reviews", 0)),
                            "score": float(getattr(item, "score", 0.0)),
                            "reasons": [
                                str(getattr(item, "ranking_reason", "Matched requirement"))
                            ],
                        }
                    )
            else:
                selected = getattr(result, "selected_repository", None)
                if selected:
                    explanation = getattr(result, "explanation", ())
                    candidates.append(
                        {
                            "full_name": str(selected),
                            "html_url": f"https://github.com/{selected}",
                            "description": str(getattr(result, "normalized_objective", query)),
                            "stars": 0,
                            "reviews": 0,
                            "score": 1.0,
                            "reasons": [str(e) for e in explanation] if explanation else [],
                        }
                    )
            return {"ok": True, "query": query, "candidates": candidates}
        except Exception as exc:
            return _error_payload(exc)

    @mcp.tool()
    async def acquire_and_inspect_repo(repo_url: str, ref: str | None = None) -> dict[str, Any]:
        """Acquire a commit-pinned repository and run static security/dependency inspection."""
        try:
            active = _get_container()
            correlation_id = f"cor_{uuid4().hex}"
            init = active.initialize_acquisition(
                InitializeAcquisitionCommand(
                    repository_url=repo_url,
                    requester_identity="mcp-client",
                    correlation_id=correlation_id,
                )
            )
            resolved = active.resolve_repository(
                ResolveRepositoryCommand(
                    acquisition_id=init.acquisition_id,
                    actor="mcp-client",
                    correlation_id=correlation_id,
                    requested_reference=ref,
                    reference_type=ReferenceType.BRANCH if ref else ReferenceType.DEFAULT_BRANCH,
                )
            )
            acquired = active.acquire_repository(
                AcquireRepositoryCommand(
                    acquisition_id=init.acquisition_id,
                    actor="mcp-client",
                    correlation_id=correlation_id,
                )
            )
            report: Any = active.inspect_source(
                InspectSourceCommand(
                    source_artifact_id=acquired.artifact_id,
                    actor="mcp-client",
                    correlation_id=correlation_id,
                )
            )
            return {
                "ok": True,
                "acquisition_id": init.acquisition_id,
                "source_id": acquired.artifact_id,
                "commit_sha": getattr(resolved, "commit_sha", ""),
                "risk_level": str(getattr(report, "risk_level", "UNKNOWN")),
                "recommendation": str(getattr(report, "recommendation", "UNKNOWN")),
                "capabilities": [str(c) for c in getattr(report, "capabilities", ())],
                "findings_summary": str(getattr(report, "summary", "Static inspection completed.")),
            }
        except Exception as exc:
            return _error_payload(exc)

    @mcp.tool()
    async def build_and_verify_tool(
        source_id: str,
        canonical_name: str,
        approve: bool = False,
    ) -> dict[str, Any]:
        """Preview a build plan (approve=False) or execute build, verification, and registration."""
        try:
            active = _get_container()
            if not approve:
                preview = active.tool_lifecycle.preview(source_id, "mcp-client")
                return {
                    "ok": True,
                    "approved": False,
                    "approval_required": True,
                    "job_id": preview.job_id,
                    "tool_id": preview.tool_id,
                    "source_id": preview.source_id,
                    "strategy": preview.strategy,
                    "steps": list(preview.steps),
                    "message": "Re-invoke with approve=True after user confirmation.",
                }
            result = active.tool_lifecycle.build_and_verify(
                source_id,
                canonical_name=canonical_name,
                owner_id="mcp-client",
                actor="mcp-client",
            )
            return {
                "ok": result.verification.passed,
                "approved": True,
                "outcome": result.verification.outcome,
                "pack_id": result.verification.pack_id,
                "pack_version": result.verification.pack_version,
                "reason_codes": list(result.verification.reasons),
                "tool_id": (
                    result.registration.tool_id
                    if result.registration is not None
                    else result.build.tool_id
                ),
                "canonical_name": (
                    result.registration.canonical_name
                    if result.registration is not None
                    else canonical_name
                ),
                "status": (
                    result.registration.status
                    if result.registration is not None
                    else "UNREGISTERED"
                ),
            }
        except Exception as exc:
            return _error_payload(exc)

    @mcp.tool()
    async def list_verified_tools() -> dict[str, Any]:
        """List verified catalog tools and explain an empty catalog with pending build state."""
        try:
            active = _get_container()
            tools = active.catalog_queries.list_tools()
            payload = [
                {
                    "tool_id": t.tool_id,
                    "canonical_name": t.canonical_name,
                    "status": t.status,
                    "latest_version": getattr(t, "latest_version", None) or str(t.version_number),
                }
                for t in tools
            ]
            if payload:
                return {"ok": True, "count": len(payload), "tools": payload, "message": None}
            summary = None
            pending: list[dict[str, Any]] = []
            status_queries = getattr(active, "tool_status_queries", None)
            if status_queries is not None:
                empty_state_factory = getattr(status_queries, "catalog_empty_state", None)
                if empty_state_factory is not None:
                    empty_state = empty_state_factory()
                    summary = empty_state.summary()
                    views = empty_state.pending
                else:
                    views = status_queries.list_pending()
                pending = [
                    {
                        "tool_id": view.tool_id,
                        "name": view.name,
                        "status": view.status,
                        "risk": view.risk,
                        "failure_reason": view.failure_reason,
                    }
                    for view in views
                ]
            if summary is None:
                summary = (
                    "No verified tools are registered yet. Run discovery, build, verification, "
                    "and registration before the catalog is populated."
                )
            return {
                "ok": True,
                "count": 0,
                "tools": [],
                "message": summary,
                "pending": pending,
            }
        except Exception as exc:
            return _error_payload(exc)

    @mcp.tool()
    async def run_verified_tool(tool_id: str, args: list[str] | None = None) -> dict[str, Any]:
        """Execute a verified catalog tool inside the hardened Docker sandbox."""
        try:
            active = _get_container()
            result = active.tool_lifecycle.run_tool(
                tool_id,
                tuple(args or ()),
                "mcp-client",
            )
            return {
                "ok": result.exit_code == 0 and not result.timed_out,
                "tool_id": result.tool_id,
                "sandbox_id": result.sandbox_id,
                "exit_code": result.exit_code,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "timed_out": result.timed_out,
                "oom_killed": result.oom_killed,
                "admission_decision": result.admission_decision,
            }
        except Exception as exc:
            return _error_payload(exc)

    @mcp.tool()
    async def system_doctor() -> dict[str, Any]:
        """Check SQLite database health, Docker daemon availability, and GitHub token status."""
        try:
            active = _get_container()
            db_ok = False
            try:
                with active.engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                db_ok = True
            except Exception:
                db_ok = False
            docker_status = str(getattr(active.sandbox_runtime.doctor(), "status", "UNKNOWN"))
            github_token_configured = bool(
                getattr(getattr(active.settings, "github", None), "token", None)
            )
            return {
                "ok": db_ok,
                "database": "OK" if db_ok else "UNAVAILABLE",
                "docker": docker_status,
                "github_token_configured": github_token_configured,
            }
        except Exception as exc:
            return _error_payload(exc)

    return mcp
