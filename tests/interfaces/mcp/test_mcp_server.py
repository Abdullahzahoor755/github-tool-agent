from __future__ import annotations

import json
from contextlib import nullcontext
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from github_tool_agent.interfaces.cli.main import app
from github_tool_agent.interfaces.mcp.server import create_mcp_server


def _fake_container() -> Any:
    return SimpleNamespace(
        settings=SimpleNamespace(github=SimpleNamespace(token="ghp_test_token")),
        engine=SimpleNamespace(
            connect=lambda: nullcontext(SimpleNamespace(execute=lambda _q: None))
        ),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="AVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(
            list_tools=lambda: [
                SimpleNamespace(
                    tool_id="tool_pdf",
                    canonical_name="pdf-merger",
                    status="REGISTERED_ACTIVE",
                    latest_version="1",
                )
            ]
        ),
        discover_tool=lambda _cmd: SimpleNamespace(
            candidates=[
                SimpleNamespace(
                    full_name="owner/pdf-tool",
                    repo_url="https://github.com/owner/pdf-tool",
                    description="PDF utility",
                    stars=42,
                    score=0.95,
                    ranking_reason="Exact match",
                )
            ]
        ),
        initialize_acquisition=lambda _cmd: SimpleNamespace(acquisition_id="acq_1"),
        resolve_repository=lambda _cmd: SimpleNamespace(commit_sha="a" * 40),
        acquire_repository=lambda _cmd: SimpleNamespace(
            source_artifact_id="src_1", artifact_id="src_1"
        ),
        inspect_source=lambda _cmd: SimpleNamespace(
            risk_level="LOW",
            recommendation="APPROVED_FOR_SANDBOX_BUILD",
            capabilities=("cli",),
            summary="No critical findings.",
        ),
        tool_lifecycle=SimpleNamespace(
            preview=lambda source_id, _actor: SimpleNamespace(
                job_id="bld_1",
                tool_id="tool_pdf",
                source_id=source_id,
                strategy="deterministic-locked",
                approval_required=True,
                steps=("Stage workspace", "Execute locked build"),
            ),
            build_and_verify=lambda source_id, **_kw: SimpleNamespace(
                build=SimpleNamespace(
                    job_id="bld_1",
                    tool_id="tool_pdf",
                    source_id=source_id,
                    strategy="deterministic-locked",
                    approval_required=True,
                    steps=("Stage workspace", "Execute locked build"),
                ),
                verification=SimpleNamespace(
                    passed=True,
                    outcome="PASSED",
                    pack_id="golden-cli-smoke",
                    pack_version="v1",
                    reasons=(),
                ),
                registration=SimpleNamespace(
                    tool_id="tool_pdf",
                    canonical_name="pdf-merger",
                    tool_version_id="ver_1",
                    version_number=1,
                    status="REGISTERED_INACTIVE",
                ),
            ),
            run_tool=lambda tool_id, args, _actor: SimpleNamespace(
                tool_id=tool_id,
                sandbox_id="sbx_1",
                exit_code=0,
                stdout=f"ran {tool_id} {' '.join(args)}".strip(),
                stderr="",
                timed_out=False,
                oom_killed=False,
                admission_decision="ALLOWED",
                isolated=True,
            ),
        ),
    )


@pytest.mark.asyncio
async def test_mcp_server_registers_all_six_tools() -> None:
    server = create_mcp_server(container=_fake_container())
    tools = await server.list_tools()
    names = {tool.name for tool in tools}
    assert names == {
        "discover_github_tools",
        "acquire_and_inspect_repo",
        "build_and_verify_tool",
        "list_verified_tools",
        "run_verified_tool",
        "system_doctor",
    }


def _extract_result(res: Any) -> Any:
    if getattr(res, "structuredContent", None) is not None:
        return res.structuredContent
    return json.loads(res.content[0].text)


@pytest.mark.asyncio
async def test_build_and_verify_tool_preview_and_approve() -> None:
    server = create_mcp_server(container=_fake_container())

    preview = _extract_result(
        await server.call_tool(
            "build_and_verify_tool",
            {"source_id": "src_1", "canonical_name": "pdf-merger", "approve": False},
        )
    )
    assert preview["approved"] is False
    assert preview["approval_required"] is True
    assert preview["job_id"] == "bld_1"

    verified = _extract_result(
        await server.call_tool(
            "build_and_verify_tool",
            {"source_id": "src_1", "canonical_name": "pdf-merger", "approve": True},
        )
    )
    assert verified["ok"] is True
    assert verified["approved"] is True
    assert verified["outcome"] == "PASSED"
    assert verified["tool_id"] == "tool_pdf"


@pytest.mark.asyncio
async def test_mcp_tools_delegate_to_container() -> None:
    server = create_mcp_server(container=_fake_container())

    discovered = _extract_result(
        await server.call_tool(
            "discover_github_tools",
            {"query": "pdf merger", "limit": 3},
        )
    )
    assert discovered["ok"] is True
    assert discovered["candidates"][0]["full_name"] == "owner/pdf-tool"

    acquired = _extract_result(
        await server.call_tool(
            "acquire_and_inspect_repo",
            {"repo_url": "https://github.com/owner/pdf-tool", "ref": "main"},
        )
    )
    assert acquired["ok"] is True
    assert acquired["source_id"] == "src_1"
    assert acquired["commit_sha"] == "a" * 40
    assert acquired["risk_level"] == "LOW"

    listed = _extract_result(await server.call_tool("list_verified_tools", {}))
    assert listed is not None

    ran = _extract_result(
        await server.call_tool(
            "run_verified_tool",
            {"tool_id": "tool_pdf", "args": ["--help"]},
        )
    )
    assert ran["ok"] is True
    assert ran["sandbox_id"] == "sbx_1"
    assert ran["exit_code"] == 0

    doctor = _extract_result(await server.call_tool("system_doctor", {}))
    assert doctor["ok"] is True
    assert doctor["database"] == "OK"
    assert doctor["docker"] == "AVAILABLE"
    assert doctor["github_token_configured"] is True


def test_cli_mcp_help() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["mcp", "--help"])
    assert result.exit_code == 0
    assert "--transport" in result.stdout
    assert "--host" in result.stdout
    assert "--port" in result.stdout


@dataclass(frozen=True, slots=True)
class _CliResult:
    tool_id: str = "cat_tool"
    sandbox_id: str = "sbx_tool"
    exit_code: int = 0


def test_cli_verify_register_and_run_delegate_to_lifecycle(monkeypatch) -> None:
    calls: list[tuple[str, tuple[Any, ...]]] = []
    lifecycle = SimpleNamespace(
        verify_build=lambda *args: calls.append(("verify", args)) or _CliResult(),
        register_verified=lambda *args: calls.append(("register", args)) or _CliResult(),
        run_tool=lambda *args: calls.append(("run", args)) or _CliResult(),
    )
    monkeypatch.setattr(
        "github_tool_agent.interfaces.cli.main.build_container",
        lambda: SimpleNamespace(tool_lifecycle=lifecycle),
    )
    runner = CliRunner()

    verified = runner.invoke(app, ["verify", "bld_test", "--json"])
    registered = runner.invoke(app, ["register", "ver_test", "vrpt_test", "demo", "--json"])
    ran = runner.invoke(app, ["run", "cat_tool", "--json", "--help-tool"])

    assert verified.exit_code == registered.exit_code == ran.exit_code == 0
    assert [name for name, _args in calls] == ["verify", "register", "run"]
    assert calls[2][1][1] == ("--help-tool",)
    assert json.loads(ran.stdout)["exit_code"] == 0


def test_cli_doctor_redacts_provider_token_from_diagnostics(monkeypatch) -> None:
    secret = "github_pat_abcdefghijklmnopqrstuvwxyz123456"
    monkeypatch.setattr(
        "github_tool_agent.interfaces.cli.main.build_container",
        lambda: (_ for _ in ()).throw(OSError(f"failed with {secret}")),
    )

    result = CliRunner().invoke(app, ["doctor", "--json"])

    assert result.exit_code == 1
    assert secret not in result.stdout
    assert "[REDACTED TOKEN]" in result.stdout


@pytest.mark.asyncio
async def test_list_verified_tools_explains_empty_catalog() -> None:
    from github_tool_agent.application.queries.tool_status import (
        CatalogEmptyState,
        ToolStatusView,
    )

    container = _fake_container()
    container.catalog_queries = SimpleNamespace(list_tools=lambda: ())
    container.tool_status_queries = SimpleNamespace(
        catalog_empty_state=lambda: CatalogEmptyState(
            registered_tools=0,
            pending_tools=1,
            failed_tools=0,
            blocked_tools=1,
            pending=(
                ToolStatusView(
                    tool_id="tool_pending",
                    name="json-formatter-cli",
                    status="APPROVED_FOR_BUILD",
                    risk="LOW",
                    failure_reason="SANDBOX_POLICY_BLOCKED",
                ),
            ),
        )
    )
    server = create_mcp_server(container=container)

    listed = _extract_result(await server.call_tool("list_verified_tools", {}))

    assert listed["ok"] is True
    assert listed["count"] == 0
    assert listed["tools"] == []
    assert "not yet registered" in listed["message"]
    assert listed["pending"][0]["failure_reason"] == "SANDBOX_POLICY_BLOCKED"
