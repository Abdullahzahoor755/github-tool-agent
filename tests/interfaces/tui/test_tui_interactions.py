from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI
from github_tool_agent.interfaces.tui.widgets.pipeline_cards import (
    AgentStatusCard,
    CatalogListCard,
    DiscoveryResultsCard,
    InspectionReportCard,
    SandboxExecutionCard,
    VerificationCatalogCard,
)
from github_tool_agent.interfaces.tui.widgets.prompt_box import PromptBox
from github_tool_agent.interfaces.tui.widgets.slash_menu import SlashCommandMenu


def _container() -> Any:
    def discover(_cmd: Any) -> Any:
        return SimpleNamespace(
            candidates=[
                SimpleNamespace(
                    repo_url="https://github.com/Owner/One",
                    full_name="Owner/One",
                    stars=10,
                    reviews=2,
                    description="First candidate",
                    ranking_reason="Matched terms",
                ),
                SimpleNamespace(
                    repo_url="https://github.com/Owner/Two",
                    full_name="Owner/Two",
                    stars=5,
                    reviews=1,
                    description="Second candidate",
                    ranking_reason="Also matched",
                ),
            ],
            inspection_report_id="src_1",
            risk="LOW",
            recommendation="APPROVED_FOR_SANDBOX_BUILD",
            discovery_id="dis_1",
        )

    return SimpleNamespace(
        settings=SimpleNamespace(data_directory="/tmp/gta-test"),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="UNAVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(
            list_tools=lambda: [
                SimpleNamespace(tool_id="tool_pdf", canonical_name="PDF", status="ACTIVE")
            ]
        ),
        discover_tool=discover,
        initialize_acquisition=lambda _cmd: SimpleNamespace(acquisition_id="acq_1"),
        resolve_repository=lambda _cmd: SimpleNamespace(resolved_commit_sha="a" * 40),
        acquire_repository=lambda _cmd: SimpleNamespace(artifact_id="src_1"),
        inspect_source=lambda _cmd: SimpleNamespace(
            risk_level="LOW", capabilities=("cli",), summary="Static inspection completed."
        ),
        tool_lifecycle=SimpleNamespace(
            preview=lambda source_id, _actor: SimpleNamespace(
                job_id="bld_1",
                source_id=source_id,
                strategy="deterministic-locked",
                steps=("Stage workspace",),
            ),
            build_and_verify=lambda source_id, **_kw: SimpleNamespace(
                verification=SimpleNamespace(
                    passed=True, outcome="PASSED", pack_id="pack", reasons=()
                ),
                registration=SimpleNamespace(tool_id="tool_1", canonical_name=source_id),
            ),
            run_tool=lambda tool_id, _args, _actor: SimpleNamespace(
                tool_id=tool_id,
                sandbox_id="sbx_1",
                admission_decision="ALLOWED",
                exit_code=1,
                stdout="partial",
                stderr="failed",
            ),
        ),
    )


async def _submit(app: ToolAgentTUI, pilot: Any, command: str, wait: float = 0.35) -> None:
    app.query_one(PromptBox).focus_input()
    app.query_one(PromptBox).input_widget.value = command
    await pilot.press("enter")
    await pilot.pause(wait)


@pytest.mark.asyncio
async def test_slash_menu_keyboard_navigation_and_tab_completion() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("/")
        await pilot.pause()
        menu = app.query_one(SlashCommandMenu)
        assert menu.is_open

        await pilot.press("d")
        await pilot.press("down")
        await pilot.press("up")
        await pilot.press("tab")
        await pilot.pause()
        assert not menu.is_open
        assert app.query_one(PromptBox).input_widget.value.startswith("/")


@pytest.mark.asyncio
async def test_clear_chat_and_palette_toggle_shortcuts() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/help")
        assert app.query_one("#chat-stream").has_class("visible")

        await pilot.press("ctrl+l")
        await pilot.pause()
        assert app.query_one("#home-hero").display is True

        await pilot.press("ctrl+p")
        await pilot.pause()
        menu = app.query_one(SlashCommandMenu)
        assert menu.is_open
        await pilot.press("ctrl+p")
        await pilot.pause()
        assert not menu.is_open


@pytest.mark.asyncio
async def test_empty_commands_show_usage_errors() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        for command in ("/acquire", "/build", "/sandbox"):
            await _submit(app, pilot, command, wait=0.1)
        errors = [str(card._title) for card in app.query(AgentStatusCard)]
        assert "Acquisition Error" in errors
        assert "Build Error" in errors
        assert "Sandbox Error" in errors


@pytest.mark.asyncio
async def test_mode_dispatch_routes_catalog_and_inspect_pipeline() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        prompt = app.query_one(PromptBox)
        prompt.cycle_mode()
        prompt.cycle_mode()
        prompt.cycle_mode()
        assert prompt.current_mode == "Catalog"
        await _submit(app, pilot, "list", wait=0.3)
        assert len(app.query(CatalogListCard)) == 1


@pytest.mark.asyncio
async def test_discovery_candidate_button_runs_acquire_flow() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/discover pdf", wait=0.4)
        assert len(app.query(DiscoveryResultsCard)) == 1

        app.query_one("#acquire-btn-1").press()
        await pilot.pause(0.5)
        assert len(app.query(InspectionReportCard)) >= 1


@pytest.mark.asyncio
async def test_verified_tool_and_catalog_buttons_launch_sandbox() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/build src_1")
        await pilot.click("#approve-bld_1")
        await pilot.pause(0.4)
        assert len(app.query(VerificationCatalogCard)) == 1

        await pilot.click("#run-sandbox-tool_1")
        await pilot.pause(0.4)
        assert len(app.query(SandboxExecutionCard)) == 1

        await _submit(app, pilot, "/catalog")
        app.query_one("#catalog-sandbox-tool_pdf").press()
        await pilot.pause(0.4)
        assert len(app.query(SandboxExecutionCard)) >= 2


@pytest.mark.asyncio
async def test_build_rejection_shows_status() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/build src_1")
        await pilot.click("#reject-bld_1")
        await pilot.pause(0.2)
        assert any("Build Rejected" in str(card._title) for card in app.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_credentials_saved_to_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GTA_GITHUB__TOKEN", raising=False)
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/credentials")
        app.query_one("#cred-github-token").value = "ghp_testtoken"
        await pilot.click("#save-credentials-btn")
        await pilot.pause(0.4)

        env_file = tmp_path / ".env"
        assert env_file.exists()
        assert "GTA_GITHUB__TOKEN=ghp_testtoken" in env_file.read_text(encoding="utf-8")
