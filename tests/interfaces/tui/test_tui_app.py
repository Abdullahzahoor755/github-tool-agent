from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI
from github_tool_agent.interfaces.tui.widgets.pipeline_cards import (
    AgentStatusCard,
    BuildApprovalCard,
    CatalogListCard,
    DiscoveryResultsCard,
    InspectionReportCard,
    SandboxExecutionCard,
    UserMessageCard,
    VerificationCatalogCard,
)
from github_tool_agent.interfaces.tui.widgets.prompt_box import PIPELINE_MODES, PromptBox
from github_tool_agent.interfaces.tui.widgets.slash_menu import SLASH_COMMANDS, SlashCommandMenu


def _fake_container() -> Any:
    return SimpleNamespace(
        settings=SimpleNamespace(data_directory="/tmp/gta-test"),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="UNAVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(list_tools=lambda: []),
        discover_tool=lambda _cmd: SimpleNamespace(candidates=[]),
        acquire_repository=lambda _cmd: SimpleNamespace(source_artifact_id="src_test123"),
        inspect_source=lambda _cmd: SimpleNamespace(
            risk_level="SAFE",
            capabilities=("cli",),
            summary="No critical findings.",
        ),
        tool_lifecycle=SimpleNamespace(
            preview=lambda source_id, _actor: SimpleNamespace(
                job_id=f"bld_{source_id[-4:]}",
                tool_id="tool_test",
                source_id=source_id,
                strategy="deterministic-locked",
                approval_required=True,
                steps=("Stage workspace", "Execute locked build"),
            ),
            build_and_verify=lambda source_id, **_kw: SimpleNamespace(
                build=SimpleNamespace(
                    job_id=f"bld_{source_id[-4:]}",
                    tool_id="tool_test",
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
                    tool_id="tool_test",
                    canonical_name=source_id,
                    tool_version_id="ver_1",
                    version_number=1,
                    status="REGISTERED_INACTIVE",
                ),
            ),
            run_tool=lambda tool_id, args, _actor: SimpleNamespace(
                tool_id=tool_id,
                sandbox_id="sbx_test123",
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
async def test_home_screen_renders_logo_prompt_box_and_footer() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        hero = app.query_one("#home-hero")
        prompt_box = app.query_one(PromptBox)
        footer_left = app.query_one("#footer-left")
        footer_right = app.query_one("#footer-right")

        assert hero.display is True
        assert prompt_box.current_mode == PIPELINE_MODES[0]
        assert footer_left.is_mounted
        assert footer_right.is_mounted


@pytest.mark.asyncio
async def test_typing_slash_opens_menu_and_filters_commands() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        slash_menu = app.query_one(SlashCommandMenu)
        assert slash_menu.is_open is False

        await pilot.press("/")
        await pilot.pause()
        assert slash_menu.is_open is True
        assert len(slash_menu.filtered_commands) == len(SLASH_COMMANDS)

        await pilot.press("i", "n", "s")
        await pilot.pause()
        assert slash_menu.is_open is True
        filtered_names = [cmd.name for cmd in slash_menu.filtered_commands]
        assert "/inspect" in filtered_names
        assert len(filtered_names) < len(SLASH_COMMANDS)

        await pilot.press("escape")
        await pilot.pause()
        assert slash_menu.is_open is False


@pytest.mark.asyncio
async def test_tab_cycles_active_pipeline_modes() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        prompt_box = app.query_one(PromptBox)
        assert prompt_box.current_mode == "Auto Pipeline"

        await pilot.press("tab")
        await pilot.pause()
        assert prompt_box.current_mode == "Discover"

        await pilot.press("tab")
        await pilot.pause()
        assert prompt_box.current_mode == "Inspect & Build"


@pytest.mark.asyncio
async def test_submitting_query_transitions_to_active_chat_stream() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        prompt_box = app.query_one(PromptBox)
        prompt_box.input_widget.value = "/help"
        await pilot.press("enter")
        await pilot.pause(0.2)

        hero = app.query_one("#home-hero")
        chat_stream = app.query_one("#chat-stream")
        assert hero.display is False
        assert chat_stream.has_class("visible")
        assert len(app.query(UserMessageCard)) == 1


@pytest.mark.asyncio
async def test_catalog_command_lists_registered_tools() -> None:
    def factory() -> Any:
        container = _fake_container()
        container.catalog_queries = SimpleNamespace(
            list_tools=lambda: [
                SimpleNamespace(
                    tool_id="tool_pdf",
                    canonical_name="PDF Merger",
                    status="REGISTERED_INACTIVE",
                )
            ]
        )
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "/catalog"
        await pilot.press("enter")
        await pilot.pause(0.3)

        assert len(app.query(CatalogListCard)) == 1


@pytest.mark.asyncio
async def test_empty_catalog_lists_pending_and_blocked_tools() -> None:
    def factory() -> Any:
        container = _fake_container()
        container.tool_status_queries = SimpleNamespace(
            list_pending=lambda: [
                SimpleNamespace(
                    name="jsonfmt", status="DISCOVERED", failure_reason="TOOL_NOT_APPROVED"
                ),
                SimpleNamespace(
                    name="yj", status="BUILD_FAILED", failure_reason="SANDBOX_POLICY_BLOCKED"
                ),
            ]
        )
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "/catalog"
        await pilot.press("enter")
        await pilot.pause(0.3)

        card = app.query_one(CatalogListCard)
        text = "\n".join(str(widget.content) for widget in card.query("Static"))
        assert "No verified tools" in text
        assert "jsonfmt" in text and "DISCOVERED" in text
        assert "yj" in text and "SANDBOX_POLICY_BLOCKED" in text


@pytest.mark.asyncio
async def test_discover_query_renders_result_and_inspection_cards() -> None:
    def factory() -> Any:
        container = _fake_container()

        def discover(_cmd: Any) -> Any:
            return SimpleNamespace(
                candidates=None,
                selected_repository="Owner/Repo",
                explanation=("Matched 2 capability terms",),
                candidates_evaluated=5,
                normalized_objective="Pdf",
                resolved_commit_sha="a" * 40,
                inspection_report_id="src_test123",
                risk="LOW",
                recommendation="APPROVED_FOR_SANDBOX_BUILD",
                discovery_id="dis_test",
            )

        container.discover_tool = discover
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "pdf tool"
        await pilot.press("enter")
        await pilot.pause(0.4)

        assert len(app.query(UserMessageCard)) == 1
        assert len(app.query(DiscoveryResultsCard)) == 1
        assert len(app.query(InspectionReportCard)) == 1


@pytest.mark.asyncio
async def test_slash_commands_render_cards_without_errors() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        commands = (
            "/doctor",
            "/credentials",
            "/build src_test123",
            "/sandbox tool_test",
            "/acquire https://github.com/Owner/Repo",
            "/inspect src_test123",
            "/inspect",
            "/nope",
        )
        for command in commands:
            app.query_one(PromptBox).input_widget.value = command
            await pilot.press("enter")
            await pilot.pause(0.25)

        assert len(app.query(".chat-card")) >= len(commands) + 1


@pytest.mark.asyncio
async def test_build_preview_and_approve_registers_verified_tool() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "/build src_test123"
        await pilot.press("enter")
        await pilot.pause(0.3)

        assert len(app.query(BuildApprovalCard)) == 1
        await pilot.click("#approve-bld_t123")
        await pilot.pause(0.3)

        assert len(app.query(VerificationCatalogCard)) == 1


@pytest.mark.asyncio
async def test_build_approve_handles_failed_verification() -> None:
    def factory() -> Any:
        container = _fake_container()
        container.tool_lifecycle.build_and_verify = lambda source_id, **_kw: SimpleNamespace(
            build=SimpleNamespace(
                job_id="bld_fail",
                tool_id="tool_fail",
                source_id=source_id,
                strategy="deterministic-locked",
                approval_required=True,
                steps=("Stage workspace",),
            ),
            verification=SimpleNamespace(
                passed=False,
                outcome="FAILED",
                pack_id="golden-cli-smoke",
                pack_version="v1",
                reasons=("NO_USABLE_SMOKE_INVOCATION",),
            ),
            registration=None,
        )
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "/build src_fail"
        await pilot.press("enter")
        await pilot.pause(0.3)

        await pilot.click("#approve-bld_fail")
        await pilot.pause(0.3)

        assert len(app.query(VerificationCatalogCard)) == 0
        assert any(
            "NO_USABLE_SMOKE_INVOCATION" in str(getattr(card, "_body", ""))
            for card in app.query(AgentStatusCard)
        )


@pytest.mark.asyncio
async def test_sandbox_command_renders_execution_card() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one(PromptBox).input_widget.value = "/sandbox tool_pdf --help"
        await pilot.press("enter")
        await pilot.pause(0.3)

        assert len(app.query(SandboxExecutionCard)) == 1
