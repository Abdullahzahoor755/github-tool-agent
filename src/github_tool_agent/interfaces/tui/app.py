from __future__ import annotations

import contextlib
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Input, Static

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionCommand
from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolCommand,
    InspectSourceCommand,
)
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryCommand,
    ResolveRepositoryCommand,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.interfaces.tui.splash import SplashScreen
from github_tool_agent.interfaces.tui.widgets.pipeline_cards import (
    AgentStatusCard,
    BuildApprovalCard,
    BuildPlanSummary,
    CatalogListCard,
    CredentialsCard,
    DiscoveryCandidateItem,
    DiscoveryResultsCard,
    InspectionReportCard,
    InspectionSummary,
    SandboxExecutionCard,
    TaskProgressCard,
    UserMessageCard,
    VerificationCatalogCard,
)
from github_tool_agent.interfaces.tui.widgets.prompt_box import PromptBox
from github_tool_agent.interfaces.tui.widgets.slash_menu import SlashCommandMenu

HERO_LOGO = (
    "[bold #2dd4bf]▀█▀ █▀█ █▀█ █  [/][bold #e2e8f0] ▄▄  ▄▀█ █▀▀ █▀▀ █▄ █ ▀█▀[/]\n"
    "[bold #2dd4bf] █  █▄█ █▄█ █▄▄[/][bold #e2e8f0] ▀▀  █▀█ █▄█ ██▄ █ ▀█  █ [/]"
)


class ToolAgentTUI(App[None]):
    """OpenCode-style interactive Textual TUI for github-tool-agent."""

    CSS_PATH = "styles.tcss"
    TITLE = "tool-agent"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit", show=False),
        Binding("ctrl+l", "clear_chat", "Clear", show=False),
        Binding("ctrl+p", "toggle_palette", "Palette", show=False),
    ]

    def __init__(
        self,
        *,
        container_factory: Callable[[], Any] | None = None,
        splash: bool | None = None,
    ) -> None:
        super().__init__()
        self._container_factory: Callable[[], Any] = container_factory or build_container
        self._container: Any = None
        self._container_lock = threading.Lock()
        self._is_chat_active: bool = False
        self._suppress_slash_change: bool = False
        if splash is None:
            splash = bool(sys.stdout.isatty()) and not os.getenv("GTA_NO_SPLASH")
        self._splash_enabled: bool = splash

    def compose(self) -> ComposeResult:
        with Vertical(id="main-workspace"):
            with Vertical(id="home-hero"):
                yield Static(HERO_LOGO, id="home-logo")
            yield VerticalScroll(id="chat-stream")
            with Vertical(id="composer-anchor"):
                yield SlashCommandMenu(id="slash-menu")
                yield PromptBox(id="prompt-box")
        with Horizontal(id="footer-bar"):
            yield Static(self._format_cwd(), id="footer-left")
            yield Static(self._format_footer_right(docker_ok=False), id="footer-right")

    def on_mount(self) -> None:
        if self._splash_enabled:
            self.push_screen(SplashScreen(on_finished=self._on_splash_finished))
        else:
            self.query_one(PromptBox).focus_input()
        self._refresh_environment_status()

    async def on_unmount(self) -> None:
        """Drain Textual workers before Python 3.14 closes the event loop."""
        self.workers.cancel_all()
        await self.workers.wait_for_complete()

    def _on_splash_finished(self) -> None:
        self._focus_prompt()

    def _focus_prompt(self) -> None:
        self.query_one(PromptBox).focus_input()

    def _refresh_environment_status(self) -> None:
        def probe() -> None:
            docker_ok = self._docker_is_healthy()
            with contextlib.suppress(RuntimeError):
                self.call_from_thread(self._update_footer_status, docker_ok)

        self.run_worker(probe, thread=True, name="env-status")

    def _docker_is_healthy(self) -> bool:
        docker_ok = False
        try:
            container = self._get_container()
            health = container.sandbox_runtime.doctor()
            docker_ok = str(getattr(health.status, "value", health.status)).upper() == "HEALTHY"
        except Exception:
            docker_ok = False
        return docker_ok

    def _update_footer_status(self, docker_ok: bool) -> None:
        if self.is_running:
            self.query_one("#footer-right", Static).update(
                self._format_footer_right(docker_ok=docker_ok)
            )

    def _get_container(self) -> Any:
        with self._container_lock:
            if self._container is None:
                self._container = self._container_factory()
            return self._container

    def call_from_thread(self, callback: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Execute directly on the UI thread; marshal only genuine background calls."""
        if threading.current_thread() is threading.main_thread():
            return callback(*args, **kwargs)
        return super().call_from_thread(callback, *args, **kwargs)

    def _format_cwd(self) -> str:
        cwd = Path.cwd()
        home = Path.home()
        try:
            rel = cwd.relative_to(home)
            return f"~/{rel}"
        except ValueError:
            return str(cwd)

    def _format_footer_right(self, *, docker_ok: bool) -> str:
        token_ok = bool(os.getenv("GTA_GITHUB__TOKEN"))
        docker_badge = "[#2dd4bf]Docker: OK[/]" if docker_ok else "[#f59e0b]Docker: Off[/]"
        token_badge = "[#2dd4bf]Token: Set[/]" if token_ok else "[#64748b]Token: Unset[/]"
        return f"1.0.0  ·  {docker_badge}  ·  {token_badge}"

    def on_key(self, event: events.Key) -> None:
        slash_menu = self.query_one(SlashCommandMenu)
        prompt_box = self.query_one(PromptBox)

        if event.key == "escape" and slash_menu.is_open:
            slash_menu.dismiss()
            event.prevent_default()
            event.stop()
            return

        if slash_menu.is_open:
            if event.key == "up":
                slash_menu.move_selection(-1)
                event.prevent_default()
                event.stop()
                return
            if event.key == "down":
                slash_menu.move_selection(1)
                event.prevent_default()
                event.stop()
                return
            if event.key == "tab":
                selected = slash_menu.selected_command
                if selected is not None:
                    new_value = f"{selected.name} "
                    self._suppress_slash_change = new_value != prompt_box.input_widget.value
                    prompt_box.input_widget.value = new_value
                    prompt_box.input_widget.cursor_position = len(new_value)
                    slash_menu.dismiss()
                event.prevent_default()
                event.stop()
                return

        if event.key == "tab" and not slash_menu.is_open:
            prompt_box.cycle_mode()
            event.prevent_default()
            event.stop()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "prompt-input":
            return
        slash_menu = self.query_one(SlashCommandMenu)
        if self._suppress_slash_change:
            self._suppress_slash_change = False
            slash_menu.dismiss()
            return
        if event.value.startswith("/"):
            slash_menu.open_for_query(event.value)
        else:
            slash_menu.dismiss()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "prompt-input":
            return
        slash_menu = self.query_one(SlashCommandMenu)
        raw_text = event.value.strip()

        if slash_menu.is_open and raw_text.startswith("/") and " " not in raw_text:
            selected = slash_menu.selected_command
            if selected is not None and raw_text != selected.name:
                raw_text = selected.name
            slash_menu.dismiss()

        if not raw_text:
            return

        prompt_box = self.query_one(PromptBox)
        mode = prompt_box.current_mode
        prompt_box.clear_input()
        slash_menu.dismiss()

        if raw_text == "/clear":
            self.action_clear_chat()
            return

        self._enter_chat_mode()
        self._append_card(UserMessageCard(raw_text, mode))
        self._dispatch_input(raw_text, mode)

    def action_clear_chat(self) -> None:
        """Reset chat stream and return to the centered Home Screen."""
        stream = self.query_one("#chat-stream", VerticalScroll)
        for child in list(stream.children):
            child.remove()
        stream.remove_class("visible")
        self.query_one("#main-workspace", Vertical).remove_class("chat-active")
        self.query_one("#home-hero", Vertical).display = True
        self._is_chat_active = False
        self.query_one(SlashCommandMenu).dismiss()
        self.query_one(PromptBox).focus_input()

    def action_toggle_palette(self) -> None:
        """Open or close the slash command palette."""
        slash_menu = self.query_one(SlashCommandMenu)
        if slash_menu.is_open:
            slash_menu.dismiss()
        else:
            slash_menu.open_for_query("/")

    def _enter_chat_mode(self) -> None:
        if not self._is_chat_active:
            self._is_chat_active = True
            self.query_one("#home-hero", Vertical).display = False
            self.query_one("#main-workspace", Vertical).add_class("chat-active")
            self.query_one("#chat-stream", VerticalScroll).add_class("visible")

    def _append_card(self, widget: Vertical) -> None:
        stream = self.query_one("#chat-stream", VerticalScroll)
        stream.mount(widget)
        stream.scroll_end(animate=False)

    def on_discovery_results_card_acquire_requested(
        self,
        event: DiscoveryResultsCard.AcquireRequested,
    ) -> None:
        self._run_acquire_worker(event.repo_url)

    def on_build_approval_card_decision_made(
        self,
        event: BuildApprovalCard.DecisionMade,
    ) -> None:
        if not event.approved:
            self._append_card(
                AgentStatusCard(
                    "Build Rejected",
                    f"Build `{event.build_id}` marked as rejected by user.",
                )
            )
            return
        self._run_build_and_verify_worker(event.source_id or event.build_id)

    def on_verification_catalog_card_run_sandbox_requested(
        self,
        event: VerificationCatalogCard.RunSandboxRequested,
    ) -> None:
        self._run_sandbox_worker(event.tool_id)

    def on_catalog_list_card_run_sandbox_requested(
        self,
        event: CatalogListCard.RunSandboxRequested,
    ) -> None:
        self._run_sandbox_worker(event.tool_id)

    def on_credentials_card_saved(self, event: CredentialsCard.Saved) -> None:
        env_path = Path.cwd() / ".env"
        lines: list[str] = []
        if env_path.exists():
            lines = env_path.read_text(encoding="utf-8").splitlines()
        updated = False
        new_lines: list[str] = []
        for line in lines:
            if line.startswith("GTA_GITHUB__TOKEN="):
                new_lines.append(f"GTA_GITHUB__TOKEN={event.github_token}")
                updated = True
            else:
                new_lines.append(line)
        if not updated:
            new_lines.append(f"GTA_GITHUB__TOKEN={event.github_token}")
        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        os.environ["GTA_GITHUB__TOKEN"] = event.github_token
        with self._container_lock:
            self._container = None
        self._refresh_environment_status()
        self._append_card(
            AgentStatusCard(
                "Credentials Saved",
                "GitHub token saved to `.env` and activated for this session.",
            )
        )

    def _dispatch_input(self, raw_text: str, mode: str) -> None:
        if raw_text.startswith("/"):
            parts = raw_text.split(maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""
            if cmd == "/help":
                self._show_help()
            elif cmd == "/doctor":
                self._run_doctor()
            elif cmd == "/credentials":
                has_token = bool(os.getenv("GTA_GITHUB__TOKEN"))
                self.call_from_thread(self._append_card, CredentialsCard(has_token=has_token))
            elif cmd == "/catalog":
                self._run_catalog()
            elif cmd == "/discover":
                self._run_discover(arg or "CLI developer tool")
            elif cmd == "/acquire":
                self._run_acquire(arg)
            elif cmd == "/inspect":
                self._run_inspect(arg)
            elif cmd == "/build":
                self._run_build_plan(arg)
            elif cmd == "/sandbox":
                self._run_sandbox(arg)
            else:
                self.call_from_thread(
                    self._append_card,
                    AgentStatusCard(
                        "Unknown Command",
                        f"Unknown slash command `{cmd}`. Type `/help` to see available commands.",
                        is_error=True,
                    ),
                )
            return

        if mode == "Catalog":
            self._run_catalog()
        elif mode == "Inspect & Build":
            self._run_inspect(raw_text)
        else:
            self._run_discover(raw_text)

    def _show_help(self) -> None:
        body = (
            "[bold #2dd4bf]Keyboard Shortcuts[/]\n"
            "  tab      Cycle pipeline mode (Auto / Discover / Inspect & Build / Catalog)\n"
            "  /        Open slash command menu\n"
            "  ctrl+p   Toggle command palette\n"
            "  ctrl+l   Clear chat and return to Home\n"
            "  ctrl+c   Quit\n\n"
            "[bold #2dd4bf]Pipeline[/]\n"
            "  /discover <query> -> /acquire <url> -> /inspect <source-id> -> "
            "/build <source-id> -> /sandbox <tool-id>"
        )
        self.call_from_thread(self._append_card, AgentStatusCard("Help & Shortcuts", body))

    def _start_progress(self, title: str, steps: tuple[str, ...]) -> TaskProgressCard:
        card = TaskProgressCard(title, steps)
        self._append_card(card)
        return card

    def _run_doctor(self) -> None:
        card = self._start_progress(
            "System Doctor",
            ("Checking configuration", "Probing Docker runtime", "Collecting environment status"),
        )
        self.run_worker(lambda: self._doctor_task(card), thread=True, name="doctor")

    def _doctor_task(self, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            self.call_from_thread(card.set_step, 1)
            health = container.sandbox_runtime.doctor()
            docker_status = str(getattr(health.status, "value", health.status))
            token_status = "SET" if os.getenv("GTA_GITHUB__TOKEN") else "UNSET"
            body = (
                f"• Configuration: [bold #2dd4bf]PASS[/]\n"
                f"• Data Directory: [bold #2dd4bf]{container.settings.data_directory}[/]\n"
                f"• Docker Runtime: [bold #f59e0b]{docker_status}[/]\n"
                f"• GitHub Token: [bold #e2e8f0]{token_status}[/]"
            )
            self.call_from_thread(card.set_step, 2)
            self.call_from_thread(card.finish)
            self.call_from_thread(self._append_card, AgentStatusCard("System Doctor", body))
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Doctor Failed", str(exc), is_error=True),
            )

    def _run_catalog(self) -> None:
        card = self._start_progress("Verified Catalog", ("Loading registered tools",))
        self.run_worker(lambda: self._catalog_task(card), thread=True, name="catalog")

    def _catalog_task(self, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            tools = container.catalog_queries.list_tools()
            items = tuple((t.tool_id, t.canonical_name or t.tool_id, t.status) for t in tools[:10])
            status_queries = getattr(container, "tool_status_queries", None)
            pending: tuple[tuple[str, str, str | None], ...] = ()
            summary: str | None = None
            if status_queries is not None:
                empty_state_factory = getattr(status_queries, "catalog_empty_state", None)
                if empty_state_factory is not None:
                    empty_state = empty_state_factory()
                    views = empty_state.pending
                    summary = empty_state.summary()
                else:
                    views = status_queries.list_pending()
                pending = tuple(
                    (view.name, view.status, view.failure_reason) for view in views[:20]
                )
            self.call_from_thread(card.finish)
            self.call_from_thread(self._append_card, CatalogListCard(items, pending, summary))
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Catalog Error", str(exc), is_error=True),
            )

    def _run_discover(self, query: str) -> None:
        card = self._start_progress(
            "Discovering Tools",
            ("Searching GitHub", "Ranking candidates", "Preparing inspection report"),
        )
        self.run_worker(lambda: self._discover_task(query, card), thread=True, name="discover")

    def _discover_task(self, query: str, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            result: Any = container.discover_tool(
                DiscoverAcquireInspectToolCommand(
                    requirement=query,
                    requester="tui-user",
                    shortlist_size=3,
                )
            )
            self.call_from_thread(card.set_step, 1)
            raw_candidates = getattr(result, "candidates", None)
            if raw_candidates is not None:
                items = [
                    DiscoveryCandidateItem(
                        repo_url=str(getattr(c, "repo_url", "")),
                        full_name=str(getattr(c, "full_name", getattr(c, "repo_url", "unknown"))),
                        stars=int(getattr(c, "stars", 0)),
                        reviews=int(getattr(c, "reviews", 0)),
                        description=str(getattr(c, "description", "") or ""),
                        reason=str(getattr(c, "ranking_reason", "Matched requirement")),
                    )
                    for c in raw_candidates
                ]
            else:
                selected_repo = getattr(result, "selected_repository", None)
                items = []
                if selected_repo:
                    explanation = getattr(result, "explanation", ())
                    reason_text = (
                        "; ".join(str(e) for e in explanation)
                        if explanation
                        else f"Evaluated {getattr(result, 'candidates_evaluated', 0)} candidates"
                    )
                    items.append(
                        DiscoveryCandidateItem(
                            repo_url=f"https://github.com/{selected_repo}",
                            full_name=str(selected_repo),
                            stars=0,
                            reviews=0,
                            description=(
                                f"Objective: {getattr(result, 'normalized_objective', query)} "
                                f"(Commit: {str(getattr(result, 'resolved_commit_sha', ''))[:10]})"
                            ),
                            reason=reason_text,
                        )
                    )
            self.call_from_thread(card.set_step, 2)
            self.call_from_thread(self._append_card, DiscoveryResultsCard(query, items))

            report_id = getattr(result, "inspection_report_id", None)
            if report_id:
                summary = InspectionSummary(
                    source_id=str(report_id),
                    risk_level=str(getattr(result, "risk", "LOW")),
                    capabilities=(),
                    findings_summary=(
                        f"Recommendation: {getattr(result, 'recommendation', 'UNKNOWN')} | "
                        f"Discovery: {getattr(result, 'discovery_id', '')}"
                    ),
                )
                self.call_from_thread(self._append_card, InspectionReportCard(summary))
            self.call_from_thread(card.finish)
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Discovery Error", str(exc), is_error=True),
            )

    def _run_acquire_worker(self, repo_url: str) -> None:
        self._run_acquire(repo_url)

    def _run_acquire(self, repo_url: str) -> None:
        if not repo_url:
            self._append_card(
                AgentStatusCard("Acquisition Error", "Usage: /acquire <repo-url>", is_error=True)
            )
            return
        card = self._start_progress(
            "Acquiring Tool",
            (
                "Preparing acquisition",
                "Resolving repository & commit",
                "Downloading archive",
                "Extracting & hashing",
                "Verifying source",
                "Running static inspection",
            ),
        )
        self.run_worker(lambda: self._acquire_task(repo_url, card), thread=True, name="acquire")

    def _acquire_task(self, repo_url: str, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            correlation_id = f"cor_{uuid4().hex}"
            self.call_from_thread(card.set_step, 0)
            initialized: Any = container.initialize_acquisition(
                InitializeAcquisitionCommand(
                    repository_url=repo_url,
                    requester_identity="tui-user",
                    correlation_id=correlation_id,
                )
            )
            self.call_from_thread(card.set_step, 1)
            resolution: Any = container.resolve_repository(
                ResolveRepositoryCommand(
                    acquisition_id=initialized.acquisition_id,
                    actor="tui-user",
                    correlation_id=correlation_id,
                )
            )
            self.call_from_thread(card.set_step, 2)
            result: Any = container.acquire_repository(
                AcquireRepositoryCommand(
                    acquisition_id=initialized.acquisition_id,
                    actor="tui-user",
                    correlation_id=correlation_id,
                )
            )
            source_id = str(
                getattr(result, "artifact_id", getattr(result, "source_artifact_id", "unknown"))
            )
            self.call_from_thread(card.set_step, 4)
            report: Any = container.inspect_source(
                InspectSourceCommand(
                    source_artifact_id=source_id,
                    actor="tui-user",
                    correlation_id=correlation_id,
                )
            )
            risk = getattr(getattr(report, "risk", None), "level", None)
            risk_text = str(getattr(risk, "value", getattr(report, "risk_level", "UNKNOWN")))
            recommendation = str(
                getattr(
                    getattr(report, "recommendation", None),
                    "value",
                    getattr(report, "recommendation", "UNKNOWN"),
                )
            )
            self.call_from_thread(card.set_step, 5)
            self.call_from_thread(card.finish)
            self.call_from_thread(
                self._append_card,
                InspectionReportCard(
                    InspectionSummary(
                        source_id=source_id,
                        risk_level=risk_text,
                        capabilities=tuple(str(c) for c in getattr(report, "capabilities", ())),
                        findings_summary=(
                            f"Recommendation: {recommendation} | "
                            f"Commit: {str(getattr(resolution, 'resolved_commit_sha', ''))[:12]}"
                        ),
                    )
                ),
            )
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Acquisition Error", str(exc), is_error=True),
            )

    def _run_inspect(self, source_id: str) -> None:
        if not source_id:
            self._append_card(
                AgentStatusCard("Inspection Error", "Usage: /inspect <source-id>", is_error=True)
            )
            return
        card = self._start_progress(
            "Static Inspection",
            ("Loading source artifact", "Running static inspection", "Summarizing findings"),
        )
        self.run_worker(lambda: self._inspect_task(source_id, card), thread=True, name="inspect")

    def _inspect_task(self, source_id: str, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            self.call_from_thread(card.set_step, 1)
            report: Any = container.inspect_source(
                InspectSourceCommand(
                    source_artifact_id=source_id,
                    actor="tui-user",
                    correlation_id="tui",
                )
            )
            summary = InspectionSummary(
                source_id=source_id,
                risk_level=str(getattr(report, "risk_level", "SAFE")),
                capabilities=tuple(str(c) for c in getattr(report, "capabilities", ())),
                findings_summary=str(getattr(report, "summary", "Static inspection completed.")),
            )
            self.call_from_thread(card.set_step, 2)
            self.call_from_thread(card.finish)
            self.call_from_thread(self._append_card, InspectionReportCard(summary))
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Inspection Error", str(exc), is_error=True),
            )

    def _run_build_plan(self, source_id: str) -> None:
        if not source_id:
            self._append_card(
                AgentStatusCard("Build Error", "Usage: /build <source-id>", is_error=True)
            )
            return
        card = self._start_progress(
            "Preparing Build Plan",
            ("Reading source artifact", "Producing deterministic build plan"),
        )
        self.run_worker(
            lambda: self._build_plan_task(source_id, card), thread=True, name="build-plan"
        )

    def _build_plan_task(self, source_id: str, card: TaskProgressCard) -> None:
        try:
            container = self._get_container()
            self.call_from_thread(card.set_step, 1)
            preview = container.tool_lifecycle.preview(source_id, "tui-user")
            plan = BuildPlanSummary(
                build_id=preview.job_id,
                source_id=preview.source_id,
                strategy=preview.strategy,
                steps=preview.steps,
            )
            self.call_from_thread(card.finish)
            self.call_from_thread(self._append_card, BuildApprovalCard(plan))
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Build Error", str(exc), is_error=True),
            )

    def _run_build_and_verify_worker(self, source_id: str) -> None:
        card = self._start_progress(
            "Build & Verification",
            (
                "Preparing build plan",
                "Building in sandbox",
                "Verifying behavior",
                "Registering catalog",
            ),
        )
        self.run_worker(
            lambda: self._build_and_verify_task(source_id, card), thread=True, name="build-verify"
        )

    def _build_and_verify_task(self, source_id: str, card: TaskProgressCard) -> None:
        stage_map = {
            "Preparing build plan": 0,
            "Building in sandbox": 1,
            "Verifying behavior": 2,
            "Registering catalog": 3,
        }

        def on_progress(stage: str) -> None:
            index = stage_map.get(stage)
            if index is not None:
                self.call_from_thread(card.set_step, index)

        try:
            container = self._get_container()
            result = container.tool_lifecycle.build_and_verify(
                source_id,
                canonical_name=source_id,
                owner_id="tui-user",
                actor="tui-user",
                on_progress=on_progress,
            )
            if result.verification.passed and result.registration is not None:
                self.call_from_thread(card.finish)
                self.call_from_thread(
                    self._append_card,
                    VerificationCatalogCard(
                        outcome=result.verification.outcome,
                        pack_id=result.verification.pack_id,
                        tool_id=result.registration.tool_id,
                        canonical_name=result.registration.canonical_name,
                    ),
                )
            else:
                reasons = ", ".join(result.verification.reasons) or "VERIFICATION_FAILED"
                self.call_from_thread(card.fail, reasons)
                self.call_from_thread(
                    self._append_card,
                    AgentStatusCard(
                        "Verification Failed",
                        f"Outcome: {result.verification.outcome}\nReasons: {reasons}",
                        is_error=True,
                    ),
                )
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Build / Verification Error", str(exc), is_error=True),
            )

    def _run_sandbox_worker(self, raw_args: str) -> None:
        self._run_sandbox(raw_args)

    def _run_sandbox(self, raw_args: str) -> None:
        parts = raw_args.strip().split()
        if not parts:
            self._append_card(
                AgentStatusCard(
                    "Sandbox Error",
                    "Usage: /sandbox <tool-id> [args...]",
                    is_error=True,
                )
            )
            return
        tool_id = parts[0]
        args = tuple(parts[1:])
        card = self._start_progress(
            "Sandbox Execution",
            (
                "Checking runtime admission",
                "Provisioning sandbox",
                "Running tool",
                "Collecting results",
            ),
        )
        self.run_worker(
            lambda: self._sandbox_task(tool_id, args, card), thread=True, name="sandbox"
        )

    def _sandbox_task(
        self,
        tool_id: str,
        args: tuple[str, ...],
        card: TaskProgressCard,
    ) -> None:
        try:
            container = self._get_container()
            self.call_from_thread(card.set_step, 1)
            result = container.tool_lifecycle.run_tool(tool_id, args, "tui-user")
            self.call_from_thread(card.set_step, 3)
            self.call_from_thread(card.finish)
            self.call_from_thread(
                self._append_card,
                SandboxExecutionCard(
                    tool_id=result.tool_id,
                    sandbox_id=result.sandbox_id,
                    admission_decision=result.admission_decision,
                    exit_code=result.exit_code,
                    stdout=result.stdout,
                    stderr=result.stderr,
                ),
            )
        except Exception as exc:
            self.call_from_thread(card.fail, str(exc))
            self.call_from_thread(
                self._append_card,
                AgentStatusCard("Sandbox Error", str(exc), is_error=True),
            )
