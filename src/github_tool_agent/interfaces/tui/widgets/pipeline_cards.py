from __future__ import annotations

from dataclasses import dataclass

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.timer import Timer
from textual.widgets import Button, Input, Static

_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


@dataclass(frozen=True, slots=True)
class DiscoveryCandidateItem:
    """Display model for a ranked discovery candidate."""

    repo_url: str
    full_name: str
    stars: int
    reviews: int
    description: str
    reason: str


@dataclass(frozen=True, slots=True)
class InspectionSummary:
    """Display model for a static inspection report."""

    source_id: str
    risk_level: str
    capabilities: tuple[str, ...]
    findings_summary: str


@dataclass(frozen=True, slots=True)
class BuildPlanSummary:
    """Display model for a deterministic build plan awaiting approval."""

    build_id: str
    source_id: str
    strategy: str
    steps: tuple[str, ...]


class UserMessageCard(Vertical):
    """Card displaying the user's submitted prompt or command."""

    def __init__(self, text: str, mode: str) -> None:
        super().__init__(classes="chat-card user-card")
        self._text = text
        self._mode = mode

    def compose(self) -> ComposeResult:
        yield Static(f"[bold #2dd4bf]You[/] [#64748b]({self._mode})[/]", classes="card-title")
        yield Static(self._text)


class AgentStatusCard(Vertical):
    """Card displaying agent status, structured output, or error messages."""

    def __init__(self, title: str, body: str, *, is_error: bool = False) -> None:
        card_classes = "chat-card error-card" if is_error else "chat-card status-card"
        super().__init__(classes=card_classes)
        self._title = title
        self._body = body
        self._is_error = is_error

    def compose(self) -> ComposeResult:
        color = "#ef4444" if self._is_error else "#38bdf8"
        yield Static(f"[bold {color}]{self._title}[/]", classes="card-title")
        yield Static(self._body)


class TaskProgressCard(Vertical):
    """Live stepped progress card so long-running work never looks frozen."""

    def __init__(self, title: str, steps: tuple[str, ...]) -> None:
        super().__init__(classes="chat-card progress-card")
        self._title = title
        self._steps = steps
        self._current = 0
        self._done = False
        self._failed = False
        self._error = ""
        self._spinner_index = 0
        self._timer: Timer | None = None

    def compose(self) -> ComposeResult:
        yield Static(f"[bold #38bdf8]{self._title}[/]", classes="card-title")
        yield Static(self._render_body(), classes="progress-body")

    def on_mount(self) -> None:
        self._timer = self.set_interval(0.12, self._tick)

    def _spinner(self) -> str:
        return _SPINNER_FRAMES[self._spinner_index % len(_SPINNER_FRAMES)]

    def _render_body(self) -> str:
        lines: list[str] = []
        for index, step in enumerate(self._steps):
            if index < self._current or self._done:
                marker = "[#22c55e]✓[/]"
                text = f"[#64748b]{step}[/]"
            elif index == self._current and self._failed:
                marker = "[#ef4444]✗[/]"
                text = f"[#ef4444]{step}[/]"
            elif index == self._current:
                marker = f"[#2dd4bf]{self._spinner()}[/]"
                text = f"[bold #e2e8f0]{step}[/]"
            else:
                marker = "[#475569]·[/]"
                text = f"[#475569]{step}[/]"
            lines.append(f"  {marker} {text}")
        if self._failed:
            lines.append(f"\n[#ef4444]Failed:[/] {self._error}")
        elif self._done:
            lines.append("\n[#22c55e]Done.[/]")
        else:
            lines.append("\n[#64748b]Working…[/]")
        return "\n".join(lines)

    def _refresh_view(self) -> None:
        if self.is_mounted:
            self.query_one(".progress-body", Static).update(self._render_body())

    def _tick(self) -> None:
        if self._done or self._failed:
            return
        self._spinner_index += 1
        self._refresh_view()

    def _stop_timer(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def set_step(self, index: int) -> None:
        """Mark a stage as the active one; earlier stages become complete."""
        if self._done or self._failed:
            return
        self._current = max(0, min(index, len(self._steps) - 1))
        self._refresh_view()

    def finish(self) -> None:
        self._done = True
        self._current = len(self._steps)
        self._stop_timer()
        self._refresh_view()

    def fail(self, message: str) -> None:
        self._failed = True
        self._error = message
        self._stop_timer()
        self._refresh_view()


class DiscoveryResultsCard(Vertical):
    """Interactive card listing ranked GitHub discovery candidates."""

    class AcquireRequested(Message):
        """Posted when the user clicks Acquire & Inspect for a candidate."""

        def __init__(self, repo_url: str) -> None:
            super().__init__()
            self.repo_url = repo_url

    def __init__(self, query: str, candidates: list[DiscoveryCandidateItem]) -> None:
        super().__init__(classes="chat-card")
        self._query = query
        self._candidates = candidates

    def compose(self) -> ComposeResult:
        yield Static(
            f"[bold #38bdf8]Discovery Results[/] [#64748b]for '{self._query}'[/]",
            classes="card-title",
        )
        if not self._candidates:
            yield Static("[#64748b]No matching repositories found.[/]")
            return

        for idx, item in enumerate(self._candidates, start=1):
            desc = item.description or "No description provided."
            yield Static(
                f"[bold #e2e8f0]{idx}. {item.full_name}[/] "
                f"[#f59e0b]★ {item.stars}[/]  [#38bdf8]Reviews {item.reviews}[/]\n"
                f"   [#e2e8f0]{desc}[/]\n"
                f"   [#64748b]Reason: {item.reason}[/]"
            )
            with Horizontal(classes="action-row"):
                yield Button(
                    f"Select & Verify ({item.full_name})",
                    id=f"acquire-btn-{idx}",
                    classes="action-btn",
                    name=item.repo_url,
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.name:
            self.post_message(self.AcquireRequested(event.button.name))


class InspectionReportCard(Vertical):
    """Card displaying static inspection risk badge, capabilities, and findings."""

    def __init__(self, summary: InspectionSummary) -> None:
        super().__init__(classes="chat-card")
        self._summary = summary

    def compose(self) -> ComposeResult:
        risk = self._summary.risk_level.upper()
        badge_color = "#2dd4bf"
        if "REVIEW" in risk or "MEDIUM" in risk or "HIGH" in risk:
            badge_color = "#f59e0b"
        elif "QUARANTINE" in risk or "CRITICAL" in risk:
            badge_color = "#ef4444"

        caps = ", ".join(self._summary.capabilities) if self._summary.capabilities else "none"
        yield Static(
            f"[bold #38bdf8]Static Inspection[/] [#64748b]({self._summary.source_id})[/]  "
            f"[bold {badge_color}][{risk}][/]",
            classes="card-title",
        )
        yield Static(f"[#64748b]Capabilities:[/] [#e2e8f0]{caps}[/]")
        yield Static(f"[#64748b]Findings:[/] [#e2e8f0]{self._summary.findings_summary}[/]")


class BuildApprovalCard(Vertical):
    """Interactive human-in-the-loop build approval gate card."""

    class DecisionMade(Message):
        """Posted when the user approves or rejects a build plan."""

        def __init__(self, build_id: str, approved: bool, source_id: str = "") -> None:
            super().__init__()
            self.build_id = build_id
            self.approved = approved
            self.source_id = source_id

    def __init__(self, plan: BuildPlanSummary) -> None:
        super().__init__(classes="chat-card")
        self._plan = plan

    def compose(self) -> ComposeResult:
        yield Static(
            f"[bold #f59e0b]Build Approval Gate[/] [#64748b]({self._plan.build_id})[/]",
            classes="card-title",
        )
        yield Static(
            f"[#64748b]Source:[/] [#e2e8f0]{self._plan.source_id}[/]  "
            f"[#64748b]Strategy:[/] [#e2e8f0]{self._plan.strategy}[/]"
        )
        steps_text = "\n".join(
            f"  [bold #2dd4bf]{idx}.[/] {step}"
            for idx, step in enumerate(self._plan.steps, start=1)
        )
        yield Static(steps_text or "  No steps recorded.")
        with Horizontal(classes="action-row"):
            yield Button(
                "Approve & Build",
                id=f"approve-{self._plan.build_id}",
                classes="action-btn approve-btn",
                name="approve",
            )
            yield Button(
                "Reject",
                id=f"reject-{self._plan.build_id}",
                classes="action-btn reject-btn",
                name="reject",
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        approved = event.button.name == "approve"
        for btn in self.query(Button):
            btn.disabled = True
        self.post_message(
            self.DecisionMade(
                self._plan.build_id,
                approved=approved,
                source_id=self._plan.source_id,
            )
        )


class CredentialsCard(Vertical):
    """Interactive card for saving .env credentials without editing files."""

    class Saved(Message):
        """Posted when the user saves credentials."""

        def __init__(self, github_token: str) -> None:
            super().__init__()
            self.github_token = github_token

    def __init__(self, *, has_token: bool = False) -> None:
        super().__init__(classes="chat-card")
        self._has_token = has_token

    def compose(self) -> ComposeResult:
        status = "[#2dd4bf]Currently Set[/]" if self._has_token else "[#f59e0b]Not Set[/]"
        yield Static(
            f"[bold #38bdf8]Credentials & Secrets[/]  ({status})",
            classes="card-title",
        )
        yield Static(
            "[#64748b]Paste your GitHub Personal Access Token below. "
            "It will be saved to `.env` locally.[/]"
        )
        yield Input(
            placeholder="ghp_xxxxxxxxxxxxxxxxxxxx",
            password=True,
            id="cred-github-token",
        )
        with Horizontal(classes="action-row"):
            yield Button(
                "Save Credentials",
                id="save-credentials-btn",
                classes="action-btn approve-btn",
                name="save",
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.name == "save":
            token = self.query_one("#cred-github-token", Input).value.strip()
            if token:
                event.button.disabled = True
                self.post_message(self.Saved(github_token=token))


class VerificationCatalogCard(Vertical):
    """Card displaying passed verification and catalog registration with sandbox launch."""

    class RunSandboxRequested(Message):
        """Posted when the user clicks [Run in Sandbox]."""

        def __init__(self, tool_id: str) -> None:
            super().__init__()
            self.tool_id = tool_id

    def __init__(
        self,
        *,
        outcome: str,
        pack_id: str,
        tool_id: str,
        canonical_name: str,
    ) -> None:
        super().__init__(classes="chat-card")
        self._outcome = outcome
        self._pack_id = pack_id
        self._tool_id = tool_id
        self._canonical_name = canonical_name

    def compose(self) -> ComposeResult:
        yield Static(
            "[bold #22c55e]Verification & Catalog[/] [#64748b](Registered)[/]",
            classes="card-title",
        )
        yield Static(
            f"[#64748b]Outcome:[/] [bold #22c55e]{self._outcome}[/]  "
            f"[#64748b]Pack:[/] [#e2e8f0]{self._pack_id}[/]\n"
            f"[#64748b]Tool ID:[/] [bold #2dd4bf]{self._tool_id}[/]  "
            f"[#64748b]Name:[/] [#e2e8f0]{self._canonical_name}[/]"
        )
        with Horizontal(classes="action-row"):
            yield Button(
                "Run in Sandbox",
                id=f"run-sandbox-{self._tool_id}",
                classes="action-btn approve-btn",
                name=self._tool_id,
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.name:
            self.post_message(self.RunSandboxRequested(event.button.name))


class SandboxExecutionCard(Vertical):
    """Card displaying hardened sandbox execution output."""

    def __init__(
        self,
        *,
        tool_id: str,
        sandbox_id: str | None,
        admission_decision: str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
    ) -> None:
        super().__init__(classes="chat-card")
        self._tool_id = tool_id
        self._sandbox_id = sandbox_id or "none"
        self._admission_decision = admission_decision
        self._exit_code = exit_code
        self._stdout = stdout
        self._stderr = stderr

    def compose(self) -> ComposeResult:
        ok = self._exit_code == 0
        color = "#22c55e" if ok else "#ef4444"
        yield Static(
            f"[bold {color}]Sandbox Execution[/] [#64748b]({self._tool_id})[/]",
            classes="card-title",
        )
        yield Static(
            f"[#64748b]Sandbox ID:[/] [#e2e8f0]{self._sandbox_id}[/]  "
            f"[#64748b]Admission:[/] [#e2e8f0]{self._admission_decision}[/]  "
            f"[#64748b]Exit Code:[/] [bold {color}]{self._exit_code}[/]"
        )
        if self._stdout:
            yield Static(f"[#64748b]stdout:[/]\n{self._stdout}")
        if self._stderr:
            yield Static(f"[#ef4444]stderr:[/]\n{self._stderr}")


class CatalogListCard(Vertical):
    """Card listing verified catalog tools with [Run in Sandbox] actions."""

    class RunSandboxRequested(Message):
        """Posted when the user clicks [Run in Sandbox] for a catalog tool."""

        def __init__(self, tool_id: str) -> None:
            super().__init__()
            self.tool_id = tool_id

    def __init__(
        self,
        tools: tuple[tuple[str, str, str], ...],
        pending: tuple[tuple[str, str, str | None], ...] = (),
        summary: str | None = None,
    ) -> None:
        super().__init__(classes="chat-card")
        self._tools = tools
        self._pending = pending
        self._summary = summary

    @staticmethod
    def _status_color(status: str) -> str:
        if "FAILED" in status or status in {"QUARANTINED", "INSPECTION_FAILED"}:
            return "#ef4444"
        if status in {"APPROVED_FOR_BUILD", "VERIFIED"}:
            return "#2dd4bf"
        return "#f59e0b"

    def compose(self) -> ComposeResult:
        yield Static("[bold #2dd4bf]Verified Catalog[/]", classes="card-title")
        if not self._tools:
            yield Static(
                "[#f59e0b]No verified tools in the catalog yet.[/]\n"
                "[#64748b]Tools appear here only after build + behavioral verification + "
                "catalog registration succeed.[/]"
            )
            if self._summary:
                yield Static(f"\n[#e2e8f0]{self._summary}[/]")
            if self._pending:
                yield Static("\n[bold #e2e8f0]Pending / blocked tools[/]")
                for name, status, reason in self._pending:
                    color = self._status_color(status)
                    detail = f" — {reason}" if reason else ""
                    yield Static(
                        f"  [#64748b]•[/] [bold #e2e8f0]{name}[/] "
                        f"[bold {color}]{status}[/][#64748b]{detail}[/]"
                    )
                next_step = any("APPROVED_FOR_BUILD" in status for _, status, _ in self._pending)
                hint = (
                    "Run /build <source-id> and approve it to verify and register."
                    if next_step
                    else "Run /acquire then /build to produce a verified tool."
                )
                yield Static(f"\n[#64748b]Next:[/] [#2dd4bf]{hint}[/]")
            else:
                yield Static(
                    "\n[#64748b]Next:[/] [#2dd4bf]/acquire <repo-url> → /build <source-id> → "
                    "approve → /catalog[/]"
                )
            return
        for tool_id, canonical_name, status in self._tools:
            with Horizontal(classes="action-row"):
                yield Static(f"• [bold #2dd4bf]{tool_id}[/] — {canonical_name} ({status})")
                yield Button(
                    "Run in Sandbox",
                    id=f"catalog-sandbox-{tool_id}",
                    classes="action-btn",
                    name=tool_id,
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.name:
            self.post_message(self.RunSandboxRequested(event.button.name))
