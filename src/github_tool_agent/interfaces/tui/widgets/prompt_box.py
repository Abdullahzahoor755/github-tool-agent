from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.message import Message
from textual.reactive import reactive
from textual.widgets import Input, Static

PIPELINE_MODES: tuple[str, ...] = (
    "Auto Pipeline",
    "Discover",
    "Inspect & Build",
    "Catalog",
)


class PromptBox(Vertical):
    """Elevated prompt card with mode cycler, status line, and shortcut hints."""

    mode_index: reactive[int] = reactive(0)

    class Submitted(Message):
        """Posted when the user submits a prompt."""

        def __init__(self, text: str, mode: str) -> None:
            super().__init__()
            self.text = text
            self.mode = mode

    def __init__(self, *, id: str = "prompt-box") -> None:
        super().__init__(id=id)
        self._sandbox_label = "Docker"
        self._engine_label = "Deterministic + LLM"

    @property
    def current_mode(self) -> str:
        """Return the currently active pipeline mode."""
        return PIPELINE_MODES[self.mode_index % len(PIPELINE_MODES)]

    @property
    def input_widget(self) -> Input:
        """Return the underlying Textual Input widget."""
        return self.query_one("#prompt-input", Input)

    def compose(self) -> ComposeResult:
        with Vertical(id="prompt-card"):
            yield Input(
                placeholder='Ask anything... "Find and safely run a CLI PDF merger tool"',
                id="prompt-input",
            )
            yield Static(self._format_status_line(), id="prompt-status-line")
        yield Static(
            "[#64748b]tab[/] modes   [#64748b]/[/] commands   [#64748b]ctrl+p[/] palette",
            id="shortcut-hints",
        )

    def cycle_mode(self) -> str:
        """Cycle to the next pipeline mode and refresh the status line."""
        self.mode_index = (self.mode_index + 1) % len(PIPELINE_MODES)
        return self.current_mode

    def watch_mode_index(self, _value: int) -> None:
        if self.is_mounted:
            self.query_one("#prompt-status-line", Static).update(self._format_status_line())

    def focus_input(self) -> None:
        """Focus the prompt input."""
        self.input_widget.focus()

    def clear_input(self) -> None:
        """Clear the prompt input."""
        self.input_widget.value = ""

    def _format_status_line(self) -> str:
        return (
            f"[bold #f59e0b]{self.current_mode}[/] [#64748b]· "
            f"{self._engine_label} · Sandbox: {self._sandbox_label}[/]"
        )
