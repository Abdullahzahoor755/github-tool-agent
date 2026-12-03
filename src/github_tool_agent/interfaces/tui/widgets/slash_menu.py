from __future__ import annotations

from dataclasses import dataclass

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static


@dataclass(frozen=True, slots=True)
class SlashCommandSpec:
    """Metadata for a supported TUI slash command."""

    name: str
    usage: str
    description: str


SLASH_COMMANDS: tuple[SlashCommandSpec, ...] = (
    SlashCommandSpec(
        name="/discover",
        usage="/discover <query>",
        description="Search and rank GitHub repositories from natural language",
    ),
    SlashCommandSpec(
        name="/acquire",
        usage="/acquire <repo-url-or-id>",
        description="Safely fetch and hash-pin a repository snapshot",
    ),
    SlashCommandSpec(
        name="/inspect",
        usage="/inspect <source-id>",
        description="Run static security & dependency analysis",
    ),
    SlashCommandSpec(
        name="/build",
        usage="/build <source-id>",
        description="Generate deterministic build plan & request approval",
    ),
    SlashCommandSpec(
        name="/sandbox",
        usage="/sandbox <tool-id>",
        description="Launch hardened isolated Docker sandbox",
    ),
    SlashCommandSpec(
        name="/catalog",
        usage="/catalog",
        description="Browse verified tools ready for execution",
    ),
    SlashCommandSpec(
        name="/doctor",
        usage="/doctor",
        description="Check SQLite DB, migrations, Docker daemon, and GitHub token",
    ),
    SlashCommandSpec(
        name="/credentials",
        usage="/credentials",
        description="Save GitHub token & secrets into .env without editing files",
    ),
    SlashCommandSpec(
        name="/clear",
        usage="/clear",
        description="Reset chat stream and return to the centered Home Screen",
    ),
    SlashCommandSpec(
        name="/help",
        usage="/help",
        description="Show keyboard shortcuts and pipeline workflow",
    ),
)


class SlashCommandMenu(VerticalScroll):
    """Floating keyboard-navigable popup for slash commands."""

    def __init__(self, *, id: str = "slash-menu") -> None:
        super().__init__(id=id)
        self._filtered: list[SlashCommandSpec] = list(SLASH_COMMANDS)
        self._selected_index: int = 0

    @property
    def is_open(self) -> bool:
        """Return whether the slash menu is currently visible."""
        return self.has_class("visible")

    @property
    def filtered_commands(self) -> list[SlashCommandSpec]:
        """Return currently visible filtered commands."""
        return list(self._filtered)

    @property
    def selected_command(self) -> SlashCommandSpec | None:
        """Return the currently highlighted command, if any."""
        if not self._filtered:
            return None
        index = max(0, min(self._selected_index, len(self._filtered) - 1))
        return self._filtered[index]

    def compose(self) -> ComposeResult:
        return ()

    def on_mount(self) -> None:
        self._rebuild_items()

    def open_for_query(self, raw_value: str) -> None:
        """Filter commands for a `/` query and show the menu."""
        query = raw_value.strip().lower()
        if not query.startswith("/"):
            self.dismiss()
            return

        token = query.split(maxsplit=1)[0]
        if token == "/":
            self._filtered = list(SLASH_COMMANDS)
        else:
            needle = token[1:]
            self._filtered = [
                cmd
                for cmd in SLASH_COMMANDS
                if needle in cmd.name[1:].lower() or needle in cmd.description.lower()
            ]
        self._selected_index = 0
        self._rebuild_items()
        if self._filtered:
            self.add_class("visible")
        else:
            self.remove_class("visible")

    def dismiss(self) -> None:
        """Hide the slash menu."""
        self.remove_class("visible")

    def move_selection(self, delta: int) -> None:
        """Move the active selection up or down."""
        if not self._filtered:
            return
        self._selected_index = (self._selected_index + delta) % len(self._filtered)
        self._rebuild_items()

    def _rebuild_items(self) -> None:
        if not self.is_mounted:
            return
        for child in list(self.children):
            child.remove()
        for idx, cmd in enumerate(self._filtered):
            classes = "slash-item selected" if idx == self._selected_index else "slash-item"
            label = f"[bold #2dd4bf]{cmd.usage:<28}[/] [#64748b]{cmd.description}[/]"
            self.mount(Static(label, classes=classes))
