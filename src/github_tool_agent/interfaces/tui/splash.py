"""Startup splash animation: the TOOL-AGENT wordmark glitches into place,
then reveals the interface."""

from __future__ import annotations

import random
from collections.abc import Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets import Static

SPLASH_INTERVAL = 0.075
SPLASH_DURATION_FRAMES = 20

_TITLE_PLAIN = (
    "▀█▀ █▀█ █▀█ █      ▄▄  ▄▀█ █▀▀ █▀▀ █▄ █ ▀█▀",
    " █  █▄█ █▄█ █▄▄   ▀▀  █▀█ █▄█ ██▄ █ ▀█  █ ",
)

_GLITCH_CHARS = "▓▒░█<>/\\#@%&"
_TITLE_CYAN = "#2dd4bf"
_TITLE_WHITE = "#e2e8f0"
_GLITCH_RED = "#ef4444"
_GLITCH_CYAN = "#38bdf8"
_TAGLINE = "[#64748b]  signed · verified · sealed  [/]"


def _glitch_title(rng: random.Random) -> list[str]:
    """Corrupt the wordmark for a glitch frame."""
    corrupted: list[str] = []
    for line in _TITLE_PLAIN:
        chars = list(line)
        for position, char in enumerate(chars):
            if char != " " and rng.random() < 0.22:
                chars[position] = rng.choice(_GLITCH_CHARS)
        corrupted.append("".join(chars))
    return corrupted


def _render_title(index: int, rng: random.Random) -> list[str]:
    """Render the wordmark, glitching before settling into the final logo."""
    if index >= 14:
        return [
            f"[bold {_TITLE_CYAN}]{_TITLE_PLAIN[0]}[/]",
            f"[bold {_TITLE_WHITE}]{_TITLE_PLAIN[1]}[/]",
        ]

    color = _GLITCH_RED if index % 3 == 0 else _GLITCH_CYAN
    return [f"[bold {color}]{line}[/]" for line in _glitch_title(rng)]


def build_splash_frames() -> tuple[str, ...]:
    """Build the deterministic sequence of splash frames."""
    rng = random.Random(1337)
    frames: list[str] = []
    for index in range(SPLASH_DURATION_FRAMES):
        parts: list[str] = []
        parts.extend(_render_title(index, rng))
        if index >= 14:
            parts.append("")
            parts.append(_TAGLINE)
        frames.append("\n".join(parts))
    return tuple(frames)


SPLASH_FRAMES: tuple[str, ...] = build_splash_frames()


class SplashScreen(Screen[None]):
    """Short glitch boot animation shown before the main interface."""

    BINDINGS = [Binding("escape,enter,space", "skip", "Skip", show=False)]

    def __init__(
        self,
        *,
        frames: tuple[str, ...] | None = None,
        interval: float = SPLASH_INTERVAL,
        on_finished: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._frames: tuple[str, ...] = frames or SPLASH_FRAMES
        self._interval: float = interval
        self._on_finished: Callable[[], None] | None = on_finished
        self._index: int = 0
        self._timer: Timer | None = None

    def compose(self) -> ComposeResult:
        yield Static(self._frames[0], id="splash-art")

    def on_mount(self) -> None:
        self._timer = self.set_interval(self._interval, self._advance)

    def _advance(self) -> None:
        self._index += 1
        if self._index >= len(self._frames):
            self.action_skip()
            return
        if self.is_mounted:
            self.query_one("#splash-art", Static).update(self._frames[self._index])

    def action_skip(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        if self._on_finished is not None:
            callback = self._on_finished
            self._on_finished = None
            callback()
        if self.is_mounted:
            self.dismiss()
