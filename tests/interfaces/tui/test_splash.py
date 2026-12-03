from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI
from github_tool_agent.interfaces.tui.splash import (
    SPLASH_DURATION_FRAMES,
    SplashScreen,
    build_splash_frames,
)


def _fake_container() -> Any:
    return SimpleNamespace(
        settings=SimpleNamespace(data_directory="/tmp/gta-test"),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="UNAVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(list_tools=lambda: []),
    )


def test_splash_frames_are_deterministic_and_nonempty() -> None:
    frames = build_splash_frames()

    assert frames == build_splash_frames()
    assert len(frames) == SPLASH_DURATION_FRAMES
    assert all(frame.strip() for frame in frames)
    assert len(set(frames)) > 5
    assert "signed · verified · sealed" in frames[-1]


@pytest.mark.asyncio
async def test_splash_plays_before_interface_and_dismisses() -> None:
    app = ToolAgentTUI(container_factory=_fake_container, splash=True)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert isinstance(app.screen, SplashScreen)

        splash = app.screen
        assert isinstance(splash, SplashScreen)
        while isinstance(app.screen, SplashScreen):
            splash._advance()
            await pilot.pause()

        assert not isinstance(app.screen, SplashScreen)
        assert app.query_one("#home-hero").display is True


@pytest.mark.asyncio
async def test_splash_can_be_skipped_early() -> None:
    app = ToolAgentTUI(container_factory=_fake_container, splash=True)
    async with app.run_test() as pilot:
        await pilot.pause()
        splash = app.screen
        assert isinstance(splash, SplashScreen)

        splash.action_skip()
        await pilot.pause()

        assert not isinstance(app.screen, SplashScreen)


@pytest.mark.asyncio
async def test_splash_disabled_without_tty() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    assert app._splash_enabled is False
    async with app.run_test() as pilot:
        await pilot.pause()
        assert not isinstance(app.screen, SplashScreen)
