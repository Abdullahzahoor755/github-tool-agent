from __future__ import annotations

import asyncio
import contextlib
from types import SimpleNamespace
from typing import Any

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI
from github_tool_agent.interfaces.tui.widgets.pipeline_cards import TaskProgressCard


def _fake_container() -> Any:
    return SimpleNamespace(
        settings=SimpleNamespace(data_directory="/tmp/gta-test"),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="UNAVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(list_tools=lambda: []),
        discover_tool=lambda _cmd: SimpleNamespace(candidates=[]),
    )


async def _stop_tui_background_work(app: ToolAgentTUI) -> None:
    """Stop Textual work before run_test closes its Python 3.14 event loop."""
    for card in app.query(TaskProgressCard):
        card.finish()
    app.workers.cancel_all()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(app.workers.wait_for_complete(), timeout=2)


async def _drain_leftover_tasks() -> None:
    """Cancel tasks retained by Textual without cancelling the pytest task itself."""
    current = asyncio.current_task()
    pending = [task for task in asyncio.all_tasks() if task is not current and not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        done, still_pending = await asyncio.wait(pending, timeout=2)
        for task in still_pending:
            task.cancel()
        for task in done:
            if not task.cancelled():
                task.exception()


@pytest.mark.asyncio
async def test_task_progress_card_tracks_stage_lifecycle() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    try:
        async with app.run_test() as pilot:
            await pilot.pause()
            card = app._start_progress("Demo Task", ("Searching", "Downloading", "Verifying"))
            await pilot.pause()

            initial = card._render_body()
            assert "Searching" in initial
            assert "Working…" in initial

            card.set_step(1)
            assert "Downloading" in card._render_body()

            card.finish()
            finished = card._render_body()
            assert "Done." in finished
            assert "Downloading" in finished

            failed_card = app._start_progress("Failing Task", ("Step one",))
            failed_card.fail("boom")
            failed = failed_card._render_body()
            assert "boom" in failed
            assert "✗" in failed
            await _stop_tui_background_work(app)
    finally:
        await _drain_leftover_tasks()


@pytest.mark.asyncio
async def test_discover_shows_progress_card_before_results() -> None:
    app = ToolAgentTUI(container_factory=_fake_container)
    try:
        async with app.run_test() as pilot:
            await pilot.pause()
            scheduled: list[object] = []

            def capture_worker(work: object, **_kwargs: object) -> None:
                scheduled.append(work)

            app.run_worker = capture_worker  # type: ignore[method-assign]
            app._run_discover("pdf tool")
            await asyncio.sleep(0.05)

            assert len(app.query(TaskProgressCard)) >= 1
            assert scheduled
            await _stop_tui_background_work(app)
    finally:
        await _drain_leftover_tasks()
