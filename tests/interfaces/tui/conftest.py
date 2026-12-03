from __future__ import annotations

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI


@pytest.fixture(autouse=True)
def disable_background_environment_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run Textual workers inline, outside Python 3.14's retained thread executor."""

    def run_inline(_self: ToolAgentTUI, work: object, **_kwargs: object) -> None:
        if callable(work):
            work()

    monkeypatch.setattr(ToolAgentTUI, "run_worker", run_inline)
