from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from github_tool_agent.application.queries.tool_status import ToolStatusQueryHandler
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus


class _Uow:
    def __init__(self, tools: list[Any]) -> None:
        self.registered_tools = SimpleNamespace(list_by_status=lambda: tools)

    def __enter__(self) -> _Uow:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def _tool(status: ToolLifecycleStatus, reason: str | None = None) -> Any:
    return SimpleNamespace(
        tool_id=f"tool_{status.value.lower()}",
        name=f"Tool {status.value}",
        status=status,
        risk=SimpleNamespace(value="LOW"),
        failure_reason=reason,
    )


def test_list_pending_excludes_catalog_states_and_carries_failure_reason() -> None:
    tools = [
        _tool(ToolLifecycleStatus.DISCOVERED),
        _tool(ToolLifecycleStatus.APPROVED_FOR_BUILD),
        _tool(ToolLifecycleStatus.BUILD_FAILED, "SANDBOX_POLICY_BLOCKED"),
        _tool(ToolLifecycleStatus.VERIFIED),
        _tool(ToolLifecycleStatus.ACTIVE),
    ]
    handler = ToolStatusQueryHandler(lambda: _Uow(tools))

    views = handler.list_pending()

    assert [view.status for view in views] == [
        "DISCOVERED",
        "APPROVED_FOR_BUILD",
        "BUILD_FAILED",
    ]
    assert views[2].failure_reason == "SANDBOX_POLICY_BLOCKED"
    assert views[0].risk == "LOW"


class _UowWithJobs(_Uow):
    def __init__(self, tools: list[Any], jobs: list[Any]) -> None:
        super().__init__(tools)
        self.build_jobs = SimpleNamespace(list_all=lambda: jobs)


def test_empty_state_reports_latest_build_failure_when_tool_has_none() -> None:
    tool = _tool(ToolLifecycleStatus.APPROVED_FOR_BUILD)
    jobs = [
        SimpleNamespace(tool_id=tool.tool_id, failure_code="SANDBOX_POLICY_BLOCKED", updated_at=1),
        SimpleNamespace(tool_id=tool.tool_id, failure_code="BUILD_POLICY_ERROR", updated_at=2),
    ]
    handler = ToolStatusQueryHandler(lambda: _UowWithJobs([tool], jobs))

    state = handler.catalog_empty_state()

    assert state.registered_tools == 0
    assert state.pending_tools == 1
    assert state.pending[0].failure_reason == "BUILD_POLICY_ERROR"
    assert "not yet registered" in state.summary()


def test_empty_state_without_pending_explains_first_step() -> None:
    handler = ToolStatusQueryHandler(lambda: _Uow([]))

    state = handler.catalog_empty_state()

    assert state.pending == ()
    assert "No tools have been acquired yet" in state.summary()


def test_latest_failure_normalizes_mixed_timestamp_representations() -> None:
    tool = _tool(ToolLifecycleStatus.APPROVED_FOR_BUILD)
    jobs = [
        SimpleNamespace(tool_id=tool.tool_id, failure_code="NONE_DATE", updated_at=None),
        SimpleNamespace(
            tool_id=tool.tool_id,
            failure_code="NAIVE_DATE",
            updated_at=datetime(2026, 1, 2, 10),
        ),
        SimpleNamespace(
            tool_id=tool.tool_id,
            failure_code="ISO_DATE",
            updated_at="2026-01-02T11:00:00Z",
        ),
        SimpleNamespace(
            tool_id=tool.tool_id,
            failure_code="AWARE_DATE",
            updated_at=datetime(2026, 1, 2, 12, tzinfo=UTC),
        ),
    ]

    state = ToolStatusQueryHandler(lambda: _UowWithJobs([tool], jobs)).catalog_empty_state()

    assert state.pending[0].failure_reason == "AWARE_DATE"
