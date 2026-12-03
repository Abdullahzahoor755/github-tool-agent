from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from sqlalchemy import text

from github_tool_agent.application.services.execution_attempts import CreateExecutionAttemptRequest
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
    compute_plan_digest,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import ToolExecutionPlanningError
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'binding.db'}"
    )


def _valid(container):
    fixture = persist_handler_ready_registration_fixture(container=container, fixture_key="binding")
    result = container.register_verified_tool(fixture.registration_input)
    plan = container.prepare_tool_execution_plan(
        PrepareToolExecutionPlanRequest(
            "binding-plan", fixture.registration_input.owner_id, result.tool_id
        )
    )
    return fixture, result, plan


def _counts(container, request_id: str) -> tuple[int, int, int]:
    factory = container.session_factory
    with factory() as session:
        return tuple(
            int(session.execute(text(f"SELECT count(*) FROM {table}")).scalar_one())
            for table in ("execution_requests", "execution_plan_snapshots", "execution_attempts")
        )


def test_valid_persisted_registration_binding_creates_pending_attempt(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, _, plan = _valid(container)
        result = container.create_execution_attempt(
            CreateExecutionAttemptRequest("binding-request", plan.owner_id, plan)
        )
        assert result.execution_attempt.status.value == "PENDING_RUNTIME"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("registration_digest", "sha256:" + "0" * 64),
        ("canonical_name", "other-tool"),
        ("source_identity", "other-source"),
    ],
)
def test_registration_binding_rejection_is_atomic(tmp_path: Path, field: str, value: str) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, _, plan = _valid(container)
        tampered = replace(plan, **{field: value})
        tampered = replace(tampered, plan_digest=compute_plan_digest(tampered))
        before = _counts(container, "binding-request")
        with pytest.raises(ToolExecutionPlanningError, match="EXECUTION_PLAN_BINDING_INVALID"):
            container.create_execution_attempt(
                CreateExecutionAttemptRequest("binding-request", plan.owner_id, tampered)
            )
        assert _counts(container, "binding-request") == before


def test_execution_owner_must_match_registration_owner(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, _, plan = _valid(container)
        before = _counts(container, "owner-request")
        with pytest.raises(ToolExecutionPlanningError, match="EXECUTION_PLAN_BINDING_INVALID"):
            container.create_execution_attempt(
                CreateExecutionAttemptRequest("owner-request", "different-owner", plan)
            )
        assert _counts(container, "owner-request") == before
