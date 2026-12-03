from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from sqlalchemy import text

from github_tool_agent.application.services.execution_attempts import (
    CreateExecutionAttemptRequest,
    ExecutionPlanSnapshot,
    ExecutionRequest,
)
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
    compute_plan_digest,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import (
    ExecutionPersistenceIntegrityError,
    ToolExecutionPlanningError,
)
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'tx.db'}"
    )


def _graph(container):
    fixture = persist_handler_ready_registration_fixture(container=container, fixture_key="tx")
    registration = container.register_verified_tool(fixture.registration_input)
    plan = container.prepare_tool_execution_plan(
        PrepareToolExecutionPlanRequest(
            "tx-plan", fixture.registration_input.owner_id, registration.tool_id
        )
    )
    return fixture, plan


def _counts(container) -> tuple[int, int, int]:
    with container.session_factory() as session:
        return tuple(
            int(session.execute(text(f"SELECT count(*) FROM {table}")).scalar_one())
            for table in ("execution_requests", "execution_plan_snapshots", "execution_attempts")
        )


def test_late_attempt_failure_rolls_back_request_and_snapshot(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, plan = _graph(container)
        first = container.create_execution_attempt(
            CreateExecutionAttemptRequest("tx-first", plan.owner_id, plan)
        )
        before = _counts(container)
        store = container.create_execution_attempt_handler.store
        durable = ExecutionRequest(
            "req-late", "tx-late", plan.owner_id, "sha256:" + "3" * 64, plan.plan_digest, "now"
        )
        snapshot = ExecutionPlanSnapshot.from_plan(plan)
        with pytest.raises(ExecutionPersistenceIntegrityError) as error:
            store.create(durable, snapshot, first.execution_attempt.execution_attempt_id)
        assert error.value.code == "EXECUTION_PERSISTENCE_INTEGRITY_FAILED"
        assert _counts(container) == before
        with container.session_factory() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1


def test_identical_duplicate_request_replays_existing_attempt(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, plan = _graph(container)
        request = CreateExecutionAttemptRequest("tx-replay", plan.owner_id, plan)
        first = container.create_execution_attempt(request)
        replay = container.create_execution_attempt(request)
        assert replay.replay is True
        assert (
            replay.execution_attempt.execution_attempt_id
            == first.execution_attempt.execution_attempt_id
        )


def test_conflicting_duplicate_request_is_typed_and_atomic(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, plan = _graph(container)
        first = container.create_execution_attempt(
            CreateExecutionAttemptRequest("tx-conflict", plan.owner_id, plan)
        )
        before = _counts(container)
        conflict_plan = replace(plan, selection_policy="explicit")
        conflict_plan = replace(conflict_plan, plan_digest=compute_plan_digest(conflict_plan))
        with pytest.raises(ToolExecutionPlanningError, match="EXECUTION_REQUEST_CONFLICT"):
            container.create_execution_attempt(
                CreateExecutionAttemptRequest("tx-conflict", plan.owner_id, conflict_plan)
            )
        assert _counts(container) == before
        assert container.get_execution_attempt(first.execution_attempt.execution_attempt_id)


def test_foreign_key_constraint_failure_is_translated_and_atomic(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, plan = _graph(container)
        before = _counts(container)
        with container.session_factory.begin() as session:
            assert session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
            # Test-only database trigger creates a deterministic stale-reference race:
            # the real store inserts the parent, then SQLite rejects the child insert.
            session.execute(
                text(
                    "CREATE TRIGGER delete_execution_parent AFTER INSERT ON execution_requests "
                    "BEGIN DELETE FROM execution_requests "
                    "WHERE execution_request_id=NEW.execution_request_id; END"
                )
            )
        store = container.create_execution_attempt_handler.store
        durable = ExecutionRequest(
            "req-fk", "tx-fk", plan.owner_id, "sha256:" + "4" * 64, plan.plan_digest, "now"
        )
        with pytest.raises(ExecutionPersistenceIntegrityError) as error:
            store.create(durable, ExecutionPlanSnapshot.from_plan(plan), "attempt-fk")
        assert error.value.code == "EXECUTION_PERSISTENCE_INTEGRITY_FAILED"
        message = str(error.value)
        assert "FOREIGN KEY" not in message
        assert "INSERT INTO" not in message
        assert "sqlite" not in message.lower()
        assert _counts(container) == before
        with container.session_factory() as session:
            assert session.execute(text("SELECT 1")).scalar_one() == 1


def test_store_resolves_physical_execution_request_identifier(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        _, plan = _graph(container)
        created = container.create_execution_attempt(
            CreateExecutionAttemptRequest("tx-physical", plan.owner_id, plan)
        )
        attempt = created.execution_attempt
        store = container.create_execution_attempt_handler.store
        assert store.request(attempt.execution_request_id) is not None
        assert store.snapshot(attempt.execution_request_id) is not None
