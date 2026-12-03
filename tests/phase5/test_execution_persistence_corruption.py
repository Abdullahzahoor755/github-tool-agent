from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import text

from github_tool_agent.application.services.execution_attempts import CreateExecutionAttemptRequest
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import ExecutionPersistenceIntegrityError
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'corrupt.db'}"
    )


def _persist(settings: Settings):
    with build_container(settings) as container:
        fixture = persist_handler_ready_registration_fixture(
            container=container, fixture_key="corrupt"
        )
        registration = container.register_verified_tool(fixture.registration_input)
        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "corrupt-plan", fixture.registration_input.owner_id, registration.tool_id
            )
        )
        result = container.create_execution_attempt(
            CreateExecutionAttemptRequest("corrupt-request", plan.owner_id, plan)
        )
        return result.execution_attempt.execution_attempt_id


def _tamper(settings: Settings, sql: str, params: dict[str, object]) -> None:
    with build_container(settings) as container, container.session_factory.begin() as session:
        session.execute(text("PRAGMA ignore_check_constraints=ON"))
        session.execute(text(sql), params)


def test_request_owner_corruption_is_rejected_after_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _persist(settings)
    _tamper(
        settings,
        "UPDATE execution_requests SET owner_id='tampered' WHERE request_id='corrupt-request'",
        {},
    )
    with (
        build_container(settings) as container,
        pytest.raises(ExecutionPersistenceIntegrityError, match="EXECUTION_GRAPH_INTEGRITY_FAILED"),
    ):
        container.get_execution_request("corrupt-request")


@pytest.mark.parametrize(
    ("column", "value"),
    [("request_fingerprint", "bad"), ("plan_digest", "bad")],
)
def test_request_identity_corruption_is_rejected(tmp_path: Path, column: str, value: str) -> None:
    settings = _settings(tmp_path)
    _persist(settings)
    _tamper(
        settings,
        f"UPDATE execution_requests SET {column}=:value WHERE request_id='corrupt-request'",
        {"value": value},
    )
    with build_container(settings) as container, pytest.raises(ExecutionPersistenceIntegrityError):
        container.get_execution_request("corrupt-request")


def test_snapshot_malformed_json_is_rejected_after_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _persist(settings)
    _tamper(settings, "UPDATE execution_plan_snapshots SET payload=:payload", {"payload": "{"})
    with (
        build_container(settings) as container,
        pytest.raises(
            ExecutionPersistenceIntegrityError, match="EXECUTION_SNAPSHOT_INTEGRITY_FAILED"
        ),
    ):
        container.get_execution_plan_snapshot("corrupt-request")


def test_snapshot_digest_corruption_blocks_replay(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _persist(settings)
    with build_container(settings) as container:
        with container.session_factory() as session:
            payload = session.execute(
                text("SELECT payload FROM execution_plan_snapshots LIMIT 1")
            ).scalar_one()
        data = json.loads(payload)
        data["plan_digest"] = "sha256:" + "0" * 64
        _tamper(
            settings,
            "UPDATE execution_plan_snapshots SET payload=:payload",
            {"payload": json.dumps(data)},
        )
        with pytest.raises(
            ExecutionPersistenceIntegrityError, match="EXECUTION_SNAPSHOT_INTEGRITY_FAILED"
        ):
            container.get_execution_plan_snapshot("corrupt-request")


@pytest.mark.parametrize("payload", ["[]", "null", json.dumps({"plan_digest": None})])
def test_snapshot_invalid_shape_is_rejected(tmp_path: Path, payload: str) -> None:
    settings = _settings(tmp_path)
    _persist(settings)
    _tamper(settings, "UPDATE execution_plan_snapshots SET payload=:payload", {"payload": payload})
    with build_container(settings) as container, pytest.raises(ExecutionPersistenceIntegrityError):
        container.get_execution_plan_snapshot("corrupt-request")


def test_attempt_unknown_status_is_rejected_on_read(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    attempt_id = _persist(settings)
    _tamper(
        settings,
        "UPDATE execution_attempts SET status='UNKNOWN' WHERE execution_attempt_id=:id",
        {"id": attempt_id},
    )
    with (
        build_container(settings) as container,
        pytest.raises(
            ExecutionPersistenceIntegrityError, match="EXECUTION_ATTEMPT_INTEGRITY_FAILED"
        ),
    ):
        container.get_execution_attempt(attempt_id)


def test_attempt_zero_number_is_rejected_on_read(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    attempt_id = _persist(settings)
    _tamper(
        settings,
        "UPDATE execution_attempts SET attempt_number=0 WHERE execution_attempt_id=:id",
        {"id": attempt_id},
    )
    with (
        build_container(settings) as container,
        pytest.raises(
            ExecutionPersistenceIntegrityError, match="EXECUTION_ATTEMPT_INTEGRITY_FAILED"
        ),
    ):
        container.get_execution_attempt(attempt_id)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("owner_id", "foreign"),
        ("tool_id", "foreign-tool"),
        ("artifact_id", "foreign-artifact"),
        ("plan_digest", "bad"),
    ],
)
def test_attempt_binding_corruption_is_rejected(tmp_path: Path, column: str, value: str) -> None:
    settings = _settings(tmp_path)
    attempt_id = _persist(settings)
    _tamper(
        settings,
        f"UPDATE execution_attempts SET {column}=:value WHERE execution_attempt_id=:id",
        {"value": value, "id": attempt_id},
    )
    with build_container(settings) as container, pytest.raises(ExecutionPersistenceIntegrityError):
        container.get_execution_attempt(attempt_id)
