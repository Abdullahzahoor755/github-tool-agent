from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.ports.verification_runtime import VerificationExecutionHandle
from github_tool_agent.application.services.runtime_validation import (
    RuntimeValidationOrchestrator,
)
from github_tool_agent.domain.verification.errors import VerificationIntegrityError
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import ValidationOutcome
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.verification_execution_store import (
    SqlAlchemyVerificationExecutionStore,
)
from tests.phase4.test_runtime_validation import (
    Lifecycle,
    Revalidator,
    Runtime,
    context,
    request,
    result,
)


def database(tmp_path: Path):
    path = tmp_path / "verification.db"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", f"sqlite:///{path}")
    command.upgrade(config, "head")
    engine = create_database_engine(f"sqlite:///{path}")
    factory = sessionmaker(engine, expire_on_commit=False)
    return engine, factory, SqlAlchemyVerificationExecutionStore(factory)


def test_migration_creates_normalized_tables_constraints_and_indexes(tmp_path: Path) -> None:
    engine, _, _ = database(tmp_path)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert {
        "verification_execution_attempts",
        "verification_validator_evidence",
        "verification_reports",
    } <= tables
    assert inspector.get_foreign_keys("verification_validator_evidence")
    assert {item["name"] for item in inspector.get_indexes("verification_validator_evidence")} >= {
        "ix_verification_evidence_order"
    }
    with engine.begin() as connection, pytest.raises(IntegrityError):
        connection.execute(
            text(
                """INSERT INTO verification_execution_attempts
                (attempt_id,verification_session_id,sandbox_session_id,workspace_id,
                 reservation_id,artifact_id,artifact_digest,plan_id,plan_digest,
                 pack_id,pack_version,status,version,context_json,created_at,updated_at)
                VALUES ('a','s','b','w','r','x',:digest,'p',:digest,'k','v',
                 'INVALID',1,'{}','now','now')"""
            ),
            {"digest": "sha256:" + "a" * 64},
        )


def test_context_round_trip_and_atomic_claim(tmp_path: Path) -> None:
    _, _, store = database(tmp_path)
    value = context()
    store.register_context(value)
    loaded = store.resolve(value.session.session_id)
    assert loaded is not None
    assert loaded.environment == value.environment
    assert loaded.plan.digest == value.plan.digest
    assert store.claim(value.session.session_id, value.session.revision)
    claimed = store.resolve(value.session.session_id)
    assert claimed.session.state is VerificationState.VALIDATING
    assert claimed.session.revision == value.session.revision + 1
    assert not store.claim(value.session.session_id, value.session.revision)


def test_two_store_instances_cannot_both_claim(tmp_path: Path) -> None:
    _, factory, first = database(tmp_path)
    value = context()
    first.register_context(value)
    second = SqlAlchemyVerificationExecutionStore(factory)
    outcomes = (
        first.claim(value.session.session_id, value.session.revision),
        second.claim(value.session.session_id, value.session.revision),
    )
    assert outcomes.count(True) == 1


def test_incremental_evidence_survives_repository_recreation(tmp_path: Path) -> None:
    _, factory, store = database(tmp_path)
    value = context(True)
    store.register_context(value)
    assert store.claim(value.session.session_id, value.session.revision)
    item = value.session
    item.transition(VerificationState.VALIDATING, item.updated_at, "VerificationValidationStarted")
    item.revision += 1
    store.save_session(item)
    runtime = Runtime([result(), result()])
    service = RuntimeValidationOrchestrator(
        store, Revalidator(), runtime, Lifecycle(), lambda: item.updated_at
    )
    first_evidence = service._normalize(value.plan.steps[0], 1, result())
    store.append_evidence(item.session_id, first_evidence)
    recreated = SqlAlchemyVerificationExecutionStore(factory)
    assert recreated.load_evidence(item.session_id) == (first_evidence,)
    assert recreated.resolve(item.session_id).session.state is VerificationState.VALIDATING


def test_evidence_duplicate_is_idempotent_and_conflict_fails(tmp_path: Path) -> None:
    _, _, store = database(tmp_path)
    value = context()
    store.register_context(value)
    assert store.claim(value.session.session_id, value.session.revision)
    service = RuntimeValidationOrchestrator(
        store, Revalidator(), Runtime(), Lifecycle(), lambda: value.session.updated_at
    )
    evidence = service._normalize(value.plan.steps[0], 1, result())
    store.append_evidence(value.session.session_id, evidence)
    store.append_evidence(value.session.session_id, evidence)
    assert store.load_evidence(value.session.session_id) == (evidence,)
    with pytest.raises(VerificationIntegrityError):
        store.append_evidence(
            value.session.session_id,
            replace(evidence, reason_code="CONFLICT"),
        )


@pytest.mark.parametrize(
    "runtime_result",
    [result(), result(exit_code=2), result(timed_out=True), result(oom=True)],
)
def test_concrete_store_persists_each_terminal_outcome(tmp_path: Path, runtime_result) -> None:
    _, factory, store = database(tmp_path)
    value = context()
    store.register_context(value)
    service = RuntimeValidationOrchestrator(
        store,
        Revalidator(),
        Runtime([runtime_result]),
        Lifecycle(),
        lambda: value.session.updated_at,
    )
    expected = (
        ValidationOutcome.VERIFIED
        if runtime_result.exit_code == 0
        and not runtime_result.timed_out
        and not runtime_result.oom_killed
        else ValidationOutcome.REJECTED
    )
    report = service.execute(request(value)).report
    recreated = SqlAlchemyVerificationExecutionStore(factory)
    loaded = recreated.existing_report(value.session.session_id)
    assert loaded == report and loaded.outcome is expected
    assert recreated.resolve(value.session.session_id).session.state.value == expected.value


def test_existing_report_prevents_second_runtime_execution(tmp_path: Path) -> None:
    _, _, store = database(tmp_path)
    value = context()
    store.register_context(value)
    runtime = Runtime([result()])
    service = RuntimeValidationOrchestrator(
        store, Revalidator(), runtime, Lifecycle(), lambda: value.session.updated_at
    )
    first = service.execute(request(value)).report
    second = service.execute(request(value))
    assert second.existing and second.report == first
    assert len(runtime.requests) == 1


def test_report_corruption_fails_closed(tmp_path: Path) -> None:
    _, factory, store = database(tmp_path)
    value = context()
    store.register_context(value)
    service = RuntimeValidationOrchestrator(
        store, Revalidator(), Runtime([result()]), Lifecycle(), lambda: value.session.updated_at
    )
    service.execute(request(value))
    with factory.begin() as session:
        session.execute(
            text("UPDATE verification_reports SET evidence_digest=:digest"),
            {"digest": "sha256:" + "0" * 64},
        )
    with pytest.raises(VerificationIntegrityError, match="CORRUPT"):
        store.existing_report(value.session.session_id)


@pytest.mark.parametrize(
    ("status", "failure"),
    [("SUCCEEDED", None), ("FAILED", "RUNTIME_REMOVE_FAILED")],
)
def test_cleanup_status_is_durable_and_does_not_change_outcome(
    tmp_path: Path, status: str, failure: str | None
) -> None:
    _, factory, store = database(tmp_path)
    value = context()
    store.register_context(value)
    service = RuntimeValidationOrchestrator(
        store, Revalidator(), Runtime([result()]), Lifecycle(), lambda: value.session.updated_at
    )
    report = service.execute(request(value)).report
    store.record_cleanup(value.session.session_id, status, failure)
    with factory() as session:
        row = session.execute(
            text(
                "SELECT cleanup_status,cleanup_failure_code,status "
                "FROM verification_execution_attempts"
            )
        ).one()
    assert row == (status, failure, "VERIFIED")
    assert store.existing_report(value.session.session_id).outcome == report.outcome


def test_active_execution_and_cancellation_intent_survive_store_recreation(tmp_path: Path) -> None:
    _, factory, store = database(tmp_path)
    value = context()
    store.register_context(value)
    assert store.claim(value.session.session_id, value.session.revision)
    handle = VerificationExecutionHandle(
        "vexec_1", "sbx_1", value.session.session_id, "step_probe", value.session.updated_at
    )
    store.record_active(value.session.session_id, handle)
    store.record_cancellation(value.session.session_id, value.session.updated_at.value.isoformat())
    recreated = SqlAlchemyVerificationExecutionStore(factory)
    active = recreated.load_active(value.session.session_id)
    assert active is not None and active[:2] == ("vexec_1", "step_probe")
    assert active[3] is not None
    recreated.clear_active(value.session.session_id, handle.execution_id)
    assert recreated.load_active(value.session.session_id) is None
