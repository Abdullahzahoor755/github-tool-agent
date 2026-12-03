from __future__ import annotations

import json
import re
from dataclasses import asdict
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from github_tool_agent.application.services.execution_attempts import (
    CreateExecutionAttemptResult,
    ExecutionAttempt,
    ExecutionAttemptStatus,
    ExecutionAttemptStore,
    ExecutionPlanSnapshot,
    ExecutionRequest,
)
from github_tool_agent.application.services.tool_execution_planning import compute_plan_digest
from github_tool_agent.domain.shared.errors import (
    ExecutionPersistenceIntegrityError,
    ToolExecutionPlanningError,
)

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class SqlAlchemyExecutionAttemptStore(ExecutionAttemptStore):
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self.factory = factory

    def by_request(self, request_id: str) -> CreateExecutionAttemptResult | None:
        with self.factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT * FROM execution_requests "
                        "WHERE request_id=:id OR execution_request_id=:id"
                    ),
                    {"id": request_id},
                )
                .mappings()
                .one_or_none()
            )
            return self._result(session, row) if row else None

    def request(self, request_id: str) -> ExecutionRequest | None:
        with self.factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT * FROM execution_requests "
                        "WHERE request_id=:id OR execution_request_id=:id"
                    ),
                    {"id": request_id},
                )
                .mappings()
                .one_or_none()
            )
            return self._result(session, row).execution_request if row else None

    def snapshot(self, request_id: str) -> ExecutionPlanSnapshot | None:
        with self.factory() as session:
            row = session.execute(
                text("""SELECT payload FROM execution_plan_snapshots s
                    JOIN execution_requests r ON r.execution_request_id=s.execution_request_id
                    WHERE r.request_id=:id OR r.execution_request_id=:id"""),
                {"id": request_id},
            ).scalar_one_or_none()
            if row is None:
                return None
            snapshot = self._snapshot(row)
            request = (
                session.execute(
                    text(
                        "SELECT * FROM execution_requests "
                        "WHERE request_id=:id OR execution_request_id=:id"
                    ),
                    {"id": request_id},
                )
                .mappings()
                .one_or_none()
            )
            if (
                request is None
                or self._request(cast(dict[str, Any], request)).plan_digest != snapshot.plan_digest
            ):
                raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
            return snapshot

    def attempt(self, attempt_id: str) -> ExecutionAttempt | None:
        with self.factory() as session:
            row = (
                session.execute(
                    text("SELECT * FROM execution_attempts WHERE execution_attempt_id=:id"),
                    {"id": attempt_id},
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                return None
            values = cast(dict[str, Any], row)
            attempt = self._attempt(values)
            request = (
                session.execute(
                    text("SELECT * FROM execution_requests WHERE execution_request_id=:id"),
                    {"id": values["execution_request_id"]},
                )
                .mappings()
                .one_or_none()
            )
            if (
                request is None
                or self._result(session, request).execution_attempt.execution_attempt_id
                != attempt_id
            ):
                raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
            return attempt

    def list_attempts(self, request_id: str) -> tuple[ExecutionAttempt, ...]:
        with self.factory() as session:
            rows = session.execute(
                text("""SELECT a.* FROM execution_attempts a
                    JOIN execution_requests r ON r.execution_request_id=a.execution_request_id
                    WHERE r.request_id=:id ORDER BY a.attempt_number"""),
                {"id": request_id},
            ).mappings()
            values = [cast(dict[str, Any], row) for row in rows]
            attempts = tuple(self._attempt(row) for row in values)
            numbers = [attempt.attempt_number for attempt in attempts]
            if len(numbers) != len(set(numbers)):
                raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
            request = (
                session.execute(
                    text(
                        "SELECT * FROM execution_requests "
                        "WHERE request_id=:id OR execution_request_id=:id"
                    ),
                    {"id": request_id},
                )
                .mappings()
                .one_or_none()
            )
            if request is None:
                return ()
            aggregate = self._result(session, request)
            if any(
                attempt.execution_request_id != aggregate.execution_request.execution_request_id
                for attempt in attempts
            ):
                raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
            return attempts

    def create(
        self, request: ExecutionRequest, snapshot: ExecutionPlanSnapshot, attempt_id: str
    ) -> CreateExecutionAttemptResult:
        try:
            with self.factory.begin() as session:
                existing = (
                    session.execute(
                        text("SELECT * FROM execution_requests WHERE request_id=:id"),
                        {"id": request.request_id},
                    )
                    .mappings()
                    .one_or_none()
                )
                if existing:
                    found = self._result(session, existing)
                    if found.execution_request.request_fingerprint != request.request_fingerprint:
                        raise ToolExecutionPlanningError("EXECUTION_REQUEST_CONFLICT")
                    return CreateExecutionAttemptResult(
                        found.execution_request, found.execution_attempt, True
                    )
                session.execute(
                    text("""INSERT INTO execution_requests
                    (execution_request_id,request_id,owner_id,request_fingerprint,plan_digest,created_at)
                    VALUES (:execution_request_id,:request_id,:owner_id,:request_fingerprint,
                            :plan_digest,:created_at)"""),
                    asdict(request),
                )
                session.execute(
                    text("""INSERT INTO execution_plan_snapshots
                    (execution_request_id,payload) VALUES (:id,:payload)"""),
                    {
                        "id": request.execution_request_id,
                        "payload": json.dumps(asdict(snapshot), default=str, sort_keys=True),
                    },
                )
                session.execute(
                    text("""INSERT INTO execution_attempts
                    (execution_attempt_id,execution_request_id,owner_id,tool_id,tool_version_id,
                     artifact_id,plan_digest,status,attempt_number,created_at)
                    VALUES (:id,:request,:owner,:tool,:version,:artifact,:digest,:status,1,
                            :created)"""),
                    {
                        "id": attempt_id,
                        "request": request.execution_request_id,
                        "owner": request.owner_id,
                        "tool": snapshot.tool_id,
                        "version": snapshot.tool_version_id,
                        "artifact": snapshot.artifact_id,
                        "digest": snapshot.plan_digest,
                        "status": ExecutionAttemptStatus.PENDING_RUNTIME.value,
                        "created": request.created_at,
                    },
                )
                return self._result(
                    session,
                    session.execute(
                        text("SELECT * FROM execution_requests WHERE execution_request_id=:id"),
                        {"id": request.execution_request_id},
                    )
                    .mappings()
                    .one(),
                )
        except IntegrityError:
            with self.factory() as session:
                row = (
                    session.execute(
                        text("SELECT * FROM execution_requests WHERE request_id=:id"),
                        {"id": request.request_id},
                    )
                    .mappings()
                    .one_or_none()
                )
                if row is None:
                    raise ExecutionPersistenceIntegrityError(
                        "EXECUTION_PERSISTENCE_INTEGRITY_FAILED"
                    ) from None
                result = self._result(session, row)
                if result.execution_request.request_fingerprint != request.request_fingerprint:
                    raise ToolExecutionPlanningError("EXECUTION_REQUEST_CONFLICT") from None
                return CreateExecutionAttemptResult(
                    result.execution_request, result.execution_attempt, True
                )

    @staticmethod
    def _result(session: Session, row: object) -> CreateExecutionAttemptResult:
        values = cast(dict[str, Any], row)
        attempt = (
            session.execute(
                text("SELECT * FROM execution_attempts WHERE execution_request_id=:id"),
                {"id": values["execution_request_id"]},
            )
            .mappings()
            .one()
        )
        request = SqlAlchemyExecutionAttemptStore._request(values)
        payload = session.execute(
            text("SELECT payload FROM execution_plan_snapshots WHERE execution_request_id=:id"),
            {"id": values["execution_request_id"]},
        ).scalar_one_or_none()
        if payload is None:
            raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
        snapshot = SqlAlchemyExecutionAttemptStore._snapshot(payload)
        attempt_values = cast(dict[str, Any], attempt)
        if (
            snapshot.plan_digest != request.plan_digest
            or request.owner_id != snapshot.owner_id
            or any(
                (
                    attempt_values["plan_digest"] != snapshot.plan_digest,
                    attempt_values["tool_id"] != snapshot.tool_id,
                    attempt_values["tool_version_id"] != snapshot.tool_version_id,
                    attempt_values["artifact_id"] != snapshot.artifact_id,
                    attempt_values["owner_id"] != snapshot.owner_id,
                )
            )
        ):
            raise ExecutionPersistenceIntegrityError("EXECUTION_GRAPH_INTEGRITY_FAILED")
        return CreateExecutionAttemptResult(
            request,
            SqlAlchemyExecutionAttemptStore._attempt(attempt_values),
            False,
        )

    @staticmethod
    def _request(values: dict[str, Any]) -> ExecutionRequest:
        try:
            fields = (
                "execution_request_id",
                "request_id",
                "owner_id",
                "request_fingerprint",
                "plan_digest",
                "created_at",
            )
            if any(not isinstance(values[field], str) or not values[field] for field in fields):
                raise ValueError("required request field")
            if not _DIGEST.fullmatch(values["plan_digest"]):
                raise ValueError("invalid plan digest")
            if not _DIGEST.fullmatch(values["request_fingerprint"]):
                raise ValueError("invalid request fingerprint")
            return ExecutionRequest(*(values[field] for field in fields))
        except (KeyError, TypeError, ValueError) as error:
            raise ExecutionPersistenceIntegrityError(
                "EXECUTION_REQUEST_INTEGRITY_FAILED"
            ) from error

    @staticmethod
    def _snapshot(payload: str) -> ExecutionPlanSnapshot:
        try:
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise ValueError("snapshot payload must be an object")
            if set(data) != set(ExecutionPlanSnapshot.__dataclass_fields__):
                raise ValueError("snapshot schema mismatch")
            for key in ("arguments", "secret_bindings"):
                if isinstance(data[key], list):
                    data[key] = tuple(tuple(item) for item in data[key])
            if type(data["version_number"]) is not int or data["version_number"] <= 0:
                raise ValueError("invalid version number")
            if not _DIGEST.fullmatch(data["plan_digest"]):
                raise ValueError("invalid snapshot digest")
            snapshot = ExecutionPlanSnapshot(**data)
            if compute_plan_digest(cast(Any, snapshot)) != snapshot.plan_digest:
                raise ValueError("snapshot digest mismatch")
            return snapshot
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
            raise ExecutionPersistenceIntegrityError(
                "EXECUTION_SNAPSHOT_INTEGRITY_FAILED"
            ) from error

    @staticmethod
    def _attempt(values: dict[str, Any]) -> ExecutionAttempt:
        try:
            number = values["attempt_number"]
            if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
                raise ValueError("invalid attempt number")
            for field in (
                "execution_attempt_id",
                "execution_request_id",
                "owner_id",
                "tool_id",
                "tool_version_id",
                "artifact_id",
                "created_at",
            ):
                if not isinstance(values[field], str) or not values[field]:
                    raise ValueError("invalid attempt field")
            if not _DIGEST.fullmatch(values["plan_digest"]):
                raise ValueError("invalid attempt digest")
            return ExecutionAttempt(
                values["execution_attempt_id"],
                values["execution_request_id"],
                values["owner_id"],
                values["tool_id"],
                values["tool_version_id"],
                values["artifact_id"],
                values["plan_digest"],
                ExecutionAttemptStatus(values["status"]),
                values["attempt_number"],
                values["created_at"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ExecutionPersistenceIntegrityError(
                "EXECUTION_ATTEMPT_INTEGRITY_FAILED"
            ) from error
