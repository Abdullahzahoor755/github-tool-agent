from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime
from enum import StrEnum
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from github_tool_agent.application.ports.trusted_fixture_store import MaterializedFixture
from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStagingEvidence,
)
from github_tool_agent.application.ports.verification_execution import (
    VerificationExecutionContext,
    VerificationExecutionStore,
)
from github_tool_agent.application.ports.verification_runtime import VerificationExecutionHandle
from github_tool_agent.application.services.verification_environment import (
    PreparedVerificationEnvironment,
)
from github_tool_agent.domain.shared.errors import PersistenceError
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.errors import VerificationIntegrityError
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import (
    VerificationInterface,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
    VerificationStepType,
)
from github_tool_agent.domain.verification.validation import (
    ValidationObservation,
    ValidationOutcome,
    ValidatorDisposition,
    ValidatorEvidence,
    VerificationReport,
)


def _encode(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, Timestamp):
        return value.value.isoformat()
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "__dataclass_fields__"):
        return {key: _encode(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in sorted(value.items())}
    if isinstance(value, (tuple, list)):
        return [_encode(item) for item in value]
    return value


def _canonical(value: Any) -> str:
    return json.dumps(_encode(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(canonical: str) -> str:
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _timestamp(value: str | None) -> Timestamp | None:
    return Timestamp(datetime.fromisoformat(value)) if value is not None else None


def _required_timestamp(value: str) -> Timestamp:
    return Timestamp(datetime.fromisoformat(value))


def _step(data: dict[str, Any]) -> VerificationStep:
    data = dict(data)
    data["step_type"] = VerificationStepType(data["step_type"])
    for key in (
        "argv",
        "fixture_ids",
        "expected_outputs",
        "environment_names",
        "expected_exit_codes",
        "validators",
    ):
        data[key] = tuple(data[key])
    return VerificationStep(**data)


def _plan(data: dict[str, Any]) -> VerificationPlan:
    data = dict(data)
    data["detected_interface"] = VerificationInterface(data["detected_interface"])
    data["steps"] = tuple(_step(item) for item in data["steps"])
    for key in (
        "build_artifact_digests",
        "capability_claim_ids",
        "expected_outputs",
        "structural_validators",
        "semantic_validators",
        "security_observations",
        "risk_flags",
    ):
        data[key] = tuple(data[key])
    for key in ("fixture_versions", "resource_limits"):
        data[key] = tuple(tuple(item) for item in data[key])
    return VerificationPlan(**data)


def _session(data: dict[str, Any]) -> VerificationSession:
    return VerificationSession(
        session_id=data["session_id"],
        tool_id=data["tool_id"],
        repository_snapshot_id=data["repository_snapshot_id"],
        source_artifact_id=data["source_artifact_id"],
        inspection_report_id=data["inspection_report_id"],
        build_job_id=data["build_job_id"],
        build_plan_id=data["build_plan_id"],
        build_artifact_ids=tuple(data["build_artifact_ids"]),
        capability_claim_ids=tuple(data["capability_claim_ids"]),
        idempotency_key=data["idempotency_key"],
        requested_by=data["requested_by"],
        correlation_id=CorrelationId(data["correlation_id"]["value"]),
        requested_at=_required_timestamp(data["requested_at"]["value"]),
        updated_at=_required_timestamp(data["updated_at"]["value"]),
        state=VerificationState(data["state"]),
        attempt=data["attempt"],
        parent_attempt_id=data["parent_attempt_id"],
        verification_plan_id=data["verification_plan_id"],
        sandbox_session_id=data["sandbox_session_id"],
        started_at=_timestamp(data["started_at"]["value"]) if data["started_at"] else None,
        completed_at=(_timestamp(data["completed_at"]["value"]) if data["completed_at"] else None),
        failure_code=data["failure_code"],
        failure_message=data["failure_message"],
        revision=data["revision"],
    )


def _environment(data: dict[str, Any]) -> PreparedVerificationEnvironment:
    staging = dict(data["staging_evidence"])
    staging["staged_at"] = _timestamp(staging["staged_at"]["value"])
    return PreparedVerificationEnvironment(
        data["verification_session_id"],
        data["sandbox_session_id"],
        data["runtime_id"],
        data["workspace_id"],
        data["reservation_id"],
        data["build_artifact_id"],
        VerificationArtifactStagingEvidence(**staging),
        tuple(MaterializedFixture(**item) for item in data["fixtures"]),
        data["verification_plan_id"],
        data["verification_plan_digest"],
        data["pack_id"],
        data["pack_version"],
        VerificationState(data["state"]),
    )


def _evidence(data: dict[str, Any]) -> ValidatorEvidence:
    return ValidatorEvidence(
        data["validator_id"],
        data["validator_version"],
        data["execution_id"],
        data["order"],
        _timestamp(data["started_at"]["value"]) if data["started_at"] else None,
        _timestamp(data["completed_at"]["value"]) if data["completed_at"] else None,
        data["duration_ms"],
        data["exit_code"],
        data["timed_out"],
        data["oom_killed"],
        data["stdout_digest"],
        data["stderr_digest"],
        data["stdout_bytes"],
        data["stderr_bytes"],
        data["output_truncated"],
        ValidatorDisposition(data["disposition"]),
        tuple(ValidationObservation(item) for item in data["observations"]),
        data["reason_code"],
        data.get("termination_requested", False),
        data.get("force_kill_requested", False),
        data.get("final_process_state"),
    )


def _report(data: dict[str, Any]) -> VerificationReport:
    return VerificationReport(
        data["report_id"],
        data["schema_version"],
        data["session_id"],
        data["sandbox_session_id"],
        data["workspace_id"],
        data["reservation_id"],
        data["artifact_id"],
        data["artifact_digest"],
        data["plan_id"],
        data["plan_digest"],
        data["pack_id"],
        data["pack_version"],
        tuple(_evidence(item) for item in data["validator_evidence"]),
        ValidationOutcome(data["outcome"]),
        tuple(data["reason_codes"]),
        _required_timestamp(data["started_at"]["value"]),
        _required_timestamp(data["completed_at"]["value"]),
        data["cleanup_status"],
    )


class SqlAlchemyVerificationExecutionStore(VerificationExecutionStore):
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self.session_factory = session_factory

    def register_context(self, context: VerificationExecutionContext) -> None:
        canonical = _canonical(
            {
                "session": context.session,
                "environment": context.environment,
                "plan": context.plan,
                "artifact_digest": context.artifact_digest,
            }
        )
        now = context.session.updated_at.value.isoformat()
        values = {
            "attempt": f"vat_{context.session.session_id}",
            "session": context.session.session_id,
            "sandbox": context.environment.sandbox_session_id,
            "workspace": context.environment.workspace_id,
            "reservation": context.environment.reservation_id,
            "artifact": context.environment.build_artifact_id,
            "artifact_digest": context.artifact_digest,
            "plan": context.plan.plan_id,
            "plan_digest": context.plan.digest,
            "pack": context.plan.pack_id,
            "pack_version": context.plan.pack_version,
            "status": context.session.state.value,
            "version": context.session.revision,
            "context": canonical,
            "now": now,
        }
        statement = text(
            """INSERT INTO verification_execution_attempts
            (attempt_id, verification_session_id, sandbox_session_id, workspace_id,
             reservation_id, artifact_id, artifact_digest, plan_id, plan_digest,
             pack_id, pack_version, status, version, context_json, created_at, updated_at)
            VALUES (:attempt, :session, :sandbox, :workspace, :reservation, :artifact,
             :artifact_digest, :plan, :plan_digest, :pack, :pack_version, :status,
             :version, :context, :now, :now)"""
        )
        self._execute(statement, values)

    def resolve(self, session_id: str) -> VerificationExecutionContext | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT context_json,status,version,started_at,completed_at "
                        "FROM verification_execution_attempts "
                        "WHERE verification_session_id=:session"
                    ),
                    {"session": session_id},
                )
                .mappings()
                .one_or_none()
            )
        if row is None:
            return None
        try:
            data = json.loads(row["context_json"])
            item = _session(data["session"])
            item.state = VerificationState(row["status"])
            item.revision = row["version"]
            item.started_at = _timestamp(row["started_at"])
            item.completed_at = _timestamp(row["completed_at"])
            return VerificationExecutionContext(
                item,
                _environment(data["environment"]),
                _plan(data["plan"]),
                data["artifact_digest"],
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            raise VerificationIntegrityError("CORRUPT_VERIFICATION_CONTEXT") from error

    def existing_report(self, session_id: str) -> VerificationReport | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT canonical_report_json, evidence_digest FROM verification_reports "
                        "WHERE verification_session_id=:session"
                    ),
                    {"session": session_id},
                )
                .mappings()
                .one_or_none()
            )
        if row is None:
            return None
        try:
            report = _report(json.loads(row["canonical_report_json"]))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            raise VerificationIntegrityError("CORRUPT_VERIFICATION_REPORT") from error
        if report.evidence_digest != row["evidence_digest"]:
            raise VerificationIntegrityError("CORRUPT_VERIFICATION_REPORT")
        return report

    def claim(self, session_id: str, expected_revision: int) -> bool:
        with self.session_factory.begin() as session:
            result = cast(
                CursorResult[Any],
                session.execute(
                    text(
                        """UPDATE verification_execution_attempts
                    SET status='VALIDATING', version=version+1, started_at=updated_at
                    WHERE verification_session_id=:session
                      AND status='READY_FOR_VALIDATION' AND version=:version
                      AND NOT EXISTS (SELECT 1 FROM verification_reports
                        WHERE verification_session_id=:session)"""
                    ),
                    {"session": session_id, "version": expected_revision},
                ),
            )
            return result.rowcount == 1

    def save_session(self, item: VerificationSession) -> None:
        context = self.resolve(item.session_id)
        if context is None:
            raise VerificationIntegrityError("VERIFICATION_NOT_FOUND")
        canonical = _canonical(
            {
                "session": item,
                "environment": context.environment,
                "plan": context.plan,
                "artifact_digest": context.artifact_digest,
            }
        )
        self._execute(
            text(
                """UPDATE verification_execution_attempts
                SET status=:status, version=:version, context_json=:context, updated_at=:updated,
                    completed_at=:completed WHERE verification_session_id=:session"""
            ),
            {
                "status": item.state.value,
                "version": item.revision,
                "context": canonical,
                "updated": item.updated_at.value.isoformat(),
                "completed": item.completed_at.value.isoformat() if item.completed_at else None,
                "session": item.session_id,
            },
        )

    def append_evidence(self, session_id: str, evidence: ValidatorEvidence) -> None:
        canonical = _canonical(evidence)
        digest = _digest(canonical)
        evidence_id = f"vev_{hashlib.sha256(canonical.encode()).hexdigest()[:32]}"
        values = {
            "id": evidence_id,
            "session": session_id,
            "validator": evidence.validator_id,
            "version": evidence.validator_version,
            "order": evidence.order,
            "disposition": evidence.disposition.value,
            "canonical": canonical,
            "digest": digest,
            "created": (
                evidence.completed_at.value.isoformat()
                if evidence.completed_at
                else datetime.now().astimezone().isoformat()
            ),
        }
        try:
            self._execute(
                text(
                    """INSERT INTO verification_validator_evidence
                    (evidence_id, attempt_id, verification_session_id, validator_id,
                     validator_version, execution_order, disposition,
                     canonical_evidence_json, evidence_digest, created_at)
                    SELECT :id, attempt_id, :session, :validator, :version, :order,
                     :disposition, :canonical, :digest, :created
                    FROM verification_execution_attempts
                    WHERE verification_session_id=:session AND status='VALIDATING'"""
                ),
                values,
            )
        except PersistenceError:
            with self.session_factory() as session:
                row = session.execute(
                    text(
                        """SELECT canonical_evidence_json FROM verification_validator_evidence
                        WHERE verification_session_id=:session AND validator_id=:validator
                          AND execution_order=:order"""
                    ),
                    values,
                ).scalar_one_or_none()
            if row != canonical:
                raise VerificationIntegrityError("CONFLICTING_VALIDATOR_EVIDENCE") from None

    def finalize(self, report: VerificationReport) -> None:
        canonical = _canonical(report)
        values = {
            "report": report.report_id,
            "session": report.session_id,
            "outcome": report.outcome.value,
            "canonical": canonical,
            "digest": report.evidence_digest,
            "schema": report.schema_version,
            "completed": report.completed_at.value.isoformat(),
        }
        try:
            with self.session_factory.begin() as session:
                attempt = session.execute(
                    text(
                        "SELECT attempt_id FROM verification_execution_attempts "
                        "WHERE verification_session_id=:session AND status='VALIDATING'"
                    ),
                    values,
                ).scalar_one_or_none()
                if attempt is None:
                    raise VerificationIntegrityError("VERIFICATION_NOT_VALIDATING")
                session.execute(
                    text(
                        """INSERT INTO verification_reports
                        (report_id, attempt_id, verification_session_id, outcome,
                         canonical_report_json, evidence_digest, schema_version,
                         completed_at, created_at)
                        VALUES (:report, :attempt, :session, :outcome, :canonical,
                         :digest, :schema, :completed, :completed)"""
                    ),
                    {**values, "attempt": attempt},
                )
                session.execute(
                    text(
                        """UPDATE verification_execution_attempts
                        SET status=:outcome, completed_at=:completed, updated_at=:completed
                        WHERE attempt_id=:attempt"""
                    ),
                    {**values, "attempt": attempt},
                )
        except IntegrityError as error:
            existing = self.existing_report(report.session_id)
            if existing is None or existing.evidence_digest != report.evidence_digest:
                raise VerificationIntegrityError("CONFLICTING_VERIFICATION_REPORT") from error
        except SQLAlchemyError as error:
            raise PersistenceError("Verification report persistence failed.") from error

    def record_cleanup(self, session_id: str, status: str, failure_code: str | None) -> None:
        if status not in {"PENDING", "SUCCEEDED", "FAILED"}:
            raise VerificationIntegrityError("INVALID_CLEANUP_STATUS")
        self._execute(
            text(
                """UPDATE verification_execution_attempts
                SET cleanup_status=:status, cleanup_failure_code=:failure
                WHERE verification_session_id=:session"""
            ),
            {"status": status, "failure": failure_code, "session": session_id},
        )

    def record_active(self, session_id: str, handle: VerificationExecutionHandle) -> None:
        with self.session_factory.begin() as session:
            result = cast(
                CursorResult[Any],
                session.execute(
                    text(
                        """UPDATE verification_execution_attempts
                        SET active_execution_id=:execution, active_validator_id=:validator,
                            active_execution_started_at=:started
                        WHERE verification_session_id=:session AND status='VALIDATING'
                          AND active_execution_id IS NULL"""
                    ),
                    {
                        "execution": handle.execution_id,
                        "validator": handle.validator_id,
                        "started": handle.started_at.value.isoformat(),
                        "session": session_id,
                    },
                ),
            )
            if result.rowcount != 1:
                raise VerificationIntegrityError("ACTIVE_EXECUTION_CONFLICT")

    def record_cancellation(self, session_id: str, at: str) -> None:
        self._execute(
            text(
                """UPDATE verification_execution_attempts
                SET cancellation_requested_at=:at
                WHERE verification_session_id=:session AND status='VALIDATING'"""
            ),
            {"at": at, "session": session_id},
        )

    def clear_active(self, session_id: str, execution_id: str) -> None:
        with self.session_factory.begin() as session:
            result = cast(
                CursorResult[Any],
                session.execute(
                    text(
                        """UPDATE verification_execution_attempts
                        SET active_execution_id=NULL, active_validator_id=NULL,
                            active_execution_started_at=NULL
                        WHERE verification_session_id=:session
                          AND active_execution_id=:execution"""
                    ),
                    {"session": session_id, "execution": execution_id},
                ),
            )
            if result.rowcount != 1:
                raise VerificationIntegrityError("ACTIVE_EXECUTION_MISMATCH")

    def load_active(self, session_id: str) -> tuple[str, str, str | None, str | None] | None:
        with self.session_factory() as session:
            row = session.execute(
                text(
                    """SELECT active_execution_id,active_validator_id,
                        active_execution_started_at,cancellation_requested_at
                    FROM verification_execution_attempts
                    WHERE verification_session_id=:session"""
                ),
                {"session": session_id},
            ).one_or_none()
        if row is None or row[0] is None:
            return None
        return row[0], row[1], row[2], row[3]

    def load_evidence(self, session_id: str) -> tuple[ValidatorEvidence, ...]:
        with self.session_factory() as session:
            rows = session.execute(
                text(
                    """SELECT canonical_evidence_json, evidence_digest
                    FROM verification_validator_evidence
                    WHERE verification_session_id=:session ORDER BY execution_order"""
                ),
                {"session": session_id},
            ).mappings()
            values = list(rows)
        result: list[ValidatorEvidence] = []
        for row in values:
            canonical = row["canonical_evidence_json"]
            if _digest(canonical) != row["evidence_digest"]:
                raise VerificationIntegrityError("CORRUPT_VALIDATOR_EVIDENCE")
            try:
                result.append(_evidence(json.loads(canonical)))
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
                raise VerificationIntegrityError("CORRUPT_VALIDATOR_EVIDENCE") from error
        return tuple(result)

    def _execute(self, statement: Any, values: dict[str, Any]) -> None:
        try:
            with self.session_factory.begin() as session:
                result = cast(CursorResult[Any], session.execute(statement, values))
                if statement.text.lstrip().upper().startswith("INSERT") and result.rowcount != 1:
                    raise VerificationIntegrityError("VERIFICATION_PERSISTENCE_INVARIANT")
        except VerificationIntegrityError:
            raise
        except (IntegrityError, SQLAlchemyError) as error:
            raise PersistenceError("Verification persistence operation failed.") from error
