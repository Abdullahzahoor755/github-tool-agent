from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from github_tool_agent.domain.shared.value_objects import Timestamp


class ValidationOutcome(StrEnum):
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ValidatorDisposition(StrEnum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    NOT_RUN = "NOT_RUN"


class ValidationObservation(StrEnum):
    VALIDATOR_PASSED = "VALIDATOR_PASSED"
    EXIT_CODE_REJECTED = "EXIT_CODE_REJECTED"
    VALIDATOR_TIMED_OUT = "VALIDATOR_TIMED_OUT"
    RESOURCE_LIMIT_EXCEEDED = "RESOURCE_LIMIT_EXCEEDED"
    OUTPUT_LIMIT_EXCEEDED = "OUTPUT_LIMIT_EXCEEDED"
    OUTPUT_CONTENT_REJECTED = "OUTPUT_CONTENT_REJECTED"
    VALIDATOR_NOT_RUN = "VALIDATOR_NOT_RUN"
    VALIDATION_CANCELLED = "VALIDATION_CANCELLED"
    INFRASTRUCTURE_FAILURE = "INFRASTRUCTURE_FAILURE"


@dataclass(frozen=True, slots=True)
class ValidatorEvidence:
    validator_id: str
    validator_version: str
    execution_id: str | None
    order: int
    started_at: Timestamp | None
    completed_at: Timestamp | None
    duration_ms: int | None
    exit_code: int | None
    timed_out: bool
    oom_killed: bool
    stdout_digest: str | None
    stderr_digest: str | None
    stdout_bytes: int
    stderr_bytes: int
    output_truncated: bool
    disposition: ValidatorDisposition
    observations: tuple[ValidationObservation, ...]
    reason_code: str | None = None
    termination_requested: bool = False
    force_kill_requested: bool = False
    final_process_state: str | None = None


@dataclass(frozen=True, slots=True)
class VerificationReport:
    report_id: str
    schema_version: int
    session_id: str
    sandbox_session_id: str
    workspace_id: str
    reservation_id: str
    artifact_id: str
    artifact_digest: str
    plan_id: str
    plan_digest: str
    pack_id: str
    pack_version: str
    validator_evidence: tuple[ValidatorEvidence, ...]
    outcome: ValidationOutcome
    reason_codes: tuple[str, ...]
    started_at: Timestamp
    completed_at: Timestamp
    cleanup_status: str

    @property
    def evidence_digest(self) -> str:
        def encode(value: Any) -> Any:
            if isinstance(value, StrEnum):
                return value.value
            if isinstance(value, Timestamp):
                return value.value.isoformat()
            if isinstance(value, datetime):
                return value.isoformat()
            if isinstance(value, tuple):
                return [encode(item) for item in value]
            if isinstance(value, dict):
                return {key: encode(item) for key, item in sorted(value.items())}
            return value

        payload = asdict(self)
        payload.pop("report_id", None)
        encoded = json.dumps(encode(payload), sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
