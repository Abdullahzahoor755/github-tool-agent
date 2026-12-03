from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from github_tool_agent.application.services.execution_attempts import (
    ExecutionAttempt,
    ExecutionPlanSnapshot,
    ExecutionRequest,
)
from github_tool_agent.domain.shared.errors import ApplicationError


class ExecutionQueryNotFoundError(ApplicationError):
    code = "EXECUTION_QUERY_NOT_FOUND"


@dataclass(frozen=True, slots=True)
class ExecutionAttemptQueryHandler:
    store: object

    def request(self, request_id: str) -> ExecutionRequest:
        value = self.store.request(request_id)  # type: ignore[attr-defined]
        if value is None:
            raise ExecutionQueryNotFoundError("EXECUTION_REQUEST_NOT_FOUND")
        return cast(ExecutionRequest, value)

    def snapshot(self, request_id: str) -> ExecutionPlanSnapshot:
        value = self.store.snapshot(request_id)  # type: ignore[attr-defined]
        if value is None:
            raise ExecutionQueryNotFoundError("EXECUTION_PLAN_SNAPSHOT_NOT_FOUND")
        return cast(ExecutionPlanSnapshot, value)

    def attempt(self, attempt_id: str) -> ExecutionAttempt:
        value = self.store.attempt(attempt_id)  # type: ignore[attr-defined]
        if value is None:
            raise ExecutionQueryNotFoundError("EXECUTION_ATTEMPT_NOT_FOUND")
        return cast(ExecutionAttempt, value)

    def list_attempts(self, request_id: str) -> tuple[ExecutionAttempt, ...]:
        return tuple(self.store.list_attempts(request_id))  # type: ignore[attr-defined]
