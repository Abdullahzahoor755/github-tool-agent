from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from github_tool_agent.domain.shared.value_objects import Timestamp


@dataclass(frozen=True, slots=True)
class VerificationRuntimeRequest:
    sandbox_id: str
    invocation_id: str
    executable_identity: str
    argv: tuple[str, ...]
    working_directory: str
    environment: tuple[tuple[str, str], ...]
    timeout_seconds: int
    maximum_log_bytes: int
    expected_exit_codes: tuple[int, ...]
    network_mode: str
    output_declarations: tuple[str, ...]
    observation_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            not self.sandbox_id
            or not self.invocation_id
            or not self.executable_identity
            or not self.argv
            or not self.working_directory.startswith("/workspace/")
            or self.timeout_seconds <= 0
            or self.maximum_log_bytes <= 0
            or not self.expected_exit_codes
            or self.network_mode != "NONE"
            or any("\x00" in item or "\n" in item for item in self.argv)
        ):
            raise ValueError("Verification runtime request is not bounded trusted execution data.")


@dataclass(frozen=True, slots=True)
class VerificationRuntimeResult:
    execution_id: str
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    started_at: Timestamp
    completed_at: Timestamp
    duration_ms: int
    timed_out: bool
    oom_killed: bool
    output_truncated: bool


class VerificationProcessState(StrEnum):
    RUNNING = "RUNNING"
    EXITED = "EXITED"
    TERMINATED = "TERMINATED"
    KILLED = "KILLED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class VerificationExecutionHandle:
    execution_id: str
    sandbox_id: str
    attempt_id: str
    validator_id: str
    started_at: Timestamp


@dataclass(frozen=True, slots=True)
class VerificationProcessStatus:
    state: VerificationProcessState
    terminal: bool


class VerificationRuntime(Protocol):
    def execute(self, request: VerificationRuntimeRequest) -> VerificationRuntimeResult: ...
    def start(
        self, request: VerificationRuntimeRequest, attempt_id: str, validator_id: str
    ) -> VerificationExecutionHandle: ...
    def inspect_execution(
        self, handle: VerificationExecutionHandle
    ) -> VerificationProcessStatus: ...
    def terminate(self, handle: VerificationExecutionHandle) -> None: ...
    def kill(self, handle: VerificationExecutionHandle) -> None: ...
    def collect(
        self, handle: VerificationExecutionHandle, timeout_seconds: float
    ) -> VerificationRuntimeResult: ...
    def stop(self, sandbox_id: str) -> None: ...
    def cleanup(self, sandbox_id: str) -> None: ...
