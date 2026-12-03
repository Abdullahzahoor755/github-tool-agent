from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock, Thread
from uuid import uuid4

from github_tool_agent.application.ports.sandbox_runtime import (
    RuntimeExecutionRequest,
    SandboxRuntime,
)
from github_tool_agent.application.ports.verification_runtime import (
    VerificationExecutionHandle,
    VerificationProcessState,
    VerificationProcessStatus,
    VerificationRuntime,
    VerificationRuntimeRequest,
    VerificationRuntimeResult,
)
from github_tool_agent.domain.shared.errors import SandboxPolicyError
from github_tool_agent.domain.shared.value_objects import Timestamp


@dataclass(frozen=True, slots=True)
class ManagedVerificationSandbox:
    sandbox_id: str
    runtime_id: str
    runtime_image_digest: str


@dataclass(slots=True)
class _ActiveExecution:
    handle: VerificationExecutionHandle
    request: VerificationRuntimeRequest
    thread: Thread
    result: VerificationRuntimeResult | None = None
    error: Exception | None = None
    terminated: bool = False
    killed: bool = False
    collected: bool = False


class SandboxVerificationRuntimeAdapter(VerificationRuntime):
    """Narrow composition over the existing hardened Phase 4.1 runtime."""

    def __init__(
        self,
        runtime: SandboxRuntime,
        sandboxes: dict[str, ManagedVerificationSandbox],
        executable_paths: dict[str, str],
        user: str,
    ) -> None:
        self.runtime = runtime
        self.sandboxes = sandboxes
        self.executable_paths = executable_paths
        self.user = user
        self._executions: dict[str, _ActiveExecution] = {}
        self._active_by_sandbox: dict[str, str] = {}
        self._lock = Lock()

    def register(self, sandbox: ManagedVerificationSandbox, *, policy_approved: bool) -> None:
        if not policy_approved:
            raise SandboxPolicyError("Verification runtime registration requires policy approval.")
        existing = self.sandboxes.get(sandbox.sandbox_id)
        if existing is not None and existing != sandbox:
            raise SandboxPolicyError(
                "Verification runtime registration conflicts with managed state."
            )
        self.sandboxes[sandbox.sandbox_id] = sandbox

    def unregister(self, sandbox_id: str) -> None:
        self.sandboxes.pop(sandbox_id, None)

    def execute(self, request: VerificationRuntimeRequest) -> VerificationRuntimeResult:
        sandbox = self.sandboxes.get(request.sandbox_id)
        executable = self.executable_paths.get(request.executable_identity)
        if sandbox is None or executable is None:
            raise SandboxPolicyError("Verification runtime resource is not trusted.")
        if request.network_mode != "NONE" or request.working_directory != "/workspace/build":
            raise SandboxPolicyError("Verification execution policy is not trusted.")
        if any(
            token in argument
            for argument in request.argv
            for token in ("$", "`", "|", ";", "&&", "\n", "\x00")
        ):
            raise SandboxPolicyError("Verification arguments contain forbidden shell syntax.")
        result = self.runtime.execute(
            RuntimeExecutionRequest(
                sandbox.runtime_id,
                request.invocation_id.lower(),
                executable,
                request.argv,
                request.working_directory,
                request.environment,
                self.user,
                request.timeout_seconds,
                request.maximum_log_bytes,
            )
        )
        return VerificationRuntimeResult(
            result.execution_id,
            result.exit_code,
            result.stdout[: request.maximum_log_bytes],
            result.stderr[: request.maximum_log_bytes],
            result.started_at,
            result.completed_at,
            round(result.duration_seconds * 1000),
            result.timed_out,
            result.oom_killed,
            result.output_truncated,
        )

    def start(
        self, request: VerificationRuntimeRequest, attempt_id: str, validator_id: str
    ) -> VerificationExecutionHandle:
        with self._lock:
            if request.sandbox_id in self._active_by_sandbox:
                raise SandboxPolicyError("A verification validator is already active.")
            handle = VerificationExecutionHandle(
                f"vexec_{uuid4().hex}",
                request.sandbox_id,
                attempt_id,
                validator_id,
                Timestamp(datetime.now(UTC)),
            )
            placeholder = Thread(target=lambda: None)
            active = _ActiveExecution(handle, request, placeholder)

            def run() -> None:
                try:
                    active.result = self.execute(request)
                except Exception as error:
                    active.error = error

            active.thread = Thread(target=run, name=handle.execution_id, daemon=True)
            self._executions[handle.execution_id] = active
            self._active_by_sandbox[request.sandbox_id] = handle.execution_id
            active.thread.start()
            return handle

    def inspect_execution(self, handle: VerificationExecutionHandle) -> VerificationProcessStatus:
        active = self._owned(handle)
        if active.thread.is_alive():
            return VerificationProcessStatus(VerificationProcessState.RUNNING, False)
        if active.error is not None:
            return VerificationProcessStatus(VerificationProcessState.FAILED, True)
        state = (
            VerificationProcessState.KILLED
            if active.killed
            else VerificationProcessState.TERMINATED
            if active.terminated
            else VerificationProcessState.EXITED
        )
        return VerificationProcessStatus(state, True)

    def terminate(self, handle: VerificationExecutionHandle) -> None:
        active = self._owned(handle)
        if active.thread.is_alive():
            sandbox = self._sandbox(handle.sandbox_id)
            self.runtime.stop(sandbox.runtime_id, 2)
            active.terminated = True

    def kill(self, handle: VerificationExecutionHandle) -> None:
        active = self._owned(handle)
        if active.thread.is_alive():
            sandbox = self._sandbox(handle.sandbox_id)
            self.runtime.remove(sandbox.runtime_id, True)
            active.killed = True

    def collect(
        self, handle: VerificationExecutionHandle, timeout_seconds: float
    ) -> VerificationRuntimeResult:
        active = self._owned(handle)
        active.thread.join(timeout_seconds)
        if active.thread.is_alive():
            raise SandboxPolicyError("Verification validator collection timed out.")
        if active.collected:
            raise SandboxPolicyError("Verification validator was already collected.")
        active.collected = True
        with self._lock:
            self._active_by_sandbox.pop(handle.sandbox_id, None)
        if active.error is not None:
            raise SandboxPolicyError("Verification validator execution failed.") from active.error
        if active.result is None:
            raise SandboxPolicyError("Verification validator result is unavailable.")
        return active.result

    def _owned(self, handle: VerificationExecutionHandle) -> _ActiveExecution:
        active = self._executions.get(handle.execution_id)
        if active is None or active.handle != handle:
            raise SandboxPolicyError("Verification execution handle is not authoritative.")
        return active

    def stop(self, sandbox_id: str) -> None:
        sandbox = self._sandbox(sandbox_id)
        self.runtime.stop(sandbox.runtime_id, 10)

    def cleanup(self, sandbox_id: str) -> None:
        sandbox = self._sandbox(sandbox_id)
        self.runtime.remove(sandbox.runtime_id, True)
        self.unregister(sandbox_id)

    def _sandbox(self, sandbox_id: str) -> ManagedVerificationSandbox:
        sandbox = self.sandboxes.get(sandbox_id)
        if sandbox is None:
            raise SandboxPolicyError("Verification sandbox is not managed.")
        return sandbox
