from datetime import UTC, datetime

import pytest

from github_tool_agent.application.ports.sandbox_runtime import (
    RuntimeExecutionResult,
    RuntimeResourceEvidence,
)
from github_tool_agent.application.ports.verification_runtime import VerificationRuntimeRequest
from github_tool_agent.domain.shared.errors import SandboxPolicyError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.verification.runtime_adapter import (
    ManagedVerificationSandbox,
    SandboxVerificationRuntimeAdapter,
)


class Runtime:
    def __init__(self) -> None:
        self.requests = []
        self.stopped = []
        self.removed = []

    def execute(self, request: object) -> RuntimeExecutionResult:
        self.requests.append(request)
        now = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
        return RuntimeExecutionResult(
            "runtime_1",
            "exec_1",
            0,
            b"token=secret",
            b"",
            now,
            now,
            0.1,
            False,
            False,
            RuntimeResourceEvidence(
                "exited", False, None, None, None, None, None, None, None, 0, 0
            ),
        )

    def stop(self, runtime_id: str, timeout: int) -> None:
        self.stopped.append((runtime_id, timeout))

    def remove(self, runtime_id: str, force: bool) -> None:
        self.removed.append((runtime_id, force))


def request(**overrides: object) -> VerificationRuntimeRequest:
    values: dict[str, object] = {
        "sandbox_id": "sbx_1",
        "invocation_id": "trusted_run",
        "executable_identity": "TRUSTED_TOOL",
        "argv": ("--input", "/workspace/input/a.csv"),
        "working_directory": "/workspace/build",
        "environment": (("LANG", "C.UTF-8"),),
        "timeout_seconds": 5,
        "maximum_log_bytes": 4,
        "expected_exit_codes": (0,),
        "network_mode": "NONE",
        "output_declarations": ("result.json",),
        "observation_ids": (),
    }
    values.update(overrides)
    return VerificationRuntimeRequest(**values)  # type: ignore[arg-type]


def test_adapter_uses_existing_runtime_with_bounded_structured_request() -> None:
    runtime = Runtime()
    adapter = SandboxVerificationRuntimeAdapter(
        runtime,
        {"sbx_1": ManagedVerificationSandbox("sbx_1", "runtime_1", "sha256:" + "a" * 64)},
        {"TRUSTED_TOOL": "/workspace/build/tool"},
        "65532:65532",
    )
    result = adapter.execute(request())
    assert result.stdout == b"toke"
    assert runtime.requests[0].executable == "/workspace/build/tool"
    adapter.stop("sbx_1")
    adapter.cleanup("sbx_1")
    assert runtime.stopped == [("runtime_1", 10)]
    assert runtime.removed == [("runtime_1", True)]


def test_adapter_rejects_shell_syntax_and_unmanaged_sandboxes() -> None:
    adapter = SandboxVerificationRuntimeAdapter(Runtime(), {}, {}, "65532:65532")
    with pytest.raises(SandboxPolicyError):
        adapter.execute(request(argv=("$(evil)",)))
    with pytest.raises(SandboxPolicyError):
        adapter.execute(request())
