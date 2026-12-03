from datetime import UTC, datetime
from typing import cast

import pytest

from github_tool_agent.application.commands.create_sandbox import SandboxResult
from github_tool_agent.application.commands.sandbox_operations import SandboxOperationsHandler
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    VerificationSandboxLifecycle,
)
from github_tool_agent.domain.sandbox.models import (
    RuntimeInstanceId,
    WorkspaceIdentifier,
    WorkspaceReservation,
)
from github_tool_agent.domain.shared.errors import SandboxPolicyBlocked
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.models import (
    VerificationInterface,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
    VerificationStepType,
)

NOW = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
DIGEST = "sha256:" + "a" * 64


def plan() -> VerificationPlan:
    step = VerificationStep(
        "step_probe",
        VerificationStepType.INTERFACE_PROBE,
        "STDIN_STDOUT_RUN",
        ("tool",),
        "/workspace/build",
        (),
        (),
        (),
        "NONE",
        "safe",
        "NO_CHILDREN",
        1,
        1,
        1,
        1,
        1,
        1,
        1,
        (0,),
        (),
        "BLOCK_LATER_STEPS",
    )
    return VerificationPlan(
        "vplan_1",
        1,
        "tool_1",
        "bld_1",
        DIGEST,
        (DIGEST,),
        DIGEST,
        "inspection-v1",
        ("cap_1",),
        VerificationInterface.CLI,
        "STDIN_STDOUT_RUN",
        "TRUSTED",
        "CSV_TO_JSON",
        "v1",
        (),
        (step,),
        (),
        (),
        (),
        (),
        "fs-v1",
        "NO_CHILDREN",
        "NONE",
        (("memory", 1),),
        1,
        1,
        "score-v1",
        DIGEST,
        "security-v1",
        "agent-v1",
        "amd64",
        False,
    )


def session() -> VerificationSession:
    return VerificationSession(
        "ver_1",
        "tool_1",
        "snap_1",
        "src_1",
        "insp_1",
        "bld_1",
        "plan_1",
        ("art_1",),
        ("cap_1",),
        "idem",
        "tester",
        CorrelationId("cor_" + "1" * 32),
        NOW,
        NOW,
    )


class Operations:
    def __init__(self, labels: dict[str, str]) -> None:
        self.labels = labels
        self.destroyed = []

    def get(self, sandbox_id: str) -> object:
        return type(
            "Sandbox",
            (),
            {"labels": self.labels, "runtime_instance_id": RuntimeInstanceId("runtime_1")},
        )()

    def start(self, command: object) -> object:
        return self.get(command.sandbox_id)

    def destroy(self, command: object) -> None:
        self.destroyed.append(command.sandbox_id)


def result() -> SandboxResult:
    return SandboxResult(
        "sbx_1",
        "tool_1",
        "src_1",
        "READY",
        "DOCKER",
        "runtime_1",
        "image",
        DIGEST,
        "strict",
        "sandbox-v1",
    )


def lifecycle(
    operations: Operations, registered: list[str], unregistered: list[str]
) -> VerificationSandboxLifecycle:
    return VerificationSandboxLifecycle(
        cast(object, lambda command: result()),
        cast(SandboxOperationsHandler, operations),
        lambda approved: registered.append(approved.sandbox_id),
        unregistered.append,
    )


def test_policy_approval_precedes_runtime_registration_and_cleanup_unregisters() -> None:
    item, registered, unregistered = session(), [], []
    expected = {
        "github-tool-agent.verification-session-id": item.session_id,
        "github-tool-agent.verification-plan-digest": plan().digest,
        "github-tool-agent.build-job-id": item.build_job_id,
        "github-tool-agent.verification-pack-id": "CSV_TO_JSON",
        "github-tool-agent.verification-pack-version": "v1",
        "github-tool-agent.resource-purpose": "verification",
    }
    operations = Operations(expected)
    service = lifecycle(operations, registered, unregistered)
    approved = service._approve_and_register(item, plan(), result())
    assert approved.runtime_id == "runtime_1"
    assert registered == ["sbx_1"]
    service.cleanup("sbx_1")
    assert operations.destroyed == ["sbx_1"]
    assert unregistered == ["sbx_1"]


def test_label_policy_mismatch_destroys_without_registration() -> None:
    operations, registered, unregistered = Operations({}), [], []
    service = lifecycle(operations, registered, unregistered)
    with pytest.raises(SandboxPolicyBlocked):
        service._approve_and_register(session(), plan(), result())
    assert registered == []
    assert operations.destroyed == ["sbx_1"]
    assert unregistered == ["sbx_1"]


def test_create_sandbox_command_carries_verification_identity() -> None:
    item, registered, unregistered = session(), [], []
    operations = Operations({})
    calls = []
    service = VerificationSandboxLifecycle(
        cast(object, lambda command: calls.append(command) or result()),
        cast(SandboxOperationsHandler, operations),
        lambda approved: registered.append(approved.sandbox_id),
        unregistered.append,
    )
    reservation = WorkspaceReservation(
        WorkspaceIdentifier("wsp_1"), "wrs_1", "ver_1", "verification", 1
    )
    with pytest.raises(SandboxPolicyBlocked):
        service.create_and_register(item, plan(), reservation)
    command = calls[0]
    assert command.owner_verification_session_id == "ver_1"
    assert command.owner_build_job_id == "bld_1"
    assert command.verification_pack_id == "CSV_TO_JSON"
    assert command.prepared_workspace is reservation
