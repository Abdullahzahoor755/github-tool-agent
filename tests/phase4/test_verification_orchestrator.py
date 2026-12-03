from __future__ import annotations

from types import SimpleNamespace

import pytest

from github_tool_agent.application.ports.trusted_fixture_store import MaterializedFixture
from github_tool_agent.application.ports.verification_runtime import VerificationRuntimeResult
from github_tool_agent.application.services.verification_orchestrator import (
    VerificationCancelled,
    VerificationOrchestrator,
    VerificationPlanMaterializer,
)
from github_tool_agent.application.services.verification_registry import (
    VerificationRegistryResolver,
    golden_verification_registry,
)
from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import (
    CapabilityClaim,
    VerificationInterface,
)
from tests.phase4.test_verification_environment import DIGEST, NOW, session


def claim() -> CapabilityClaim:
    return CapabilityClaim(
        "cap_1",
        "DATA_CSV_TO_JSON",
        ("text/csv",),
        ("application/json",),
        ("CLI",),
        ("src/main.py",),
        (),
        (),
        (("behavior", "convert"),),
        ("src/main.py",),
        90,
        "inspection-v1",
    )


class Fixtures:
    def __init__(self) -> None:
        self.materialized = []
        self.cleaned = []

    def materialize(self, sandbox_id, fixture):
        item = MaterializedFixture(
            fixture.fixture_id, fixture.version, f"fixtures/{fixture.fixture_id}", DIGEST, 1
        )
        self.materialized.append((sandbox_id, item))
        return item

    def cleanup(self, sandbox_id):
        self.cleaned.append(sandbox_id)


class Runtime:
    def __init__(self, exit_code=None) -> None:
        self.exit_code = exit_code
        self.requests = []
        self.stopped = []
        self.cleaned = []

    def execute(self, request):
        self.requests.append(request)
        code = (
            self.exit_code
            if self.exit_code is not None
            else (0 if 0 in request.expected_exit_codes else request.expected_exit_codes[0])
        )
        return VerificationRuntimeResult(
            f"vexec_{len(self.requests)}",
            code,
            b"ok",
            b"",
            NOW,
            NOW,
            1,
            False,
            False,
            False,
        )

    def stop(self, sandbox_id):
        self.stopped.append(sandbox_id)

    def cleanup(self, sandbox_id):
        self.cleaned.append(sandbox_id)


class SandboxLifecycle:
    def __init__(self) -> None:
        self.cleaned = []

    def create_and_register(self, verification_session, plan):
        return SimpleNamespace(sandbox_id="sbx_1")

    def cleanup(self, sandbox_id):
        self.cleaned.append(sandbox_id)


def orchestrator(
    *, exit_code=None
) -> tuple[VerificationOrchestrator, Runtime, Fixtures, SandboxLifecycle]:
    runtime = Runtime(exit_code)
    fixtures = Fixtures()
    sandboxes = SandboxLifecycle()
    service = VerificationOrchestrator(
        VerificationRegistryResolver(golden_verification_registry()),
        SimpleNamespace(validate=lambda *args: SimpleNamespace()),
        VerificationPlanMaterializer(),
        fixtures,
        runtime,
        None,
        lambda: NOW,
        sandbox_lifecycle=sandboxes,
    )
    return service, runtime, fixtures, sandboxes


def execute(service, verification_session):
    return service.execute(
        verification_session,
        SimpleNamespace(job_id="bld_1", state="SUCCEEDED"),
        SimpleNamespace(plan_id="bpl_1", digest=DIGEST, source_digest=DIGEST),
        (SimpleNamespace(digest=DIGEST),),
        (),
        (claim(),),
        "DATA_CSV_TO_JSON",
        VerificationInterface.CLI,
        None,
        DIGEST,
    )


def test_verified_plan_executes_all_steps_and_cleans_resources() -> None:
    service, runtime, fixtures, sandboxes = orchestrator()
    value = session()
    result = execute(service, value)
    assert result.plan.pack_id == "CSV_TO_JSON"
    assert [item.step_id for item in result.executions] == [
        "step_probe",
        "step_smoke",
        "step_capability",
        "step_negative",
    ]
    assert value.state is VerificationState.READY_FOR_VALIDATION
    assert len(runtime.requests) == 4
    assert [item.expected_exit_codes for item in runtime.requests[-1:]] == [(1, 2)]
    assert runtime.stopped == ["sbx_1", "sbx_1"]
    assert sandboxes.cleaned == ["sbx_1"]
    assert fixtures.cleaned == ["sbx_1"]


def test_unexpected_exit_blocks_policy_and_still_cleans() -> None:
    service, _, fixtures, sandboxes = orchestrator(exit_code=99)
    value = session()
    with pytest.raises(VerificationPolicyError, match="UNEXPECTED_EXIT"):
        execute(service, value)
    assert value.state is VerificationState.POLICY_BLOCKED
    assert sandboxes.cleaned == ["sbx_1"]
    assert fixtures.cleaned == ["sbx_1"]


def test_cancellation_before_sandbox_creation_marks_cancelled() -> None:
    service, runtime, _, _ = orchestrator()
    value = session()
    with pytest.raises(VerificationCancelled):
        service.execute(
            value,
            SimpleNamespace(job_id="bld_1", state="SUCCEEDED"),
            SimpleNamespace(plan_id="bpl_1", digest=DIGEST, source_digest=DIGEST),
            (SimpleNamespace(digest=DIGEST),),
            (),
            (claim(),),
            "DATA_CSV_TO_JSON",
            VerificationInterface.CLI,
            None,
            DIGEST,
            lambda: True,
        )
    assert value.state is VerificationState.CANCELLED
    assert runtime.requests == []
