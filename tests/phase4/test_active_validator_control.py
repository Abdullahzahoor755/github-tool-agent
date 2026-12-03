from __future__ import annotations

from dataclasses import replace

import pytest

from github_tool_agent.application.ports.verification_runtime import (
    VerificationExecutionHandle,
    VerificationProcessState,
    VerificationProcessStatus,
)
from github_tool_agent.application.services.runtime_validation import (
    RuntimeValidationOrchestrator,
)
from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import (
    ValidationObservation,
    ValidationOutcome,
    ValidatorDisposition,
)
from tests.phase4.test_runtime_validation import (
    Lifecycle,
    Revalidator,
    Store,
    context,
    request,
    result,
)
from tests.phase4.test_verification_environment import NOW


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class ControlledRuntime:
    def __init__(
        self,
        *,
        complete_after: int | None = None,
        graceful: bool = True,
        terminate_fails: bool = False,
        kill_fails: bool = False,
        collect_fails: bool = False,
        disappear_at: int | None = None,
    ) -> None:
        self.complete_after = complete_after
        self.graceful = graceful
        self.terminate_fails = terminate_fails
        self.kill_fails = kill_fails
        self.collect_fails = collect_fails
        self.disappear_at = disappear_at
        self.polls = 0
        self.state = VerificationProcessState.RUNNING
        self.calls: list[str] = []
        self.active = False
        self.handle = None

    def execute(self, request):
        raise AssertionError("synchronous execution must not be used")

    def start(self, request, attempt_id, validator_id):
        if self.active:
            raise VerificationPolicyError("VALIDATOR_PROCESS_ALREADY_ACTIVE")
        self.calls.append("start")
        self.active = True
        self.handle = VerificationExecutionHandle(
            "vexec_controlled", request.sandbox_id, attempt_id, validator_id, NOW
        )
        return self.handle

    def inspect_execution(self, handle):
        self._owned(handle)
        self.calls.append("poll")
        self.polls += 1
        if self.disappear_at == self.polls:
            raise VerificationPolicyError("VALIDATOR_PROCESS_NOT_FOUND")
        if self.complete_after is not None and self.polls >= self.complete_after:
            self.state = VerificationProcessState.EXITED
        return VerificationProcessStatus(
            self.state, self.state is not VerificationProcessState.RUNNING
        )

    def terminate(self, handle):
        self._owned(handle)
        self.calls.append("terminate")
        if self.terminate_fails:
            raise VerificationPolicyError("VALIDATOR_TERMINATION_FAILED")
        if self.graceful:
            self.state = VerificationProcessState.TERMINATED

    def kill(self, handle):
        self._owned(handle)
        self.calls.append("kill")
        if self.kill_fails:
            raise VerificationPolicyError("VALIDATOR_FORCE_KILL_FAILED")
        self.state = VerificationProcessState.KILLED

    def collect(self, handle, timeout_seconds):
        self._owned(handle)
        self.calls.append("collect")
        if self.collect_fails:
            raise VerificationPolicyError("VALIDATOR_RESULT_COLLECTION_FAILED")
        self.active = False
        return result()

    def stop(self, sandbox_id):
        pass

    def cleanup(self, sandbox_id):
        pass

    def _owned(self, handle):
        if handle != self.handle:
            raise VerificationPolicyError("VALIDATOR_PROCESS_HANDLE_INVALID")


def build(runtime: ControlledRuntime, *, two_steps: bool = False):
    value = context(two_steps)
    store = Store(value)
    lifecycle = Lifecycle()
    clock = FakeClock()
    service = RuntimeValidationOrchestrator(
        store,
        Revalidator(),
        runtime,
        lifecycle,
        lambda: NOW,
        clock.monotonic,
        clock.sleep,
        0.5,
        1.0,
        1.0,
    )
    return value, store, lifecycle, clock, service


def cancellation_at(target: int):
    calls = 0

    def cancelled() -> bool:
        nonlocal calls
        calls += 1
        return calls == target

    return cancelled


def test_mid_execution_cancellation_gracefully_terminates_and_collects() -> None:
    runtime = ControlledRuntime(graceful=True)
    value, store, lifecycle, _, service = build(runtime, two_steps=True)
    report = service.execute(request(value), cancellation_at(2)).report
    assert report.outcome is ValidationOutcome.CANCELLED
    assert runtime.calls.index("terminate") < runtime.calls.index("collect")
    assert "kill" not in runtime.calls and not runtime.active
    assert report.validator_evidence[0].disposition is ValidatorDisposition.CANCELLED
    assert report.validator_evidence[1].disposition is ValidatorDisposition.NOT_RUN
    assert store.cancelled_at and lifecycle.cleaned == ["sbx_1"]


def test_ignored_termination_escalates_to_force_kill() -> None:
    runtime = ControlledRuntime(graceful=False)
    value, _, _, _, service = build(runtime)
    report = service.execute(request(value), cancellation_at(2)).report
    evidence = report.validator_evidence[0]
    assert runtime.calls.index("terminate") < runtime.calls.index("kill")
    assert runtime.calls.index("kill") < runtime.calls.index("collect")
    assert evidence.force_kill_requested and evidence.final_process_state == "KILLED"
    assert not runtime.active


@pytest.mark.parametrize("graceful", [True, False])
def test_authoritative_timeout_stops_and_reaps_process(graceful: bool) -> None:
    runtime = ControlledRuntime(graceful=graceful)
    value, _, _, _, service = build(runtime)
    step = replace(value.plan.steps[0], timeout_seconds=1)
    plan = replace(value.plan, steps=(step,))
    value = replace(
        value,
        plan=plan,
        environment=replace(value.environment, verification_plan_digest=plan.digest),
    )
    service.store.value = value
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.REJECTED
    assert ValidationObservation.VALIDATOR_TIMED_OUT in report.validator_evidence[0].observations
    assert "terminate" in runtime.calls and not runtime.active
    assert ("kill" in runtime.calls) is (not graceful)


def test_authoritative_completion_wins_cancellation_race() -> None:
    runtime = ControlledRuntime(complete_after=1)
    value, _, _, _, service = build(runtime)
    report = service.execute(request(value), cancellation_at(2)).report
    assert report.outcome is ValidationOutcome.VERIFIED
    assert "terminate" not in runtime.calls


def test_cancellation_before_start_creates_no_process() -> None:
    runtime = ControlledRuntime()
    value, _, lifecycle, _, service = build(runtime)
    report = service.execute(request(value), lambda: True).report
    assert report.outcome is ValidationOutcome.CANCELLED
    assert runtime.calls == [] and lifecycle.cleaned == ["sbx_1"]


@pytest.mark.parametrize("disappear_at", [1, 2, 3])
def test_runtime_disappearance_fails_without_false_termination(disappear_at: int) -> None:
    runtime = ControlledRuntime(disappear_at=disappear_at)
    value, _, lifecycle, _, service = build(runtime)
    report = service.execute(request(value), cancellation_at(2)).report
    assert report.outcome is ValidationOutcome.FAILED
    assert value.session.state is VerificationState.FAILED
    assert lifecycle.cleaned == ["sbx_1"]


def test_terminate_failure_still_escalates_to_kill() -> None:
    runtime = ControlledRuntime(terminate_fails=True, graceful=False)
    value, _, _, _, service = build(runtime)
    report = service.execute(request(value), cancellation_at(2)).report
    assert report.outcome is ValidationOutcome.CANCELLED
    assert "terminate" in runtime.calls and "kill" in runtime.calls
    assert not runtime.active


@pytest.mark.parametrize(("kill_fails", "collect_fails"), [(True, False), (False, True)])
def test_unrecoverable_control_or_collection_failure_is_infrastructure_failed(
    kill_fails: bool, collect_fails: bool
) -> None:
    runtime = ControlledRuntime(graceful=False, kill_fails=kill_fails, collect_fails=collect_fails)
    value, _, lifecycle, _, service = build(runtime)
    report = service.execute(request(value), cancellation_at(2)).report
    assert report.outcome is ValidationOutcome.FAILED
    assert report.validator_evidence[0].disposition is ValidatorDisposition.FAILED
    assert lifecycle.cleaned == ["sbx_1"]


@pytest.mark.parametrize("tamper", ["sandbox", "attempt", "validator", "execution"])
def test_logical_handle_tampering_fails_closed(tamper: str) -> None:
    runtime = ControlledRuntime()
    value, _, _, _, _ = build(runtime)
    handle = runtime.start(
        RuntimeValidationOrchestrator._request(value, value.plan.steps[0]),
        value.session.session_id,
        value.plan.steps[0].step_id,
    )
    changes = {
        "sandbox": {"sandbox_id": "sbx_other"},
        "attempt": {"attempt_id": "ver_other"},
        "validator": {"validator_id": "step_other"},
        "execution": {"execution_id": "vexec_other"},
    }[tamper]
    with pytest.raises(VerificationPolicyError):
        runtime.terminate(replace(handle, **changes))


def test_one_active_validator_per_sandbox() -> None:
    runtime = ControlledRuntime()
    value, _, _, _, _ = build(runtime)
    process_request = RuntimeValidationOrchestrator._request(value, value.plan.steps[0])
    runtime.start(process_request, value.session.session_id, "step_a")
    with pytest.raises(VerificationPolicyError, match="ALREADY_ACTIVE"):
        runtime.start(process_request, value.session.session_id, "step_b")
