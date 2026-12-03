from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from github_tool_agent.application.ports.verification_artifact_stager import (
    VerificationArtifactStagingEvidence,
)
from github_tool_agent.application.ports.verification_execution import (
    VerificationExecutionContext,
)
from github_tool_agent.application.ports.verification_runtime import (
    VerificationExecutionHandle,
    VerificationProcessState,
    VerificationProcessStatus,
    VerificationRuntimeResult,
)
from github_tool_agent.application.services.runtime_validation import (
    ExecuteVerificationRequest,
    RuntimeValidationOrchestrator,
)
from github_tool_agent.application.services.verification_environment import (
    PreparedVerificationEnvironment,
)
from github_tool_agent.application.services.verification_runtime_revalidator import (
    SandboxEnvironmentRevalidator,
)
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import VerificationStepType
from github_tool_agent.domain.verification.validation import (
    ValidationObservation,
    ValidationOutcome,
    ValidatorDisposition,
)
from tests.phase4.test_verification_environment import DIGEST, NOW, session, verification_plan


def context(two_steps: bool = False) -> VerificationExecutionContext:
    item = session()
    item.state = VerificationState.READY_FOR_VALIDATION
    plan = verification_plan()
    if two_steps:
        first = replace(plan.steps[0], step_id="step_a")
        second = replace(plan.steps[0], step_id="step_b")
        plan = replace(plan, steps=(first, second))
    staging = VerificationArtifactStagingEvidence(
        item.session_id,
        item.build_job_id,
        "bar_1",
        DIGEST,
        7,
        DIGEST,
        DIGEST,
        DIGEST,
        "/workspace/build/verified-artifact",
        NOW,
        "wsp_1",
        "wrs_1",
        DIGEST,
        7,
    )
    environment = PreparedVerificationEnvironment(
        item.session_id,
        "sbx_1",
        "runtime_1",
        "wsp_1",
        "wrs_1",
        "bar_1",
        staging,
        (),
        plan.plan_id,
        plan.digest,
        plan.pack_id,
        plan.pack_version,
    )
    return VerificationExecutionContext(item, environment, plan, DIGEST)


class Store:
    def __init__(self, value: VerificationExecutionContext, claim: bool = True) -> None:
        self.value, self.claim_result = value, claim
        self.report = None
        self.evidence = []
        self.saved = []

    def resolve(self, session_id):
        return self.value if session_id == self.value.session.session_id else None

    def existing_report(self, session_id):
        return self.report

    def claim(self, session_id, expected_revision):
        return self.claim_result

    def save_session(self, item):
        self.saved.append((item.state, item.revision))

    def append_evidence(self, session_id, evidence):
        self.evidence.append(evidence)

    def finalize(self, report):
        if self.report is not None:
            raise VerificationPolicyError("duplicate report")
        self.report = report

    def record_cleanup(self, session_id, status, failure_code):
        self.cleanup = (session_id, status, failure_code)

    def record_active(self, session_id, handle):
        self.active = handle

    def record_cancellation(self, session_id, at):
        self.cancelled_at = at

    def clear_active(self, session_id, execution_id):
        self.active = None


class Revalidator:
    def __init__(self, fail: bool = False) -> None:
        self.calls, self.fail = 0, fail

    def validate(self, context):
        self.calls += 1
        if self.fail:
            raise VerificationIntegrityError("RUNTIME_POLICY_CHANGED")


class Runtime:
    def __init__(self, results=None, fail_at: int | None = None) -> None:
        self.results = list(results or [result()])
        self.fail_at = fail_at
        self.requests = []
        self.current = None

    def execute(self, request):
        self.requests.append(request)
        if self.fail_at == len(self.requests):
            raise VerificationPolicyError("runtime disappeared")
        return self.results.pop(0)

    def start(self, request, attempt_id, validator_id):
        self.requests.append(request)
        if self.fail_at == len(self.requests):
            raise VerificationPolicyError("runtime disappeared")
        self.current = self.results.pop(0)
        return VerificationExecutionHandle(
            "handle_1", request.sandbox_id, attempt_id, validator_id, NOW
        )

    def inspect_execution(self, handle):
        return VerificationProcessStatus(VerificationProcessState.EXITED, True)

    def terminate(self, handle):
        pass

    def kill(self, handle):
        pass

    def collect(self, handle, timeout_seconds):
        return self.current

    def stop(self, sandbox_id):
        pass

    def cleanup(self, sandbox_id):
        pass


class Lifecycle:
    def __init__(self, fail: bool = False) -> None:
        self.cleaned = []
        self.fail = fail

    def cleanup(self, sandbox_id):
        self.cleaned.append(sandbox_id)
        if self.fail:
            raise VerificationPolicyError("cleanup failed")


def result(
    *,
    exit_code: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    timed_out: bool = False,
    oom: bool = False,
    truncated: bool = False,
):
    return VerificationRuntimeResult(
        "vexec_1",
        exit_code,
        stdout,
        stderr,
        NOW,
        NOW,
        1,
        timed_out,
        oom,
        truncated,
    )


def request(value: VerificationExecutionContext) -> ExecuteVerificationRequest:
    return ExecuteVerificationRequest(
        value.session.session_id,
        value.environment.sandbox_session_id,
        value.plan.plan_id,
        value.plan.digest,
        value.session.requested_by,
    )


def runner(
    value: VerificationExecutionContext,
    *,
    results=None,
    fail_at=None,
    claim=True,
    cleanup_fail=False,
    revalidate_fail=False,
):
    store = Store(value, claim)
    runtime = Runtime(results, fail_at)
    lifecycle = Lifecycle(cleanup_fail)
    validator = Revalidator(revalidate_fail)
    service = RuntimeValidationOrchestrator(store, validator, runtime, lifecycle, lambda: NOW)
    return service, store, runtime, lifecycle, validator


def test_success_runs_in_plan_order_persists_report_and_cleans_environment() -> None:
    value = context(True)
    service, store, runtime, lifecycle, validator = runner(value, results=[result(), result()])
    execution = service.execute(request(value))
    assert execution.report.outcome is ValidationOutcome.VERIFIED
    assert [item.invocation_id for item in runtime.requests] == [
        step.invocation_identity for step in value.plan.steps
    ]
    assert [item.validator_id for item in execution.report.validator_evidence] == [
        "step_a",
        "step_b",
    ]
    assert value.session.state is VerificationState.VERIFIED
    assert lifecycle.cleaned == ["sbx_1"] and validator.calls == 1
    assert store.report is execution.report


@pytest.mark.parametrize(
    ("runtime_result", "reason"),
    [
        (result(exit_code=2), "VALIDATOR_EXIT_CODE_REJECTED"),
        (result(timed_out=True), "VALIDATOR_TIMEOUT"),
        (result(oom=True), "VALIDATOR_RESOURCE_LIMIT_EXCEEDED"),
        (result(truncated=True), "VALIDATOR_OUTPUT_LIMIT_EXCEEDED"),
    ],
)
def test_policy_results_are_rejected_not_infrastructure_failures(runtime_result, reason) -> None:
    value = context()
    service, _, _, lifecycle, _ = runner(value, results=[runtime_result])
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.REJECTED
    assert report.reason_codes == (reason,)
    assert value.session.state is VerificationState.REJECTED
    assert lifecycle.cleaned == ["sbx_1"]


def test_runtime_failure_is_failed_with_remaining_validator_not_run() -> None:
    value = context(True)
    service, store, _, lifecycle, _ = runner(value, fail_at=1)
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.FAILED
    assert [item.disposition for item in report.validator_evidence] == [
        ValidatorDisposition.FAILED,
        ValidatorDisposition.NOT_RUN,
    ]
    assert len(store.evidence) == 1 and lifecycle.cleaned == ["sbx_1"]


@pytest.mark.parametrize("cancel_check", [1, 2])
def test_cancellation_stops_remaining_validation_and_cleans(cancel_check: int) -> None:
    value = context(True)
    service, _, runtime, lifecycle, _ = runner(value, results=[result(), result()])
    checks = 0

    def cancelled() -> bool:
        nonlocal checks
        checks += 1
        return checks == cancel_check

    report = service.execute(request(value), cancelled).report
    assert report.outcome is ValidationOutcome.CANCELLED
    assert value.session.state is VerificationState.CANCELLED
    assert len(runtime.requests) < 2
    assert lifecycle.cleaned == ["sbx_1"]


@pytest.mark.parametrize(
    "field",
    ["sandbox_session_id", "plan_id", "plan_digest", "owner_id"],
)
def test_request_identity_tampering_runs_zero_validators(field: str) -> None:
    value = context()
    service, _, runtime, lifecycle, _ = runner(value)
    bad = replace(request(value), **{field: "tampered"})
    with pytest.raises(VerificationIntegrityError):
        service.execute(bad)
    assert runtime.requests == [] and lifecycle.cleaned == []


@pytest.mark.parametrize(
    "environment_field",
    ["workspace_id", "reservation_id", "build_artifact_id", "pack_version"],
)
def test_environment_identity_tampering_is_rejected_by_revalidation(
    environment_field: str,
) -> None:
    value = context()
    value = replace(
        value,
        environment=replace(value.environment, **{environment_field: "tampered"}),
    )

    class OwnershipRevalidator(Revalidator):
        def validate(self, context):
            super().validate(context)
            evidence = context.environment.staging_evidence
            if (
                context.environment.workspace_id != evidence.workspace_id
                or context.environment.reservation_id != evidence.reservation_id
                or context.environment.build_artifact_id != evidence.artifact_id
                or context.environment.pack_version != context.plan.pack_version
            ):
                raise VerificationIntegrityError("ownership mismatch")

    store, runtime, lifecycle = Store(value), Runtime(), Lifecycle()
    service = RuntimeValidationOrchestrator(
        store, OwnershipRevalidator(), runtime, lifecycle, lambda: NOW
    )
    with pytest.raises(VerificationIntegrityError):
        service.execute(request(value))
    assert runtime.requests == []


def test_output_is_combined_bounded_and_binary_safe() -> None:
    value = context()
    step = replace(value.plan.steps[0], log_limit_bytes=5)
    plan = replace(value.plan, steps=(step,))
    value = replace(
        value,
        plan=plan,
        environment=replace(
            value.environment,
            verification_plan_digest=plan.digest,
        ),
    )
    service, _, _, _, _ = runner(
        value, results=[result(stdout=b"\xff\x1b[31mAAAA", stderr=b"BBBB")]
    )
    report = service.execute(request(value)).report
    evidence = report.validator_evidence[0]
    assert evidence.stdout_bytes + evidence.stderr_bytes <= 5
    assert evidence.output_truncated
    assert ValidationObservation.OUTPUT_LIMIT_EXCEEDED in evidence.observations


def test_existing_report_is_idempotently_returned_without_execution() -> None:
    value = context()
    service, _, runtime, lifecycle, _ = runner(value)
    first = service.execute(request(value)).report
    second = service.execute(request(value))
    assert second.existing and second.report is first
    assert len(runtime.requests) == 1 and lifecycle.cleaned == ["sbx_1"]


def test_concurrency_claim_allows_only_one_runner() -> None:
    value = context()
    service, _, runtime, _, _ = runner(value, claim=False)
    with pytest.raises(VerificationPolicyError, match="ALREADY_RUNNING"):
        service.execute(request(value))
    assert runtime.requests == []


def test_runtime_revalidation_failure_prevents_execution() -> None:
    value = context()
    service, _, runtime, lifecycle, validator = runner(value, revalidate_fail=True)
    with pytest.raises(VerificationIntegrityError):
        service.execute(request(value))
    assert validator.calls == 1 and runtime.requests == [] and lifecycle.cleaned == []


def test_cleanup_failure_preserves_verified_outcome() -> None:
    value = context()
    service, _, _, lifecycle, _ = runner(value, cleanup_fail=True)
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.VERIFIED
    assert report.cleanup_status == "FAILED"
    assert "VERIFICATION_CLEANUP_FAILED" in report.reason_codes
    assert lifecycle.cleaned == ["sbx_1"]


def test_report_digest_is_stable_and_sensitive() -> None:
    value = context()
    service, _, _, _, _ = runner(value)
    report = service.execute(request(value)).report
    assert report.evidence_digest == report.evidence_digest
    changed = replace(report, cleanup_status="FAILED")
    assert changed.evidence_digest != report.evidence_digest


def test_concrete_revalidator_checks_persisted_sandbox_ownership() -> None:
    value = context()
    labels = {
        "github-tool-agent.sandbox-id": "sbx_1",
        "github-tool-agent.workspace-id": "wsp_1",
        "github-tool-agent.workspace-reservation-id": "wrs_1",
        "github-tool-agent.verification-session-id": "ver_1",
        "github-tool-agent.verification-plan-digest": value.plan.digest,
        "github-tool-agent.build-job-id": "bld_1",
        "github-tool-agent.verification-pack-id": value.plan.pack_id,
        "github-tool-agent.verification-pack-version": value.plan.pack_version,
        "github-tool-agent.resource-purpose": "verification",
    }
    sandbox = SimpleNamespace(
        state=SandboxState.READY,
        runtime_instance_id="runtime_1",
        workspace_identifier="wsp_1",
        labels=labels,
    )
    operations = SimpleNamespace(get=lambda sandbox_id: sandbox)
    revalidator = SandboxEnvironmentRevalidator(operations)
    revalidator.validate(value)
    sandbox.labels = {**labels, "github-tool-agent.workspace-reservation-id": "tampered"}
    with pytest.raises(VerificationIntegrityError):
        revalidator.validate(value)


def smoke_context() -> VerificationExecutionContext:
    value = context()
    steps = tuple(
        replace(
            value.plan.steps[0],
            step_id=f"step_smoke_{order}",
            step_type=VerificationStepType.STARTUP_PROBE,
            argv=(argument,),
            failure_policy="FALLBACK_ALTERNATIVE",
            log_limit_bytes=1024,
        )
        for order, argument in enumerate(("--help", "-h", "--version"), start=1)
    )
    plan = replace(value.plan, steps=steps, pack_id="CLI_SMOKE", pack_version="v1")
    environment = replace(
        value.environment,
        verification_plan_digest=plan.digest,
        pack_id=plan.pack_id,
    )
    return replace(value, plan=plan, environment=environment)


def test_general_cli_smoke_accepts_any_safe_help_argument() -> None:
    value = smoke_context()
    service, _, runtime, lifecycle, _ = runner(
        value,
        results=[
            result(exit_code=2, stderr=b"unknown option\n"),
            result(stdout=b"usage: tool [options]\n"),
            result(exit_code=2),
        ],
    )
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.VERIFIED
    assert report.reason_codes == ()
    assert [item.exit_code for item in report.validator_evidence] == [2, 0, 2]
    assert value.session.state is VerificationState.VERIFIED
    assert len(runtime.requests) == 3 and lifecycle.cleaned == ["sbx_1"]


def test_general_cli_smoke_accepts_version_text_on_stderr() -> None:
    value = smoke_context()
    service, _, _, _, _ = runner(
        value,
        results=[
            result(exit_code=2),
            result(stderr=b"tool 1.2.3\n"),
            result(exit_code=2),
        ],
    )
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.VERIFIED


def test_general_cli_smoke_rejects_when_no_candidate_succeeds() -> None:
    value = smoke_context()
    service, _, _, lifecycle, _ = runner(
        value,
        results=[
            result(exit_code=2),
            result(exit_code=2),
            result(exit_code=2),
        ],
    )
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.REJECTED
    assert "NO_USABLE_SMOKE_INVOCATION" in report.reason_codes
    assert value.session.state is VerificationState.REJECTED
    assert lifecycle.cleaned == ["sbx_1"]


def test_general_cli_smoke_rejects_empty_output_and_tracebacks() -> None:
    value = smoke_context()
    service, _, _, _, _ = runner(
        value,
        results=[
            result(stdout=b"   \n"),
            result(stderr=b"Traceback (most recent call last):\nZeroDivisionError\n"),
            result(exit_code=2),
        ],
    )
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.REJECTED
    observations = {
        observation for item in report.validator_evidence for observation in item.observations
    }
    assert ValidationObservation.OUTPUT_CONTENT_REJECTED in observations


def test_non_blocking_rejection_still_fails_the_plan_at_the_end() -> None:
    value = context()
    first = replace(
        value.plan.steps[0], step_id="step_negative", failure_policy="RECORD_AND_CONTINUE"
    )
    second = replace(value.plan.steps[0], step_id="step_followup")
    plan = replace(value.plan, steps=(first, second))
    value = replace(
        value,
        plan=plan,
        environment=replace(value.environment, verification_plan_digest=plan.digest),
    )
    service, _, _, _, _ = runner(value, results=[result(exit_code=2), result()])
    report = service.execute(request(value)).report
    assert report.outcome is ValidationOutcome.REJECTED
    assert report.reason_codes == ("VALIDATOR_EXIT_CODE_REJECTED",)
    assert [item.disposition for item in report.validator_evidence] == [
        ValidatorDisposition.REJECTED,
        ValidatorDisposition.ACCEPTED,
    ]
