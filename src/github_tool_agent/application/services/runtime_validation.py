from __future__ import annotations

import hashlib
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from time import monotonic, sleep

from github_tool_agent.application.ports.verification_execution import (
    VerificationEnvironmentRevalidator,
    VerificationExecutionContext,
    VerificationExecutionStore,
)
from github_tool_agent.application.ports.verification_runtime import (
    VerificationProcessState,
    VerificationRuntime,
    VerificationRuntimeRequest,
    VerificationRuntimeResult,
)
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    VerificationSandboxLifecycle,
)
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
    VerificationPreparationCancelled,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import VerificationStep
from github_tool_agent.domain.verification.validation import (
    ValidationObservation,
    ValidationOutcome,
    ValidatorDisposition,
    ValidatorEvidence,
    VerificationReport,
)


@dataclass(frozen=True, slots=True)
class ExecuteVerificationRequest:
    session_id: str
    sandbox_session_id: str
    plan_id: str
    plan_digest: str
    owner_id: str


@dataclass(frozen=True, slots=True)
class VerificationExecutionResult:
    report: VerificationReport
    existing: bool = False


@dataclass(frozen=True, slots=True)
class _ControlledResult:
    result: VerificationRuntimeResult
    cancelled: bool
    termination_requested: bool
    force_kill_requested: bool
    final_state: VerificationProcessState


class RuntimeValidationOrchestrator:
    def __init__(
        self,
        store: VerificationExecutionStore,
        revalidator: VerificationEnvironmentRevalidator,
        runtime: VerificationRuntime,
        lifecycle: VerificationSandboxLifecycle,
        now: Callable[[], Timestamp],
        monotonic_clock: Callable[[], float] = monotonic,
        sleeper: Callable[[float], None] = sleep,
        poll_interval_seconds: float = 0.05,
        termination_grace_seconds: float = 1.0,
        collection_timeout_seconds: float = 2.0,
    ) -> None:
        self.store = store
        self.revalidator = revalidator
        self.runtime = runtime
        self.lifecycle = lifecycle
        self.now = now
        self.monotonic_clock = monotonic_clock
        self.sleeper = sleeper
        self.poll_interval_seconds = poll_interval_seconds
        self.termination_grace_seconds = termination_grace_seconds
        self.collection_timeout_seconds = collection_timeout_seconds

    def execute(
        self,
        request: ExecuteVerificationRequest,
        cancelled: Callable[[], bool] | None = None,
    ) -> VerificationExecutionResult:
        existing = self.store.existing_report(request.session_id)
        if existing is not None:
            return VerificationExecutionResult(existing, True)
        context = self.store.resolve(request.session_id)
        if context is None:
            raise VerificationIntegrityError("VERIFICATION_NOT_FOUND")
        self._validate_request(request, context)
        self.revalidator.validate(context)
        session = context.session
        if not self.store.claim(session.session_id, session.revision):
            raise VerificationPolicyError("VERIFICATION_ALREADY_RUNNING")
        cancellation = cancelled or (lambda: False)
        started_at = self.now()
        evidence: list[ValidatorEvidence] = []
        outcome = ValidationOutcome.FAILED
        reasons: list[str] = []
        has_fallback = any(
            item.failure_policy == "FALLBACK_ALTERNATIVE" for item in context.plan.steps
        )
        fallback_accepted = False
        blocking_rejection = False
        session.transition(
            VerificationState.VALIDATING,
            started_at,
            "VerificationValidationStarted",
        )
        session.revision += 1
        self.store.save_session(session)
        try:
            for order, step in enumerate(context.plan.steps, start=1):
                if cancellation():
                    outcome = ValidationOutcome.CANCELLED
                    reasons.append("VERIFICATION_CANCELLED")
                    evidence.extend(self._not_run(context.plan.steps[order - 1 :], order))
                    break
                try:
                    controlled = self._execute_controlled(context, step, cancellation)
                except Exception:
                    item = self._failed(step, order, self.now())
                    evidence.append(item)
                    self.store.append_evidence(session.session_id, item)
                    reasons.append("VALIDATOR_EXECUTION_FAILED")
                    evidence.extend(self._not_run(context.plan.steps[order:], order + 1))
                    outcome = ValidationOutcome.FAILED
                    break
                item = (
                    self._cancelled(step, order, controlled)
                    if controlled.cancelled
                    else self._normalize(step, order, controlled.result)
                )
                evidence.append(item)
                self.store.append_evidence(session.session_id, item)
                if controlled.cancelled:
                    outcome = ValidationOutcome.CANCELLED
                    reasons.append("VERIFICATION_CANCELLED")
                    evidence.extend(self._not_run(context.plan.steps[order:], order + 1))
                    break
                if item.disposition is ValidatorDisposition.REJECTED:
                    if step.failure_policy == "FALLBACK_ALTERNATIVE":
                        continue
                    reasons.append(item.reason_code or "VALIDATOR_POLICY_REJECTED")
                    outcome = ValidationOutcome.REJECTED
                    blocking_rejection = True
                    if step.failure_policy == "BLOCK_LATER_STEPS":
                        evidence.extend(self._not_run(context.plan.steps[order:], order + 1))
                        break
                elif step.failure_policy == "FALLBACK_ALTERNATIVE":
                    fallback_accepted = True
            else:
                if blocking_rejection:
                    outcome = ValidationOutcome.REJECTED
                elif has_fallback and not fallback_accepted:
                    reasons.append("NO_USABLE_SMOKE_INVOCATION")
                    outcome = ValidationOutcome.REJECTED
                else:
                    outcome = ValidationOutcome.VERIFIED
            if outcome is ValidationOutcome.CANCELLED:
                raise VerificationPreparationCancelled("Verification validation was cancelled.")
        except VerificationPreparationCancelled:
            outcome = ValidationOutcome.CANCELLED
        finally:
            cleanup_status = "SUCCEEDED"
            try:
                self.lifecycle.cleanup(context.environment.sandbox_session_id)
            except Exception:
                cleanup_status = "FAILED"
                reasons.append("VERIFICATION_CLEANUP_FAILED")
        completed_at = self.now()
        report = VerificationReport(
            self._report_id(session.session_id, context.plan.digest),
            1,
            session.session_id,
            context.environment.sandbox_session_id,
            context.environment.workspace_id,
            context.environment.reservation_id,
            context.environment.build_artifact_id,
            context.artifact_digest,
            context.plan.plan_id,
            context.plan.digest,
            context.plan.pack_id,
            context.plan.pack_version,
            tuple(evidence),
            outcome,
            tuple(sorted(set(reasons))),
            started_at,
            completed_at,
            cleanup_status,
        )
        self.store.finalize(report)
        self.store.record_cleanup(
            session.session_id,
            cleanup_status,
            "VERIFICATION_CLEANUP_FAILED" if cleanup_status == "FAILED" else None,
        )
        target = {
            ValidationOutcome.VERIFIED: VerificationState.VERIFIED,
            ValidationOutcome.REJECTED: VerificationState.REJECTED,
            ValidationOutcome.FAILED: VerificationState.FAILED,
            ValidationOutcome.CANCELLED: VerificationState.CANCELLED,
        }[outcome]
        if target in {VerificationState.FAILED, VerificationState.CANCELLED}:
            session.fail(
                target,
                reasons[0] if reasons else target.value,
                target.value,
                completed_at,
            )
        else:
            session.transition(target, completed_at, f"Verification{target.value.title()}")
        session.revision += 1
        self.store.save_session(session)
        return VerificationExecutionResult(report)

    def _execute_controlled(
        self,
        context: VerificationExecutionContext,
        step: VerificationStep,
        cancelled: Callable[[], bool],
    ) -> _ControlledResult:
        handle = self.runtime.start(
            self._request(context, step), context.session.session_id, step.step_id
        )
        self.store.record_active(context.session.session_id, handle)
        deadline = self.monotonic_clock() + step.timeout_seconds
        cancellation_won = False
        timed_out = False
        termination_requested = False
        force_kill_requested = False
        while True:
            status = self.runtime.inspect_execution(handle)
            if status.terminal:
                break
            if cancelled():
                cancellation_won = True
                self.store.record_cancellation(
                    context.session.session_id, self.now().value.isoformat()
                )
                break
            if self.monotonic_clock() >= deadline:
                timed_out = True
                break
            self.sleeper(self.poll_interval_seconds)
        if cancellation_won or timed_out:
            termination_requested = True
            with suppress(Exception):
                self.runtime.terminate(handle)
            grace_deadline = self.monotonic_clock() + self.termination_grace_seconds
            while not self.runtime.inspect_execution(handle).terminal:
                if self.monotonic_clock() >= grace_deadline:
                    force_kill_requested = True
                    self.runtime.kill(handle)
                    break
                self.sleeper(self.poll_interval_seconds)
            reap_deadline = self.monotonic_clock() + self.collection_timeout_seconds
            while not self.runtime.inspect_execution(handle).terminal:
                if self.monotonic_clock() >= reap_deadline:
                    raise VerificationPolicyError("VALIDATOR_REAP_TIMEOUT")
                self.sleeper(self.poll_interval_seconds)
        final_status = self.runtime.inspect_execution(handle)
        result = self.runtime.collect(handle, self.collection_timeout_seconds)
        self.store.clear_active(context.session.session_id, handle.execution_id)
        if result.execution_id != handle.execution_id:
            result = VerificationRuntimeResult(
                handle.execution_id,
                result.exit_code,
                result.stdout,
                result.stderr,
                result.started_at,
                result.completed_at,
                result.duration_ms,
                result.timed_out,
                result.oom_killed,
                result.output_truncated,
            )
        if timed_out and not result.timed_out:
            result = VerificationRuntimeResult(
                result.execution_id,
                result.exit_code,
                result.stdout,
                result.stderr,
                result.started_at,
                result.completed_at,
                result.duration_ms,
                True,
                result.oom_killed,
                result.output_truncated,
            )
        return _ControlledResult(
            result,
            cancellation_won,
            termination_requested,
            force_kill_requested,
            final_status.state,
        )

    @staticmethod
    def _validate_request(
        request: ExecuteVerificationRequest, context: VerificationExecutionContext
    ) -> None:
        environment, session, plan = context.environment, context.session, context.plan
        if (
            session.state is not VerificationState.READY_FOR_VALIDATION
            or request.owner_id != session.requested_by
            or request.sandbox_session_id != environment.sandbox_session_id
            or request.plan_id != plan.plan_id
            or request.plan_digest != plan.digest
            or environment.verification_session_id != session.session_id
            or environment.verification_plan_id != plan.plan_id
            or environment.verification_plan_digest != plan.digest
            or environment.pack_id != plan.pack_id
            or environment.pack_version != plan.pack_version
            or environment.state is not VerificationState.READY_FOR_VALIDATION
        ):
            raise VerificationIntegrityError("VERIFICATION_ENVIRONMENT_MISMATCH")

    @staticmethod
    def _request(
        context: VerificationExecutionContext, step: VerificationStep
    ) -> VerificationRuntimeRequest:
        replacements = {
            "{artifact}": "/workspace/build/verified-artifact",
            "{input}": "/workspace/input",
            "{output}": "/workspace/output",
        }
        argv = tuple(replacements.get(item, item) for item in step.argv)
        return VerificationRuntimeRequest(
            context.environment.sandbox_session_id,
            step.invocation_identity,
            context.plan.executable_identity,
            argv,
            step.working_directory,
            (("LANG", "C.UTF-8"), ("TZ", "UTC")),
            step.timeout_seconds,
            step.log_limit_bytes,
            step.expected_exit_codes,
            step.network_mode,
            step.expected_outputs,
            step.validators,
        )

    @staticmethod
    def _bounded(data: bytes, limit: int) -> tuple[bytes, bool]:
        return data[:limit], len(data) > limit

    def _normalize(
        self, step: VerificationStep, order: int, result: VerificationRuntimeResult
    ) -> ValidatorEvidence:
        stdout, stdout_cut = self._bounded(result.stdout, step.log_limit_bytes)
        remaining = max(0, step.log_limit_bytes - len(stdout))
        stderr, stderr_cut = self._bounded(result.stderr, remaining)
        truncated = result.output_truncated or stdout_cut or stderr_cut
        if result.timed_out:
            disposition = ValidatorDisposition.REJECTED
            observations = (ValidationObservation.VALIDATOR_TIMED_OUT,)
            reason = "VALIDATOR_TIMEOUT"
        elif result.oom_killed:
            disposition = ValidatorDisposition.REJECTED
            observations = (ValidationObservation.RESOURCE_LIMIT_EXCEEDED,)
            reason = "VALIDATOR_RESOURCE_LIMIT_EXCEEDED"
        elif truncated:
            disposition = ValidatorDisposition.REJECTED
            observations = (ValidationObservation.OUTPUT_LIMIT_EXCEEDED,)
            reason = "VALIDATOR_OUTPUT_LIMIT_EXCEEDED"
        elif result.exit_code not in step.expected_exit_codes:
            disposition = ValidatorDisposition.REJECTED
            observations = (ValidationObservation.EXIT_CODE_REJECTED,)
            reason = "VALIDATOR_EXIT_CODE_REJECTED"
        elif step.failure_policy == "FALLBACK_ALTERNATIVE":
            combined = (result.stdout + result.stderr).strip()
            if not combined:
                disposition = ValidatorDisposition.REJECTED
                observations = (ValidationObservation.OUTPUT_CONTENT_REJECTED,)
                reason = "VALIDATOR_OUTPUT_EMPTY"
            elif b"traceback (most recent call last)" in combined.lower():
                disposition = ValidatorDisposition.REJECTED
                observations = (ValidationObservation.OUTPUT_CONTENT_REJECTED,)
                reason = "VALIDATOR_TRACEBACK_DETECTED"
            else:
                disposition = ValidatorDisposition.ACCEPTED
                observations = (ValidationObservation.VALIDATOR_PASSED,)
                reason = None
        else:
            disposition = ValidatorDisposition.ACCEPTED
            observations = (ValidationObservation.VALIDATOR_PASSED,)
            reason = None
        return ValidatorEvidence(
            step.step_id,
            "v1",
            result.execution_id,
            order,
            result.started_at,
            result.completed_at,
            result.duration_ms,
            result.exit_code,
            result.timed_out,
            result.oom_killed,
            "sha256:" + hashlib.sha256(stdout).hexdigest(),
            "sha256:" + hashlib.sha256(stderr).hexdigest(),
            len(stdout),
            len(stderr),
            truncated,
            disposition,
            observations,
            reason,
        )

    @staticmethod
    def _failed(step: VerificationStep, order: int, at: Timestamp) -> ValidatorEvidence:
        return ValidatorEvidence(
            step.step_id,
            "v1",
            None,
            order,
            at,
            at,
            None,
            None,
            False,
            False,
            None,
            None,
            0,
            0,
            False,
            ValidatorDisposition.FAILED,
            (ValidationObservation.INFRASTRUCTURE_FAILURE,),
            "VALIDATOR_EXECUTION_FAILED",
        )

    @staticmethod
    def _cancelled(
        step: VerificationStep, order: int, controlled: _ControlledResult
    ) -> ValidatorEvidence:
        result = controlled.result
        return ValidatorEvidence(
            step.step_id,
            "v1",
            result.execution_id,
            order,
            result.started_at,
            result.completed_at,
            result.duration_ms,
            result.exit_code,
            False,
            result.oom_killed,
            "sha256:" + hashlib.sha256(result.stdout).hexdigest(),
            "sha256:" + hashlib.sha256(result.stderr).hexdigest(),
            len(result.stdout),
            len(result.stderr),
            result.output_truncated,
            ValidatorDisposition.CANCELLED,
            (ValidationObservation.VALIDATION_CANCELLED,),
            "VERIFICATION_CANCELLED",
            controlled.termination_requested,
            controlled.force_kill_requested,
            controlled.final_state.value,
        )

    @staticmethod
    def _not_run(steps: tuple[VerificationStep, ...], start: int) -> list[ValidatorEvidence]:
        return [
            ValidatorEvidence(
                step.step_id,
                "v1",
                None,
                order,
                None,
                None,
                None,
                None,
                False,
                False,
                None,
                None,
                0,
                0,
                False,
                ValidatorDisposition.NOT_RUN,
                (ValidationObservation.VALIDATOR_NOT_RUN,),
                "NOT_RUN",
            )
            for order, step in enumerate(steps, start=start)
        ]

    @staticmethod
    def _report_id(session_id: str, plan_digest: str) -> str:
        value = hashlib.sha256(f"{session_id}:{plan_digest}".encode()).hexdigest()[:32]
        return f"vrpt_{value}"
