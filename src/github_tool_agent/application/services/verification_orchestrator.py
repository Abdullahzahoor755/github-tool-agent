from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.ports.trusted_fixture_store import (
    MaterializedFixture,
    TrustedFixtureMaterializer,
)
from github_tool_agent.application.ports.verification_output import VerificationOutputCollector
from github_tool_agent.application.ports.verification_runtime import (
    VerificationRuntime,
    VerificationRuntimeRequest,
    VerificationRuntimeResult,
)
from github_tool_agent.application.services.build import LogSanitizer
from github_tool_agent.application.services.verification import BuildIntegrityGate
from github_tool_agent.application.services.verification_registry import (
    VerificationRegistryResolver,
)
from github_tool_agent.application.services.verification_sandbox_lifecycle import (
    VerificationSandboxLifecycle,
)
from github_tool_agent.domain.build.models import (
    BuildArtifact,
    BuildCacheEntry,
    BuildJob,
    BuildPlan,
)
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.verification.errors import (
    VerificationIntegrityError,
    VerificationPolicyError,
)
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import (
    CapabilityClaim,
    VerificationInterface,
    VerificationOutputEvidence,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
    VerificationStepExecution,
    VerificationStepType,
)
from github_tool_agent.domain.verification.registry import VerificationPackDefinition


class VerificationCancelled(VerificationPolicyError):
    code = "VERIFICATION_CANCELLED"


@dataclass(frozen=True, slots=True)
class VerificationExecutionResult:
    plan: VerificationPlan
    executions: tuple[VerificationStepExecution, ...]
    outputs: tuple[VerificationOutputEvidence, ...]
    fixtures: tuple[MaterializedFixture, ...]
    cleanup_succeeded: bool


class VerificationPlanMaterializer:
    def materialize(
        self,
        session: VerificationSession,
        build_plan: BuildPlan,
        artifacts: tuple[BuildArtifact, ...],
        claims: tuple[CapabilityClaim, ...],
        pack: VerificationPackDefinition,
        invocation_id: str,
        executable_identity: str,
        runtime_image_digest: str,
        agent_version: str,
    ) -> VerificationPlan:
        if not claims or not artifacts:
            raise VerificationPolicyError(
                "Verification planning requires trusted claims and artifacts."
            )
        fixture_versions = tuple(sorted((item, "v1") for item in pack.required_fixture_ids))

        def step(
            step_id: str,
            step_type: VerificationStepType,
            fixtures: tuple[str, ...],
            outputs: tuple[str, ...],
            exit_codes: tuple[int, ...] = (0,),
            failure_policy: str = "BLOCK_LATER_STEPS",
            argv: tuple[str, ...] = ("{artifact}", "{input}", "{output}"),
        ) -> VerificationStep:
            limits = dict(pack.resource_expectations)
            return VerificationStep(
                step_id,
                step_type,
                invocation_id,
                argv,
                "/workspace/build",
                fixtures,
                outputs,
                ("LANG", "TZ"),
                pack.network_policy,
                "READ_ARTIFACTS_READ_FIXTURES_WRITE_OUTPUTS",
                pack.child_process_policy,
                1,
                limits.get("memory_bytes", 64 * 1024 * 1024),
                8,
                limits.get("output_bytes", 1024 * 1024),
                1024 * 1024,
                30,
                10,
                exit_codes,
                pack.structural_validator_ids + pack.semantic_validator_ids,
                failure_policy,
            )

        if pack.smoke_only:
            steps = tuple(
                step(
                    f"step_smoke_{order}",
                    VerificationStepType.STARTUP_PROBE,
                    (),
                    (),
                    pack.smoke_expected_exit_codes,
                    "FALLBACK_ALTERNATIVE",
                    argv,
                )
                for order, argv in enumerate(pack.smoke_argv_candidates, start=1)
            )
        else:
            steps = (
                step("step_probe", VerificationStepType.INTERFACE_PROBE, (), ()),
                step("step_smoke", VerificationStepType.STARTUP_PROBE, (), ()),
                step(
                    "step_capability",
                    VerificationStepType.CAPABILITY_TEST,
                    (pack.required_fixture_ids[0],),
                    pack.expected_outputs,
                ),
                step(
                    "step_negative",
                    VerificationStepType.NEGATIVE_TEST,
                    pack.negative_test_ids,
                    (),
                    (1, 2),
                    "RECORD_AND_CONTINUE",
                ),
            )
        return VerificationPlan(
            plan_id=f"vplan_{session.session_id}",
            schema_version=1,
            tool_id=session.tool_id,
            build_job_id=session.build_job_id,
            build_plan_digest=build_plan.digest,
            build_artifact_digests=tuple(sorted(item.digest for item in artifacts)),
            source_digest=build_plan.source_digest,
            inspection_version=claims[0].inspection_version,
            capability_claim_ids=tuple(sorted(item.capability_id for item in claims)),
            detected_interface=pack.supported_interfaces[0],
            invocation_adapter=invocation_id,
            executable_identity=executable_identity,
            pack_id=pack.pack_id,
            pack_version=pack.version,
            fixture_versions=fixture_versions,
            steps=steps,
            expected_outputs=pack.expected_outputs,
            structural_validators=pack.structural_validator_ids,
            semantic_validators=pack.semantic_validator_ids,
            security_observations=tuple(item.value for item in pack.observations),
            filesystem_policy="managed-workspace-v1",
            process_policy=pack.child_process_policy,
            network_policy=pack.network_policy,
            resource_limits=pack.resource_expectations,
            total_timeout_seconds=sum(item.timeout_seconds for item in steps),
            determinism_run_count=1,
            scoring_policy_version="score-v1",
            runtime_image_digest=runtime_image_digest,
            security_policy_version="verification-security-v1",
            agent_version=agent_version,
            architecture="amd64",
            approval_required=False,
        )


class VerificationOrchestrator:
    """Fly 3 coordinator: executes only pre-materialized trusted metadata through ports."""

    def __init__(
        self,
        registry: VerificationRegistryResolver,
        integrity_gate: BuildIntegrityGate,
        materializer: VerificationPlanMaterializer,
        fixtures: TrustedFixtureMaterializer,
        runtime: VerificationRuntime,
        output_collector: VerificationOutputCollector | None,
        now: Callable[[], Timestamp],
        sanitizer: LogSanitizer | None = None,
        sandbox_lifecycle: VerificationSandboxLifecycle | None = None,
    ) -> None:
        self.registry = registry
        self.integrity_gate = integrity_gate
        self.materializer = materializer
        self.fixtures = fixtures
        self.runtime = runtime
        self.output_collector = output_collector
        self.now = now
        self.sanitizer = sanitizer or LogSanitizer()
        self.sandbox_lifecycle = sandbox_lifecycle

    def execute(
        self,
        session: VerificationSession,
        job: BuildJob,
        build_plan: BuildPlan,
        artifacts: tuple[BuildArtifact, ...],
        cache_entries: tuple[BuildCacheEntry, ...],
        claims: tuple[CapabilityClaim, ...],
        requested_capability: str,
        interface: VerificationInterface,
        sandbox_id: str | None,
        runtime_image_digest: str,
        cancelled: Callable[[], bool] | None = None,
    ) -> VerificationExecutionResult:
        executions: list[VerificationStepExecution] = []
        outputs: list[VerificationOutputEvidence] = []
        staged: tuple[MaterializedFixture, ...] = ()
        cleanup_succeeded = False
        capability_step: VerificationStep | None = None
        try:
            cancellation = cancelled or (lambda: False)
            self._check_cancelled(cancellation)
            if session.state is not VerificationState.REQUESTED:
                raise VerificationPolicyError("Verification session is not executable.")
            self.integrity_gate.validate(job, build_plan, artifacts, cache_entries)
            matching = tuple(item for item in claims if item.category == requested_capability)
            if not matching:
                raise VerificationIntegrityError("CAPABILITY_MISMATCH")
            pack, fixture_definitions, harness = self.registry.resolve(
                requested_capability, interface
            )
            invocation = next(
                item
                for item in self.registry.registry.invocations
                if item.invocation_id == harness.invocation_id
            )
            plan = self.materializer.materialize(
                session,
                build_plan,
                artifacts,
                matching,
                pack,
                invocation.invocation_id,
                invocation.executable_identity,
                runtime_image_digest,
                "agent-v1",
            )
            if sandbox_id is None:
                if self.sandbox_lifecycle is None:
                    raise VerificationPolicyError("Verification sandbox lifecycle is unavailable.")
                sandbox_id = self.sandbox_lifecycle.create_and_register(session, plan).sandbox_id
            session.transition(
                VerificationState.VALIDATING_BUILD, self.now(), "VerificationBuildValidated"
            )
            session.transition(
                VerificationState.ANALYZING_CAPABILITY, self.now(), "VerificationCapabilityAnalyzed"
            )
            session.transition(VerificationState.PLANNING, self.now(), "VerificationPlanGenerated")
            session.attach_plan(plan.plan_id)
            session.transition(
                VerificationState.AWAITING_APPROVAL, self.now(), "VerificationApprovalNotRequired"
            )
            session.transition(
                VerificationState.PREPARING_SANDBOX, self.now(), "VerificationSandboxPrepared"
            )
            session.attach_sandbox(sandbox_id)
            session.transition(
                VerificationState.PREPARING_FIXTURES, self.now(), "VerificationFixturesPreparing"
            )
            staged = tuple(
                self.fixtures.materialize(sandbox_id, item) for item in fixture_definitions
            )
            session.transition(
                VerificationState.PROBING_INTERFACE, self.now(), "VerificationInterfaceProbeStarted"
            )
            for step in plan.steps:
                self._check_cancelled(cancellation)
                self._advance_for_step(session, step.step_type)
                result = self.runtime.execute(
                    self._request(sandbox_id, step, invocation.executable_identity)
                )
                execution = self._evidence(session, plan, step, result, self.sanitizer)
                executions.append(execution)
                if (
                    result.timed_out
                    or result.oom_killed
                    or result.exit_code not in step.expected_exit_codes
                ):
                    raise VerificationPolicyError(execution.failure_category or "INVOCATION_FAILED")
                if step.step_type is VerificationStepType.CAPABILITY_TEST:
                    capability_step = step
            self.runtime.stop(sandbox_id)
            if self.output_collector is not None:
                if capability_step is None:
                    raise VerificationPolicyError("Capability step was not materialized.")
                outputs.extend(
                    self.output_collector.collect(session, plan, capability_step, sandbox_id)
                )
            session.transition(
                VerificationState.READY_FOR_VALIDATION, self.now(), "VerificationExecutionCompleted"
            )
            return VerificationExecutionResult(
                plan, tuple(executions), tuple(outputs), staged, True
            )
        except VerificationCancelled:
            session.fail(
                VerificationState.CANCELLED, "CANCELLED", "Verification was cancelled.", self.now()
            )
            raise
        except VerificationPolicyError as error:
            if session.state not in {
                VerificationState.CANCELLED,
                VerificationState.READY_FOR_VALIDATION,
            }:
                session.fail(
                    VerificationState.POLICY_BLOCKED, error.code, error.safe_message, self.now()
                )
            raise
        finally:
            if sandbox_id is not None:
                try:
                    self.runtime.stop(sandbox_id)
                    if self.sandbox_lifecycle is not None:
                        self.sandbox_lifecycle.cleanup(sandbox_id)
                    else:
                        self.runtime.cleanup(sandbox_id)
                    self.fixtures.cleanup(sandbox_id)
                    cleanup_succeeded = True
                except Exception:
                    if session.state not in {
                        VerificationState.CANCELLED,
                        VerificationState.READY_FOR_VALIDATION,
                    }:
                        session.fail(
                            VerificationState.CLEANUP_FAILED,
                            "CLEANUP_FAILED",
                            "Verification cleanup failed.",
                            self.now(),
                        )
            if cleanup_succeeded:
                pass

    @staticmethod
    def _check_cancelled(cancelled: Callable[[], bool]) -> None:
        if cancelled():
            raise VerificationCancelled("Verification was cancelled.")

    def _advance_for_step(
        self, session: VerificationSession, step_type: VerificationStepType
    ) -> None:
        target = {
            VerificationStepType.INTERFACE_PROBE: VerificationState.PROBING_INTERFACE,
            VerificationStepType.STARTUP_PROBE: VerificationState.RUNNING_SMOKE_TEST,
            VerificationStepType.CAPABILITY_TEST: VerificationState.RUNNING_CAPABILITY_TESTS,
            VerificationStepType.NEGATIVE_TEST: VerificationState.RUNNING_NEGATIVE_TESTS,
        }[step_type]
        if session.state is not target:
            session.transition(target, self.now(), "VerificationStepStarted")

    @staticmethod
    def _request(
        sandbox_id: str, step: VerificationStep, executable: str
    ) -> VerificationRuntimeRequest:
        replacements = {
            "{artifact}": "/workspace/tool/artifact",
            "{input}": "/workspace/fixtures/input",
            "{output}": "/workspace/output/result.json",
        }
        argv = tuple(replacements.get(item, item) for item in step.argv)
        if any("{" in item or "}" in item for item in argv):
            raise VerificationPolicyError("Unknown invocation placeholder.")
        return VerificationRuntimeRequest(
            sandbox_id,
            step.invocation_identity,
            executable,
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
    def _evidence(
        session: VerificationSession,
        plan: VerificationPlan,
        step: VerificationStep,
        result: VerificationRuntimeResult,
        sanitizer: LogSanitizer,
    ) -> VerificationStepExecution:
        failure = (
            "INVOCATION_TIMEOUT"
            if result.timed_out
            else "INVOCATION_OOM"
            if result.oom_killed
            else None
        )
        if result.exit_code not in step.expected_exit_codes and failure is None:
            failure = "UNEXPECTED_EXIT"

        stdout = sanitizer.sanitize(result.stdout)
        stderr = sanitizer.sanitize(result.stderr)

        return VerificationStepExecution(
            result.execution_id,
            session.session_id,
            step.step_id,
            step.invocation_identity,
            step.fixture_ids,
            result.started_at,
            result.completed_at,
            result.duration_ms,
            result.exit_code,
            result.timed_out,
            result.oom_killed,
            "sha256:" + hashlib.sha256(stdout.text.encode()).hexdigest(),
            "sha256:" + hashlib.sha256(stderr.text.encode()).hexdigest(),
            result.output_truncated or stdout.truncated or stderr.truncated,
            plan.runtime_image_digest,
            plan.digest,
            failure,
        )
