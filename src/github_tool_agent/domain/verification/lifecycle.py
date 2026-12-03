from enum import StrEnum

from github_tool_agent.domain.verification.errors import InvalidVerificationTransition


class VerificationState(StrEnum):
    REQUESTED = "REQUESTED"
    VALIDATING_BUILD = "VALIDATING_BUILD"
    ANALYZING_CAPABILITY = "ANALYZING_CAPABILITY"
    PLANNING = "PLANNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    PREPARING_SANDBOX = "PREPARING_SANDBOX"
    PREPARING_FIXTURES = "PREPARING_FIXTURES"
    PROBING_INTERFACE = "PROBING_INTERFACE"
    RUNNING_SMOKE_TEST = "RUNNING_SMOKE_TEST"
    RUNNING_CAPABILITY_TESTS = "RUNNING_CAPABILITY_TESTS"
    RUNNING_NEGATIVE_TESTS = "RUNNING_NEGATIVE_TESTS"
    VALIDATING_OUTPUTS = "VALIDATING_OUTPUTS"
    ANALYZING_BEHAVIOR = "ANALYZING_BEHAVIOR"
    CHECKING_DETERMINISM = "CHECKING_DETERMINISM"
    SCORING = "SCORING"
    READY_FOR_VALIDATION = "READY_FOR_VALIDATION"
    VALIDATING = "VALIDATING"
    RETRY_PENDING = "RETRY_PENDING"
    RETRYING = "RETRYING"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    CONDITIONALLY_VERIFIED = "CONDITIONALLY_VERIFIED"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"
    QUARANTINED = "QUARANTINED"
    UNSUPPORTED = "UNSUPPORTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    TIMED_OUT = "TIMED_OUT"
    RESOURCE_EXHAUSTED = "RESOURCE_EXHAUSTED"
    CANCELLED = "CANCELLED"
    CLEANUP_FAILED = "CLEANUP_FAILED"


TERMINAL_VERIFICATION_STATES = frozenset(
    {
        VerificationState.VERIFIED,
        VerificationState.REJECTED,
        VerificationState.FAILED,
        VerificationState.CONDITIONALLY_VERIFIED,
        VerificationState.MANUAL_REVIEW_REQUIRED,
        VerificationState.FAILED_VERIFICATION,
        VerificationState.QUARANTINED,
        VerificationState.UNSUPPORTED,
        VerificationState.POLICY_BLOCKED,
        VerificationState.TIMED_OUT,
        VerificationState.RESOURCE_EXHAUSTED,
        VerificationState.CANCELLED,
        VerificationState.CLEANUP_FAILED,
    }
)

_NEXT = {
    VerificationState.REQUESTED: VerificationState.VALIDATING_BUILD,
    VerificationState.VALIDATING_BUILD: VerificationState.ANALYZING_CAPABILITY,
    VerificationState.ANALYZING_CAPABILITY: VerificationState.PLANNING,
    VerificationState.PLANNING: VerificationState.AWAITING_APPROVAL,
    VerificationState.AWAITING_APPROVAL: VerificationState.PREPARING_SANDBOX,
    VerificationState.PREPARING_SANDBOX: VerificationState.PREPARING_FIXTURES,
    VerificationState.PREPARING_FIXTURES: VerificationState.PROBING_INTERFACE,
    VerificationState.PROBING_INTERFACE: VerificationState.RUNNING_SMOKE_TEST,
    VerificationState.RUNNING_SMOKE_TEST: VerificationState.RUNNING_CAPABILITY_TESTS,
    VerificationState.RUNNING_CAPABILITY_TESTS: VerificationState.RUNNING_NEGATIVE_TESTS,
    VerificationState.RUNNING_NEGATIVE_TESTS: VerificationState.VALIDATING_OUTPUTS,
    VerificationState.VALIDATING_OUTPUTS: VerificationState.ANALYZING_BEHAVIOR,
    VerificationState.ANALYZING_BEHAVIOR: VerificationState.CHECKING_DETERMINISM,
    VerificationState.CHECKING_DETERMINISM: VerificationState.SCORING,
    VerificationState.READY_FOR_VALIDATION: VerificationState.VALIDATING,
    VerificationState.RETRY_PENDING: VerificationState.RETRYING,
    VerificationState.RETRYING: VerificationState.VALIDATING_BUILD,
}
_NEXT[VerificationState.RUNNING_NEGATIVE_TESTS] = VerificationState.READY_FOR_VALIDATION


def ensure_verification_transition(current: VerificationState, target: VerificationState) -> None:
    if current in TERMINAL_VERIFICATION_STATES:
        raise InvalidVerificationTransition(f"Terminal verification state {current} is immutable.")
    if (
        target in TERMINAL_VERIFICATION_STATES
        or _NEXT.get(current) is target
        or (
            current is VerificationState.PREPARING_FIXTURES
            and target is VerificationState.READY_FOR_VALIDATION
        )
    ):
        return
    raise InvalidVerificationTransition(f"Transition from {current} to {target} is not allowed.")
