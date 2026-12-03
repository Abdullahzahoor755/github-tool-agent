from enum import StrEnum

from github_tool_agent.domain.shared.errors import InvalidBuildTransition


class BuildState(StrEnum):
    REQUESTED = "REQUESTED"
    VALIDATING_SOURCE = "VALIDATING_SOURCE"
    ANALYZING = "ANALYZING"
    PLANNING = "PLANNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    PREPARING_SANDBOX = "PREPARING_SANDBOX"
    INSTALLING_DEPENDENCIES = "INSTALLING_DEPENDENCIES"
    BUILDING = "BUILDING"
    VERIFYING_ARTIFACTS = "VERIFYING_ARTIFACTS"
    SUCCEEDED = "SUCCEEDED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    UNSUPPORTED = "UNSUPPORTED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    RESOURCE_EXHAUSTED = "RESOURCE_EXHAUSTED"
    NETWORK_BLOCKED = "NETWORK_BLOCKED"
    DEPENDENCY_FAILED = "DEPENDENCY_FAILED"
    BUILD_FAILED = "BUILD_FAILED"
    ARTIFACT_INVALID = "ARTIFACT_INVALID"
    CANCELLED = "CANCELLED"
    CLEANUP_FAILED = "CLEANUP_FAILED"


TERMINAL_BUILD_STATES = frozenset(
    {
        BuildState.SUCCEEDED,
        BuildState.POLICY_BLOCKED,
        BuildState.UNSUPPORTED,
        BuildState.FAILED,
        BuildState.TIMED_OUT,
        BuildState.RESOURCE_EXHAUSTED,
        BuildState.NETWORK_BLOCKED,
        BuildState.DEPENDENCY_FAILED,
        BuildState.BUILD_FAILED,
        BuildState.ARTIFACT_INVALID,
        BuildState.CANCELLED,
        BuildState.CLEANUP_FAILED,
    }
)

_NORMAL_TRANSITIONS: dict[BuildState, frozenset[BuildState]] = {
    BuildState.REQUESTED: frozenset({BuildState.VALIDATING_SOURCE}),
    BuildState.VALIDATING_SOURCE: frozenset({BuildState.ANALYZING}),
    BuildState.ANALYZING: frozenset({BuildState.PLANNING}),
    BuildState.PLANNING: frozenset({BuildState.AWAITING_APPROVAL}),
    BuildState.AWAITING_APPROVAL: frozenset({BuildState.PREPARING_SANDBOX}),
    BuildState.PREPARING_SANDBOX: frozenset({BuildState.INSTALLING_DEPENDENCIES}),
    BuildState.INSTALLING_DEPENDENCIES: frozenset({BuildState.BUILDING}),
    BuildState.BUILDING: frozenset({BuildState.VERIFYING_ARTIFACTS}),
    BuildState.VERIFYING_ARTIFACTS: frozenset({BuildState.SUCCEEDED}),
    **{state: frozenset() for state in TERMINAL_BUILD_STATES},
}


def ensure_build_transition(current: BuildState, target: BuildState) -> None:
    if current in TERMINAL_BUILD_STATES:
        raise InvalidBuildTransition(f"Terminal build state {current} is immutable.")
    if target in TERMINAL_BUILD_STATES or target in _NORMAL_TRANSITIONS[current]:
        return
    raise InvalidBuildTransition(f"Transition from {current} to {target} is not allowed.")
