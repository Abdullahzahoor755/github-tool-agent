from enum import StrEnum

from github_tool_agent.domain.shared.errors import InvalidSandboxTransition


class SandboxState(StrEnum):
    REQUESTED = "REQUESTED"
    VALIDATING = "VALIDATING"
    PREPARING_WORKSPACE = "PREPARING_WORKSPACE"
    CREATING = "CREATING"
    CREATED = "CREATED"
    VERIFYING = "VERIFYING"
    READY = "READY"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    DESTROYING = "DESTROYING"
    DESTROYED = "DESTROYED"
    FAILED = "FAILED"
    CLEANUP_FAILED = "CLEANUP_FAILED"
    POLICY_BLOCKED = "POLICY_BLOCKED"


_TRANSITIONS: dict[SandboxState, frozenset[SandboxState]] = {
    SandboxState.REQUESTED: frozenset({SandboxState.VALIDATING}),
    SandboxState.VALIDATING: frozenset({SandboxState.PREPARING_WORKSPACE, SandboxState.FAILED}),
    SandboxState.PREPARING_WORKSPACE: frozenset({SandboxState.CREATING, SandboxState.FAILED}),
    SandboxState.CREATING: frozenset({SandboxState.CREATED, SandboxState.FAILED}),
    SandboxState.CREATED: frozenset({SandboxState.VERIFYING, SandboxState.DESTROYING}),
    SandboxState.VERIFYING: frozenset({SandboxState.READY, SandboxState.FAILED}),
    SandboxState.READY: frozenset({SandboxState.STARTING, SandboxState.DESTROYING}),
    SandboxState.STARTING: frozenset({SandboxState.RUNNING, SandboxState.FAILED}),
    SandboxState.RUNNING: frozenset({SandboxState.STOPPING}),
    SandboxState.STOPPING: frozenset({SandboxState.STOPPED, SandboxState.FAILED}),
    SandboxState.STOPPED: frozenset({SandboxState.STARTING, SandboxState.DESTROYING}),
    SandboxState.DESTROYING: frozenset({SandboxState.DESTROYED, SandboxState.CLEANUP_FAILED}),
    SandboxState.FAILED: frozenset({SandboxState.VALIDATING, SandboxState.DESTROYING}),
    SandboxState.CLEANUP_FAILED: frozenset({SandboxState.DESTROYING}),
    SandboxState.DESTROYED: frozenset(),
    SandboxState.POLICY_BLOCKED: frozenset(),
}


def ensure_sandbox_transition(current: SandboxState, target: SandboxState) -> None:
    if target is SandboxState.POLICY_BLOCKED and current not in {
        SandboxState.DESTROYED,
        SandboxState.POLICY_BLOCKED,
    }:
        return
    if target not in _TRANSITIONS[current]:
        raise InvalidSandboxTransition(f"Transition from {current} to {target} is not allowed.")
