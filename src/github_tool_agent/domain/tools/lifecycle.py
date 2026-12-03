from enum import StrEnum

from github_tool_agent.domain.shared.errors import InvalidLifecycleTransition


class ToolLifecycleStatus(StrEnum):
    DISCOVERED = "DISCOVERED"
    PENDING_INSPECTION = "PENDING_INSPECTION"
    INSPECTION_FAILED = "INSPECTION_FAILED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED_FOR_BUILD = "APPROVED_FOR_BUILD"
    BUILDING = "BUILDING"
    BUILD_FAILED = "BUILD_FAILED"
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    VERIFYING = "VERIFYING"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    VERIFIED = "VERIFIED"
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    QUARANTINED = "QUARANTINED"
    DEPRECATED = "DEPRECATED"
    REMOVED = "REMOVED"


_TRANSITIONS: dict[ToolLifecycleStatus, frozenset[ToolLifecycleStatus]] = {
    ToolLifecycleStatus.DISCOVERED: frozenset(
        {ToolLifecycleStatus.PENDING_INSPECTION, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.PENDING_INSPECTION: frozenset(
        {
            ToolLifecycleStatus.INSPECTION_FAILED,
            ToolLifecycleStatus.PENDING_APPROVAL,
            ToolLifecycleStatus.QUARANTINED,
        }
    ),
    ToolLifecycleStatus.INSPECTION_FAILED: frozenset(
        {ToolLifecycleStatus.PENDING_INSPECTION, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.PENDING_APPROVAL: frozenset(
        {
            ToolLifecycleStatus.APPROVED_FOR_BUILD,
            ToolLifecycleStatus.QUARANTINED,
            ToolLifecycleStatus.REMOVED,
        }
    ),
    ToolLifecycleStatus.APPROVED_FOR_BUILD: frozenset(
        {ToolLifecycleStatus.BUILDING, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.BUILDING: frozenset(
        {
            ToolLifecycleStatus.BUILD_FAILED,
            ToolLifecycleStatus.PENDING_VERIFICATION,
            ToolLifecycleStatus.QUARANTINED,
        }
    ),
    ToolLifecycleStatus.BUILD_FAILED: frozenset(
        {ToolLifecycleStatus.APPROVED_FOR_BUILD, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.PENDING_VERIFICATION: frozenset(
        {ToolLifecycleStatus.VERIFYING, ToolLifecycleStatus.QUARANTINED}
    ),
    ToolLifecycleStatus.VERIFYING: frozenset(
        {
            ToolLifecycleStatus.VERIFICATION_FAILED,
            ToolLifecycleStatus.VERIFIED,
            ToolLifecycleStatus.QUARANTINED,
        }
    ),
    ToolLifecycleStatus.VERIFICATION_FAILED: frozenset(
        {ToolLifecycleStatus.PENDING_VERIFICATION, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.VERIFIED: frozenset(
        {
            ToolLifecycleStatus.ACTIVE,
            ToolLifecycleStatus.QUARANTINED,
            ToolLifecycleStatus.DEPRECATED,
        }
    ),
    ToolLifecycleStatus.ACTIVE: frozenset(
        {
            ToolLifecycleStatus.DISABLED,
            ToolLifecycleStatus.QUARANTINED,
            ToolLifecycleStatus.DEPRECATED,
        }
    ),
    ToolLifecycleStatus.DISABLED: frozenset(
        {
            ToolLifecycleStatus.ACTIVE,
            ToolLifecycleStatus.PENDING_VERIFICATION,
            ToolLifecycleStatus.DEPRECATED,
            ToolLifecycleStatus.REMOVED,
        }
    ),
    ToolLifecycleStatus.QUARANTINED: frozenset(
        {ToolLifecycleStatus.PENDING_VERIFICATION, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.DEPRECATED: frozenset(
        {ToolLifecycleStatus.DISABLED, ToolLifecycleStatus.REMOVED}
    ),
    ToolLifecycleStatus.REMOVED: frozenset(),
}


def ensure_tool_transition(current: ToolLifecycleStatus, target: ToolLifecycleStatus) -> None:
    if target not in _TRANSITIONS[current]:
        raise InvalidLifecycleTransition(f"Transition from {current} to {target} is not allowed.")
