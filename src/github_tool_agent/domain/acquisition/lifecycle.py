from enum import StrEnum

from github_tool_agent.domain.shared.errors import InvalidAcquisitionTransition


class AcquisitionStage(StrEnum):
    REQUESTED = "REQUESTED"
    RESOLVING = "RESOLVING"
    RESOLVED = "RESOLVED"
    ACQUIRING = "ACQUIRING"
    ACQUIRED = "ACQUIRED"
    INSPECTING = "INSPECTING"
    INSPECTED = "INSPECTED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    BUILDING = "BUILDING"
    VERIFYING = "VERIFYING"
    REGISTERING = "REGISTERING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


_NEXT: dict[AcquisitionStage, frozenset[AcquisitionStage]] = {
    AcquisitionStage.REQUESTED: frozenset(
        {AcquisitionStage.RESOLVING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.RESOLVING: frozenset(
        {AcquisitionStage.RESOLVED, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.RESOLVED: frozenset(
        {AcquisitionStage.ACQUIRING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.ACQUIRING: frozenset(
        {AcquisitionStage.ACQUIRED, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.ACQUIRED: frozenset(
        {AcquisitionStage.INSPECTING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.INSPECTING: frozenset(
        {AcquisitionStage.INSPECTED, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.INSPECTED: frozenset(
        {AcquisitionStage.AWAITING_APPROVAL, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.AWAITING_APPROVAL: frozenset(
        {AcquisitionStage.BUILDING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.BUILDING: frozenset(
        {AcquisitionStage.VERIFYING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.VERIFYING: frozenset(
        {AcquisitionStage.REGISTERING, AcquisitionStage.FAILED, AcquisitionStage.CANCELLED}
    ),
    AcquisitionStage.REGISTERING: frozenset({AcquisitionStage.COMPLETED, AcquisitionStage.FAILED}),
    AcquisitionStage.COMPLETED: frozenset(),
    AcquisitionStage.FAILED: frozenset({AcquisitionStage.RESOLVING, AcquisitionStage.RESOLVED}),
    AcquisitionStage.CANCELLED: frozenset(),
}


def ensure_acquisition_transition(current: AcquisitionStage, target: AcquisitionStage) -> None:
    if target not in _NEXT[current]:
        raise InvalidAcquisitionTransition(f"Transition from {current} to {target} is not allowed.")
