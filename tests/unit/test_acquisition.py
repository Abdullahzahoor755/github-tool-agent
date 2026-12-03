from datetime import UTC, datetime

import pytest

from github_tool_agent.domain.acquisition.lifecycle import AcquisitionStage
from github_tool_agent.domain.acquisition.models import AcquisitionSession
from github_tool_agent.domain.shared.errors import InvalidAcquisitionTransition
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CorrelationId,
    RepositoryUrl,
    Timestamp,
    ToolId,
)


def test_acquisition_transitions_and_events() -> None:
    now = Timestamp(datetime.now(UTC))
    acquisition = AcquisitionSession.start(
        acquisition_id=AcquisitionId("acq_" + "1" * 32),
        repository_url=RepositoryUrl("https://github.com/a/b"),
        requester_identity="user",
        requested_at=now,
        correlation_id=CorrelationId("cor_" + "2" * 32),
    )
    assert acquisition.pull_events()[0].name == "AcquisitionStarted"
    acquisition.transition(AcquisitionStage.RESOLVING, now)
    acquisition.transition(AcquisitionStage.RESOLVED, now)
    acquisition.link_tool(ToolId("tool_" + "3" * 32))
    assert acquisition.associated_tool_id is not None


def test_acquisition_invalid_transition() -> None:
    now = Timestamp(datetime.now(UTC))
    acquisition = AcquisitionSession.start(
        acquisition_id=AcquisitionId("acq_" + "1" * 32),
        repository_url=RepositoryUrl("https://github.com/a/b"),
        requester_identity="user",
        requested_at=now,
        correlation_id=CorrelationId("cor_" + "2" * 32),
    )
    with pytest.raises(InvalidAcquisitionTransition):
        acquisition.transition(AcquisitionStage.COMPLETED, now)
