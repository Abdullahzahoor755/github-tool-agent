from datetime import UTC, datetime, timedelta

import pytest

from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.errors import (
    DomainError,
    InvalidLifecycleTransition,
)
from github_tool_agent.domain.shared.value_objects import (
    CommitSha,
    ContentDigest,
    CorrelationId,
    LicenseIdentifier,
    RepositoryName,
    RepositoryOwner,
    RepositoryUrl,
    Timestamp,
    ToolId,
    ToolName,
)
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool


def make_tool() -> RegisteredTool:
    now = Timestamp(datetime.now(UTC))
    return RegisteredTool.discover(
        tool_id=ToolId("tool_" + "1" * 32),
        name=ToolName("demo"),
        description="d",
        repository_url=RepositoryUrl("https://github.com/a/demo"),
        owner=RepositoryOwner("a"),
        repository_name=RepositoryName("demo"),
        commit_sha=CommitSha("a" * 40),
        detected_runtime="python",
        license=LicenseIdentifier("MIT"),
        content_digest=ContentDigest("sha256:" + "b" * 64),
        created_at=now,
        updated_at=now,
        correlation_id=CorrelationId("cor_" + "2" * 32),
    )


def test_tool_happy_path_and_events() -> None:
    t, now = make_tool(), Timestamp(datetime.now(UTC))
    assert t.pull_events()[0].name == "ToolDiscovered"
    t.mark_pending_inspection(now)
    t.transition(ToolLifecycleStatus.PENDING_APPROVAL, now)
    t.approve_for_build(now)
    t.mark_build_started(now)
    t.mark_pending_verification(now)
    t.mark_verification_started(now)
    t.mark_verified(now, timedelta(days=1))
    t.activate(now)
    assert (
        t.active
        and t.verification_expiry is not None
        and t.pull_events()[-1].name == "ToolActivated"
    )


def test_invalid_transition_does_not_mutate() -> None:
    tool = make_tool()
    with pytest.raises(InvalidLifecycleTransition):
        tool.activate(Timestamp(datetime.now(UTC)))
    assert tool.status is ToolLifecycleStatus.DISCOVERED


def test_critical_tool_cannot_activate() -> None:
    tool, now = make_tool(), Timestamp(datetime.now(UTC))
    tool.risk = RiskLevel.CRITICAL
    tool.mark_pending_inspection(now)
    tool.transition(ToolLifecycleStatus.PENDING_APPROVAL, now)
    tool.approve_for_build(now)
    tool.mark_build_started(now)
    tool.mark_pending_verification(now)
    tool.mark_verification_started(now)
    tool.mark_verified(now, timedelta(days=1))
    with pytest.raises(DomainError):
        tool.activate(now)
