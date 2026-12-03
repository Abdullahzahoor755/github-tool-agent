from pathlib import Path

import pytest

from github_tool_agent.application.commands.build import RetryBuildCommand, RetryBuildHandler
from github_tool_agent.application.commands.build_operations import (
    BuildDecisionCommand,
    BuildOperationsHandler,
)
from github_tool_agent.application.commands.execute_build import (
    ExecuteBuildCommand,
    ExecuteBuildHandler,
)
from github_tool_agent.application.services.build import LogSanitizer, TrustedCommandCatalog
from github_tool_agent.config.settings import BuildSettings, SandboxSettings
from github_tool_agent.domain.audit.models import ActorType, AuditOutcome
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import BuildNetworkMode, PolicyDecisionKind
from github_tool_agent.domain.events.models import DomainEvent
from github_tool_agent.domain.shared.errors import BuildPolicyError, ConfigurationError
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from tests.phase4.test_build_workflow import (
    ARTIFACT_DIGEST,
    COMMIT,
    IMAGE_DIGEST,
    JOB_ID,
    NOW,
    SOURCE_DIGEST,
    TOOL_ID,
    Artifacts,
    CacheStore,
    Clock,
    CreateSandbox,
    Ids,
    Network,
    Runtime,
    SandboxOperations,
    Store,
    Uow,
    Workspaces,
    build_job,
    execution_result,
    plan,
    request_fixture,
    seed_plan,
    tool,
)

MILESTONE_NAMES = {
    "BuildSourceValidated",
    "BuildAnalysisCompleted",
    "BuildPlanGenerated",
    "BuildApproved",
    "BuildSandboxPrepared",
    "DependencyInstallationCompleted",
    "BuildExecutionCompleted",
    "ArtifactRecorded",
    "BuildRetryRequested",
    "BuildCleanupCompleted",
}


def event_execution_fixture(tmp_path: Path) -> tuple[ExecuteBuildHandler, Store, object]:
    store = Store()
    store.tool.item = tool()
    build_plan = plan()
    item = build_job(build_plan, state=BuildState.AWAITING_APPROVAL)
    seed_plan(store, item, build_plan)
    ids = Ids()
    clock = Clock()
    sandboxes = SandboxOperations()
    operations = BuildOperationsHandler(lambda: Uow(store), clock, ids, sandboxes)
    handler = ExecuteBuildHandler(
        lambda: Uow(store),
        CreateSandbox(),
        sandboxes,
        operations,
        Runtime((execution_result(), execution_result())),
        Workspaces(tmp_path),
        Network(),
        Artifacts(),
        CacheStore(),
        TrustedCommandCatalog(),
        LogSanitizer(maximum_bytes=1024, maximum_lines=100, maximum_line_bytes=512),
        clock,
        ids,
        BuildSettings(),
        SandboxSettings(),
        "static-v1",
    )
    return handler, store, build_plan


def one_event(events: list[object], name: str, job_id: str) -> DomainEvent:
    matches = [
        event
        for event in events
        if isinstance(event, DomainEvent) and event.name == name and event.aggregate_id == job_id
    ]
    assert len(matches) == 1
    return matches[0]


def test_build_job_records_only_normalized_milestones_with_common_metadata() -> None:
    item = build_job(state=BuildState.REQUESTED)

    for name in sorted(MILESTONE_NAMES):
        item.record_event(name, NOW, {"source_digest": SOURCE_DIGEST})

    events = item.pull_events()
    assert {event.name for event in events} == MILESTONE_NAMES
    assert all(event.aggregate_type == "BuildJob" for event in events)
    assert all(event.aggregate_id == item.job_id for event in events)
    assert all(event.correlation_id == item.correlation_id for event in events)
    assert all(
        event.payload
        == {
            "state": BuildState.REQUESTED.value,
            "tool_id": TOOL_ID,
            "source_digest": SOURCE_DIGEST,
        }
        for event in events
    )
    assert item.pull_events() == ()

    with pytest.raises(BuildPolicyError, match="Unknown normalized build event"):
        item.record_event("ArbitraryBuildEvent", NOW)


def test_request_build_emits_source_analysis_and_plan_digest_milestones(
    tmp_path: Path,
) -> None:
    handler, command, store = request_fixture(tmp_path)

    result = handler(command)

    source = one_event(store.events.items, "BuildSourceValidated", result.job_id)
    assert source.payload == {
        "state": BuildState.VALIDATING_SOURCE.value,
        "tool_id": TOOL_ID,
        "source_artifact_id": result.source_artifact_id,
        "source_digest": SOURCE_DIGEST,
        "commit_sha": COMMIT,
    }
    analysis = one_event(store.events.items, "BuildAnalysisCompleted", result.job_id)
    assert analysis.payload == {
        "state": BuildState.ANALYZING.value,
        "tool_id": TOOL_ID,
        "supported": True,
        "runtime": "GO",
        "strategy": "GO_MODULE_BUILD",
        "selection_reasons": ["LOCKED_GO_MODULE"],
        "policy_decision": "ALLOW",
        "dependency_count": 0,
    }
    generated = one_event(store.events.items, "BuildPlanGenerated", result.job_id)
    assert generated.payload == {
        "state": BuildState.PLANNING.value,
        "tool_id": TOOL_ID,
        "plan_id": result.plan_id,
        "plan_digest": result.plan_digest,
        "reused": False,
        "selection_reasons": ["LOCKED_GO_MODULE"],
    }

    audit = store.audit.items[-1]
    assert audit.action == "build.requested"
    assert audit.actor_type is ActorType.AGENT
    assert audit.outcome is AuditOutcome.SUCCESS
    assert audit.resource_identifier == result.job_id
    assert audit.metadata == {
        "tool_id": TOOL_ID,
        "source_digest": SOURCE_DIGEST,
        "plan_id": None,
        "policy_decision": None,
        "state": BuildState.REQUESTED.value,
    }


def test_approval_event_and_audit_bind_source_to_exact_plan_digest() -> None:
    store = Store()
    build_plan = plan(approval=True, plan_id="bpl_" + "a" * 32)
    item = build_job(
        build_plan,
        state=BuildState.AWAITING_APPROVAL,
        job_id="bld_" + "a" * 32,
    )
    item.policy_decision = PolicyDecisionKind.REQUIRE_APPROVAL
    item.pull_events()
    seed_plan(store, item, build_plan)
    operations = BuildOperationsHandler(lambda: Uow(store), Clock(), Ids(), SandboxOperations())

    result = operations.decide(
        BuildDecisionCommand(item.job_id, "security-reviewer", True, ("reviewed",), "PLAN")
    )

    approved = one_event(store.events.items, "BuildApproved", item.job_id)
    assert approved.payload == {
        "state": BuildState.AWAITING_APPROVAL.value,
        "tool_id": TOOL_ID,
        "plan_id": build_plan.plan_id,
        "plan_digest": build_plan.digest,
        "approver": "security-reviewer",
        "scope": "PLAN",
    }
    assert result.state == BuildState.PREPARING_SANDBOX.value
    assert (
        one_event(store.events.items, "BuildSandboxPreparationStarted", item.job_id).payload[
            "state"
        ]
        == BuildState.PREPARING_SANDBOX.value
    )

    audit = store.audit.items[-1]
    assert audit.action == "build.approved"
    assert audit.actor_identifier == "security-reviewer"
    assert audit.outcome is AuditOutcome.SUCCESS
    assert audit.metadata == {
        "tool_id": TOOL_ID,
        "source_digest": SOURCE_DIGEST,
        "plan_id": build_plan.plan_id,
        "plan_digest": build_plan.digest,
        "policy_decision": PolicyDecisionKind.REQUIRE_APPROVAL.value,
        "state": BuildState.PREPARING_SANDBOX.value,
    }


def test_execute_build_emits_completed_artifact_cleanup_events_and_digest_audit(
    tmp_path: Path,
) -> None:
    handler, store, build_plan = event_execution_fixture(tmp_path)
    item = store.jobs.get_by_id(JOB_ID)
    assert item is not None
    item.policy_decision = PolicyDecisionKind.ALLOW
    item.pull_events()
    store.events.items.clear()
    store.audit.items.clear()

    result = handler(ExecuteBuildCommand(JOB_ID, "builder"))

    assert result.state == BuildState.SUCCEEDED.value
    sandbox = one_event(store.events.items, "BuildSandboxPrepared", JOB_ID)
    assert sandbox.payload == {
        "state": BuildState.PREPARING_SANDBOX.value,
        "tool_id": TOOL_ID,
        "sandbox_id": "sbx_" + "8" * 32,
        "runtime_instance_id": "runtime-1",
        "image_digest": IMAGE_DIGEST,
        "source_digest": SOURCE_DIGEST,
    }
    dependencies = one_event(store.events.items, "DependencyInstallationCompleted", JOB_ID)
    assert dependencies.payload == {
        "state": BuildState.INSTALLING_DEPENDENCIES.value,
        "tool_id": TOOL_ID,
        "step_count": 1,
        "network_disabled": True,
    }
    build = one_event(store.events.items, "BuildExecutionCompleted", JOB_ID)
    assert build.payload == {
        "state": BuildState.BUILDING.value,
        "tool_id": TOOL_ID,
        "step_count": 1,
    }
    artifact = one_event(store.events.items, "ArtifactRecorded", JOB_ID)
    assert artifact.payload["artifact_digest"] == ARTIFACT_DIGEST
    assert artifact.payload["state"] == BuildState.VERIFYING_ARTIFACTS.value
    cleanup = one_event(store.events.items, "BuildCleanupCompleted", JOB_ID)
    assert cleanup.payload == {
        "state": BuildState.VERIFYING_ARTIFACTS.value,
        "tool_id": TOOL_ID,
        "sandbox_id": "sbx_" + "8" * 32,
        "successful_build": True,
        "artifacts_sealed": True,
        "cache_sealed": True,
    }

    audit = store.audit.items[-1]
    assert audit.action == "build.succeeded"
    assert audit.actor_identifier == "builder"
    assert audit.outcome is AuditOutcome.SUCCESS
    assert audit.metadata == {
        "tool_id": TOOL_ID,
        "source_digest": SOURCE_DIGEST,
        "plan_id": build_plan.plan_id,
        "plan_digest": build_plan.digest,
        "policy_decision": PolicyDecisionKind.ALLOW.value,
        "state": BuildState.SUCCEEDED.value,
    }


def test_retry_event_links_new_attempt_to_terminal_parent_and_preserves_source(
    tmp_path: Path,
) -> None:
    request, _, store = request_fixture(tmp_path)
    store.tool.item = tool(ToolLifecycleStatus.BUILD_FAILED)
    previous = build_job(
        state=BuildState.REQUESTED,
        job_id="bld_" + "e" * 32,
    )
    previous.fail(BuildState.FAILED, NOW, "TRANSIENT_RUNTIME_FAILURE", "safe", True)
    previous.pull_events()
    store.jobs.add(previous)
    retry = RetryBuildHandler(lambda: Uow(store), request, Clock())

    result = retry(
        RetryBuildCommand(
            previous.job_id,
            "retry-operator",
            "cor_" + "d" * 32,
            "retry-idempotency-key",
        )
    )

    current = store.jobs.get_by_id(result.job_id)
    assert current is not None
    assert result.attempt == current.attempt == 2
    assert current.parent_job_id == previous.job_id
    assert current.source_digest == previous.source_digest == SOURCE_DIGEST
    event = one_event(store.events.items, "BuildRetryRequested", current.job_id)
    assert event.payload == {
        "state": BuildState.AWAITING_APPROVAL.value,
        "tool_id": TOOL_ID,
        "parent_job_id": previous.job_id,
        "attempt": 2,
    }
    request_audit = next(
        audit
        for audit in reversed(store.audit.items)
        if audit.resource_identifier == current.job_id and audit.action == "build.requested"
    )
    assert request_audit.actor_identifier == "retry-operator"
    assert request_audit.metadata["source_digest"] == SOURCE_DIGEST
    assert request_audit.metadata["state"] == BuildState.REQUESTED.value


@pytest.mark.parametrize(
    "override",
    [
        {"default_network_mode": BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY},
        {"log_redaction_enabled": False},
        {"registry_proxy_url": "https://proxy.example.test"},
    ],
)
def test_build_settings_reject_unenforced_network_or_logging_options(
    override: dict[str, object],
) -> None:
    with pytest.raises(ConfigurationError, match="fail-closed and bounded"):
        BuildSettings(**override)


def test_no_automatic_approval_threshold_forces_generated_plan_approval(
    tmp_path: Path,
) -> None:
    handler, command, store = request_fixture(tmp_path)
    handler.build_settings = BuildSettings(automatic_approval_threshold="NONE")

    result = handler(command)

    assert result.approval_required is True
    persisted = store.plans.get_by_id(result.plan_id)
    assert persisted is not None and persisted.approval_required is True
