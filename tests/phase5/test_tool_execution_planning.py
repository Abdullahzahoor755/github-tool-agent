from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from github_tool_agent.application.services.execution_attempts import CreateExecutionAttemptRequest
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
    TrustedArgumentDeclaration,
    TrustedArgumentType,
    TrustedExecutionDescriptor,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import ToolExecutionPlanningError
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
    persist_second_verified_chain,
)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'plan.db'}"
    )


def _versions(container):
    first = persist_handler_ready_registration_fixture(container=container, fixture_key="plan")
    second = persist_second_verified_chain(container=container, first=first)
    third = persist_second_verified_chain(
        container=container, first=first, chain_discriminator="third", request_id="req_three"
    )
    one = container.register_verified_tool(first.registration_input)
    container.register_verified_tool(second.registration_input)
    three = container.register_verified_tool(third.registration_input)
    return first, one, three


def _schema(container):
    descriptor = TrustedExecutionDescriptor(
        argument_declarations=(
            TrustedArgumentDeclaration(
                "query",
                TrustedArgumentType.STRING,
                required=True,
                minimum_length=1,
                maximum_length=200,
            ),
            TrustedArgumentDeclaration(
                "limit", TrustedArgumentType.INTEGER, default_value=10, minimum=1, maximum=100
            ),
            TrustedArgumentDeclaration("ratio", TrustedArgumentType.NUMBER, minimum=0, maximum=1),
            TrustedArgumentDeclaration(
                "format",
                TrustedArgumentType.ENUM,
                default_value="json",
                allowed_values=("json", "text"),
            ),
            TrustedArgumentDeclaration("verbose", TrustedArgumentType.BOOLEAN, default_value=False),
            TrustedArgumentDeclaration("tags", TrustedArgumentType.STRING_LIST, maximum_items=3),
            TrustedArgumentDeclaration(
                "indexes", TrustedArgumentType.INTEGER_LIST, maximum_items=3
            ),
        )
    )
    container.prepare_tool_execution_plan_handler = replace(
        container.prepare_tool_execution_plan_handler, descriptor=descriptor
    )


def _plan_request(first, one, **kwargs):
    return PrepareToolExecutionPlanRequest(
        "schema", first.registration_input.owner_id, one.tool_id, arguments=kwargs
    )


def test_execution_plan_resolves_latest_registered_version(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, three = _versions(container)
        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("p1", first.registration_input.owner_id, one.tool_id)
        )
        assert plan.version_number == 3
        assert plan.tool_version_id == three.tool_version_id
        assert plan.network_policy == "DENIED"


def test_execution_plan_resolves_explicit_registered_version(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "p2", first.registration_input.owner_id, one.tool_id, requested_version=2
            )
        )
        assert plan.version_number == 2
        assert plan.selection_policy == "explicit"


def test_execution_plan_is_deterministic_and_canonicalizes_arguments(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        a = PrepareToolExecutionPlanRequest(
            "a", first.registration_input.owner_id, one.tool_id, arguments={"x": 1, "y": "v"}
        )
        b = PrepareToolExecutionPlanRequest(
            "b", first.registration_input.owner_id, one.tool_id, arguments={"y": "v", "x": 1}
        )
        assert (
            container.prepare_tool_execution_plan(a).plan_digest
            == container.prepare_tool_execution_plan(b).plan_digest
        )


def test_execution_plan_rejects_network_and_timeout_overrides(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        with pytest.raises(ToolExecutionPlanningError, match="NETWORK_NOT_ALLOWED"):
            container.prepare_tool_execution_plan(
                PrepareToolExecutionPlanRequest(
                    "n", first.registration_input.owner_id, one.tool_id, requested_network=True
                )
            )
        with pytest.raises(ToolExecutionPlanningError, match="TIMEOUT_OUT_OF_RANGE"):
            container.prepare_tool_execution_plan(
                PrepareToolExecutionPlanRequest(
                    "t",
                    first.registration_input.owner_id,
                    one.tool_id,
                    requested_timeout_seconds=601,
                )
            )


def test_execution_plan_does_not_mutate_catalog(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        before = container.catalog_queries.list_versions(one.tool_id)
        container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("m", first.registration_input.owner_id, one.tool_id)
        )
        assert container.catalog_queries.list_versions(one.tool_id) == before


def test_execution_plan_rejects_unknown_argument(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        with pytest.raises(ToolExecutionPlanningError, match="UNKNOWN_ARGUMENT"):
            container.prepare_tool_execution_plan(_plan_request(first, one, query="q", unknown=1))


def test_execution_plan_rejects_missing_required_argument(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        with pytest.raises(ToolExecutionPlanningError, match="MISSING_REQUIRED_ARGUMENT"):
            container.prepare_tool_execution_plan(_plan_request(first, one))


@pytest.mark.parametrize("value", [True, "10", 10.5])
def test_execution_plan_rejects_invalid_integer_types(tmp_path: Path, value: object) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        with pytest.raises(ToolExecutionPlanningError, match="INVALID_ARGUMENT_TYPE"):
            container.prepare_tool_execution_plan(_plan_request(first, one, query="q", limit=value))


def test_execution_plan_applies_trusted_defaults_and_omits_optional(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        plan = container.prepare_tool_execution_plan(_plan_request(first, one, query="q"))
        values = dict(plan.arguments)
        assert values["limit"] == 10 and values["format"] == "json" and values["verbose"] is False
        assert "ratio" not in values and "tags" not in values


def test_execution_plan_rejects_range_enum_and_length_failures(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        with pytest.raises(ToolExecutionPlanningError, match="ARGUMENT_OUT_OF_RANGE"):
            container.prepare_tool_execution_plan(_plan_request(first, one, query="q", limit=101))
        with pytest.raises(ToolExecutionPlanningError, match="INVALID_ARGUMENT_VALUE"):
            container.prepare_tool_execution_plan(
                _plan_request(first, one, query="q", format="JSON")
            )
        with pytest.raises(ToolExecutionPlanningError, match="ARGUMENT_LENGTH_OUT_OF_RANGE"):
            container.prepare_tool_execution_plan(_plan_request(first, one, query=""))


def test_execution_plan_validates_and_preserves_list_order(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        a = container.prepare_tool_execution_plan(
            _plan_request(first, one, query="q", tags=["a", "b"], indexes=[1, 2])
        )
        b = container.prepare_tool_execution_plan(
            _plan_request(first, one, query="q", tags=["b", "a"], indexes=[1, 2])
        )
        assert dict(a.arguments)["tags"] == ("a", "b")
        assert a.plan_digest != b.plan_digest
        with pytest.raises(ToolExecutionPlanningError, match="INVALID_ARGUMENT_TYPE"):
            container.prepare_tool_execution_plan(
                _plan_request(first, one, query="q", indexes=[True])
            )
        with pytest.raises(ToolExecutionPlanningError, match="ARGUMENT_ITEM_COUNT_OUT_OF_RANGE"):
            container.prepare_tool_execution_plan(
                _plan_request(first, one, query="q", tags=["a", "b", "c", "d"])
            )


def test_trusted_descriptor_rejects_invalid_declarations() -> None:
    with pytest.raises(ToolExecutionPlanningError, match="INVALID_TRUSTED_ARGUMENT_DECLARATION"):
        TrustedExecutionDescriptor(
            argument_declarations=(
                TrustedArgumentDeclaration("x", TrustedArgumentType.STRING),
                TrustedArgumentDeclaration("x", TrustedArgumentType.STRING),
            )
        )
    with pytest.raises(ToolExecutionPlanningError, match="INVALID_TRUSTED_ARGUMENT_DECLARATION"):
        TrustedArgumentDeclaration("bad-name", TrustedArgumentType.STRING)
    with pytest.raises(ToolExecutionPlanningError, match="INVALID_TRUSTED_ARGUMENT_DECLARATION"):
        TrustedArgumentDeclaration("x", TrustedArgumentType.INTEGER, default_value="1")
    with pytest.raises(ToolExecutionPlanningError, match="INVALID_TRUSTED_ARGUMENT_DECLARATION"):
        TrustedArgumentDeclaration("x", TrustedArgumentType.INTEGER, minimum=2, maximum=1)


def test_execution_plan_covers_number_boolean_enum_and_list_boundaries(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        _schema(container)
        valid = container.prepare_tool_execution_plan(
            _plan_request(first, one, query="q", ratio=1, verbose=True, format="text")
        )
        assert dict(valid.arguments)["ratio"] == 1
        for name, value in (("ratio", True), ("verbose", 1), ("format", "JSON"), ("tags", [1])):
            with pytest.raises(ToolExecutionPlanningError):
                container.prepare_tool_execution_plan(
                    _plan_request(first, one, query="q", **{name: value})
                )
        with pytest.raises(ToolExecutionPlanningError, match="ARGUMENT_ITEM_COUNT_OUT_OF_RANGE"):
            container.prepare_tool_execution_plan(
                _plan_request(first, one, query="q", indexes=[1, 2, 3, 4])
            )


def test_execution_attempt_persists_immutable_pending_binding_and_replays(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _ = _versions(container)
        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "plan-attempt", first.registration_input.owner_id, one.tool_id
            )
        )
        request = CreateExecutionAttemptRequest(
            "attempt-one", first.registration_input.owner_id, plan
        )
        created = container.create_execution_attempt(request)
        replay = container.create_execution_attempt(request)
        assert created.execution_attempt.status.value == "PENDING_RUNTIME"
        assert created.execution_attempt.tool_version_id == plan.tool_version_id
        assert replay.replay is True
        assert (
            replay.execution_attempt.execution_attempt_id
            == created.execution_attempt.execution_attempt_id
        )


def test_execution_attempt_queries_reload_after_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with build_container(settings) as container:
        first, one, _ = _versions(container)
        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "query-plan", first.registration_input.owner_id, one.tool_id
            )
        )
        created = container.create_execution_attempt(
            CreateExecutionAttemptRequest("query-attempt", first.registration_input.owner_id, plan)
        )
        attempt_id = created.execution_attempt.execution_attempt_id
        request_id = created.execution_request.request_id
    with build_container(settings) as restarted:
        assert restarted.get_execution_request(request_id).plan_digest == plan.plan_digest
        assert (
            restarted.get_execution_plan_snapshot(request_id).tool_version_id
            == plan.tool_version_id
        )
        assert restarted.get_execution_attempt(attempt_id).status.value == "PENDING_RUNTIME"
        assert len(restarted.list_execution_attempts(request_id)) == 1
