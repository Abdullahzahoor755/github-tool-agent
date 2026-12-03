from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from github_tool_agent.application.services.execution_attempts import CreateExecutionAttemptRequest
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
    persist_second_verified_chain,
)


def test_concurrent_identical_execution_requests_create_one_attempt(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'concurrent.db'}"
    )
    with build_container(settings) as seed:
        fixture = persist_handler_ready_registration_fixture(
            container=seed, fixture_key="concurrent-execution"
        )
        registered = seed.register_verified_tool(fixture.registration_input)
        plan = seed.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("plan", "owner-a", registered.tool_id)
        )
    containers = [build_container(settings), build_container(settings)]
    barrier = Barrier(2)

    def worker(container):
        barrier.wait(timeout=10)
        return container.create_execution_attempt(
            CreateExecutionAttemptRequest("same", "owner-a", plan)
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(worker, containers))
    for container in containers:
        container.close()
    assert {result.execution_attempt.execution_attempt_id for result in results}.__len__() == 1
    with build_container(settings) as check:
        assert len(check.list_execution_attempts("same")) == 1


def test_ten_concurrent_identical_requests_return_one_attempt(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'ten.db'}"
    )
    with build_container(settings) as seed:
        fixture = persist_handler_ready_registration_fixture(
            container=seed, fixture_key="ten-concurrent"
        )
        registered = seed.register_verified_tool(fixture.registration_input)
        plan = seed.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("plan", "owner-a", registered.tool_id)
        )
    containers = [build_container(settings) for _ in range(10)]
    barrier = Barrier(10)

    def worker(container):
        barrier.wait(timeout=15)
        return container.create_execution_attempt(
            CreateExecutionAttemptRequest("ten", "owner-a", plan)
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(worker, containers))
    for container in containers:
        container.close()
    assert len({item.execution_attempt.execution_attempt_id for item in results}) == 1
    # Exactly one caller creates the attempt; every other caller is a replay.
    assert sum(not item.replay for item in results) == 1
    assert sum(item.replay for item in results) == 9
    with build_container(settings) as check:
        assert len(check.list_execution_attempts("ten")) == 1


def test_concurrent_different_request_ids_create_distinct_attempts(tmp_path: Path) -> None:
    settings = Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'different.db'}"
    )
    with build_container(settings) as seed:
        fixture = persist_handler_ready_registration_fixture(
            container=seed, fixture_key="different-concurrent"
        )
        registered = seed.register_verified_tool(fixture.registration_input)
        plan = seed.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("plan", "owner-a", registered.tool_id)
        )
    containers = [build_container(settings) for _ in range(10)]
    barrier = Barrier(10)

    def worker(item):
        index, container = item
        barrier.wait(timeout=15)
        return container.create_execution_attempt(
            CreateExecutionAttemptRequest(f"different-{index}", "owner-a", plan)
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(worker, enumerate(containers)))
    for container in containers:
        container.close()
    assert len({item.execution_attempt.execution_attempt_id for item in results}) == 10
    with build_container(settings) as check:
        assert all(
            len(check.list_execution_attempts(f"different-{index}")) == 1 for index in range(10)
        )


def test_concurrent_conflicting_execution_requests_leave_one_consistent_winner(
    tmp_path: Path,
) -> None:
    settings = Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'conflict.db'}"
    )
    with build_container(settings) as seed:
        first = persist_handler_ready_registration_fixture(
            container=seed, fixture_key="conflict-execution"
        )
        second = persist_second_verified_chain(container=seed, first=first, request_id="req-two")
        first_result = seed.register_verified_tool(first.registration_input)
        seed.register_verified_tool(second.registration_input)
        plan_a = seed.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "plan-a", "owner-a", first_result.tool_id, requested_version=1
            )
        )
        plan_b = seed.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest(
                "plan-b", "owner-a", first_result.tool_id, requested_version=2
            )
        )
    containers = [build_container(settings), build_container(settings)]
    barrier = Barrier(2)

    def worker(item):
        container, plan = item
        barrier.wait(timeout=10)
        try:
            return (
                "ok",
                container.create_execution_attempt(
                    CreateExecutionAttemptRequest("conflict", "owner-a", plan)
                ),
            )
        except Exception as error:
            return ("error", error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(worker, zip(containers, (plan_a, plan_b), strict=True)))
    for container in containers:
        container.close()
    assert sum(result[0] == "ok" for result in results) == 1
    assert (
        sum(
            result[0] == "error" and "EXECUTION_REQUEST_CONFLICT" in str(result[1])
            for result in results
        )
        == 1
    )
    with build_container(settings) as check:
        assert len(check.list_execution_attempts("conflict")) == 1
