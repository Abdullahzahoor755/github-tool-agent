from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from github_tool_agent.interfaces.tui.app import ToolAgentTUI
from github_tool_agent.interfaces.tui.widgets.pipeline_cards import (
    AgentStatusCard,
    BuildApprovalCard,
    InspectionReportCard,
    SandboxExecutionCard,
    VerificationCatalogCard,
)


def _raising(message: str) -> Any:
    def _raise(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(message)

    return _raise


def _container() -> Any:
    return SimpleNamespace(
        settings=SimpleNamespace(data_directory="/tmp/gta-test"),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(status="UNAVAILABLE"),
        ),
        catalog_queries=SimpleNamespace(
            list_tools=lambda: [
                SimpleNamespace(tool_id="tool_pdf", canonical_name="PDF", status="ACTIVE")
            ]
        ),
        discover_tool=lambda _cmd: SimpleNamespace(candidates=[]),
        initialize_acquisition=lambda _cmd: SimpleNamespace(acquisition_id="acq_1"),
        resolve_repository=lambda _cmd: SimpleNamespace(resolved_commit_sha="a" * 40),
        acquire_repository=lambda _cmd: SimpleNamespace(artifact_id="src_1"),
        inspect_source=lambda _cmd: SimpleNamespace(
            risk_level="LOW",
            capabilities=("cli",),
            summary="Static inspection completed.",
        ),
        tool_lifecycle=SimpleNamespace(
            preview=lambda source_id, _actor: SimpleNamespace(
                job_id="bld_1",
                source_id=source_id,
                strategy="deterministic-locked",
                steps=("Stage workspace",),
            ),
            build_and_verify=_build_and_verify_success,
            run_tool=lambda tool_id, args, _actor: SimpleNamespace(
                tool_id=tool_id,
                sandbox_id="sbx_1",
                admission_decision="ALLOWED",
                exit_code=0,
                stdout="ok",
                stderr="",
            ),
        ),
    )


def _build_and_verify_success(source_id: str, **kwargs: Any) -> Any:
    on_progress = kwargs.get("on_progress")
    if on_progress is not None:
        on_progress("Preparing build plan")
        on_progress("Building in sandbox")
        on_progress("Verifying behavior")
        on_progress("Registering catalog")
        on_progress("Unknown stage")
    return SimpleNamespace(
        verification=SimpleNamespace(
            passed=True,
            outcome="PASSED",
            pack_id="golden-cli-smoke",
            reasons=(),
        ),
        registration=SimpleNamespace(
            tool_id="tool_1",
            canonical_name=source_id,
        ),
    )


async def _submit(app: ToolAgentTUI, pilot: Any, command: str) -> None:
    app.query_one("#prompt-input").value = command
    await pilot.press("enter")
    await pilot.pause(0.35)


@pytest.mark.asyncio
async def test_doctor_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/doctor")
        assert any("System Doctor" in str(c._title) for c in app.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_doctor_failure_is_reported() -> None:
    def factory() -> Any:
        container = _container()
        container.sandbox_runtime = SimpleNamespace(doctor=_raising("docker down"))
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/doctor")
        assert any("Doctor Failed" in str(c._title) for c in app.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_catalog_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/catalog")

    def factory() -> Any:
        container = _container()
        container.catalog_queries = SimpleNamespace(list_tools=_raising("catalog down"))
        return container

    failing = ToolAgentTUI(container_factory=factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/catalog")
        assert any("Catalog Error" in str(c._title) for c in failing.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_discover_failure_is_reported() -> None:
    def factory() -> Any:
        container = _container()
        container.discover_tool = _raising("search failed")
        return container

    app = ToolAgentTUI(container_factory=factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/discover pdf tool")
        assert any("Discovery Error" in str(c._title) for c in app.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_acquire_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/acquire https://github.com/Owner/Repo")
        assert len(app.query(InspectionReportCard)) == 1

    def factory() -> Any:
        container = _container()
        container.acquire_repository = _raising("download failed")
        return container

    failing = ToolAgentTUI(container_factory=factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/acquire https://github.com/Owner/Repo")
        assert any("Acquisition Error" in str(c._title) for c in failing.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_inspect_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/inspect src_1")
        assert len(app.query(InspectionReportCard)) == 1

    def factory() -> Any:
        container = _container()
        container.inspect_source = _raising("inspect failed")
        return container

    failing = ToolAgentTUI(container_factory=factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/inspect src_1")
        assert any("Inspection Error" in str(c._title) for c in failing.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_build_plan_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/build src_1")
        assert len(app.query(BuildApprovalCard)) == 1

    def factory() -> Any:
        container = _container()
        container.tool_lifecycle = SimpleNamespace(preview=_raising("plan failed"))
        return container

    failing = ToolAgentTUI(container_factory=factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/build src_1")
        assert any("Build Error" in str(c._title) for c in failing.query(AgentStatusCard))


@pytest.mark.asyncio
async def test_build_verify_success_with_progress_callback() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/build src_1")
        await pilot.click("#approve-bld_1")
        await pilot.pause(0.4)
        assert len(app.query(VerificationCatalogCard)) == 1


@pytest.mark.asyncio
async def test_build_verify_failed_and_exception_paths() -> None:
    def failed_factory() -> Any:
        container = _container()
        container.tool_lifecycle = SimpleNamespace(
            preview=_container().tool_lifecycle.preview,
            build_and_verify=lambda _source_id, **_kw: SimpleNamespace(
                verification=SimpleNamespace(
                    passed=False,
                    outcome="FAILED",
                    pack_id="pack",
                    reasons=("NO_USABLE_SMOKE_INVOCATION",),
                ),
                registration=None,
            ),
        )
        return container

    app = ToolAgentTUI(container_factory=failed_factory)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/build src_1")
        await pilot.click("#approve-bld_1")
        await pilot.pause(0.4)
        assert any("Verification Failed" in str(c._title) for c in app.query(AgentStatusCard))

    def error_factory() -> Any:
        container = _container()
        container.tool_lifecycle = SimpleNamespace(
            preview=_container().tool_lifecycle.preview,
            build_and_verify=_raising("build exploded"),
        )
        return container

    failing = ToolAgentTUI(container_factory=error_factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/build src_1")
        await pilot.click("#approve-bld_1")
        await pilot.pause(0.4)
        assert any(
            "Build / Verification Error" in str(c._title) for c in failing.query(AgentStatusCard)
        )


@pytest.mark.asyncio
async def test_sandbox_success_and_failure_paths() -> None:
    app = ToolAgentTUI(container_factory=_container)
    async with app.run_test() as pilot:
        await pilot.pause()
        await _submit(app, pilot, "/sandbox tool_1 --help")
        assert len(app.query(SandboxExecutionCard)) == 1

    def factory() -> Any:
        container = _container()
        container.tool_lifecycle = SimpleNamespace(run_tool=_raising("sandbox failed"))
        return container

    failing = ToolAgentTUI(container_factory=factory)
    async with failing.run_test() as pilot:
        await pilot.pause()
        await _submit(failing, pilot, "/sandbox tool_1")
        assert any("Sandbox Error" in str(c._title) for c in failing.query(AgentStatusCard))
