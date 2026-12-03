from __future__ import annotations

from pathlib import Path

import pytest

from github_tool_agent.application.queries.tool_selection import ResolveToolSelectionRequest
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import ToolSelectionError
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
    persist_second_verified_chain,
)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'selection.db'}"
    )


def _register_three(container):
    first = persist_handler_ready_registration_fixture(container=container, fixture_key="selection")
    second = persist_second_verified_chain(container=container, first=first)
    third = persist_second_verified_chain(
        container=container, first=first, chain_discriminator="third", request_id="req_three"
    )
    result_one = container.register_verified_tool(first.registration_input)
    result_two = container.register_verified_tool(second.registration_input)
    result_three = container.register_verified_tool(third.registration_input)
    return first, result_one, result_two, result_three


def test_tool_selection_resolves_latest_registered_version(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _, three = _register_three(container)
        request = ResolveToolSelectionRequest(
            "select-latest", first.registration_input.owner_id, one.tool_id
        )
        selected = container.resolve_tool_selection(request)
        assert selected.version_number == 3
        assert selected.tool_version_id == three.tool_version_id
        assert selected.selection_policy == "latest"
        assert [v.version_number for v in container.catalog_queries.list_versions(one.tool_id)] == [
            1,
            2,
            3,
        ]


def test_tool_selection_resolves_explicit_registered_version(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, two, three = _register_three(container)
        selected = container.resolve_tool_selection(
            ResolveToolSelectionRequest(
                "select-explicit",
                first.registration_input.owner_id,
                one.tool_id,
                requested_version=2,
            )
        )
        assert selected.version_number == 2
        assert selected.tool_version_id == two.tool_version_id
        assert selected.selection_policy == "explicit"
        assert (
            container.catalog_queries.latest_version(one.tool_id).tool_version_id
            == three.tool_version_id
        )


def test_tool_selection_rejects_unknown_tool(tmp_path: Path) -> None:
    with (
        build_container(_settings(tmp_path)) as container,
        pytest.raises(ToolSelectionError, match="CATALOG_TOOL_NOT_FOUND"),
    ):
        container.resolve_tool_selection(ResolveToolSelectionRequest("missing", "owner", "absent"))


def test_tool_selection_rejects_unknown_explicit_version(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _, _ = _register_three(container)
        with pytest.raises(ToolSelectionError, match="TOOL_VERSION_NOT_FOUND"):
            container.resolve_tool_selection(
                ResolveToolSelectionRequest(
                    "missing-version",
                    first.registration_input.owner_id,
                    one.tool_id,
                    requested_version=4,
                )
            )


def test_tool_selection_rejects_conflicting_tool_identity(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _, _ = _register_three(container)
        with pytest.raises(ToolSelectionError, match="CATALOG_TOOL_IDENTITY_CONFLICT"):
            container.resolve_tool_selection(
                ResolveToolSelectionRequest(
                    "conflict", first.registration_input.owner_id, one.tool_id, "other-name"
                )
            )


def test_tool_selection_returns_immutable_registration_evidence(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, _, three = _register_three(container)
        selected = container.resolve_tool_selection(
            ResolveToolSelectionRequest("evidence", first.registration_input.owner_id, one.tool_id)
        )
        assert selected.status == "REGISTERED_INACTIVE"
        assert selected.verification_outcome == "VERIFIED"
        assert selected.artifact_id == three.artifact_id
        assert selected.artifact_digest == three.artifact_digest
        assert selected.verification_report_id == three.verification_report_id
        with pytest.raises(AttributeError):
            selected.version_number = 9


def test_tool_selection_survives_container_restart(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with build_container(settings) as container:
        first, one, *_ = _register_three(container)
        initial = container.resolve_tool_selection(
            ResolveToolSelectionRequest("restart", first.registration_input.owner_id, one.tool_id)
        )
    with build_container(settings) as restarted:
        again = restarted.resolve_tool_selection(
            ResolveToolSelectionRequest("restart", first.registration_input.owner_id, one.tool_id)
        )
        assert again == initial


def test_tool_selection_does_not_mutate_catalog(tmp_path: Path) -> None:
    with build_container(_settings(tmp_path)) as container:
        first, one, *_ = _register_three(container)
        before = container.catalog_queries.list_versions(one.tool_id)
        container.resolve_tool_selection(
            ResolveToolSelectionRequest("no-write", first.registration_input.owner_id, one.tool_id)
        )
        after = container.catalog_queries.list_versions(one.tool_id)
        assert after == before
        assert all(item.status == "REGISTERED_INACTIVE" for item in after)
