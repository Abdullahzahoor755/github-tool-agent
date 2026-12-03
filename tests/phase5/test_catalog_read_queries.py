from __future__ import annotations

from pathlib import Path

import pytest

from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import CatalogNotFoundError
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
    persist_second_verified_chain,
)


def test_catalog_queries_reload_immutable_registered_metadata_after_restart(tmp_path: Path) -> None:
    database = tmp_path / "catalog-read.db"
    settings = Settings(
        data_directory=tmp_path / "catalog-data", database_url=f"sqlite:///{database}"
    )
    with build_container(settings) as container:
        first = persist_handler_ready_registration_fixture(container=container, fixture_key="read")
        second = persist_second_verified_chain(container=container, first=first)
        first_result = container.register_verified_tool(first.registration_input)
        container.register_verified_tool(second.registration_input)
        queries = container.catalog_queries
        by_tool = queries.by_tool_id(first_result.tool_id)
        assert by_tool.tool_id == first_result.tool_id
        assert by_tool.version_number == 1
        assert by_tool.status == "REGISTERED_INACTIVE"
        assert by_tool.verification_outcome == "VERIFIED"
        assert by_tool.artifact_id == first.build_artifact_id
        assert by_tool.registration_request_id == first.registration_input.request_id
        assert by_tool.registered_at
        latest = queries.latest_version(first_result.tool_id)
        assert latest.version_number == 2
        assert latest.artifact_id == second.build_artifact_id
        assert latest.registration_request_id == second.registration_input.request_id
        specific = queries.version_by_number(first_result.tool_id, 1)
        assert specific == by_tool
        versions = queries.list_versions(first_result.tool_id)
        assert [item.version_number for item in versions] == [1, 2]
        assert versions[0].artifact_digest == first.build_artifact_digest
        assert versions[1].artifact_digest == second.build_artifact_digest
        listed = {item.tool_id: item for item in queries.list_tools()}
        assert listed[first_result.tool_id].version_number == 2
        assert listed[first_result.tool_id].canonical_name
        with pytest.raises(CatalogNotFoundError, match="CATALOG_TOOL_NOT_FOUND"):
            queries.by_tool_id("cat_missing")
        with pytest.raises(CatalogNotFoundError, match="CATALOG_VERSION_NOT_FOUND"):
            queries.version_by_number(first_result.tool_id, 99)
    with build_container(settings) as restarted:
        versions = restarted.catalog_queries.list_versions(first_result.tool_id)
        assert [item.version_number for item in versions] == [1, 2]
        assert all(item.status == "REGISTERED_INACTIVE" for item in versions)
        assert restarted.catalog_queries.latest_version(first_result.tool_id) == versions[-1]
