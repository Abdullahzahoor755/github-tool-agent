from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import inspect

from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.shared.errors import PersistenceBootstrapError


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'bootstrap.db'}",
    )


def test_fresh_database_bootstrap_applies_catalog_migrations(tmp_path: Path) -> None:
    container = build_container(_settings(tmp_path))
    try:
        assert callable(container.register_verified_tool)
        assert {"catalog_tools", "catalog_tool_versions", "tool_registrations"} <= set(
            inspect(container.engine).get_table_names()
        )
    finally:
        container.close()


def test_container_close_is_idempotent(tmp_path: Path) -> None:
    container = build_container(_settings(tmp_path))
    container.close()
    container.close()


def test_context_manager_closes_container_when_body_raises(tmp_path: Path) -> None:
    with (
        pytest.raises(RuntimeError, match="body failure"),
        build_container(_settings(tmp_path)) as container,
    ):
        assert callable(container.register_verified_tool)
        raise RuntimeError("body failure")


def test_restart_recreates_engine_against_migrated_database(tmp_path: Path) -> None:
    first = build_container(_settings(tmp_path))
    first_engine = first.engine
    first.close()
    second = build_container(_settings(tmp_path))
    try:
        assert second.engine is not first_engine
        assert "catalog_tools" in inspect(second.engine).get_table_names()
    finally:
        second.close()


def test_invalid_persistence_configuration_fails_typed(tmp_path: Path) -> None:
    settings = _settings(tmp_path).model_copy(update={"database_url": "postgresql://invalid"})
    with pytest.raises(PersistenceBootstrapError) as caught:
        build_container(settings)
    assert caught.value.code == "PERSISTENCE_BOOTSTRAP_ERROR"


def test_migration_failure_returns_typed_error_without_container(tmp_path: Path) -> None:
    database = tmp_path / "missing-parent" / "bootstrap.db"
    settings = _settings(tmp_path).model_copy(update={"database_url": f"sqlite:///{database}"})
    with pytest.raises(PersistenceBootstrapError) as caught:
        build_container(settings)
    assert caught.value.code == "PERSISTENCE_BOOTSTRAP_ERROR"
    assert caught.value.details["invariant"] == "migrated_database_available"
    assert not database.exists()
