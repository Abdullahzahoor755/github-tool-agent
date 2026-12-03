from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.ports.tool_catalog import CatalogRegistration
from github_tool_agent.domain.catalog.models import (
    RegistrationEvidence,
    Tool,
    ToolVersion,
    normalize_tool_name,
)
from github_tool_agent.domain.shared.errors import DomainError, PersistenceError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)

DIGEST = "sha256:" + "a" * 64


def store(tmp_path: Path) -> SqlAlchemyToolCatalogStore:
    url = f"sqlite:///{tmp_path / 'catalog.db'}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return SqlAlchemyToolCatalogStore(
        sessionmaker(create_database_engine(url), expire_on_commit=False)
    )


def registration(request: str = "req-1", report: str = "rep-1") -> CatalogRegistration:
    now = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
    tool = Tool("cat_" + "1" * 32, "owner-a", "snap_" + "2" * 32, "A Tool", "a-tool", now)
    version = ToolVersion(
        "ctv_" + "3" * 32,
        tool.tool_id,
        1,
        "bar_" + "4" * 32,
        DIGEST,
        "bld_" + "5" * 32,
        tool.source_identity,
        "vfs_1",
        report,
        DIGEST,
        "vpl_1",
        "pack-1",
        now,
    )
    evidence = RegistrationEvidence(
        "ctr_" + "6" * 32,
        request,
        tool.tool_id,
        version.tool_version_id,
        "vfs_1",
        report,
        DIGEST,
        version.artifact_id,
        DIGEST,
        version.build_job_id,
        tool.source_identity,
        tool.owner_id,
        "catalog-v1",
        now,
    )
    return CatalogRegistration(tool, version, evidence)


def test_catalog_persists_reconstructs_and_replays(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    item = registration()
    created = catalog.register(item)
    assert created.version.version_number == 1
    assert catalog.by_request("req-1") == created
    assert catalog.by_report("rep-1") == created
    assert catalog.register(item) == created


def test_catalog_detects_registration_evidence_tampering(tmp_path: Path) -> None:
    catalog = store(tmp_path)
    catalog.register(registration())
    with catalog.session_factory.begin() as session:
        session.execute(text("UPDATE tool_registrations SET registration_digest='sha256:bad'"))
    with pytest.raises(PersistenceError, match="REGISTRATION_EVIDENCE_INTEGRITY_FAILED"):
        catalog.by_request("req-1")


@pytest.mark.parametrize(
    "statement,code",
    [
        (
            "UPDATE catalog_tool_versions SET status='ACTIVE'",
            "CATALOG_RECONSTRUCTION_INTEGRITY_FAILED",
        ),
        (
            "UPDATE catalog_tool_versions SET version_number=0",
            "CATALOG_RECONSTRUCTION_INTEGRITY_FAILED",
        ),
        ("UPDATE catalog_tools SET next_version=-1", "CATALOG_COUNTER_INTEGRITY_FAILED"),
        ("UPDATE catalog_tools SET next_version=0", "CATALOG_COUNTER_INTEGRITY_FAILED"),
        ("UPDATE tool_registrations SET tool_id='wrong'", "CATALOG_LINK_INTEGRITY_FAILED"),
    ],
)
def test_catalog_reconstruction_rejects_direct_row_corruption(
    tmp_path: Path, statement: str, code: str
) -> None:
    catalog = store(tmp_path)
    catalog.register(registration())
    with catalog.session_factory.begin() as session:
        if "tool_registrations SET tool_id" in statement:
            session.execute(text("PRAGMA foreign_keys=OFF"))
        session.execute(text(statement))
    with pytest.raises(PersistenceError, match=code):
        catalog.by_request("req-1")


def test_catalog_migration_downgrade_and_reupgrade(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0008_active_execution")
    command.upgrade(config, "0009_tool_catalog")
    engine = create_database_engine(url)
    assert {"catalog_tools", "catalog_tool_versions", "tool_registrations"} <= set(
        inspect(engine).get_table_names()
    )
    command.downgrade(config, "0008_active_execution")
    assert not {"catalog_tools", "catalog_tool_versions", "tool_registrations"} & set(
        inspect(engine).get_table_names()
    )
    command.upgrade(config, "0009_tool_catalog")
    assert "catalog_tools" in set(inspect(engine).get_table_names())
    engine.dispose()


@pytest.mark.parametrize(
    "value,normalized",
    [("  A__Tool  ", "a-tool"), ("a tool", "a-tool")],
)
def test_secure_name_normalization(value: str, normalized: str) -> None:
    assert normalize_tool_name(value)[1] == normalized


@pytest.mark.parametrize("value", ["", "admin", "a/b", "a\\b", "x\x00y"])
def test_secure_name_rejections(value: str) -> None:
    with pytest.raises(DomainError):
        normalize_tool_name(value)
