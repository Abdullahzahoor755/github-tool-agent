from __future__ import annotations

from datetime import UTC, datetime

# SQL statements intentionally mirror the physical schema and remain readable inline.
# ruff: noqa: E501
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.ports.tool_catalog import CatalogRegistration
from github_tool_agent.domain.catalog.models import (
    RegistrationEvidence,
    Tool,
    ToolVersion,
)
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)


def _upgrade(tmp_path: Path, revision: str = "head"):
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, revision)
    return url


def test_fresh_database_upgrades_to_execution_integrity_head(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.connect() as connection:
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0013_catalog_canonical_identity"
        )
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
    tables = set(inspect(engine).get_table_names())
    assert {"execution_requests", "execution_plan_snapshots", "execution_attempts"} <= tables


def test_execution_constraints_and_indexes_exist(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    inspector = inspect(engine)
    attempts = inspector.get_unique_constraints("execution_attempts")
    assert any(
        tuple(item["column_names"]) == ("execution_request_id", "attempt_number")
        for item in attempts
    )
    foreign_keys = inspector.get_foreign_keys("execution_attempts")
    assert any(item["referred_table"] == "execution_requests" for item in foreign_keys)
    snapshot_fks = inspector.get_foreign_keys("execution_plan_snapshots")
    assert any(item["referred_table"] == "execution_requests" for item in snapshot_fks)


def test_attempt_number_check_rejects_zero_and_negative(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO execution_requests VALUES ('r1','req','owner','sha256:' || printf('%064d',1),'sha256:' || printf('%064d',2),'now')"
            )
        )
        for number in (0, -1):
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "INSERT INTO execution_attempts VALUES ('a' || :n,'r1','owner','tool','version','artifact','sha256:' || printf('%064d',2),'PENDING_RUNTIME',:n,'now')"
                    ),
                    {"n": number},
                )


def test_orphan_snapshot_is_rejected_by_foreign_key(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection, pytest.raises(IntegrityError):
        connection.execute(text("INSERT INTO execution_plan_snapshots VALUES ('missing','{}')"))


def test_orphan_attempt_request_is_rejected_by_foreign_key(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection, pytest.raises(IntegrityError):
        connection.execute(
            text(
                "INSERT INTO execution_attempts VALUES ('a','missing','owner','tool','version','artifact','sha256:' || printf('%064d',2),'PENDING_RUNTIME',1,'now')"
            )
        )


def test_duplicate_attempt_number_is_rejected(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO execution_requests VALUES ('r1','req','owner','sha256:' || printf('%064d',1),'sha256:' || printf('%064d',2),'now')"
            )
        )
        values = {"id": "a1", "n": 1}
        connection.execute(
            text(
                "INSERT INTO execution_attempts VALUES (:id,'r1','owner','tool','version','artifact','sha256:' || printf('%064d',2),'PENDING_RUNTIME',:n,'now')"
            ),
            values,
        )
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO execution_attempts VALUES ('a2','r1','owner','tool','version','artifact','sha256:' || printf('%064d',2),'PENDING_RUNTIME',1,'now')"
                )
            )


def test_attempt_number_one_allowed_for_different_requests(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection:
        for index in (1, 2):
            connection.execute(
                text(
                    "INSERT INTO execution_requests VALUES (:id,:req,'owner','sha256:' || printf('%064d',1),'sha256:' || printf('%064d',2),'now')"
                ),
                {"id": f"r{index}", "req": f"req{index}"},
            )
            connection.execute(
                text(
                    "INSERT INTO execution_attempts VALUES (:aid,:id,'owner','tool','version','artifact','sha256:' || printf('%064d',2),'PENDING_RUNTIME',1,'now')"
                ),
                {"aid": f"a{index}", "id": f"r{index}"},
            )


def test_upgrade_from_0009_to_head_preserves_catalog_tables(tmp_path: Path) -> None:
    url = _upgrade(tmp_path, "0009_tool_catalog")
    engine = create_database_engine(url)
    with engine.connect() as connection:
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0009_tool_catalog"
        )
        before = {
            table: int(connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one())
            for table in ("catalog_tools", "catalog_tool_versions", "tool_registrations")
        }
    engine.dispose()
    _upgrade(tmp_path)
    upgraded = create_database_engine(url)
    with upgraded.connect() as connection:
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0013_catalog_canonical_identity"
        )
        after = {
            table: int(connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one())
            for table in before
        }
    assert after == before


def test_upgrade_from_0009_preserves_catalog_identity_and_digest(tmp_path: Path) -> None:
    url = _upgrade(tmp_path, "0009_tool_catalog")
    engine = create_database_engine(url)
    factory = sessionmaker(engine)
    now = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
    tool = Tool("tool_legacy", "owner_legacy", "source_legacy", "legacy-tool", "legacy-tool", now)
    artifact_digest = "sha256:" + "1" * 64
    report_digest = "sha256:" + "2" * 64
    version = ToolVersion(
        "ver_legacy",
        tool.tool_id,
        1,
        "art_legacy",
        artifact_digest,
        "build_legacy",
        "snap_legacy",
        "session_legacy",
        "report_legacy",
        report_digest,
        "plan_legacy",
        "v1",
        now,
    )
    evidence = RegistrationEvidence(
        "reg_legacy",
        "req_legacy",
        tool.tool_id,
        version.tool_version_id,
        version.verification_session_id,
        version.verification_report_id,
        report_digest,
        version.artifact_id,
        artifact_digest,
        version.build_job_id,
        version.source_snapshot_id,
        tool.owner_id,
        "catalog-v1",
        now,
    )
    SqlAlchemyToolCatalogStore(factory).register(CatalogRegistration(tool, version, evidence))
    before_digest = evidence.digest
    engine.dispose()
    _upgrade(tmp_path)
    from github_tool_agent.bootstrap.container import build_container
    from github_tool_agent.config.settings import Settings

    settings = Settings(data_directory=tmp_path / "data", database_url=url)
    with build_container(settings) as container:
        metadata = container.catalog_queries.version_by_number(tool.tool_id, 1)
        assert metadata.registration_digest == before_digest
        assert metadata.owner_id == tool.owner_id
        assert metadata.canonical_name == tool.canonical_name
        assert metadata.source_identity == tool.source_identity


def test_duplicate_request_and_snapshot_are_rejected_by_database(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.begin() as connection:
        request = "INSERT INTO execution_requests VALUES ('r1','req','owner','sha256:' || printf('%064d',1),'sha256:' || printf('%064d',2),'now')"
        connection.execute(text(request))
        with pytest.raises(IntegrityError):
            connection.execute(text(request))
        connection.execute(text("INSERT INTO execution_plan_snapshots VALUES ('r1','{}')"))
        with pytest.raises(IntegrityError):
            connection.execute(text("INSERT INTO execution_plan_snapshots VALUES ('r1','{}')"))


def test_physical_execution_indexes_and_query_plans(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    engine = create_database_engine(url)
    with engine.connect() as connection:
        indexes = (
            connection.execute(text("PRAGMA index_list('execution_attempts')")).mappings().all()
        )
        names = {row["name"] for row in indexes}
        composite = next(
            name
            for name in names
            if [
                row["name"]
                for row in connection.execute(text(f"PRAGMA index_info('{name}')")).mappings().all()
            ]
            == ["execution_request_id", "attempt_number"]
        )
        assert composite.startswith("sqlite_autoindex_")
        plans = (
            connection.execute(
                text(
                    "EXPLAIN QUERY PLAN SELECT * FROM execution_requests WHERE execution_request_id='r'"
                )
            )
            .mappings()
            .all()
        )
        snapshot_plan = (
            connection.execute(
                text(
                    "EXPLAIN QUERY PLAN SELECT * FROM execution_plan_snapshots WHERE execution_request_id='r'"
                )
            )
            .mappings()
            .all()
        )
        attempt_plan = (
            connection.execute(
                text(
                    "EXPLAIN QUERY PLAN SELECT * FROM execution_attempts WHERE execution_request_id='r' ORDER BY attempt_number"
                )
            )
            .mappings()
            .all()
        )
        assert any("SEARCH" in row["detail"] for row in plans + snapshot_plan + attempt_plan)


def test_foreign_keys_remain_enabled_after_engine_restart(tmp_path: Path) -> None:
    url = _upgrade(tmp_path)
    first = create_database_engine(url)
    with first.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
    first.dispose()
    second = create_database_engine(url)
    with second.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
