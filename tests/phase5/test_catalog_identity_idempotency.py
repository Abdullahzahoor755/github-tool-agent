from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from github_tool_agent.application.ports.tool_catalog import CatalogRegistration
from github_tool_agent.application.services.tool_execution_planning import (
    PrepareToolExecutionPlanRequest,
)
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.infrastructure.persistence.sqlalchemy.catalog_deduplication import (
    deduplicate_catalog,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
)
from tests.phase5.test_tool_catalog_store import DIGEST, registration, store

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_directory=tmp_path / "data", database_url=f"sqlite:///{tmp_path / 'identity.db'}"
    )


def test_repeated_registration_reuses_canonical_identity_and_plans_for_cli(
    tmp_path: Path,
) -> None:
    with build_container(_settings(tmp_path)) as container:
        fixture = persist_handler_ready_registration_fixture(
            container=container, fixture_key="identity"
        )
        first = container.register_verified_tool(fixture.registration_input)
        replay = container.register_verified_tool(
            replace(
                fixture.registration_input,
                owner_id="cli",
                canonical_name="Another Display Name",
                request_id="req-different-owner",
            )
        )

        assert replay.tool_id == first.tool_id
        assert replay.tool_version_id == first.tool_version_id
        assert replay.idempotent_replay is True
        assert len(container.catalog_queries.list_tools()) == 1
        with container.session_factory() as session:
            assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
            assert (
                session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one()
                == 1
            )
            assert (
                session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
            )

        plan = container.prepare_tool_execution_plan(
            PrepareToolExecutionPlanRequest("run-as-cli", "cli", first.tool_id)
        )
        assert plan.tool_id == first.tool_id
        assert plan.version_number == first.version_number
        assert plan.owner_id == container.catalog_queries.latest_version(first.tool_id).owner_id
        assert plan.owner_id != "cli"


def test_store_replays_canonical_record_for_same_artifact_under_new_identity(
    tmp_path: Path,
) -> None:
    catalog = store(tmp_path)
    first = catalog.register(registration())
    second_tool = replace(
        first.tool,
        tool_id="cat_" + "7" * 32,
        owner_id="owner-b",
        canonical_name="B Tool",
        normalized_name="b-tool",
    )
    second_version = replace(
        first.version,
        tool_id=second_tool.tool_id,
        tool_version_id="ctv_" + "8" * 32,
        verification_report_id="rep-2",
    )
    second = CatalogRegistration(
        second_tool,
        second_version,
        replace(
            first.evidence,
            registration_id="ctr_" + "9" * 32,
            request_id="req-2",
            tool_id=second_tool.tool_id,
            tool_version_id=second_version.tool_version_id,
            verification_report_id="rep-2",
            owner_id=second_tool.owner_id,
        ),
    )

    replay = catalog.register(second)

    assert replay == first
    with catalog.session_factory() as session:
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1


def test_legacy_duplicate_catalog_rows_migrate_to_single_canonical_identity(
    tmp_path: Path,
) -> None:
    database = tmp_path / "legacy.db"
    url = f"sqlite:///{database}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0012_execution_foreign_keys")
    source = "snap_" + "1" * 32
    artifact_digest = DIGEST
    rows = [
        ("cat_" + "1" * 32, "owner-a", "go-cli-template", "go-cli-template", NOW),
        (
            "cat_" + "2" * 32,
            "owner-b",
            "go-cli-template",
            "go-cli-template",
            NOW + timedelta(seconds=1),
        ),
        (
            "cat_" + "3" * 32,
            "owner-c",
            "go-cli-template-live",
            "go-cli-template-live",
            NOW + timedelta(seconds=2),
        ),
    ]
    engine = create_database_engine(url)
    with engine.begin() as connection:
        for index, (tool_id, owner, canonical, normalized, created_at) in enumerate(rows, 1):
            connection.execute(
                text(
                    "INSERT INTO catalog_tools "
                    "(tool_id,owner_id,source_identity,canonical_name,normalized_name,status,"
                    "revision,next_version,created_at,updated_at) "
                    "VALUES (:id,:owner,:source,:canonical,:normalized,'REGISTERED_INACTIVE',"
                    "1,1,:at,:at)"
                ),
                {
                    "id": tool_id,
                    "owner": owner,
                    "source": source,
                    "canonical": canonical,
                    "normalized": normalized,
                    "at": created_at.isoformat(),
                },
            )
            version_id = "ctv_" + str(index) * 32
            report_id = "vrpt_legacy_" + str(index)
            connection.execute(
                text(
                    "INSERT INTO catalog_tool_versions "
                    "(tool_version_id,tool_id,version_number,artifact_id,artifact_digest,"
                    "build_job_id,source_snapshot_id,verification_session_id,"
                    "verification_report_id,verification_report_digest,verification_plan_id,"
                    "verification_plan_version,status,schema_version,registered_at,created_at) "
                    "VALUES (:version,:tool,1,:artifact,:digest,:build,:source,:session,"
                    ":report,:digest,:plan,'v1','REGISTERED_INACTIVE',1,:at,:at)"
                ),
                {
                    "version": version_id,
                    "tool": tool_id,
                    "artifact": "bar_" + str(index) * 32,
                    "digest": artifact_digest,
                    "build": "bld_" + str(index) * 32,
                    "source": source,
                    "session": "vfs_legacy_" + str(index),
                    "report": report_id,
                    "plan": "vplan_legacy_" + str(index),
                    "at": created_at.isoformat(),
                },
            )
            connection.execute(
                text(
                    "INSERT INTO tool_registrations "
                    "(registration_id,request_id,tool_id,tool_version_id,"
                    "verification_report_id,registration_digest,policy_version,registered_by,"
                    "created_at) VALUES (:id,:request,:tool,:version,:report,:digest,"
                    "'catalog-v1',:owner,:at)"
                ),
                {
                    "id": "ctr_" + str(index) * 32,
                    "request": "req_legacy_" + str(index),
                    "tool": tool_id,
                    "version": version_id,
                    "report": report_id,
                    "digest": artifact_digest,
                    "owner": owner,
                    "at": created_at.isoformat(),
                },
            )

    command.upgrade(config, "head")

    with engine.begin() as connection:
        assert connection.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert (
            connection.execute(text("SELECT COUNT(*) FROM catalog_tool_versions")).scalar_one() == 1
        )
        assert connection.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 1
        assert (
            connection.execute(text("SELECT tool_id FROM catalog_tools")).scalar_one() == rows[0][0]
        )
        result = deduplicate_catalog(connection)
    assert result.tools_removed == result.versions_removed == result.registrations_removed == 0

    with engine.begin() as connection:
        try:
            connection.execute(
                text(
                    "INSERT INTO catalog_tools "
                    "(tool_id,owner_id,source_identity,canonical_name,normalized_name,status,"
                    "revision,next_version,created_at,updated_at) "
                    "VALUES (:id,'owner-d',:source,'go-cli-template','go-cli-template',"
                    "'REGISTERED_INACTIVE',1,0,:at,:at)"
                ),
                {"id": "cat_" + "4" * 32, "source": source, "at": NOW.isoformat()},
            )
        except IntegrityError:
            pass
        else:  # pragma: no cover - the unique index must reject this row
            raise AssertionError("catalog identity uniqueness was not enforced")
    engine.dispose()
