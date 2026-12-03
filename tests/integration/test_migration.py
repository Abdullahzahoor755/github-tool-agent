from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_initial_migration(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config("migrations.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    engine = create_engine(url)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert {
        "registered_tools",
        "acquisition_sessions",
        "audit_events",
        "domain_events",
        "schema_metadata",
        "alembic_version",
        "discovery_sessions",
        "repository_candidates",
        "candidate_scores",
        "inspection_reports",
        "inspection_findings",
        "sandbox_sessions",
        "sandbox_policies",
        "sandbox_runtime_images",
        "sandbox_workspaces",
        "sandbox_runtime_evidence",
        "sandbox_failures",
        "sandbox_cleanup_records",
        "build_jobs",
        "build_plans",
        "build_plan_steps",
        "build_runtime_detections",
        "build_dependency_records",
        "build_policy_decisions",
        "build_step_executions",
        "build_logs",
        "build_resource_evidence",
        "build_artifacts",
        "build_failures",
        "build_cache_entries",
        "build_cleanup_records",
    } <= tables
    assert "uq_sandbox_active_tuple" in {
        item["name"] for item in inspector.get_indexes("sandbox_sessions")
    }

    expected_indexes = {
        "build_jobs": {
            "ix_build_job_state_updated",
            "ix_build_job_source_digest",
            "ix_build_job_plan",
            "ix_build_job_correlation",
            "ix_build_job_parent",
            "uq_build_active_tool_source",
        },
        "build_plans": {
            "ix_build_plan_source_digest",
            "ix_build_plan_image_digest",
            "ix_build_plan_runtime_strategy",
        },
        "build_plan_steps": {"ix_build_plan_step_plan"},
        "build_runtime_detections": {"ix_build_runtime_detection_primary"},
        "build_dependency_records": {
            "ix_build_dependency_plan",
            "ix_build_dependency_identity",
        },
        "build_policy_decisions": {
            "ix_build_policy_decision_job",
            "ix_build_policy_decision_plan",
        },
        "build_step_executions": {
            "ix_build_step_execution_job",
            "ix_build_step_execution_state",
        },
        "build_logs": {"ix_build_log_job"},
        "build_resource_evidence": {"ix_build_resource_evidence_job"},
        "build_artifacts": {"ix_build_artifact_digest", "ix_build_artifact_job"},
        "build_failures": {"ix_build_failure_job"},
        "build_cache_entries": {
            "ix_build_cache_content_digest",
            "ix_build_cache_source",
            "ix_build_cache_prune",
        },
        "build_cleanup_records": {"ix_build_cleanup_job"},
    }
    for table, names in expected_indexes.items():
        assert names <= {item["name"] for item in inspector.get_indexes(table)}

    expected_unique_constraints = {
        "build_jobs": {"uq_build_job_idempotency"},
        "build_plans": {"uq_build_plan_digest"},
        "build_plan_steps": {
            "uq_build_plan_step_position",
            "uq_build_plan_step_identifier",
        },
        "build_runtime_detections": {"uq_build_runtime_detection_plan"},
        "build_dependency_records": {"uq_build_dependency_position"},
        "build_step_executions": {"uq_build_step_attempt"},
        "build_logs": {"uq_build_log_sequence"},
        "build_artifacts": {"uq_build_artifact_job_path"},
        "build_cache_entries": {"uq_build_cache_key"},
    }
    for table, names in expected_unique_constraints.items():
        assert names <= {item["name"] for item in inspector.get_unique_constraints(table)}

    job_indexes = {item["name"]: item for item in inspector.get_indexes("build_jobs")}
    assert job_indexes["uq_build_active_tool_source"]["unique"]
    assert "uq_build_success_source_plan" not in job_indexes
    engine.dispose()
