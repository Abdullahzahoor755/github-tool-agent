from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    BuildApproval,
    BuildArtifact,
    BuildCacheEntry,
    BuildCacheKind,
    BuildCleanupRecord,
    BuildEvidence,
    BuildFailureRecord,
    BuildJob,
    BuildLogRecord,
    BuildNetworkMode,
    BuildPlan,
    BuildPolicyDecision,
    BuildResourceEvidence,
    BuildRuntime,
    BuildStep,
    BuildStepExecution,
    BuildStrategy,
    CacheVerificationState,
    DependencyRecord,
    PolicyDecisionKind,
    ReproducibilityClass,
    RuntimeDetection,
)
from github_tool_agent.domain.shared.errors import PersistenceError
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.build_repositories import (
    SqlAlchemyBuildArtifactRepository,
    SqlAlchemyBuildCacheRepository,
    SqlAlchemyBuildEvidenceRepository,
    SqlAlchemyBuildJobRepository,
    SqlAlchemyBuildPlanRepository,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import (
    create_database_engine,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base

AT = Timestamp(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))
LATER = Timestamp(AT.value + timedelta(minutes=1))
SOURCE_DIGEST = "sha256:" + "a" * 64
IMAGE_DIGEST = "sha256:" + "b" * 64


def digest(character: str) -> str:
    return "sha256:" + character * 64


def plan(plan_id: str = "bpl_" + "1" * 32) -> BuildPlan:
    step = BuildStep(
        "step_install",
        "python_module_pip",
        ("python", "-m", "pip", "install", "--require-hashes", "-r", "requirements.txt"),
        "/workspace/build",
        ("HOME", "PIP_CACHE_DIR"),
        BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
        60,
        ("/workspace/output/tool.whl",),
    )
    return BuildPlan(
        plan_id,
        SOURCE_DIGEST,
        "c" * 40,
        BuildRuntime.PYTHON,
        "3.12",
        "python:3.12-slim",
        IMAGE_DIGEST,
        BuildStrategy.PYTHON_PIP_LOCKED,
        "python",
        ("pyproject.toml", "requirements.txt"),
        ("requirements.txt",),
        (step,),
        "/workspace/source",
        "/workspace/build",
        "/workspace/input",
        "/workspace/output",
        "/workspace/cache",
        "/workspace/logs",
        ("pypi.org",),
        (),
        ("HOME", "PIP_CACHE_DIR"),
        (),
        (ArtifactDeclaration("/workspace/output/tool.whl", ArtifactKind.PYTHON_WHEEL),),
        ReproducibilityClass.LOCKED,
        (),
        False,
        1,
        "build-policy-v1",
        "build-detector-v1",
        "0.1.0",
        "amd64",
        (("memory_bytes", 1024), ("pids", 32)),
    )


def job() -> BuildJob:
    return BuildJob(
        "bld_" + "1" * 32,
        "tool_" + "2" * 32,
        "src_" + "3" * 32,
        "ir_" + "4" * 32,
        "c" * 40,
        SOURCE_DIGEST,
        BuildState.REQUESTED,
        1,
        "idempotency-key",
        "fingerprint",
        "tester",
        CorrelationId("cor_" + "5" * 32),
        AT,
        AT,
    )


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Session]:
    engine = create_database_engine(f"sqlite:///{tmp_path / 'build.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    with factory() as session:
        # These tests exercise the build repositories in isolation. Upstream phase
        # aggregates are deliberately outside their scope.
        session.execute(text("PRAGMA foreign_keys=OFF"))
        yield session
    engine.dispose()


def persisted_job(*, state: BuildState = BuildState.AWAITING_APPROVAL) -> BuildJob:
    return replace(
        job(),
        state=state,
        plan_id=plan().plan_id,
        sandbox_id="sbx_" + "6" * 32,
        parent_job_id="bld_" + "7" * 32,
        policy_decision=PolicyDecisionKind.REQUIRE_APPROVAL,
        created_at=AT,
        updated_at=AT,
    )


def test_build_plan_job_policy_and_detection_round_trip(database: Session) -> None:
    plans = SqlAlchemyBuildPlanRepository(database)
    jobs = SqlAlchemyBuildJobRepository(database)
    build_plan = plan()

    assert plans.get_by_id(build_plan.plan_id) is None
    assert plans.get_by_digest(build_plan.digest) is None
    assert plans.get_runtime_detection(build_plan.plan_id) is None
    assert plans.list_dependencies(build_plan.plan_id) == []
    plans.add(build_plan, AT)
    database.commit()

    loaded_plan = plans.get_by_id(build_plan.plan_id)
    assert loaded_plan == build_plan
    assert plans.get_by_digest(build_plan.digest) == build_plan
    assert loaded_plan is not None
    assert loaded_plan.steps[0].argv[-1] == "requirements.txt"

    detection = RuntimeDetection(
        BuildRuntime.PYTHON,
        (BuildRuntime.PYTHON,),
        ("pyproject.toml",),
        ("requirements.txt",),
        (("pyproject.toml", digest("d")),),
        ("PYPROJECT_PRESENT",),
        False,
        "build-detector-v1",
    )
    dependencies = (
        DependencyRecord("python", "alpha", "1.2.3", "pypi", True),
        DependencyRecord("python", "beta", None, "local", False, ("UNPINNED",)),
    )
    plans.add_runtime_detection(build_plan.plan_id, detection, AT)
    plans.add_dependencies(build_plan.plan_id, dependencies)
    database.commit()
    assert plans.get_runtime_detection(build_plan.plan_id) == detection
    assert plans.list_dependencies(build_plan.plan_id) == list(dependencies)

    build_job = persisted_job()
    assert jobs.get_by_id(build_job.job_id) is None
    assert jobs.get_by_idempotency_key(build_job.idempotency_key) is None
    jobs.add(build_job)
    database.commit()
    loaded_job = jobs.get_by_id(build_job.job_id)
    assert loaded_job == build_job
    assert jobs.get_by_idempotency_key(build_job.idempotency_key) == build_job
    assert jobs.list_all() == [build_job]
    assert jobs.list_by_state() == [build_job]
    assert jobs.list_by_state(BuildState.AWAITING_APPROVAL) == [build_job]
    assert jobs.list_by_state(BuildState.BUILDING) == []
    assert jobs.list_active() == [build_job]

    first_decision = BuildPolicyDecision(
        PolicyDecisionKind.ALLOW_WITH_WARNING,
        (),
        ("REVIEWED",),
        "build-policy-v1",
        False,
    )
    approval_decision = BuildPolicyDecision(
        PolicyDecisionKind.REQUIRE_APPROVAL,
        ("INSTALL_SCRIPT",),
        (),
        "build-policy-v1",
        True,
    )
    approval = BuildApproval(
        "APPROVED",
        ("reviewed",),
        "build-policy-v1",
        "reviewer@example.test",
        LATER,
        "SINGLE_BUILD",
        Timestamp(LATER.value + timedelta(hours=1)),
    )
    plans.record_policy_decision(build_job.job_id, build_plan.plan_id, first_decision, AT)
    plans.record_policy_decision(
        build_job.job_id,
        build_plan.plan_id,
        approval_decision,
        AT,
        approval,
    )
    database.commit()
    decisions = plans.list_policy_decisions(build_job.job_id)
    assert [item.decision for item in decisions] == [
        PolicyDecisionKind.ALLOW_WITH_WARNING,
        PolicyDecisionKind.REQUIRE_APPROVAL,
    ]
    assert decisions[0].decided_at == AT
    assert decisions[1].decided_at == LATER

    build_job.state = BuildState.FAILED
    build_job.failure_code = "SAFE_FAILURE"
    build_job.failure_stage = "PLANNING"
    build_job.failure_message = "sanitized"
    build_job.retryable = True
    build_job.started_at = AT
    build_job.completed_at = LATER
    build_job.updated_at = LATER
    jobs.save(build_job)
    database.commit()
    failed = jobs.get_by_id(build_job.job_id)
    assert failed is not None and failed.state is BuildState.FAILED
    assert failed.failure_code == "SAFE_FAILURE" and failed.retryable
    assert jobs.list_active() == []

    missing_job = replace(
        job(),
        job_id="bld_" + "8" * 32,
        tool_id="tool_" + "9" * 32,
        source_artifact_id="src_" + "a" * 32,
        idempotency_key="second-key",
        correlation_id=CorrelationId("cor_" + "b" * 32),
        created_at=LATER,
        updated_at=LATER,
    )
    jobs.save(missing_job)
    database.commit()
    assert jobs.get_by_id(missing_job.job_id) == missing_job
    assert jobs.list_active() == [missing_job]


def test_build_evidence_artifacts_and_step_executions_round_trip(
    database: Session,
) -> None:
    plans = SqlAlchemyBuildPlanRepository(database)
    jobs = SqlAlchemyBuildJobRepository(database)
    artifacts = SqlAlchemyBuildArtifactRepository(database)
    evidence = SqlAlchemyBuildEvidenceRepository(database)
    build_plan = plan()
    build_job = persisted_job(state=BuildState.BUILDING)
    plans.add(build_plan, AT)
    jobs.add(build_job)
    database.commit()

    generic = BuildEvidence("SOURCE_DIGEST_VERIFIED", "true", AT, 2)
    evidence.append(build_job.job_id, generic)

    running = BuildStepExecution(
        "bse_" + "1" * 32,
        build_job.job_id,
        build_plan.steps[0].step_id,
        1,
        "RUNNING",
        AT,
    )
    evidence.add_step_execution(running)
    database.commit()
    assert evidence.list_by_job(build_job.job_id) == [generic]
    assert evidence.list_step_executions(build_job.job_id) == [running]

    completed = replace(
        running,
        state="SUCCEEDED",
        completed_at=LATER,
        exit_code=0,
        duration_ms=60_000,
        stdout_digest=digest("1"),
        stderr_digest=digest("2"),
        output_truncated=True,
    )
    evidence.save_step_execution(completed)
    second_execution = replace(
        completed,
        execution_id="bse_" + "2" * 32,
        attempt=2,
        state="FAILED",
        exit_code=1,
        timed_out=True,
        oom_killed=True,
        failure_code="STEP_FAILED",
    )
    evidence.save_step_execution(second_execution)

    stdout = BuildLogRecord(
        build_job.job_id,
        completed.execution_id,
        "STDOUT",
        1,
        "safe output",
        digest("3"),
        digest("4"),
        11,
        False,
        AT,
    )
    system = BuildLogRecord(
        build_job.job_id,
        None,
        "SYSTEM",
        0,
        "truncated",
        digest("5"),
        digest("6"),
        9,
        True,
        LATER,
    )
    evidence.append_log(stdout)
    evidence.append_log(system)

    usage = BuildResourceEvidence(
        build_job.job_id,
        completed.execution_id,
        1024,
        200,
        300,
        4,
        512,
        0,
        0,
        False,
        False,
        AT,
        2,
    )
    zero_usage = BuildResourceEvidence(
        build_job.job_id,
        None,
        0,
        0,
        0,
        0,
        0,
        0,
        None,
        True,
        True,
        LATER,
    )
    evidence.append_resource_evidence(usage)
    evidence.append_resource_evidence(zero_usage)

    failure = BuildFailureRecord(
        build_job.job_id,
        "STEP_FAILED",
        "BUILDING",
        "sanitized failure",
        True,
        AT,
    )
    evidence.append_failure(failure)
    cleanups = (
        BuildCleanupRecord(build_job.job_id, True, True, True, True, "SUCCEEDED", AT),
        BuildCleanupRecord(
            build_job.job_id,
            False,
            True,
            False,
            True,
            "FAILED",
            LATER,
            "RUNTIME_REMOVE_FAILED",
        ),
    )
    for cleanup in cleanups:
        evidence.append_cleanup(cleanup)

    wheel = BuildArtifact(
        "bar_" + "1" * 32,
        build_job.job_id,
        "dist/tool.whl",
        ArtifactKind.PYTHON_WHEEL,
        digest("7"),
        123,
        "application/zip",
        True,
        AT,
        False,
        "ZIP",
    )
    executable = BuildArtifact(
        "bar_" + "2" * 32,
        build_job.job_id,
        "bin/tool",
        ArtifactKind.NATIVE_BINARY,
        digest("8"),
        456,
        "application/x-elf",
        True,
        LATER,
        True,
        "ELF64",
    )
    artifacts.add(executable)
    artifacts.add(wheel)
    database.commit()

    assert evidence.list_step_executions(build_job.job_id) == [completed, second_execution]
    assert evidence.list_logs(build_job.job_id) == [stdout, system]
    assert evidence.list_resource_evidence(build_job.job_id) == [usage, zero_usage]
    assert evidence.list_failures(build_job.job_id) == [failure]
    assert evidence.list_cleanup(build_job.job_id) == list(cleanups)
    assert artifacts.get_by_id(wheel.artifact_id) == wheel
    assert artifacts.get_by_id("bar_" + "f" * 32) is None
    assert artifacts.list_by_job(build_job.job_id) == [executable, wheel]
    assert artifacts.list_by_job("bld_" + "f" * 32) == []


def test_build_cache_round_trip_update_filter_and_remove(database: Session) -> None:
    cache = SqlAlchemyBuildCacheRepository(database)
    pending = BuildCacheEntry(
        "bce_" + "1" * 32,
        digest("1"),
        BuildCacheKind.FINAL_RESULT,
        digest("2"),
        512,
        digest("3"),
        digest("4"),
        digest("5"),
        "owner/repository@commit",
        "build-policy-v1",
        "amd64",
        "final/result.tar",
        CacheVerificationState.PENDING,
        AT,
        AT,
    )
    assert cache.get_by_key(pending.cache_key) is None
    cache.add(pending)
    database.commit()
    assert cache.get_by_key(pending.cache_key) == pending
    assert cache.get_by_key(pending.cache_key, verified_only=True) is None

    pending.verification_state = CacheVerificationState.VERIFIED
    pending.last_used_at = LATER
    cache.save(pending)
    database.commit()
    verified = cache.get_by_key(pending.cache_key, verified_only=True)
    assert verified is not None
    assert verified.verification_state is CacheVerificationState.VERIFIED

    missing = replace(
        pending,
        cache_id="bce_" + "2" * 32,
        cache_key=digest("6"),
        cache_kind=BuildCacheKind.DEPENDENCY,
        relative_path="dependencies/cache.tar",
        verification_state=CacheVerificationState.INVALID,
        created_at=LATER,
        last_used_at=LATER,
        revision=1,
    )
    cache.save(missing)
    database.commit()
    assert cache.list_all() == [verified, missing]

    cache.remove(pending.cache_id)
    cache.remove("bce_" + "f" * 32)
    database.commit()
    assert cache.get_by_key(pending.cache_key) is None
    assert cache.list_all() == [missing]


def test_repositories_fail_closed_for_corrupt_plan_and_unknown_step(
    database: Session,
) -> None:
    plans = SqlAlchemyBuildPlanRepository(database)
    jobs = SqlAlchemyBuildJobRepository(database)
    evidence = SqlAlchemyBuildEvidenceRepository(database)
    build_plan = plan()
    plans.add(build_plan, AT)
    jobs.add(persisted_job(state=BuildState.BUILDING))
    database.commit()

    with pytest.raises(PersistenceError, match="unknown trusted step"):
        evidence.add_step_execution(
            BuildStepExecution(
                "bse_" + "3" * 32,
                job().job_id,
                "step_unknown",
                1,
                "RUNNING",
                AT,
            )
        )
    with pytest.raises(PersistenceError, match="persisted job plan"):
        evidence.add_step_execution(
            BuildStepExecution(
                "bse_" + "4" * 32,
                "bld_" + "f" * 32,
                build_plan.steps[0].step_id,
                1,
                "RUNNING",
                AT,
            )
        )

    valid_execution = BuildStepExecution(
        "bse_" + "5" * 32,
        job().job_id,
        build_plan.steps[0].step_id,
        1,
        "RUNNING",
        AT,
    )
    evidence.add_step_execution(valid_execution)
    database.commit()
    database.execute(
        text("UPDATE build_step_executions SET plan_step_id = 999999 WHERE id = :execution_id"),
        {"execution_id": valid_execution.execution_id},
    )
    database.commit()
    with pytest.raises(PersistenceError, match="no trusted plan step"):
        evidence.list_step_executions(job().job_id)

    database.execute(
        text("UPDATE build_plans SET digest = :digest WHERE id = :plan_id"),
        {"digest": digest("f"), "plan_id": build_plan.plan_id},
    )
    database.commit()
    with pytest.raises(PersistenceError, match="digest does not match"):
        plans.get_by_id(build_plan.plan_id)


def test_active_build_uniqueness_allows_audited_successful_reuse(database: Session) -> None:
    plans = SqlAlchemyBuildPlanRepository(database)
    jobs = SqlAlchemyBuildJobRepository(database)
    build_plan = plan()
    plans.add(build_plan, AT)
    database.commit()

    first = persisted_job(state=BuildState.BUILDING)
    duplicate_active = replace(
        first,
        job_id="bld_" + "2" * 32,
        idempotency_key="duplicate-active",
        correlation_id=CorrelationId("cor_" + "2" * 32),
    )
    jobs.add(first)
    jobs.add(duplicate_active)
    with pytest.raises(IntegrityError):
        database.commit()
    database.rollback()

    first_success = replace(
        first,
        state=BuildState.SUCCEEDED,
        idempotency_key="success-one",
        completed_at=AT,
    )
    duplicate_success = replace(
        first_success,
        job_id="bld_" + "3" * 32,
        tool_id="tool_" + "3" * 32,
        source_artifact_id="src_" + "3" * 32,
        idempotency_key="success-two",
        correlation_id=CorrelationId("cor_" + "3" * 32),
    )
    jobs.add(first_success)
    jobs.add(duplicate_success)
    database.commit()
    assert {item.job_id for item in jobs.list_by_state(BuildState.SUCCEEDED)} == {
        first_success.job_id,
        duplicate_success.job_id,
    }


def test_build_job_and_cache_detect_stale_detached_revisions(database: Session) -> None:
    plans = SqlAlchemyBuildPlanRepository(database)
    jobs = SqlAlchemyBuildJobRepository(database)
    cache = SqlAlchemyBuildCacheRepository(database)
    plans.add(plan(), AT)
    current_job = persisted_job()
    jobs.add(current_job)
    entry = BuildCacheEntry(
        "bce_" + "9" * 32,
        digest("9"),
        BuildCacheKind.FINAL_RESULT,
        digest("8"),
        10,
        SOURCE_DIGEST,
        plan().digest,
        IMAGE_DIGEST,
        current_job.job_id,
        "build-policy-v1",
        "amd64",
        "cache-result",
        CacheVerificationState.VERIFIED,
        AT,
        AT,
    )
    cache.add(entry)
    database.commit()

    stale_job = jobs.get_by_id(current_job.job_id)
    stale_entry = cache.get_by_key(entry.cache_key)
    assert stale_job is not None and stale_entry is not None
    database.execute(
        text("UPDATE build_jobs SET revision = revision + 1 WHERE id = :identifier"),
        {"identifier": current_job.job_id},
    )
    database.execute(
        text("UPDATE build_cache_entries SET revision = revision + 1 WHERE id = :identifier"),
        {"identifier": entry.cache_id},
    )
    database.commit()
    database.expire_all()

    stale_job.updated_at = LATER
    stale_entry.last_used_at = LATER
    with pytest.raises(PersistenceError, match="another transaction"):
        jobs.save(stale_job)
    with pytest.raises(PersistenceError, match="another transaction"):
        cache.save(stale_entry)

    fresh_job = jobs.get_by_id(current_job.job_id)
    fresh_entry = cache.get_by_key(entry.cache_key)
    assert fresh_job is not None and fresh_entry is not None
    fresh_job.updated_at = LATER
    fresh_entry.last_used_at = LATER
    jobs.save(fresh_job)
    cache.save(fresh_entry)
    assert fresh_job.revision == 3
    assert fresh_entry.revision == 3
