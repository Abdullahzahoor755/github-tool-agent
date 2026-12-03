from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest
from sqlalchemy import text

from github_tool_agent.application.services.tool_registration import RegistrationError
from github_tool_agent.bootstrap.container import build_container
from github_tool_agent.config.settings import Settings
from github_tool_agent.domain.catalog.models import CatalogStatus
from github_tool_agent.domain.shared.value_objects import ToolId
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.validation import ValidationOutcome
from github_tool_agent.infrastructure.persistence.sqlalchemy.tool_catalog_store import (
    SqlAlchemyToolCatalogStore,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.verification_execution_store import (
    SqlAlchemyVerificationExecutionStore,
)
from tests.phase5.support.persisted_registration_fixture import (
    persist_handler_ready_registration_fixture,
    persist_second_verified_chain,
)


def test_persisted_registration_fixture_replays_same_registration_request(
    tmp_path: Path,
) -> None:
    database = tmp_path / "fixture.db"
    settings = Settings(data_directory=tmp_path / "data", database_url=f"sqlite:///{database}")
    with build_container(settings) as container:
        fixture = persist_handler_ready_registration_fixture(container=container, fixture_key="one")
        assert fixture.registration_input.request_id == "req_one"
        assert fixture.registration_input.verification_report_id == "vrp_one"
        with SqlAlchemyUnitOfWork(container.session_factory) as uow:
            tool = uow.registered_tools.get_by_id(ToolId(fixture.tool_id))
            snapshot = uow.repository_snapshots.get_by_id(fixture.repository_snapshot_id)
            source = uow.source_artifacts.get_by_id(fixture.source_artifact_id)
            inspection = uow.inspections.get_by_id(fixture.inspection_id)
            build = uow.build_jobs.get_by_id(fixture.build_job_id)
            artifact = uow.build_artifacts.get_by_id(fixture.build_artifact_id)
            assert tool is not None and tool.status.value == "APPROVED_FOR_BUILD"
            assert snapshot is not None
            assert source is not None and source.snapshot_id == fixture.repository_snapshot_id
            assert source.content_digest.value == fixture.source_digest
            assert (
                inspection is not None
                and inspection.source_artifact_id == fixture.source_artifact_id
            )
            assert build is not None and build.tool_id == fixture.tool_id
            assert build.state.value == "SUCCEEDED"
            assert artifact is not None and artifact.job_id == fixture.build_job_id
            assert artifact.digest == fixture.build_artifact_digest
        executions = SqlAlchemyVerificationExecutionStore(container.session_factory)
        execution = executions.resolve(fixture.verification_session_id)
        active = executions.load_active(fixture.verification_session_id)
        assert execution is not None
        assert execution.session.session_id == fixture.verification_session_id
        assert execution.session.state is VerificationState.VERIFIED
        assert execution.session.revision == fixture.verification_revision == 2
        assert execution.environment.build_artifact_id == fixture.build_artifact_id
        assert execution.artifact_digest == fixture.build_artifact_digest
        assert execution.plan.plan_id == fixture.verification_plan_id
        assert execution.plan.digest == fixture.verification_plan_digest
        assert fixture.verification_execution_status is VerificationState.VALIDATING
        assert fixture.verification_execution_final_status is VerificationState.VERIFIED
        assert active is None
        report = executions.existing_report(fixture.verification_session_id)
        assert report is not None
        assert report.report_id == fixture.verification_report_id == "vrp_one"
        assert report.outcome is ValidationOutcome.VERIFIED
        assert report.session_id == fixture.verification_session_id
        assert report.artifact_id == fixture.build_artifact_id
        assert report.artifact_digest == fixture.build_artifact_digest
        assert report.plan_id == fixture.verification_plan_id
        assert report.plan_digest == fixture.verification_plan_digest
        assert report.evidence_digest == fixture.verification_report_evidence_digest
        assert report.reason_codes == ()
        with container.session_factory() as session:
            counts = session.execute(
                text(
                    "SELECT "
                    "(SELECT COUNT(*) FROM verification_execution_attempts), "
                    "(SELECT COUNT(*) FROM verification_reports), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions), "
                    "(SELECT COUNT(*) FROM tool_registrations)"
                )
            ).one()
        assert counts == (1, 1, 0, 0)
        with container.session_factory() as session:
            cleanup = session.execute(
                text(
                    "SELECT cleanup_status, cleanup_failure_code "
                    "FROM verification_execution_attempts "
                    "WHERE verification_session_id=:session_id"
                ),
                {"session_id": fixture.verification_session_id},
            ).one()
        assert cleanup == (fixture.verification_cleanup_status, None)
        assert fixture.verification_cleanup_status == "SUCCEEDED"
        first_result = container.register_verified_tool(fixture.registration_input)
        assert first_result.tool_id.startswith("cat_")
        assert first_result.registration_id
        assert first_result.tool_version_id
        assert first_result.version_number == 1
        assert first_result.status == CatalogStatus.REGISTERED_INACTIVE.value
        assert first_result.artifact_id == fixture.build_artifact_id
        assert first_result.artifact_digest == fixture.build_artifact_digest
        assert first_result.verification_report_id == fixture.verification_report_id
        persisted = SqlAlchemyToolCatalogStore(container.session_factory).by_request(
            fixture.registration_input.request_id
        )
        assert persisted is not None
        assert persisted.version.tool_version_id == first_result.tool_version_id
        assert persisted.version.version_number == 1
        assert persisted.version.status is CatalogStatus.REGISTERED_INACTIVE
        assert persisted.version.artifact_id == fixture.build_artifact_id
        assert persisted.version.artifact_digest == fixture.build_artifact_digest
        assert persisted.version.verification_session_id == fixture.verification_session_id
        assert persisted.version.verification_report_id == fixture.verification_report_id
        assert persisted.version.verification_plan_id == fixture.verification_plan_id
        fixture = replace(
            fixture,
            tool_version_id=first_result.tool_version_id,
            tool_version_number=first_result.version_number,
            tool_version_state=first_result.status,
            registration_result_id=first_result.registration_id,
            registered_at=first_result.registered_at,
        )
        assert fixture.tool_version_state == CatalogStatus.REGISTERED_INACTIVE.value
    with build_container(settings) as restarted:
        replay_result = restarted.register_verified_tool(fixture.registration_input)
        assert replay_result == replace(first_result, idempotent_replay=True)
        assert replay_result.registration_id == first_result.registration_id
        assert replay_result.tool_version_id == first_result.tool_version_id
        assert replay_result.tool_id == first_result.tool_id
        assert replay_result.version_number == 1
        assert replay_result.status == CatalogStatus.REGISTERED_INACTIVE.value
        assert replay_result.artifact_id == first_result.artifact_id
        assert replay_result.artifact_digest == first_result.artifact_digest
        assert replay_result.verification_report_id == first_result.verification_report_id
        assert replay_result.idempotent_replay is True
        catalog = SqlAlchemyToolCatalogStore(restarted.session_factory)
        reloaded = catalog.by_request(fixture.registration_input.request_id)
        assert reloaded is not None
        assert reloaded.version.version_number == 1
        assert reloaded.version.status is CatalogStatus.REGISTERED_INACTIVE
        assert reloaded.version.artifact_id == fixture.build_artifact_id
        assert reloaded.version.artifact_digest == fixture.build_artifact_digest
        assert reloaded.version.verification_session_id == fixture.verification_session_id
        assert reloaded.version.verification_report_id == fixture.verification_report_id
        executions = SqlAlchemyVerificationExecutionStore(restarted.session_factory)
        resolved = executions.resolve(fixture.verification_session_id)
        assert resolved is not None and resolved.session.state is VerificationState.VERIFIED
        assert executions.existing_report(fixture.verification_session_id) is not None
        assert executions.load_active(fixture.verification_session_id) is None
        with restarted.session_factory() as session:
            counts = session.execute(
                text(
                    "SELECT "
                    "(SELECT COUNT(*) FROM verification_execution_attempts), "
                    "(SELECT COUNT(*) FROM verification_reports), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions), "
                    "(SELECT COUNT(*) FROM tool_registrations), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=2), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions "
                    "WHERE status='ACTIVE')"
                )
            ).one()
        assert counts == (1, 1, 1, 1, 0, 0)


def test_persisted_registration_fixture_allocates_second_tool_version(tmp_path: Path) -> None:
    database = tmp_path / "fixture-two.db"
    settings = Settings(data_directory=tmp_path / "data-two", database_url=f"sqlite:///{database}")
    with build_container(settings) as container:
        first = persist_handler_ready_registration_fixture(container=container, fixture_key="one")
        second = persist_second_verified_chain(container=container, first=first)
        first_result = container.register_verified_tool(first.registration_input)
        second_result = container.register_verified_tool(second.registration_input)
        assert first_result.idempotent_replay is False
        assert second_result.idempotent_replay is False
        assert first_result.tool_id == second_result.tool_id
        assert first_result.version_number == 1
        assert second_result.version_number == 2
        assert first_result.tool_version_id != second_result.tool_version_id
        assert first_result.registration_id != second_result.registration_id
        assert first_result.artifact_id != second_result.artifact_id
        assert first_result.artifact_digest != second_result.artifact_digest
        assert first_result.verification_report_id != second_result.verification_report_id
        catalog = SqlAlchemyToolCatalogStore(container.session_factory)
        first_record = catalog.by_request(first.registration_input.request_id)
        second_record = catalog.by_request(second.registration_input.request_id)
        assert first_record is not None and second_record is not None
        assert first_record.version.version_number == 1
        assert second_record.version.version_number == 2
        assert first_record.version.status is CatalogStatus.REGISTERED_INACTIVE
        assert second_record.version.status is CatalogStatus.REGISTERED_INACTIVE
        assert first_record.version.artifact_id == first.build_artifact_id
        assert second_record.version.artifact_id == second.build_artifact_id
        assert first_record.version.artifact_digest == first.build_artifact_digest
        assert second_record.version.artifact_digest == second.build_artifact_digest
        assert first_record.version.verification_session_id == first.verification_session_id
        assert second_record.version.verification_session_id == second.verification_session_id
        assert (
            first_record.version.verification_plan_id != second_record.version.verification_plan_id
        )
        with container.session_factory() as session:
            counts = session.execute(
                text(
                    "SELECT "
                    "(SELECT COUNT(*) FROM catalog_tool_versions), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=1), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=2), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=3), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE status='ACTIVE'), "
                    "(SELECT COUNT(*) FROM tool_registrations)"
                )
            ).one()
        assert counts == (2, 1, 1, 0, 0, 2)
        executions = SqlAlchemyVerificationExecutionStore(container.session_factory)
        for chain in (first, second):
            resolved = executions.resolve(chain.verification_session_id)
            report = executions.existing_report(chain.verification_session_id)
            assert resolved is not None and resolved.session.state is VerificationState.VERIFIED
            assert report is not None and report.outcome is ValidationOutcome.VERIFIED
            assert executions.load_active(chain.verification_session_id) is None
            assert resolved.session.revision == 2
    with build_container(settings) as restarted:
        catalog = SqlAlchemyToolCatalogStore(restarted.session_factory)
        first_record = catalog.by_request(first.registration_input.request_id)
        second_record = catalog.by_request(second.registration_input.request_id)
        assert first_record is not None and second_record is not None
        assert [first_record.version.version_number, second_record.version.version_number] == [1, 2]
        assert first_record.version.status is CatalogStatus.REGISTERED_INACTIVE
        assert second_record.version.status is CatalogStatus.REGISTERED_INACTIVE
        executions = SqlAlchemyVerificationExecutionStore(restarted.session_factory)
        assert executions.resolve(first.verification_session_id) is not None
        assert executions.resolve(second.verification_session_id) is not None
        assert executions.existing_report(first.verification_session_id) is not None
        assert executions.existing_report(second.verification_session_id) is not None


def test_persisted_registration_fixture_rejects_conflicting_registration_replay(
    tmp_path: Path,
) -> None:
    database = tmp_path / "fixture-conflict.db"
    settings = Settings(
        data_directory=tmp_path / "data-conflict", database_url=f"sqlite:///{database}"
    )
    with build_container(settings) as container:
        first = persist_handler_ready_registration_fixture(container=container, fixture_key="one")
        second = persist_second_verified_chain(container=container, first=first)
        executions = SqlAlchemyVerificationExecutionStore(container.session_factory)
        second_context = executions.resolve(second.verification_session_id)
        second_report = executions.existing_report(second.verification_session_id)
        assert second_context is not None
        assert second_report is not None and second_report.outcome is ValidationOutcome.VERIFIED
        assert executions.load_active(second.verification_session_id) is None
        first_result = container.register_verified_tool(first.registration_input)
        stored = SqlAlchemyToolCatalogStore(container.session_factory).by_request("req_one")
        assert stored is not None
        assert stored.version.version_number == 1
        conflicting = replace(
            second.registration_input,
            request_id="req_one",
        )
        with pytest.raises(RegistrationError) as error:
            container.register_verified_tool(conflicting)
        assert str(error.value) == "REGISTRATION_REQUEST_CONFLICT"
        assert error.value.code == "VERIFICATION_NOT_REGISTERABLE"
        assert conflicting.verification_session_id == second.verification_session_id
        assert conflicting.verification_report_id == second.verification_report_id
        after_conflict = SqlAlchemyToolCatalogStore(container.session_factory).by_request("req_one")
        assert after_conflict is not None
        assert after_conflict.evidence.registration_id == first_result.registration_id
        assert after_conflict.version.tool_version_id == first_result.tool_version_id
        assert after_conflict.version.artifact_id == first.build_artifact_id
        assert after_conflict.version.verification_session_id == first.verification_session_id
        with container.session_factory() as session:
            counts = session.execute(
                text(
                    "SELECT COUNT(*), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=2), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=3), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE status='ACTIVE') "
                    "FROM tool_registrations WHERE request_id='req_one'"
                )
            ).one()
        assert counts == (1, 0, 0, 0)
        second_result = container.register_verified_tool(second.registration_input)
        assert second_result.version_number == 2
        assert second_result.idempotent_replay is False
        assert second_result.tool_version_id != first_result.tool_version_id
        assert second_result.registration_id != first_result.registration_id
        assert second_result.artifact_id == second.build_artifact_id
        assert second_result.verification_report_id == second.verification_report_id
        with container.session_factory() as session:
            final_counts = session.execute(
                text(
                    "SELECT COUNT(*), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=3), "
                    "(SELECT COUNT(*) FROM tool_registrations WHERE request_id='req_one'), "
                    "(SELECT COUNT(*) FROM tool_registrations WHERE request_id='req_two') "
                    "FROM catalog_tool_versions"
                )
            ).one()
        assert final_counts == (2, 0, 1, 1)
    with build_container(settings) as restarted:
        catalog = SqlAlchemyToolCatalogStore(restarted.session_factory)
        first_record = catalog.by_request("req_one")
        second_record = catalog.by_request("req_two")
        assert first_record is not None and second_record is not None
        assert first_record.version.version_number == 1
        assert second_record.version.version_number == 2
        assert restarted.register_verified_tool is not None


def test_persisted_registration_fixture_allocates_concurrent_tool_versions_atomically(
    tmp_path: Path,
) -> None:
    database = tmp_path / "fixture-concurrent.db"
    settings = Settings(
        data_directory=tmp_path / "data-concurrent", database_url=f"sqlite:///{database}"
    )
    with build_container(settings) as seed_container:
        first = persist_handler_ready_registration_fixture(
            container=seed_container, fixture_key="one"
        )
        second = persist_second_verified_chain(container=seed_container, first=first)
        third = persist_second_verified_chain(
            container=seed_container,
            first=first,
            chain_discriminator="third",
            request_id="req_three",
        )
        first_result = seed_container.register_verified_tool(first.registration_input)
        assert first_result.version_number == 1
        executions = SqlAlchemyVerificationExecutionStore(seed_container.session_factory)
        for chain in (second, third):
            context = executions.resolve(chain.verification_session_id)
            report = executions.existing_report(chain.verification_session_id)
            assert context is not None and context.session.state is VerificationState.VERIFIED
            assert report is not None and report.outcome is ValidationOutcome.VERIFIED
            assert executions.load_active(chain.verification_session_id) is None

    worker_containers = [build_container(settings), build_container(settings)]
    barrier = Barrier(3)

    def register(worker_container, request):
        try:
            barrier.wait(timeout=10)
            return worker_container.register_verified_tool(request)
        finally:
            worker_container.close()

    with ThreadPoolExecutor(max_workers=2) as workers:
        second_future = workers.submit(register, worker_containers[0], second.registration_input)
        third_future = workers.submit(register, worker_containers[1], third.registration_input)
        barrier.wait(timeout=10)
        second_result = second_future.result(timeout=20)
        third_result = third_future.result(timeout=20)

    assert second_result.idempotent_replay is False
    assert third_result.idempotent_replay is False
    assert {second_result.version_number, third_result.version_number} == {2, 3}
    assert second_result.tool_id == third_result.tool_id == first_result.tool_id
    assert second_result.tool_version_id != third_result.tool_version_id
    assert second_result.registration_id != third_result.registration_id
    assert second_result.artifact_id == second.build_artifact_id
    assert third_result.artifact_id == third.build_artifact_id
    assert second_result.verification_report_id == second.verification_report_id
    assert third_result.verification_report_id == third.verification_report_id

    with build_container(settings) as restarted:
        catalog = SqlAlchemyToolCatalogStore(restarted.session_factory)
        first_record = catalog.by_request(first.registration_input.request_id)
        second_record = catalog.by_request(second.registration_input.request_id)
        third_record = catalog.by_request(third.registration_input.request_id)
        assert first_record is not None and second_record is not None and third_record is not None
        assert sorted(
            [
                first_record.version.version_number,
                second_record.version.version_number,
                third_record.version.version_number,
            ]
        ) == [1, 2, 3]
        assert second_record.version.artifact_id == second.build_artifact_id
        assert third_record.version.artifact_id == third.build_artifact_id
        assert second_record.version.verification_session_id == second.verification_session_id
        assert third_record.version.verification_session_id == third.verification_session_id
        for chain in (first, second, third):
            executions = SqlAlchemyVerificationExecutionStore(restarted.session_factory)
            resolved = executions.resolve(chain.verification_session_id)
            report = executions.existing_report(chain.verification_session_id)
            assert resolved is not None and resolved.session.state is VerificationState.VERIFIED
            assert report is not None and report.outcome is ValidationOutcome.VERIFIED
            assert executions.load_active(chain.verification_session_id) is None
        second_replay = restarted.register_verified_tool(second.registration_input)
        third_replay = restarted.register_verified_tool(third.registration_input)
        assert second_replay.idempotent_replay is True
        assert third_replay.idempotent_replay is True
        assert second_replay.tool_version_id == second_result.tool_version_id
        assert third_replay.tool_version_id == third_result.tool_version_id
        with restarted.session_factory() as session:
            counts = session.execute(
                text(
                    "SELECT "
                    "(SELECT COUNT(*) FROM catalog_tool_versions), "
                    "(SELECT COUNT(*) FROM tool_registrations), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE version_number=4), "
                    "(SELECT COUNT(*) FROM catalog_tool_versions WHERE status='ACTIVE')"
                )
            ).one()
        assert counts == (3, 3, 0, 0)
