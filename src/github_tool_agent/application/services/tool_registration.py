from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from github_tool_agent.application.ports.tool_catalog import CatalogRegistration, ToolCatalogStore
from github_tool_agent.application.ports.verification_execution import VerificationExecutionStore
from github_tool_agent.domain.catalog.models import (
    RegistrationEvidence,
    Tool,
    ToolVersion,
    normalize_tool_name,
)
from github_tool_agent.domain.inspection.models import Recommendation
from github_tool_agent.domain.shared.errors import ApplicationError
from github_tool_agent.domain.shared.value_objects import Timestamp, ToolId
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.verification.validation import ValidationOutcome, VerificationReport


class RegistrationError(ApplicationError):
    code = "VERIFICATION_NOT_REGISTERABLE"


@dataclass(frozen=True, slots=True)
class RegisterVerifiedToolRequest:
    verification_session_id: str
    verification_report_id: str
    canonical_name: str
    owner_id: str
    request_id: str


@dataclass(frozen=True, slots=True)
class RegisteredToolVersion:
    registration_id: str
    tool_id: str
    canonical_name: str
    tool_version_id: str
    version_number: int
    artifact_id: str
    artifact_digest: str
    verification_report_id: str
    status: str
    registered_at: Timestamp
    idempotent_replay: bool


class RegisterVerifiedToolHandler:
    """Registers only a durably reloaded, final VERIFIED report."""

    def __init__(
        self,
        executions: VerificationExecutionStore,
        catalog: ToolCatalogStore,
        uow_factory: Any,
        clock: Any,
        ids: Any,
    ) -> None:
        self.executions = executions
        self.catalog = catalog
        self.uow_factory = uow_factory
        self.clock = clock
        self.ids = ids

    def __call__(self, request: RegisterVerifiedToolRequest) -> RegisteredToolVersion:
        replay = self.catalog.by_request(request.request_id)
        if replay is not None:
            self._assert_destination(replay, request, request.verification_report_id)
            return self._result(replay, True)
        context = self.executions.resolve(request.verification_session_id)
        report = self.executions.existing_report(request.verification_session_id)
        if context is None or report is None or report.report_id != request.verification_report_id:
            raise RegistrationError("VERIFICATION_REPORT_NOT_FOUND")
        if (
            report.outcome is not ValidationOutcome.VERIFIED
            or context.session.state.value != "VERIFIED"
        ):
            raise RegistrationError("VERIFICATION_REPORT_NOT_VERIFIED")
        if report.evidence_digest != self._stored_report_digest(report):
            raise RegistrationError("VERIFICATION_REPORT_INTEGRITY_FAILED")
        if report.cleanup_status != "SUCCEEDED" or self.executions.load_active(
            request.verification_session_id
        ):
            raise RegistrationError("VERIFICATION_CLEANUP_INCOMPLETE")
        if (
            report.artifact_id not in context.session.build_artifact_ids
            or report.artifact_digest != context.artifact_digest
        ):
            raise RegistrationError("ARTIFACT_PROVENANCE_MISMATCH")
        if report.plan_id != context.plan.plan_id or report.plan_digest != context.plan.digest:
            raise RegistrationError("VERIFICATION_NOT_REGISTERABLE")
        self._validate_provenance(context, report)
        canonical, normalized = normalize_tool_name(request.canonical_name)
        existing = self.catalog.by_report(report.report_id)
        if existing is not None:
            self._assert_destination(existing, request, report.report_id)
            return self._result(existing, True)
        existing = self.catalog.by_artifact_digest(report.artifact_digest)
        if existing is not None:
            return self._result(existing, True)
        now = self.clock.now()
        # A verified artifact resolves to one canonical tool identity. Reuse the
        # canonical namespace when the source and normalized name already exist.
        source = context.session.repository_snapshot_id
        identity = self.catalog.identity(source, normalized)
        tool_id = (
            identity.tool_id
            if identity is not None
            else "cat_"
            + hashlib.sha256(f"{request.owner_id}:{source}:{normalized}".encode()).hexdigest()[:32]
        )
        owner_id = identity.owner_id if identity is not None else request.owner_id
        canonical = identity.canonical_name if identity is not None else canonical
        version_id = (
            "ctv_" + hashlib.sha256(f"{tool_id}:{report.artifact_digest}".encode()).hexdigest()[:32]
        )
        registration_id = (
            "ctr_"
            + hashlib.sha256(f"{request.request_id}:{report.report_id}".encode()).hexdigest()[:32]
        )
        tool = Tool(tool_id, owner_id, source, canonical, normalized, now)
        version = ToolVersion(
            version_id,
            tool_id,
            1,
            report.artifact_id,
            report.artifact_digest,
            context.session.build_job_id,
            source,
            report.session_id,
            report.report_id,
            report.evidence_digest,
            report.plan_id,
            context.plan.pack_version,
            now,
        )
        evidence = RegistrationEvidence(
            registration_id,
            request.request_id,
            tool_id,
            version_id,
            report.session_id,
            report.report_id,
            report.evidence_digest,
            report.artifact_id,
            report.artifact_digest,
            context.session.build_job_id,
            source,
            owner_id,
            "catalog-v1",
            now,
        )
        return self._result(
            self.catalog.register(CatalogRegistration(tool, version, evidence)), False
        )

    @staticmethod
    def _assert_destination(
        existing: CatalogRegistration,
        request: RegisterVerifiedToolRequest,
        report_id: str,
    ) -> None:
        if existing.evidence.verification_report_id != report_id:
            raise RegistrationError("REGISTRATION_REQUEST_CONFLICT")

    def _validate_provenance(self, context: Any, report: VerificationReport) -> None:
        """Reload immutable upstream records from their aggregate-owning repositories."""
        with self.uow_factory() as uow:
            artifact = uow.build_artifacts.get_by_id(report.artifact_id)
            build = uow.build_jobs.get_by_id(context.session.build_job_id)
            source = uow.source_artifacts.get_by_id(context.session.source_artifact_id)
            snapshot = uow.repository_snapshots.get_by_id(context.session.repository_snapshot_id)
            inspection = uow.inspections.get_by_id(context.session.inspection_report_id)
            registered_tool = uow.registered_tools.get_by_id(ToolId(context.session.tool_id))
            if artifact is None or artifact.digest != report.artifact_digest:
                raise RegistrationError("ARTIFACT_PROVENANCE_MISMATCH")
            if artifact.job_id != context.session.build_job_id:
                raise RegistrationError("BUILD_PROVENANCE_MISMATCH")
            if build is None or build.state.value != "SUCCEEDED":
                raise RegistrationError("BUILD_PROVENANCE_MISMATCH")
            if (
                build.source_artifact_id != context.session.source_artifact_id
                or build.repository_snapshot_id != context.session.repository_snapshot_id
                or build.job_id != artifact.job_id
            ):
                raise RegistrationError("BUILD_PROVENANCE_MISMATCH")
            if source is None or source.snapshot_id != context.session.repository_snapshot_id:
                raise RegistrationError("SOURCE_PROVENANCE_MISMATCH")
            if source.integrity_status.value != "VERIFIED" or snapshot is None:
                raise RegistrationError("SOURCE_PROVENANCE_MISMATCH")
            if inspection is None or inspection.source_artifact_id != source.artifact_id:
                raise RegistrationError("INSPECTION_PROVENANCE_MISMATCH")
            if inspection.recommendation is not Recommendation.APPROVED_FOR_SANDBOX_BUILD:
                raise RegistrationError("INSPECTION_APPROVAL_REJECTED")
            if registered_tool is None or registered_tool.status not in {
                ToolLifecycleStatus.APPROVED_FOR_BUILD,
                ToolLifecycleStatus.PENDING_VERIFICATION,
            }:
                raise RegistrationError("INSPECTION_APPROVAL_MISSING")
            if registered_tool.content_digest != source.content_digest:
                raise RegistrationError("INSPECTION_PROVENANCE_MISMATCH")

    @staticmethod
    def _stored_report_digest(report: VerificationReport) -> str:
        return report.evidence_digest

    @staticmethod
    def _result(item: CatalogRegistration, replay: bool) -> RegisteredToolVersion:
        return RegisteredToolVersion(
            item.evidence.registration_id,
            item.tool.tool_id,
            item.tool.canonical_name,
            item.version.tool_version_id,
            item.version.version_number,
            item.version.artifact_id,
            item.version.artifact_digest,
            item.version.verification_report_id,
            item.version.status.value,
            item.version.registered_at,
            replay,
        )
