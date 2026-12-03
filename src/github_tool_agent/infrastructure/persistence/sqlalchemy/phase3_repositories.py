from __future__ import annotations

from dataclasses import asdict
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from github_tool_agent.domain.discovery.models import (
    CandidateScore,
    DiscoverySession,
    DiscoveryState,
    InterfacePreference,
    RepositoryCandidate,
    ToolRequirement,
)
from github_tool_agent.domain.inspection.models import (
    DetectedDependency,
    DetectedEntrypoint,
    FindingSeverity,
    InspectionFinding,
    InspectionReport,
    PermissionRequirements,
    Recommendation,
    RiskAssessment,
    ToolCapability,
    ToolClassification,
)
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    CorrelationId,
    RepositoryUrl,
    Timestamp,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    CandidateScoreModel,
    DetectedCapabilityModel,
    DetectedDependencyModel,
    DetectedEntrypointModel,
    DiscoveryQueryModel,
    DiscoverySessionModel,
    InspectionEvidenceModel,
    InspectionFindingModel,
    InspectionReportModel,
    RepositoryCandidateModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.repositories import _required_ts, _ts


def _requirement(payload: dict[str, Any] | None) -> ToolRequirement | None:
    if payload is None:
        return None
    data = dict(payload)
    data["preferred_interface_type"] = InterfacePreference(str(data["preferred_interface_type"]))
    for key in (
        "required_capabilities",
        "optional_capabilities",
        "excluded_capabilities",
        "expected_input_types",
        "expected_output_types",
        "preferred_runtimes",
        "prohibited_runtimes",
        "license_constraints",
        "operating_system_constraints",
        "extracted_keywords",
        "generated_search_terms",
        "ambiguity_notes",
    ):
        data[key] = tuple(data.get(key, ()))
    return ToolRequirement(**data)


class SqlAlchemyDiscoveryRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, discovery: DiscoverySession) -> None:
        self.session.add(self._model(discovery))

    def get_by_id(self, discovery_id: str) -> DiscoverySession | None:
        model = self.session.get(DiscoverySessionModel, discovery_id)
        return self._domain(model) if model else None

    def save(self, discovery: DiscoverySession) -> None:
        model = self.session.get(DiscoverySessionModel, discovery.discovery_id)
        if model is None:
            self.add(discovery)
            return
        values = self._values(discovery)
        for name, value in values.items():
            setattr(model, name, value)
        self.session.execute(
            delete(DiscoveryQueryModel).where(
                DiscoveryQueryModel.discovery_id == discovery.discovery_id
            )
        )
        for position, query in enumerate(discovery.generated_queries):
            self.session.add(
                DiscoveryQueryModel(
                    discovery_id=discovery.discovery_id, position=position, query=query
                )
            )

    def add_candidate(self, discovery_id: str, candidate: RepositoryCandidate) -> None:
        payload = asdict(candidate)
        payload["canonical_url"] = str(candidate.canonical_url)
        for key in ("created_at", "updated_at", "pushed_at"):
            payload[key] = getattr(candidate, key).isoformat()
        self.session.merge(
            RepositoryCandidateModel(
                id=candidate.candidate_id,
                discovery_id=discovery_id,
                repository_id=candidate.repository_id,
                owner=candidate.owner,
                repository_name=candidate.repository_name,
                full_name=candidate.full_name,
                canonical_url=str(candidate.canonical_url),
                payload=payload,
            )
        )
        self.session.flush()

    def list_candidates(self, discovery_id: str) -> list[RepositoryCandidate]:
        return [
            self._candidate(model.payload)
            for model in self.session.scalars(
                select(RepositoryCandidateModel).where(
                    RepositoryCandidateModel.discovery_id == discovery_id
                )
            )
        ]

    def add_score(self, discovery_id: str, score: CandidateScore) -> None:
        self.session.add(
            CandidateScoreModel(
                discovery_id=discovery_id,
                candidate_id=score.candidate_id,
                total_score=score.total_score,
                ranking_version=score.ranking_version,
                payload=asdict(score),
            )
        )

    @staticmethod
    def _values(d: DiscoverySession) -> dict[str, object]:
        return {
            "original_request": d.original_request,
            "requirement": asdict(d.requirement) if d.requirement else None,
            "requester": d.requester,
            "correlation_id": str(d.correlation_id),
            "state": d.state.value,
            "generated_queries": list(d.generated_queries),
            "discovered_candidate_count": d.discovered_candidate_count,
            "shortlisted_candidate_ids": list(d.shortlisted_candidate_ids),
            "selected_candidate_id": d.selected_candidate_id,
            "linked_acquisition_id": str(d.linked_acquisition_id)
            if d.linked_acquisition_id
            else None,
            "linked_source_artifact_id": d.linked_source_artifact_id,
            "final_recommendation": d.final_recommendation,
            "confidence": d.confidence,
            "failure_code": d.failure_code,
            "created_at": d.created_at.value,
            "updated_at": d.updated_at.value,
            "completed_at": d.completed_at.value if d.completed_at else None,
        }

    @classmethod
    def _model(cls, d: DiscoverySession) -> DiscoverySessionModel:
        return DiscoverySessionModel(id=d.discovery_id, revision=d.revision, **cls._values(d))

    @staticmethod
    def _domain(m: DiscoverySessionModel) -> DiscoverySession:
        return DiscoverySession(
            m.id,
            m.original_request,
            m.requester,
            CorrelationId(m.correlation_id),
            _required_ts(m.created_at),
            _required_ts(m.updated_at),
            _requirement(m.requirement),
            DiscoveryState(m.state),
            tuple(m.generated_queries),
            m.discovered_candidate_count,
            tuple(m.shortlisted_candidate_ids),
            m.selected_candidate_id,
            AcquisitionId(m.linked_acquisition_id) if m.linked_acquisition_id else None,
            m.linked_source_artifact_id,
            m.final_recommendation,
            m.confidence,
            m.failure_code,
            _ts(m.completed_at),
            m.revision,
        )

    @staticmethod
    def _candidate(data: dict[str, Any]) -> RepositoryCandidate:
        copied = dict(data)
        copied["canonical_url"] = RepositoryUrl(str(copied["canonical_url"]))
        copied["topics"] = tuple(copied.get("topics", ()))
        for key in ("created_at", "updated_at", "pushed_at"):
            from datetime import datetime

            copied[key] = Timestamp(datetime.fromisoformat(str(copied[key])))
        return RepositoryCandidate(**copied)


class SqlAlchemyInspectionRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def add(self, report: InspectionReport) -> None:
        payload = asdict(report)
        payload["created_at"] = report.created_at.isoformat()
        self.session.add(
            InspectionReportModel(
                id=report.report_id,
                source_artifact_id=report.source_artifact_id,
                scanner_version=report.scanner_version,
                created_at=report.created_at.value,
                risk_level=report.risk.level.value,
                recommendation=report.recommendation.value,
                payload=payload,
            )
        )
        self.session.flush()
        for finding in report.findings:
            self.session.add(
                InspectionFindingModel(
                    report_id=report.report_id,
                    rule_id=finding.rule_id,
                    severity=finding.severity.value,
                    payload=asdict(finding),
                )
            )
        for dependency in report.dependencies:
            self.session.add(
                DetectedDependencyModel(
                    report_id=report.report_id,
                    package_name=dependency.package_name,
                    ecosystem=dependency.ecosystem,
                    payload=asdict(dependency),
                )
            )
        for entrypoint in report.entrypoints:
            self.session.add(
                DetectedEntrypointModel(report_id=report.report_id, payload=asdict(entrypoint))
            )
        for capability in report.capabilities:
            self.session.add(
                DetectedCapabilityModel(
                    report_id=report.report_id,
                    capability_id=capability.capability_id,
                    payload=asdict(capability),
                )
            )
        self.session.add(
            InspectionEvidenceModel(
                report_id=report.report_id, evidence_type="summary", payload=report.metadata
            )
        )

    def get_by_id(self, report_id: str) -> InspectionReport | None:
        model = self.session.get(InspectionReportModel, report_id)
        return self._domain(model.payload) if model else None

    def get_by_source_version(
        self, artifact_id: str, scanner_version: str
    ) -> InspectionReport | None:
        model = self.session.scalar(
            select(InspectionReportModel).where(
                InspectionReportModel.source_artifact_id == artifact_id,
                InspectionReportModel.scanner_version == scanner_version,
            )
        )
        return self._domain(model.payload) if model else None

    def get_latest_by_source(self, artifact_id: str) -> InspectionReport | None:
        model = self.session.scalar(
            select(InspectionReportModel)
            .where(InspectionReportModel.source_artifact_id == artifact_id)
            .order_by(InspectionReportModel.created_at.desc(), InspectionReportModel.id.desc())
            .limit(1)
        )
        return self._domain(model.payload) if model else None

    @staticmethod
    def _domain(data: dict[str, Any]) -> InspectionReport:
        from datetime import datetime

        findings = tuple(
            InspectionFinding(
                item["rule_id"],
                item["title"],
                FindingSeverity(item["severity"]),
                item["confidence"],
                item["path"],
                item["line"],
                item["redacted_evidence"],
                item["remediation"],
            )
            for item in data["findings"]
        )
        dependencies = tuple(
            DetectedDependency(**{**item, "risk_flags": tuple(item.get("risk_flags", ()))})
            for item in data["dependencies"]
        )
        entrypoints = tuple(DetectedEntrypoint(**item) for item in data["entrypoints"])
        capabilities = tuple(
            ToolCapability(
                **{
                    **item,
                    "input_types": tuple(item.get("input_types", ())),
                    "output_types": tuple(item.get("output_types", ())),
                    "interface_types": tuple(item.get("interface_types", ())),
                    "evidence": tuple(item.get("evidence", ())),
                }
            )
            for item in data["capabilities"]
        )
        permission_data = data["permissions"]
        permission = PermissionRequirements(
            permission_data["network"],
            tuple(permission_data["filesystem"]),
            permission_data["process"],
            tuple(permission_data["system_capabilities"]),
        )
        risk_data = data["risk"]
        risk = RiskAssessment(
            RiskLevel(risk_data["level"]),
            risk_data["total_score"],
            risk_data["dimensions"],
            tuple(risk_data["critical_overrides"]),
            risk_data["confidence"],
            tuple(risk_data["uncertainty"]),
            risk_data["model_version"],
        )
        return InspectionReport(
            str(data["report_id"]),
            str(data["source_artifact_id"]),
            str(data["scanner_version"]),
            Timestamp(datetime.fromisoformat(str(data["created_at"]))),
            data["primary_language"],
            tuple(data["secondary_languages"]),
            data["language_confidence"],
            tuple(data["manifests"]),
            tuple(data["lockfiles"]),
            dependencies,
            entrypoints,
            ToolClassification(data["classification"]),
            capabilities,
            findings,
            permission,
            risk,
            Recommendation(data["recommendation"]),
            tuple(data["recommendation_reasons"]),
            tuple(data["warnings"]),
            data["metadata"],
        )
