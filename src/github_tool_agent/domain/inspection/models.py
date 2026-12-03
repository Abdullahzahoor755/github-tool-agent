from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.value_objects import Timestamp


class FindingSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ToolClassification(StrEnum):
    CLI_TOOL = "CLI_TOOL"
    LIBRARY = "LIBRARY"
    WEB_API = "WEB_API"
    WEB_APPLICATION = "WEB_APPLICATION"
    DESKTOP_APPLICATION = "DESKTOP_APPLICATION"
    BACKGROUND_SERVICE = "BACKGROUND_SERVICE"
    PLUGIN = "PLUGIN"
    SDK = "SDK"
    FRAMEWORK = "FRAMEWORK"
    DATASET = "DATASET"
    MODEL = "MODEL"
    EXAMPLE_PROJECT = "EXAMPLE_PROJECT"
    DOCUMENTATION_ONLY = "DOCUMENTATION_ONLY"
    MIXED = "MIXED"
    UNKNOWN = "UNKNOWN"


class Recommendation(StrEnum):
    APPROVED_FOR_SANDBOX_BUILD = "APPROVED_FOR_SANDBOX_BUILD"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    REJECTED = "REJECTED"
    QUARANTINED = "QUARANTINED"
    NO_SUITABLE_REPOSITORY = "NO_SUITABLE_REPOSITORY"


@dataclass(frozen=True, slots=True)
class InspectionFinding:
    rule_id: str
    title: str
    severity: FindingSeverity
    confidence: float
    path: str
    line: int | None
    redacted_evidence: str
    remediation: str


@dataclass(frozen=True, slots=True)
class DetectedDependency:
    package_name: str
    ecosystem: str
    declared_version: str | None
    dependency_type: str
    source_file: str
    pinned: bool
    risk_flags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DetectedEntrypoint:
    entrypoint_type: str
    command_template: str
    source_evidence: str
    confidence: float
    runtime: str
    from_documentation: bool = False
    shell_required: bool = False


@dataclass(frozen=True, slots=True)
class ToolCapability:
    capability_id: str
    name: str
    description: str
    input_types: tuple[str, ...]
    output_types: tuple[str, ...]
    interface_types: tuple[str, ...]
    evidence: tuple[str, ...]
    confidence: float


@dataclass(frozen=True, slots=True)
class PermissionRequirements:
    network: str = "UNKNOWN"
    filesystem: tuple[str, ...] = ("WORKSPACE_READ_WRITE",)
    process: str = "SINGLE_PROCESS"
    system_capabilities: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    level: RiskLevel
    total_score: float
    dimensions: dict[str, float]
    critical_overrides: tuple[str, ...]
    confidence: float
    uncertainty: tuple[str, ...]
    model_version: str


@dataclass(frozen=True, slots=True)
class InspectionReport:
    report_id: str
    source_artifact_id: str
    scanner_version: str
    created_at: Timestamp
    primary_language: str | None
    secondary_languages: tuple[str, ...]
    language_confidence: float
    manifests: tuple[str, ...]
    lockfiles: tuple[str, ...]
    dependencies: tuple[DetectedDependency, ...]
    entrypoints: tuple[DetectedEntrypoint, ...]
    classification: ToolClassification
    capabilities: tuple[ToolCapability, ...]
    findings: tuple[InspectionFinding, ...]
    permissions: PermissionRequirements
    risk: RiskAssessment
    recommendation: Recommendation
    recommendation_reasons: tuple[str, ...]
    warnings: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
