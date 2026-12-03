from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from github_tool_agent.config.settings import InspectionSettings
from github_tool_agent.domain.inspection.models import (
    DetectedDependency,
    DetectedEntrypoint,
    FindingSeverity,
    InspectionFinding,
    InspectionReport,
    Recommendation,
    RiskAssessment,
    ToolCapability,
    ToolClassification,
)
from github_tool_agent.domain.security.models import RiskLevel
from github_tool_agent.domain.shared.errors import InspectionLimitError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.inspection.file_classifier import FileClassifier
from github_tool_agent.infrastructure.inspection.language_detector import LanguageDetector
from github_tool_agent.infrastructure.inspection.manifest_analyzer import ManifestAnalyzer
from github_tool_agent.infrastructure.inspection.scanners import (
    PermissionInferer,
    SecretScanner,
    SuspiciousPatternScanner,
)


class StaticRepositoryInspector:
    def __init__(self, settings: InspectionSettings) -> None:
        self.settings = settings
        self.classifier = FileClassifier()
        self.languages = LanguageDetector()
        self.manifests = ManifestAnalyzer(settings.maximum_manifest_bytes)
        self.secrets = SecretScanner()
        self.patterns = SuspiciousPatternScanner()
        self.permissions = PermissionInferer()

    def inspect(self, source_artifact_id: str, source_root: Path) -> InspectionReport:
        regular: list[Path] = []
        manifest_paths: list[Path] = []
        lockfiles: list[str] = []
        text_parts: list[str] = []
        findings: list[InspectionFinding] = []
        scanned = 0
        warnings: list[str] = []
        for path in sorted(
            source_root.rglob("*"), key=lambda item: item.relative_to(source_root).as_posix()
        ):
            relative_path = path.relative_to(source_root)
            if self.classifier.should_ignore(relative_path):
                continue
            if path.is_symlink():
                raise InspectionLimitError("Symlinks are not permitted during inspection.")
            if not path.is_file():
                continue
            if len(regular) >= self.settings.maximum_files:
                warnings.append("FILE_LIMIT_REACHED")
                break
            regular.append(path)
            category = self.classifier.classify(relative_path)
            if category == "manifest":
                manifest_paths.append(path)
            elif category == "lockfile":
                lockfiles.append(relative_path.as_posix())
            size = path.stat().st_size
            if size > self.settings.maximum_text_file_bytes:
                warnings.append(f"FILE_TRUNCATED:{relative_path.as_posix()}")
                continue
            if scanned + size > self.settings.maximum_bytes_scanned:
                warnings.append("BYTE_LIMIT_REACHED")
                break
            try:
                raw = path.read_bytes()
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            scanned += size
            relative = relative_path.as_posix()
            text_parts.append(text)
            findings.extend(self.secrets.scan(relative, text))
            findings.extend(self.patterns.scan(relative, text))
            if len(findings) >= self.settings.maximum_findings:
                findings = findings[: self.settings.maximum_findings]
                warnings.append("FINDING_LIMIT_REACHED")
                break
        primary, secondary, language_confidence, distribution = self.languages.detect(regular)
        dependencies, entrypoints, manifest_warnings = self.manifests.analyze(
            source_root, manifest_paths
        )
        warnings.extend(manifest_warnings)
        entrypoints.extend(self._conventional_entrypoints(source_root, regular, primary))
        combined = "\n".join(text_parts)
        permission = self.permissions.infer(findings, combined)
        classification = self._classification(entrypoints, regular)
        capabilities = self._capabilities(combined, classification)
        risk = self._risk(findings, dependencies, warnings)
        recommendation, reasons = self._recommend(risk, entrypoints, classification)
        identity = hashlib.sha256(
            f"{source_artifact_id}:{self.settings.scanner_version}".encode()
        ).hexdigest()[:32]
        return InspectionReport(
            f"ir_{identity}",
            source_artifact_id,
            self.settings.scanner_version,
            Timestamp(datetime.now(UTC)),
            primary,
            secondary,
            language_confidence,
            tuple(path.relative_to(source_root).as_posix() for path in manifest_paths),
            tuple(lockfiles),
            tuple(dependencies),
            tuple(entrypoints),
            classification,
            tuple(capabilities),
            tuple(findings),
            permission,
            risk,
            recommendation,
            reasons,
            tuple(warnings),
            {
                "language_bytes": distribution,
                "bytes_scanned": scanned,
                "recommendation_policy_version": self.settings.policy_version,
                "risk_model_version": self.settings.risk_model_version,
            },
        )

    @staticmethod
    def _conventional_entrypoints(
        root: Path, files: list[Path], primary: str | None
    ) -> list[DetectedEntrypoint]:
        entries: list[DetectedEntrypoint] = []
        for path in files:
            relative = path.relative_to(root).as_posix()
            if path.name in {"main.py", "__main__.py"}:
                entries.append(
                    DetectedEntrypoint(
                        "python_module", f"python {relative}", relative, 0.75, "Python"
                    )
                )
            elif path.name in {"cli.py", "main.go", "main.rs"}:
                entries.append(
                    DetectedEntrypoint(
                        "conventional_main", relative, relative, 0.7, primary or "unknown"
                    )
                )
        return entries

    @staticmethod
    def _classification(
        entrypoints: list[DetectedEntrypoint], files: list[Path]
    ) -> ToolClassification:
        if entrypoints:
            return ToolClassification.CLI_TOOL
        source_count = sum(
            path.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs", ".java"} for path in files
        )
        if source_count:
            return ToolClassification.LIBRARY
        if files and all(
            path.name.lower().startswith(("readme", "license"))
            or path.suffix.lower() in {".md", ".rst"}
            for path in files
        ):
            return ToolClassification.DOCUMENTATION_ONLY
        return ToolClassification.UNKNOWN

    @staticmethod
    def _capabilities(text: str, classification: ToolClassification) -> list[ToolCapability]:
        lowered = text.lower()
        capabilities: list[ToolCapability] = []
        if "pdf" in lowered and ("docx" in lowered or "word" in lowered):
            capabilities.append(
                ToolCapability(
                    "document.convert.pdf_to_docx",
                    "Convert PDF to DOCX",
                    "Converts PDF documents into editable Word DOCX files",
                    ("application/pdf",),
                    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",),
                    (classification.value,),
                    ("README/source format indicators",),
                    0.8,
                )
            )
        return capabilities

    def _risk(
        self,
        findings: list[InspectionFinding],
        dependencies: list[DetectedDependency],
        warnings: list[str],
    ) -> RiskAssessment:
        weights = {
            FindingSeverity.INFO: 0,
            FindingSeverity.LOW: 10,
            FindingSeverity.MEDIUM: 30,
            FindingSeverity.HIGH: 65,
            FindingSeverity.CRITICAL: 100,
        }
        malicious = max((weights[item.severity] for item in findings), default=0)
        supply = min(100, sum(10 for dep in dependencies if dep.risk_flags))
        critical = tuple(
            item.rule_id for item in findings if item.severity is FindingSeverity.CRITICAL
        )
        total = max(malicious, 0.35 * malicious + 0.2 * supply + min(20, len(warnings) * 2))
        level = (
            RiskLevel.CRITICAL
            if critical
            else RiskLevel.HIGH
            if total >= 65
            else RiskLevel.MEDIUM
            if total >= 35
            else RiskLevel.LOW
        )
        return RiskAssessment(
            level,
            round(total, 2),
            {
                "malicious_behavior": malicious,
                "supply_chain": supply,
                "uncertainty": min(100, len(warnings) * 5),
            },
            critical,
            0.85,
            tuple(warnings),
            self.settings.risk_model_version,
        )

    @staticmethod
    def _recommend(
        risk: RiskAssessment,
        entrypoints: list[DetectedEntrypoint],
        classification: ToolClassification,
    ) -> tuple[Recommendation, tuple[str, ...]]:
        if risk.level is RiskLevel.CRITICAL:
            return Recommendation.QUARANTINED, ("Critical static security indicator detected.",)
        if classification in {
            ToolClassification.DOCUMENTATION_ONLY,
            ToolClassification.DATASET,
            ToolClassification.UNKNOWN,
        }:
            return Recommendation.REJECTED, ("Repository is not a usable tool project.",)
        if risk.level in {RiskLevel.HIGH, RiskLevel.MEDIUM} or not entrypoints:
            return Recommendation.MANUAL_REVIEW_REQUIRED, (
                "Static risk or invocation uncertainty requires review.",
            )
        return Recommendation.APPROVED_FOR_SANDBOX_BUILD, (
            "No blocking static findings and a usable entry point was identified.",
        )
