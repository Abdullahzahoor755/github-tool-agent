from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.acquisition.source_models import IntegrityStatus, SourceArtifact
from github_tool_agent.domain.inspection.models import (
    FindingSeverity,
    InspectionReport,
    Recommendation,
)
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    CpuLimit,
    FileDescriptorLimit,
    MemoryLimit,
    MountSpecification,
    NetworkMode,
    PidLimit,
    ProtectionMode,
    RuntimeEvidence,
    RuntimeImage,
    RuntimeSandboxState,
    SandboxLifetime,
    SandboxPolicyId,
    SandboxPolicyVersion,
    SandboxSpecification,
    SandboxUser,
    TemporaryStorageLimit,
    WorkspaceIdentifier,
)
from github_tool_agent.domain.sandbox.policies import SandboxSecurityPolicy
from github_tool_agent.domain.shared.errors import SandboxPolicyBlocked, SandboxVerificationError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.domain.tools.lifecycle import ToolLifecycleStatus
from github_tool_agent.domain.tools.models import RegisteredTool


class SandboxPolicyResolver:
    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings

    def resolve(self, policy_id: str | None = None) -> SandboxSecurityPolicy:
        selected = policy_id or self.settings.default_policy
        if selected != self.settings.default_policy:
            raise SandboxPolicyBlocked("Requested sandbox policy is not trusted.")
        apparmor_mode = (
            ProtectionMode.REQUIRED if self.settings.require_apparmor else ProtectionMode.PREFERRED
        )
        return SandboxSecurityPolicy(
            policy_id=self._policy_id(selected),
            version=self._policy_version(),
            backend=self.settings.backend,
            allowed_registries=self.settings.allowed_registries,
            allowed_base_images=tuple(BaseImageReference(x) for x in self.settings.allowed_images),
            require_immutable_image_digest=self.settings.require_image_digest,
            network_mode=self.settings.network_mode,
            read_only_root_filesystem=True,
            writable_workspace=True,
            tmpfs_mounts=("/tmp", "/run", "/var/tmp"),
            user=SandboxUser(self.settings.effective_uid, self.settings.effective_gid),
            drop_all_capabilities=True,
            no_new_privileges=True,
            seccomp_mode=ProtectionMode.REQUIRED,
            seccomp_profile=self.settings.seccomp_profile,
            apparmor_mode=apparmor_mode,
            apparmor_profile=self.settings.apparmor_profile,
            memory=MemoryLimit(self.settings.default_memory_bytes),
            memory_swap_bytes=self.settings.default_memory_swap_bytes,
            cpu=CpuLimit(self.settings.default_cpu),
            pids=PidLimit(self.settings.default_pids),
            file_descriptors=FileDescriptorLimit(self.settings.default_open_files),
            temporary_storage=TemporaryStorageLimit(self.settings.default_tmpfs_bytes),
            maximum_lifetime=SandboxLifetime(self.settings.max_lifetime_seconds),
            maximum_idle_lifetime=SandboxLifetime(self.settings.max_idle_seconds),
            environment_allowlist=("HOME", "TMPDIR", "LANG", "LC_ALL"),
            allowed_mount_destinations=(
                "/workspace/source",
                "/workspace/build",
                "/workspace/input",
                "/workspace/output",
                "/workspace/cache",
                "/workspace/logs",
            ),
            cleanup_behavior=self.settings.cleanup_behavior,
        )

    @staticmethod
    def _policy_id(value: str) -> SandboxPolicyId:
        return SandboxPolicyId(value)

    def _policy_version(self) -> SandboxPolicyVersion:
        return SandboxPolicyVersion(self.settings.policy_version)

    def select_image(
        self, report: InspectionReport, override: str | None = None
    ) -> BaseImageReference:
        image_by_language = {
            "Python": "python:3.12-slim",
            "JavaScript": "node:22-slim",
            "TypeScript": "node:22-slim",
            "Go": "golang:1.24-bookworm",
            "Rust": "rust:1-bookworm",
            "Java": "eclipse-temurin:21-jre",
        }
        requested = override or image_by_language.get(
            report.primary_language or "", self.settings.neutral_image
        )
        image = BaseImageReference(requested)
        if not self.resolve().permits_image(image):
            raise SandboxPolicyBlocked("Base image is not in the trusted allowlist.")
        return image


class SandboxApprovalGuard:
    def __init__(
        self,
        accepted_scanner_version: str,
        accepted_risk_model_version: str | None = None,
        accepted_policy_version: str | None = None,
    ) -> None:
        self.accepted_scanner_version = accepted_scanner_version
        self.accepted_risk_model_version = accepted_risk_model_version
        self.accepted_policy_version = accepted_policy_version

    def validate(
        self,
        tool: RegisteredTool,
        artifact: SourceArtifact,
        report: InspectionReport,
        *,
        allow_verified_execution: bool = False,
    ) -> None:
        human_approval = report.metadata.get("human_approval") is True
        reasons: list[str] = []
        if artifact.integrity_status is not IntegrityStatus.VERIFIED:
            reasons.append("SOURCE_INTEGRITY_NOT_VERIFIED")
        if report.source_artifact_id != artifact.artifact_id:
            reasons.append("INSPECTION_SOURCE_MISMATCH")
        if report.metadata.get("source_content_digest") != str(artifact.content_digest):
            reasons.append("STALE_INSPECTION_REPORT")
        if report.scanner_version != self.accepted_scanner_version:
            reasons.append("SCANNER_VERSION_UNACCEPTABLE")
        if (
            self.accepted_risk_model_version
            and report.risk.model_version != self.accepted_risk_model_version
        ):
            reasons.append("RISK_MODEL_VERSION_UNACCEPTABLE")
        if (
            self.accepted_policy_version
            and report.metadata.get("recommendation_policy_version") != self.accepted_policy_version
        ):
            reasons.append("RECOMMENDATION_POLICY_VERSION_UNACCEPTABLE")
        if (
            report.recommendation is not Recommendation.APPROVED_FOR_SANDBOX_BUILD
            and not human_approval
        ):
            reasons.append("RECOMMENDATION_BLOCKS_SANDBOX")
        if any(item.severity is FindingSeverity.CRITICAL for item in report.findings):
            reasons.append("CRITICAL_FINDING_PRESENT")
        if tool.status is ToolLifecycleStatus.QUARANTINED:
            reasons.append("TOOL_QUARANTINED")
        allowed_statuses = {ToolLifecycleStatus.APPROVED_FOR_BUILD}
        if allow_verified_execution:
            allowed_statuses |= {
                ToolLifecycleStatus.PENDING_VERIFICATION,
                ToolLifecycleStatus.VERIFIED,
                ToolLifecycleStatus.ACTIVE,
            }
        if tool.status not in allowed_statuses and not human_approval:
            reasons.append("TOOL_NOT_APPROVED_FOR_BUILD")
        if tool.content_digest != artifact.content_digest:
            reasons.append("TOOL_SOURCE_LINK_MISMATCH")
        if report.permissions.network not in {"NONE", "UNKNOWN"}:
            reasons.append("NETWORK_REQUIREMENT_NOT_APPROVED")
        if reasons:
            raise SandboxPolicyBlocked(
                "Sandbox approval conditions failed.", details={"reasons": sorted(set(reasons))}
            )


class WorkspacePreparer:
    def __init__(self, store: WorkspaceStore) -> None:
        self.store = store

    def prepare(self, identifier: WorkspaceIdentifier, source: Path) -> None:
        self.store.prepare(identifier, source)

    def mounts(
        self, identifier: WorkspaceIdentifier, *, verification: bool = False
    ) -> tuple[MountSpecification, ...]:
        return tuple(
            MountSpecification(
                str(identifier),
                f"/workspace/{name}",
                name in {"source", "input"} or (verification and name == "build"),
            )
            for name in ("source", "build", "input", "output", "cache", "logs")
        )


@dataclass(frozen=True, slots=True)
class VerificationResult:
    passed: bool
    evidence: tuple[RuntimeEvidence, ...]


class RuntimeVerifier:
    def verify(
        self,
        expected: SandboxSpecification,
        actual: RuntimeSandboxState,
        at: Timestamp,
    ) -> VerificationResult:
        expected_mounts = tuple(
            sorted((item.destination, item.read_only) for item in expected.mounts)
        )
        checks: tuple[tuple[str, object, object], ...] = (
            ("image_digest", str(expected.image.digest), actual.image_digest),
            ("privileged", False, actual.privileged),
            ("non_root_user", str(expected.user), actual.user),
            ("read_only_root", True, actual.read_only_root),
            ("network_mode", "none", actual.network_mode.lower()),
            ("capabilities_dropped", ("ALL",), actual.cap_drop),
            ("no_capabilities_added", (), actual.cap_add),
            ("no_new_privileges", True, actual.no_new_privileges),
            ("memory", int(expected.memory.value), actual.memory_bytes),
            ("cpu", float(expected.cpu.value), actual.cpu_quota),
            ("pids", int(expected.pids.value), actual.pids_limit),
            (
                "file_descriptors",
                int(expected.file_descriptors.value),
                actual.file_descriptor_limit,
            ),
            ("mounts", expected_mounts, tuple(sorted(actual.mounts))),
            ("managed_mount_sources", True, actual.mount_sources_managed),
            ("tmpfs_mounts", tuple(sorted(expected.tmpfs)), tuple(sorted(actual.tmpfs_mounts))),
            ("devices_absent", False, actual.devices_present),
            (
                "environment",
                tuple(sorted(expected.environment)),
                tuple(sorted(set(expected.environment) & set(actual.environment_names))),
            ),
            (
                "labels",
                tuple(sorted(expected.labels.items())),
                tuple(sorted(actual.labels.items())),
            ),
            ("seccomp", expected.seccomp_profile, actual.seccomp_profile),
            ("apparmor", expected.apparmor_profile, actual.apparmor_profile),
            ("restart_policy", "no", actual.restart_policy.lower()),
            ("auto_remove", expected.auto_remove, actual.auto_remove),
            ("pid_mode", "private", actual.pid_mode),
            ("ipc_mode", "private", actual.ipc_mode),
        )
        evidence = tuple(
            RuntimeEvidence(name, self._safe(expect), self._safe(got), expect == got, at)
            for name, expect, got in checks
        )
        if not all(item.passed for item in evidence):
            raise SandboxVerificationError(
                "Actual runtime security configuration is weaker than policy.",
                details={"failed_checks": [x.evidence_type for x in evidence if not x.passed]},
            )
        return VerificationResult(True, evidence)

    @staticmethod
    def _safe(value: object) -> str:
        text = str(value)
        return text[:500]


def build_specification(
    policy: SandboxSecurityPolicy,
    image: RuntimeImage,
    identifier: WorkspaceIdentifier,
    mounts: tuple[MountSpecification, ...],
    labels: dict[str, str],
    stop_timeout: int,
    idle_command: tuple[str, ...],
) -> SandboxSpecification:
    tmpfs_size = int(policy.temporary_storage.value) // len(policy.tmpfs_mounts)
    return SandboxSpecification(
        image=image,
        command=idle_command,
        entrypoint=(),
        user=policy.user,
        working_directory="/workspace",
        environment={
            "HOME": "/nonexistent",
            "TMPDIR": "/tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
        mounts=mounts,
        tmpfs={path: f"rw,nosuid,nodev,noexec,size={tmpfs_size}" for path in policy.tmpfs_mounts},
        network_mode=NetworkMode.NONE,
        cpu=policy.cpu,
        memory=policy.memory,
        memory_swap_bytes=policy.memory_swap_bytes,
        pids=policy.pids,
        file_descriptors=policy.file_descriptors,
        root_filesystem=policy.root_filesystem_mode,
        capabilities=(),
        no_new_privileges=True,
        seccomp_profile=policy.seccomp_profile,
        apparmor_profile=policy.apparmor_profile,
        labels=labels,
        hostname=f"gta-{identifier}",
        stop_timeout_seconds=stop_timeout,
    )
