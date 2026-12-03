from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from github_tool_agent.domain.build.models import (
    BuildNetworkMode,
    BuildRuntime,
    BuildStrategy,
)
from github_tool_agent.domain.sandbox.models import CleanupBehavior, NetworkMode, RuntimeBackend
from github_tool_agent.domain.security.models import FilesystemPolicy, NetworkPolicy
from github_tool_agent.domain.shared.errors import ConfigurationError


class SecuritySettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    default_network_access: NetworkPolicy = NetworkPolicy.DENY_ALL
    default_filesystem_access: FilesystemPolicy = FilesystemPolicy.WORKSPACE_ONLY
    allow_privileged_containers: bool = False
    allow_host_mounts: bool = False
    allow_docker_socket_mount: bool = False
    maximum_cpu: float = 1.0
    maximum_memory_mb: int = 512
    maximum_process_count: int = 128
    maximum_execution_seconds: int = 300
    maximum_repository_bytes: int = 500 * 1024 * 1024
    maximum_generated_artifact_bytes: int = 100 * 1024 * 1024
    allowed_repository_hosts: tuple[str, ...] = ("github.com",)
    allowed_runtime_types: tuple[str, ...] = ("python",)
    require_immutable_commit: bool = True
    require_security_review: bool = True
    require_execution_evidence: bool = True


class RegistrySettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    verification_expiry_days: int = 30
    failed_verification_retention_days: int = 90
    maximum_active_versions_per_tool: int = 3
    automatic_activation: bool = False
    duplicate_repository_policy: str = "reject"


class GitHubSettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    api_base_url: str = "https://api.github.com"
    web_host: str = "github.com"
    archive_host: str = "codeload.github.com"
    token: str | None = Field(default=None, repr=False)
    request_timeout_seconds: float = 30
    connect_timeout_seconds: float = 5
    read_timeout_seconds: float = 30
    maximum_retry_attempts: int = 3
    retry_backoff_base_seconds: float = 0.5
    retry_backoff_maximum_seconds: float = 8
    user_agent: str = "github-tool-agent/0.2"
    api_version: str = "2022-11-28"
    rate_limit_safety_threshold: int = 10
    wait_for_rate_limit_reset: bool = False
    maximum_redirects: int = 3
    allowed_redirect_hosts: tuple[str, ...] = ("codeload.github.com",)


class AcquisitionSettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    source_storage_root: Path = Path("./data/sources")
    temporary_download_root: Path = Path("./data/tmp")
    maximum_compressed_archive_bytes: int = 100 * 1024 * 1024
    maximum_extracted_total_bytes: int = 500 * 1024 * 1024
    maximum_single_file_bytes: int = 50 * 1024 * 1024
    maximum_file_count: int = 20_000
    maximum_directory_depth: int = 30
    maximum_path_length: int = 500
    maximum_filename_length: int = 255
    maximum_archive_compression_ratio: float = 100
    maximum_metadata_response_bytes: int = 2 * 1024 * 1024
    download_chunk_bytes: int = 64 * 1024
    hashing_chunk_bytes: int = 1024 * 1024
    retain_failed_archive: bool = False
    retain_failed_extraction: bool = False
    acquisition_lock_timeout_seconds: float = 30
    stale_acquisition_seconds: int = 3600
    permitted_archive_mime_types: tuple[str, ...] = (
        "application/x-gzip",
        "application/gzip",
        "application/octet-stream",
    )
    allowed_repository_visibility: tuple[str, ...] = ("public",)


class RankingWeights(BaseModel):
    model_config = ConfigDict(frozen=True)
    relevance: int = 30
    maintenance: int = 15
    documentation: int = 10
    maturity: int = 10
    license: int = 10
    tests_ci: int = 8
    interface: int = 7
    runtime: int = 5
    adoption: int = 5

    @model_validator(mode="after")
    def validate_total(self) -> RankingWeights:
        if sum(self.model_dump().values()) != 100:
            raise ConfigurationError("Candidate ranking weights must sum to 100.")
        return self


class DiscoverySettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    maximum_queries: int = 6
    maximum_search_pages: int = 2
    maximum_candidates: int = 30
    shortlist_size: int = 3
    maximum_candidates_acquired: int = 3
    minimum_relevance_score: float = 0.45
    maximum_candidate_repository_kb: int = 500_000
    require_known_license: bool = False
    allowed_licenses: tuple[str, ...] = (
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "BSD-2-Clause",
        "MPL-2.0",
    )
    prohibited_licenses: tuple[str, ...] = ("AGPL-3.0", "SSPL-1.0")
    abandoned_after_days: int = 1095
    approval_policy: str = "AUTO_ACQUIRE"
    maximum_duration_seconds: int = 1800
    ranking_weights: RankingWeights = Field(default_factory=RankingWeights)


class InspectionSettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    maximum_files: int = 20_000
    maximum_bytes_scanned: int = 100 * 1024 * 1024
    maximum_text_file_bytes: int = 1024 * 1024
    maximum_readme_bytes: int = 512 * 1024
    maximum_manifest_bytes: int = 1024 * 1024
    maximum_findings: int = 1_000
    maximum_evidence_records: int = 5_000
    timeout_seconds: int = 600
    per_scanner_timeout_seconds: int = 60
    scanner_version: str = "static-v1"
    risk_model_version: str = "risk-v1"
    policy_version: str = "recommendation-v1"


def _host_effective_uid() -> int:
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return 65532
    uid = int(getuid())
    return 65532 if uid == 0 else uid


def _host_effective_gid() -> int:
    getgid = getattr(os, "getgid", None)
    if getgid is None:
        return 65532
    gid = int(getgid())
    return 65532 if gid == 0 else gid


def _default_idle_commands() -> dict[str, tuple[str, ...]]:
    return {
        image: ("/usr/bin/tail", "-f", "/dev/null")
        for image in (
            "python:3.12-slim",
            "node:22-slim",
            "golang:1.24-bookworm",
            "rust:1-bookworm",
            "eclipse-temurin:21-jre",
            "maven:3.9-eclipse-temurin-21",
            "gradle:8.12-jdk21",
            "debian:bookworm-slim",
        )
    }


class SandboxSettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    backend: RuntimeBackend = RuntimeBackend.DOCKER
    docker_base_url: str = "unix:///var/run/docker.sock"
    docker_timeout_seconds: float = 10
    workspace_root: Path = Path("./data/sandboxes")
    default_policy: str = "strict"
    policy_version: str = "sandbox-v1"
    allowed_registries: tuple[str, ...] = ("docker.io",)
    allowed_images: tuple[str, ...] = (
        "python:3.12-slim",
        "node:22-slim",
        "golang:1.24-bookworm",
        "rust:1-bookworm",
        "eclipse-temurin:21-jre",
        "maven:3.9-eclipse-temurin-21",
        "gradle:8.12-jdk21",
        "debian:bookworm-slim",
    )
    neutral_image: str = "debian:bookworm-slim"
    idle_commands: dict[str, tuple[str, ...]] = Field(default_factory=_default_idle_commands)
    require_image_digest: bool = True
    default_cpu: float = 1.0
    default_memory_bytes: int = 1024 * 1024 * 1024
    default_memory_swap_bytes: int = 1024 * 1024 * 1024
    default_pids: int = 128
    default_open_files: int = 1024
    default_tmpfs_bytes: int = 512 * 1024 * 1024
    max_lifetime_seconds: int = 1800
    max_idle_seconds: int = 600
    network_mode: NetworkMode = NetworkMode.NONE
    effective_uid: int = Field(default_factory=_host_effective_uid)
    effective_gid: int = Field(default_factory=_host_effective_gid)
    require_seccomp: bool = True
    seccomp_profile: str = "default"
    require_apparmor: bool = False
    apparmor_profile: str | None = None
    rootless_preferred: bool = True
    log_limit_bytes: int = 10 * 1024 * 1024
    auto_cleanup: bool = True
    cleanup_behavior: CleanupBehavior = CleanupBehavior.DESTROY_IMMEDIATELY
    stop_timeout_seconds: int = 5

    @model_validator(mode="after")
    def validate_security(self) -> SandboxSettings:
        workspace = self.workspace_root.expanduser().resolve()
        unsafe_roots = {
            Path("/"),
            Path("/home"),
            Path("/etc"),
            Path("/proc"),
            Path("/sys"),
            Path("/dev"),
            Path("/var/run/docker.sock"),
        }
        positive = (
            self.docker_timeout_seconds,
            self.default_cpu,
            self.default_memory_bytes,
            self.default_pids,
            self.default_open_files,
            self.default_tmpfs_bytes,
            self.max_lifetime_seconds,
            self.max_idle_seconds,
            self.log_limit_bytes,
            self.stop_timeout_seconds,
        )
        if (
            self.backend is not RuntimeBackend.DOCKER
            or workspace in unsafe_roots
            or self.network_mode is not NetworkMode.NONE
            or self.effective_uid <= 0
            or self.effective_gid <= 0
            or not self.require_image_digest
            or not self.allowed_registries
            or not self.allowed_images
            or any(value <= 0 for value in positive)
            or self.default_memory_swap_bytes not in {0, self.default_memory_bytes}
            or self.stop_timeout_seconds >= self.docker_timeout_seconds
            or self.max_idle_seconds > self.max_lifetime_seconds
            or self.neutral_image not in self.allowed_images
            or set(self.idle_commands) != set(self.allowed_images)
            or any(
                not command
                or not command[0].startswith("/")
                or command[0] in {"/bin/sh", "/bin/bash"}
                for command in self.idle_commands.values()
            )
        ):
            raise ConfigurationError("Sandbox configuration is not fail-closed.")
        return self


def _default_build_images() -> dict[BuildStrategy, str]:
    return {
        BuildStrategy.PYTHON_PIP_LOCKED: "python:3.12-slim",
        BuildStrategy.PYTHON_UV_LOCKED: "python:3.12-slim",
        BuildStrategy.PYTHON_POETRY_LOCKED: "python:3.12-slim",
        BuildStrategy.NODE_NPM_CI: "node:22-slim",
        BuildStrategy.NODE_PNPM_FROZEN: "node:22-slim",
        BuildStrategy.NODE_YARN_IMMUTABLE: "node:22-slim",
        BuildStrategy.GO_MODULE_BUILD: "golang:1.24-bookworm",
        BuildStrategy.GO_VENDOR_BUILD: "golang:1.24-bookworm",
        BuildStrategy.RUST_CARGO_LOCKED: "rust:1-bookworm",
        BuildStrategy.JAVA_MAVEN_PACKAGE: "maven:3.9-eclipse-temurin-21",
        BuildStrategy.JAVA_GRADLE_BUILD: "gradle:8.12-jdk21",
    }


def _default_allowed_build_strategies() -> tuple[BuildStrategy, ...]:
    """Enable only strategies whose executable is present in the shipped image."""
    return (
        BuildStrategy.PYTHON_PIP_LOCKED,
        BuildStrategy.NODE_NPM_CI,
        BuildStrategy.GO_MODULE_BUILD,
        BuildStrategy.GO_VENDOR_BUILD,
        BuildStrategy.RUST_CARGO_LOCKED,
        BuildStrategy.JAVA_MAVEN_PACKAGE,
    )


def _default_runtime_versions() -> dict[BuildRuntime, str]:
    return {
        BuildRuntime.PYTHON: "3.12",
        BuildRuntime.NODE: "22",
        BuildRuntime.GO: "1.24",
        BuildRuntime.RUST: "1",
        BuildRuntime.JAVA: "21",
    }


class BuildSettings(BaseModel):
    model_config = ConfigDict(frozen=True)
    enabled: bool = True
    supported_runtimes: tuple[BuildRuntime, ...] = tuple(BuildRuntime)
    allowed_strategies: tuple[BuildStrategy, ...] = Field(
        default_factory=_default_allowed_build_strategies
    )
    maximum_build_duration_seconds: int = 1800
    maximum_dependency_duration_seconds: int = 900
    maximum_artifact_count: int = 100
    maximum_artifact_size_bytes: int = 100 * 1024 * 1024
    maximum_build_tree_size_bytes: int = 1024 * 1024 * 1024
    maximum_build_tree_files: int = 50_000
    maximum_dependency_count: int = 10_000
    cache_root: Path = Path("./data/build-cache")
    maximum_cache_size_bytes: int = 5 * 1024 * 1024 * 1024
    cache_ttl_seconds: int = 7 * 24 * 3600
    allowed_registries: tuple[str, ...] = (
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "proxy.golang.org",
        "sum.golang.org",
        "crates.io",
        "static.crates.io",
        "repo.maven.apache.org",
        "plugins.gradle.org",
    )
    allowed_git_hosts: tuple[str, ...] = ("github.com",)
    denied_packages: tuple[str, ...] = ()
    deprecated_packages: tuple[str, ...] = ()
    protected_package_names: tuple[str, ...] = ()
    direct_url_policy: str = "REJECT"
    install_script_policy: str = "REQUIRE_APPROVAL"
    native_build_policy: str = "REQUIRE_APPROVAL"
    default_network_mode: BuildNetworkMode = BuildNetworkMode.NONE
    log_size_limit_bytes: int = 10 * 1024 * 1024
    log_line_limit: int = 50_000
    log_redaction_enabled: bool = True
    automatic_approval_threshold: str = "LOW"
    trusted_base_images: dict[BuildStrategy, str] = Field(default_factory=_default_build_images)
    runtime_versions: dict[BuildRuntime, str] = Field(default_factory=_default_runtime_versions)
    environment_allowlist: tuple[str, ...] = (
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "CGO_ENABLED",
        "COREPACK_HOME",
        "GOCACHE",
        "GOMODCACHE",
        "GOPATH",
        "GOPROXY",
        "GOSUMDB",
        "GOTOOLCHAIN",
        "GRADLE_USER_HOME",
        "HOME",
        "LANG",
        "LC_ALL",
        "MAVEN_OPTS",
        "NPM_CONFIG_AUDIT",
        "NPM_CONFIG_CACHE",
        "NPM_CONFIG_FUND",
        "NPM_CONFIG_UPDATE_NOTIFIER",
        "PATH",
        "PIP_CONFIG_FILE",
        "PIP_DISABLE_PIP_VERSION_CHECK",
        "PIP_NO_INPUT",
        "PIP_CACHE_DIR",
        "PNPM_HOME",
        "POETRY_CACHE_DIR",
        "POETRY_NO_INTERACTION",
        "PYTHONNOUSERSITE",
        "RUSTUP_HOME",
        "TMPDIR",
        "UV_CACHE_DIR",
        "UV_NO_PROGRESS",
        "YARN_CACHE_FOLDER",
    )
    policy_version: str = "build-policy-v1"
    detector_version: str = "build-detector-v1"
    plan_schema_version: int = 1
    agent_version: str = "0.1.0"
    registry_proxy_url: str | None = None

    @model_validator(mode="after")
    def validate_build_policy(self) -> BuildSettings:
        positive = (
            self.maximum_build_duration_seconds,
            self.maximum_dependency_duration_seconds,
            self.maximum_artifact_count,
            self.maximum_artifact_size_bytes,
            self.maximum_build_tree_size_bytes,
            self.maximum_build_tree_files,
            self.maximum_dependency_count,
            self.maximum_cache_size_bytes,
            self.cache_ttl_seconds,
            self.log_size_limit_bytes,
            self.log_line_limit,
            self.plan_schema_version,
        )
        policies = {
            self.direct_url_policy,
            self.install_script_policy,
            self.native_build_policy,
        }
        package_names = (
            *self.denied_packages,
            *self.deprecated_packages,
            *self.protected_package_names,
        )
        if (
            any(value <= 0 for value in positive)
            or self.maximum_dependency_duration_seconds > self.maximum_build_duration_seconds
            or not self.supported_runtimes
            or not self.allowed_strategies
            or not self.allowed_registries
            or not self.trusted_base_images
            or not self.runtime_versions
            or set(self.allowed_strategies) - set(self.trusted_base_images)
            or set(self.supported_runtimes) - set(self.runtime_versions)
            or any("*" in host or "://" in host or not host for host in self.allowed_registries)
            or any("*" in host or "://" in host or not host for host in self.allowed_git_hosts)
            or policies - {"REQUIRE_APPROVAL", "REJECT"}
            or self.default_network_mode is not BuildNetworkMode.NONE
            or not self.log_redaction_enabled
            or self.automatic_approval_threshold not in {"LOW", "NONE"}
            or len(set(self.environment_allowlist)) != len(self.environment_allowlist)
            or self.registry_proxy_url is not None
            or any(
                not name
                or len(name) > 300
                or any(character.isspace() or ord(character) < 32 for character in name)
                for name in package_names
            )
            or any(
                len({name.casefold() for name in values}) != len(values)
                for values in (
                    self.denied_packages,
                    self.deprecated_packages,
                    self.protected_package_names,
                )
            )
        ):
            raise ConfigurationError("Build configuration is not fail-closed and bounded.")
        return self


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="GTA_",
        env_nested_delimiter="__",
        env_file=".env",
        extra="ignore",
        frozen=True,
    )
    application_name: str = "GitHub Tool Acquisition Agent"
    environment: str = "development"
    debug: bool = False
    data_directory: Path = Path("./data")
    log_level: str = "INFO"
    log_format: str = "console"
    database_url: str = "sqlite:///./data/tool-agent.db"
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    registry: RegistrySettings = Field(default_factory=RegistrySettings)
    github: GitHubSettings = Field(default_factory=GitHubSettings)
    acquisition: AcquisitionSettings = Field(default_factory=AcquisitionSettings)
    discovery: DiscoverySettings = Field(default_factory=DiscoverySettings)
    inspection: InspectionSettings = Field(default_factory=InspectionSettings)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    build: BuildSettings = Field(default_factory=BuildSettings)

    @model_validator(mode="after")
    def reject_unsafe_production(self) -> Settings:
        workspace = self.sandbox.workspace_root.expanduser().resolve()
        source_root = self.acquisition.source_storage_root.expanduser().resolve()
        if workspace == source_root or workspace.is_relative_to(source_root):
            raise ConfigurationError("Sandbox workspace cannot be inside immutable source storage.")
        cache_root = self.build.cache_root.expanduser().resolve()
        if (
            cache_root == source_root
            or cache_root.is_relative_to(source_root)
            or source_root.is_relative_to(cache_root)
        ):
            raise ConfigurationError("Build cache cannot overlap immutable source storage.")
        if (
            cache_root == workspace
            or cache_root.is_relative_to(workspace)
            or workspace.is_relative_to(cache_root)
        ):
            raise ConfigurationError("Build cache cannot overlap sandbox workspace storage.")
        if any(
            image.split("@", 1)[0] not in self.sandbox.allowed_images
            for image in self.build.trusted_base_images.values()
        ):
            raise ConfigurationError("Build image is outside the sandbox image allowlist.")
        if self.environment.lower() == "production":
            dangerous = (
                self.security.default_network_access is NetworkPolicy.UNRESTRICTED
                or self.security.allow_privileged_containers
                or self.security.allow_host_mounts
                or self.security.allow_docker_socket_mount
                or not self.security.require_immutable_commit
                or not self.security.require_security_review
                or not self.security.require_execution_evidence
                or self.github.web_host not in self.security.allowed_repository_hosts
                or self.github.archive_host not in self.github.allowed_redirect_hosts
                or self.sandbox.network_mode is not NetworkMode.NONE
                or not self.sandbox.require_image_digest
                or any("@sha256:" not in image for image in self.build.trusted_base_images.values())
            )
            if dangerous:
                raise ConfigurationError(
                    "Production configuration enables a dangerous security option."
                )
        return self


def ensure_data_directory(settings: Settings) -> Path:
    path = settings.data_directory.expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path
