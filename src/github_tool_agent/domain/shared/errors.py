"""Typed errors shared across architectural layers."""

from __future__ import annotations

from typing import Any


class GitHubToolAgentError(Exception):
    code = "GTA_ERROR"
    retryable = False

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.safe_message = message
        self.details = details or {}


class ConfigurationError(GitHubToolAgentError):
    code = "CONFIGURATION_ERROR"


class PersistenceBootstrapError(ConfigurationError):
    code = "PERSISTENCE_BOOTSTRAP_ERROR"


class DomainError(GitHubToolAgentError):
    code = "DOMAIN_ERROR"


class InvalidLifecycleTransition(DomainError):
    code = "INVALID_TOOL_LIFECYCLE_TRANSITION"


class InvalidAcquisitionTransition(DomainError):
    code = "INVALID_ACQUISITION_TRANSITION"


class UnsafeExecutionPolicy(DomainError):
    code = "UNSAFE_EXECUTION_POLICY"


class DuplicateToolError(DomainError):
    code = "DUPLICATE_TOOL"


class ApplicationError(GitHubToolAgentError):
    code = "APPLICATION_ERROR"


class RecordedUpstreamError(ApplicationError):
    """Re-hydrate a persisted, safe upstream failure without changing its code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ToolNotFoundError(ApplicationError):
    code = "TOOL_NOT_FOUND"


class CatalogNotFoundError(ApplicationError):
    code = "CATALOG_NOT_FOUND"


class ToolSelectionError(ApplicationError):
    code = "TOOL_SELECTION_ERROR"


class ToolExecutionPlanningError(ApplicationError):
    code = "TOOL_EXECUTION_PLANNING_ERROR"


class AcquisitionNotFoundError(ApplicationError):
    code = "ACQUISITION_NOT_FOUND"


class ConcurrentModificationError(ApplicationError):
    code = "CONCURRENT_MODIFICATION"
    retryable = True


class InfrastructureError(GitHubToolAgentError):
    code = "INFRASTRUCTURE_ERROR"
    retryable = True


class PersistenceError(InfrastructureError):
    code = "PERSISTENCE_ERROR"


class ExecutionPersistenceIntegrityError(PersistenceError):
    """Durable execution data failed reconstruction integrity checks."""

    code = "EXECUTION_PERSISTENCE_INTEGRITY_FAILED"
    retryable = False


class CatalogIntegrityViolation(PersistenceError):
    """Persisted catalog rows violate an immutable catalog invariant."""

    code = "CATALOG_INTEGRITY_VIOLATION"
    retryable = False


class MigrationError(InfrastructureError):
    code = "MIGRATION_ERROR"


class GitHubError(InfrastructureError):
    code = "GITHUB_ERROR"
    retry_after: str | None = None


class RepositoryNotFoundError(GitHubError):
    code = "REPOSITORY_NOT_FOUND"
    retryable = False


class RepositoryAccessDeniedError(GitHubError):
    code = "REPOSITORY_ACCESS_DENIED"
    retryable = False


class RepositoryArchivedError(GitHubError):
    code = "REPOSITORY_ARCHIVED"
    retryable = False


class RepositoryDisabledError(GitHubError):
    code = "REPOSITORY_DISABLED"
    retryable = False


class ReferenceNotFoundError(GitHubError):
    code = "REFERENCE_NOT_FOUND"
    retryable = False


class CommitNotFoundError(GitHubError):
    code = "COMMIT_NOT_FOUND"
    retryable = False


class GitHubRateLimitError(GitHubError):
    code = "GITHUB_RATE_LIMITED"
    retryable = True


class GitHubAuthenticationError(GitHubError):
    code = "GITHUB_AUTHENTICATION_FAILED"
    retryable = False


class GitHubServerError(GitHubError):
    code = "GITHUB_SERVER_ERROR"
    retryable = True


class GitHubProtocolError(GitHubError):
    code = "GITHUB_PROTOCOL_ERROR"
    retryable = False


class ArchiveDownloadError(InfrastructureError):
    code = "ARCHIVE_DOWNLOAD_FAILED"


class ArchiveTooLargeError(ArchiveDownloadError):
    code = "ARCHIVE_TOO_LARGE"
    retryable = False


class UnexpectedRedirectError(GitHubError):
    code = "UNEXPECTED_REDIRECT"
    retryable = False


class UnsafeArchiveError(DomainError):
    code = "UNSAFE_ARCHIVE"


class SourceIntegrityError(DomainError):
    code = "SOURCE_INTEGRITY_FAILED"


class AcquisitionLockTimeout(InfrastructureError):
    code = "ACQUISITION_LOCK_TIMEOUT"


class DiscoveryError(ApplicationError):
    code = "DISCOVERY_ERROR"


class InvalidDiscoveryTransition(DomainError):
    code = "INVALID_DISCOVERY_TRANSITION"


class EmptyRequirementError(DomainError):
    code = "EMPTY_TOOL_REQUIREMENT"


class NoSuitableRepositoryError(DiscoveryError):
    code = "NO_SUITABLE_REPOSITORY"


class InspectionError(ApplicationError):
    code = "INSPECTION_ERROR"


class InspectionLimitError(InspectionError):
    code = "INSPECTION_LIMIT_EXCEEDED"


class SandboxError(ApplicationError):
    code = "SANDBOX_ERROR"


class InvalidSandboxTransition(DomainError):
    code = "INVALID_SANDBOX_TRANSITION"


class SandboxPolicyError(DomainError):
    code = "SANDBOX_POLICY_INVALID"


class SandboxPolicyBlocked(SandboxError):
    code = "SANDBOX_POLICY_BLOCKED"


class SandboxNotFoundError(SandboxError):
    code = "SANDBOX_NOT_FOUND"


class SandboxIdempotencyConflict(SandboxError):
    code = "SANDBOX_IDEMPOTENCY_CONFLICT"


class SandboxRuntimeError(InfrastructureError):
    code = "SANDBOX_RUNTIME_ERROR"


class SandboxRuntimeUnavailable(SandboxRuntimeError):
    code = "SANDBOX_RUNTIME_UNAVAILABLE"


class SandboxRuntimeUnsafe(SandboxRuntimeError):
    code = "SANDBOX_RUNTIME_UNSAFE"
    retryable = False


class SandboxVerificationError(SandboxError):
    code = "SANDBOX_VERIFICATION_FAILED"


class WorkspaceSafetyError(InfrastructureError):
    code = "SANDBOX_WORKSPACE_UNSAFE"
    retryable = False


class BuildError(ApplicationError):
    code = "BUILD_ERROR"


class InvalidBuildTransition(DomainError):
    code = "INVALID_BUILD_TRANSITION"


class BuildPolicyError(DomainError):
    code = "BUILD_POLICY_ERROR"


class BuildPolicyBlocked(BuildError):
    code = "BUILD_POLICY_BLOCKED"


class BuildNotFoundError(BuildError):
    code = "BUILD_NOT_FOUND"


class BuildIdempotencyConflict(BuildError):
    code = "BUILD_IDEMPOTENCY_CONFLICT"


class BuildRuntimeError(InfrastructureError):
    code = "BUILD_RUNTIME_ERROR"


class BuildArtifactError(BuildError):
    code = "BUILD_ARTIFACT_ERROR"
