from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from github_tool_agent.domain.shared.errors import UnsafeExecutionPolicy


class RiskLevel(StrEnum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NetworkPolicy(StrEnum):
    DENY_ALL = "DENY_ALL"
    ALLOWLIST = "ALLOWLIST"
    UNRESTRICTED = "UNRESTRICTED"


class FilesystemPolicy(StrEnum):
    WORKSPACE_ONLY = "WORKSPACE_ONLY"
    READ_ONLY_INPUTS = "READ_ONLY_INPUTS"
    CONTROLLED_OUTPUTS = "CONTROLLED_OUTPUTS"


class SecretAccessPolicy(StrEnum):
    DENY_ALL = "DENY_ALL"
    EXPLICIT_ALLOWLIST = "EXPLICIT_ALLOWLIST"


@dataclass(frozen=True, slots=True)
class ExecutionPolicy:
    cpu_limit: float = 1.0
    memory_limit_mb: int = 512
    pid_limit: int = 128
    timeout_seconds: int = 300
    network_policy: NetworkPolicy = NetworkPolicy.DENY_ALL
    filesystem_policy: FilesystemPolicy = FilesystemPolicy.WORKSPACE_ONLY
    read_only_root_filesystem: bool = True
    require_non_root: bool = True
    block_privilege_escalation: bool = True
    drop_all_capabilities: bool = True
    require_seccomp: bool = True
    require_mandatory_access_control_when_available: bool = True
    maximum_output_bytes: int = 10 * 1024 * 1024
    environment_variable_allowlist: tuple[str, ...] = ()
    secret_access_policy: SecretAccessPolicy = SecretAccessPolicy.DENY_ALL

    def validate(self, *, production: bool = True) -> None:
        positive = (
            self.cpu_limit,
            self.memory_limit_mb,
            self.pid_limit,
            self.timeout_seconds,
            self.maximum_output_bytes,
        )
        if any(value <= 0 for value in positive):
            raise UnsafeExecutionPolicy("Execution resource limits must be positive.")
        unsafe = (
            self.network_policy is NetworkPolicy.UNRESTRICTED
            or not self.read_only_root_filesystem
            or not self.require_non_root
            or not self.block_privilege_escalation
            or not self.drop_all_capabilities
            or not self.require_seccomp
        )
        if production and unsafe:
            raise UnsafeExecutionPolicy(
                "Production execution policy disables a required safeguard."
            )
