from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol

from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    RuntimeHealth,
    RuntimeImage,
    RuntimeSandbox,
    RuntimeSandboxState,
    SandboxSpecification,
)
from github_tool_agent.domain.shared.errors import SandboxPolicyError
from github_tool_agent.domain.shared.value_objects import Timestamp

EXECUTION_ENVIRONMENT_ALLOWLIST = frozenset(
    {
        "CARGO_HOME",
        "CARGO_NET_OFFLINE",
        "CARGO_TARGET_DIR",
        "CGO_ENABLED",
        "CI",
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
        "NPM_CONFIG_IGNORE_SCRIPTS",
        "NPM_CONFIG_UPDATE_NOTIFIER",
        "PATH",
        "PIP_CONFIG_FILE",
        "PIP_DISABLE_PIP_VERSION_CHECK",
        "PIP_NO_INPUT",
        "PNPM_HOME",
        "POETRY_CACHE_DIR",
        "POETRY_NO_INTERACTION",
        "PYTHONHASHSEED",
        "PYTHONNOUSERSITE",
        "RUSTUP_HOME",
        "TMPDIR",
        "TZ",
        "UV_CACHE_DIR",
        "UV_NO_PROGRESS",
        "VIRTUAL_ENV",
        "YARN_CACHE_FOLDER",
    }
)

_FORBIDDEN_EXECUTABLES = frozenset(
    {
        "/bin/bash",
        "/bin/dash",
        "/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/dash",
        "/usr/bin/env",
        "/usr/bin/sh",
    }
)
_FORBIDDEN_EXECUTABLE_NAMES = frozenset(
    {"ash", "bash", "busybox", "dash", "env", "fish", "sh", "zsh"}
)
_SAFE_RUNTIME_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")
_SAFE_EXECUTABLE_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")


@dataclass(frozen=True, slots=True)
class BaseImageRequest:
    reference: BaseImageReference
    architecture: str
    refresh: bool = False


@dataclass(frozen=True, slots=True)
class RuntimeExecutionRequest:
    """A non-shell command already resolved through the trusted command catalog."""

    runtime_id: str
    executable_id: str
    executable: str
    argv: tuple[str, ...]
    working_directory: str
    environment: tuple[tuple[str, str], ...]
    user: str
    timeout_seconds: int
    maximum_output_bytes: int

    def __post_init__(self) -> None:
        executable = PurePosixPath(self.executable)
        workdir = PurePosixPath(self.working_directory)
        try:
            uid_text, gid_text = self.user.split(":", 1)
            non_root_user = int(uid_text) > 0 and int(gid_text) > 0
        except (TypeError, ValueError):
            non_root_user = False
        environment_names = tuple(name for name, _ in self.environment)
        if (
            _SAFE_RUNTIME_RESOURCE.fullmatch(self.runtime_id) is None
            or _SAFE_EXECUTABLE_ID.fullmatch(self.executable_id) is None
            or not executable.is_absolute()
            or str(executable) != self.executable
            or ".." in executable.parts
            or self.executable in _FORBIDDEN_EXECUTABLES
            or executable.name in _FORBIDDEN_EXECUTABLE_NAMES
            or "\x00" in self.executable
            or not workdir.is_absolute()
            or not workdir.is_relative_to(PurePosixPath("/workspace/build"))
            or ".." in workdir.parts
            or not non_root_user
            or not 0 < self.timeout_seconds <= 3600
            or not 0 < self.maximum_output_bytes <= 64 * 1024 * 1024
            or len(self.argv) > 256
            or any(
                any(ord(character) < 32 for character in item) or len(item) > 4096
                for item in self.argv
            )
            or len(environment_names) != len(set(environment_names))
            or not set(environment_names) <= EXECUTION_ENVIRONMENT_ALLOWLIST
            or any(
                not name or any(ord(character) < 32 for character in value) or len(value) > 4096
                for name, value in self.environment
            )
        ):
            raise SandboxPolicyError("Runtime execution request is not fail-closed.")

    @property
    def command(self) -> tuple[str, ...]:
        return (self.executable, *self.argv)


@dataclass(frozen=True, slots=True)
class RuntimeResourceEvidence:
    container_status: str
    oom_killed: bool
    memory_usage_bytes: int | None
    peak_memory_usage_bytes: int | None
    memory_limit_bytes: int | None
    cpu_total_usage_ns: int | None
    process_count: int | None
    block_read_bytes: int | None
    block_written_bytes: int | None
    network_received_bytes: int
    network_transmitted_bytes: int


@dataclass(frozen=True, slots=True)
class RuntimeExecutionResult:
    runtime_id: str
    execution_id: str
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    started_at: Timestamp
    completed_at: Timestamp
    duration_seconds: float
    timed_out: bool
    output_truncated: bool
    resources: RuntimeResourceEvidence

    @property
    def oom_killed(self) -> bool:
        return self.resources.oom_killed


class SandboxRuntime(Protocol):
    def doctor(self) -> RuntimeHealth: ...
    def ensure_base_image(self, request: BaseImageRequest) -> RuntimeImage: ...
    def create(self, specification: SandboxSpecification) -> RuntimeSandbox: ...
    def inspect(self, runtime_id: str) -> RuntimeSandboxState: ...
    def start(self, runtime_id: str) -> RuntimeSandboxState: ...
    def stop(self, runtime_id: str, timeout_seconds: int) -> RuntimeSandboxState: ...
    def execute(self, request: RuntimeExecutionRequest) -> RuntimeExecutionResult: ...
    def remove(self, runtime_id: str, force: bool) -> None: ...
    def list_managed(self) -> Sequence[RuntimeSandbox]: ...
