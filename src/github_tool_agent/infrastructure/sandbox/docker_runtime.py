from __future__ import annotations

from datetime import UTC, datetime
from time import monotonic, sleep
from typing import Any

from github_tool_agent.application.ports.sandbox_runtime import (
    BaseImageRequest,
    RuntimeExecutionRequest,
    RuntimeExecutionResult,
    RuntimeResourceEvidence,
)
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.sandbox.models import (
    ImageDigest,
    RuntimeHealth,
    RuntimeHealthStatus,
    RuntimeImage,
    RuntimeInstanceId,
    RuntimeSandbox,
    RuntimeSandboxState,
    SandboxSessionId,
    SandboxSpecification,
    WorkspaceIdentifier,
)
from github_tool_agent.domain.shared.errors import (
    GitHubToolAgentError,
    SandboxRuntimeError,
    SandboxRuntimeUnsafe,
)
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.sandbox.docker_client import DockerApiClient

_ARCHITECTURE_ALIASES = {
    "x86_64": "amd64",
    "x86-64": "amd64",
    "aarch64": "arm64",
    "arm64v8": "arm64",
}


def _normalize_architecture(value: object) -> str:
    text = str(value or "").strip().casefold()
    return _ARCHITECTURE_ALIASES.get(text, text)


class DockerSandboxRuntime:
    _MANAGED = "github-tool-agent.managed"

    def __init__(
        self,
        client: DockerApiClient,
        workspaces: WorkspaceStore,
        settings: SandboxSettings | None = None,
    ) -> None:
        self.client, self.workspaces, self.settings = client, workspaces, settings

    def doctor(self) -> RuntimeHealth:
        try:
            version = self.client.request("GET", "/version") or {}
            info = self.client.request("GET", "/info") or {}
        except SandboxRuntimeError as error:
            return RuntimeHealth(RuntimeHealthStatus.UNAVAILABLE, None, None, {}, (error.code,))
        os_type = str(info.get("OSType", ""))
        warnings: list[str] = []
        insecure_remote = not self.client.base_url.startswith(
            "unix://"
        ) and self.client.base_url.startswith("http://")
        security_options = tuple(str(x).lower() for x in info.get("SecurityOptions", []))
        api_version = str(version.get("ApiVersion", ""))
        try:
            api_supported = tuple(int(part) for part in api_version.split(".")[:2]) >= (1, 41)
        except ValueError:
            api_supported = False
        platform_name = str(version.get("Platform", {}).get("Name", "")).lower()
        components = version.get("Components", [])
        has_engine_component = isinstance(components, list) and any(
            isinstance(c, dict) and str(c.get("Name", "")).lower() in ("engine", "docker engine")
            for c in components
        )
        checks = {
            "api_supported": api_supported,
            "daemon_identity": ("docker" in platform_name)
            or (not platform_name and has_engine_component),
            "linux": os_type == "linux",
            "storage_driver": bool(info.get("Driver")),
            "cgroups": bool(info.get("CgroupDriver") or info.get("CgroupVersion")),
            "memory_limit": bool(info.get("MemoryLimit", False)),
            "cpu_limit": bool(info.get("CpuCfsQuota", False)),
            "pids_limit": bool(info.get("PidsLimit", False)),
            "seccomp": any("seccomp" in x for x in security_options),
            "insecure_remote": not insecure_remote,
        }
        if not any(
            marker in option for option in security_options for marker in ("rootless", "userns")
        ):
            warnings.append("USERNS_NOT_DETECTED")
        if not any("apparmor" in x for x in security_options):
            warnings.append("APPARMOR_NOT_DETECTED")
        if not any("rootless" in x for x in security_options):
            warnings.append("ROOTLESS_NOT_DETECTED")
        status = RuntimeHealthStatus.HEALTHY
        if not all(checks.values()):
            status = RuntimeHealthStatus.UNSAFE
        required_warnings: set[str] = set()
        if self.settings is None:
            required_warnings.update(
                {
                    "APPARMOR_NOT_DETECTED",
                    "USERNS_NOT_DETECTED",
                    "ROOTLESS_NOT_DETECTED",
                }
            )
        elif self.settings.require_apparmor:
            required_warnings.add("APPARMOR_NOT_DETECTED")
        if status is RuntimeHealthStatus.HEALTHY and required_warnings.intersection(warnings):
            status = RuntimeHealthStatus.DEGRADED
        return RuntimeHealth(
            status,
            api_version or None,
            _normalize_architecture(info.get("Architecture")) if info.get("Architecture") else None,
            checks,
            tuple(warnings),
        )

    def ensure_base_image(self, request: BaseImageRequest) -> RuntimeImage:
        data = self.client.request(
            "GET", f"/images/{request.reference.value}/json", allow_missing=True
        )
        if data is None or request.refresh:
            self.client.request(
                "POST", "/images/create", params={"fromImage": request.reference.value}
            )
            data = self.client.request("GET", f"/images/{request.reference.value}/json") or {}
        digests = data.get("RepoDigests", [])
        digest_text = next(
            (str(item).split("@", 1)[1] for item in digests if "@sha256:" in str(item)), None
        )
        if digest_text is None:
            raise SandboxRuntimeUnsafe("Trusted image could not be resolved to a registry digest.")
        architecture = _normalize_architecture(data.get("Architecture"))
        operating_system = str(data.get("Os", ""))
        if (
            architecture != _normalize_architecture(request.architecture)
            or operating_system != "linux"
        ):
            raise SandboxRuntimeUnsafe("Trusted image is incompatible with the sandbox runtime.")
        return RuntimeImage(
            request.reference,
            ImageDigest(digest_text),
            architecture,
            operating_system,
            Timestamp(datetime.now(UTC)),
        )

    def create(self, specification: SandboxSpecification) -> RuntimeSandbox:
        if specification.labels.get(self._MANAGED) != "true":
            raise SandboxRuntimeUnsafe("Managed ownership label is required.")
        identifier = WorkspaceIdentifier(
            specification.labels.get("github-tool-agent.workspace-id")
            or specification.labels["github-tool-agent.sandbox-id"]
        )
        binds = []
        for item in specification.mounts:
            component = item.destination.rsplit("/", 1)[1]
            mode = "ro" if item.read_only else "rw"
            binds.append(
                f"{self.workspaces.host_path(identifier, component)}:{item.destination}:{mode}"
            )
        security = ["no-new-privileges"]
        if specification.seccomp_profile and specification.seccomp_profile != "default":
            security.append(f"seccomp={specification.seccomp_profile}")
        if specification.apparmor_profile:
            security.append(f"apparmor={specification.apparmor_profile}")
        payload: dict[str, Any] = {
            "Image": specification.image.pinned_reference,
            "Cmd": list(specification.command),
            "Entrypoint": list(specification.entrypoint) or None,
            "User": str(specification.user),
            "WorkingDir": specification.working_directory,
            "Env": [f"{key}={value}" for key, value in sorted(specification.environment.items())],
            "Labels": specification.labels,
            "Hostname": specification.hostname,
            "HostConfig": {
                "ReadonlyRootfs": True,
                "NetworkMode": "none",
                "CapDrop": ["ALL"],
                "CapAdd": [],
                "SecurityOpt": security,
                "Privileged": False,
                "Memory": int(specification.memory.value),
                "MemorySwap": specification.memory_swap_bytes,
                "NanoCpus": int(float(specification.cpu.value) * 1_000_000_000),
                "PidsLimit": int(specification.pids.value),
                "Ulimits": [
                    {
                        "Name": "nofile",
                        "Soft": int(specification.file_descriptors.value),
                        "Hard": int(specification.file_descriptors.value),
                    }
                ],
                "Binds": binds,
                "Tmpfs": specification.tmpfs,
                "AutoRemove": specification.auto_remove,
                "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
                "PidMode": "",
                "IpcMode": "private",
                "Devices": [],
                "MaskedPaths": [
                    "/proc/acpi",
                    "/proc/asound",
                    "/proc/kcore",
                    "/proc/keys",
                    "/proc/latency_stats",
                    "/proc/timer_list",
                    "/proc/scsi",
                    "/sys/firmware",
                ],
                "ReadonlyPaths": [
                    "/proc/bus",
                    "/proc/fs",
                    "/proc/irq",
                    "/proc/sys",
                    "/proc/sysrq-trigger",
                ],
            },
        }
        result = self.client.request("POST", "/containers/create", payload=payload) or {}
        runtime_id = RuntimeInstanceId(str(result.get("Id", "")))
        return RuntimeSandbox(
            runtime_id,
            SandboxSessionId(specification.labels["github-tool-agent.sandbox-id"]),
            "created",
        )

    def inspect(self, runtime_id: str) -> RuntimeSandboxState:
        data = self.client.request("GET", f"/containers/{runtime_id}/json") or {}
        config, host = data.get("Config", {}), data.get("HostConfig", {})
        workspace_mounts = tuple(
            item
            for item in data.get("Mounts", [])
            if str(item.get("Destination", "")).startswith("/workspace/")
        )
        mounts = tuple(
            (str(item.get("Destination", "")), not bool(item.get("RW", False)))
            for item in workspace_mounts
        )
        labels = {str(k): str(v) for k, v in config.get("Labels", {}).items()}
        mount_sources_managed = self._mount_sources_managed(labels, workspace_mounts)
        nofile_limit = next(
            (
                int(item.get("Hard", 0))
                for item in host.get("Ulimits") or ()
                if item.get("Name") == "nofile"
            ),
            0,
        )
        security = tuple(str(x) for x in host.get("SecurityOpt", []))
        pinned = str(config.get("Image", ""))
        digest = pinned.split("@", 1)[1] if "@" in pinned else str(data.get("Image", ""))
        return RuntimeSandboxState(
            RuntimeInstanceId(runtime_id),
            str(data.get("State", {}).get("Status", "unknown")),
            digest,
            bool(host.get("Privileged", False)),
            str(config.get("User", "")),
            bool(host.get("ReadonlyRootfs", False)),
            str(host.get("NetworkMode", "")),
            tuple(host.get("CapDrop") or ()),
            tuple(host.get("CapAdd") or ()),
            any(item.startswith("no-new-privileges") for item in security),
            int(host.get("Memory", 0)),
            int(host.get("NanoCpus", 0)) / 1_000_000_000,
            int(host.get("PidsLimit", 0)),
            nofile_limit,
            mounts,
            mount_sources_managed,
            tuple(sorted(str(key) for key in (host.get("Tmpfs") or {}))),
            bool(host.get("Devices")),
            tuple(str(item).split("=", 1)[0] for item in config.get("Env", [])),
            labels,
            next((x.split("=", 1)[1] for x in security if x.startswith("seccomp=")), "default"),
            str(data.get("AppArmorProfile") or "")
            or next((x.split("=", 1)[1] for x in security if x.startswith("apparmor=")), None),
            str(host.get("RestartPolicy", {}).get("Name", "")),
            bool(host.get("AutoRemove", False)),
            "host" if host.get("PidMode") == "host" else "private",
            str(host.get("IpcMode", "private")),
        )

    def _mount_sources_managed(
        self, labels: dict[str, str], mounts: tuple[dict[str, Any], ...]
    ) -> bool:
        try:
            identifier = WorkspaceIdentifier(
                labels.get("github-tool-agent.workspace-id")
                or labels["github-tool-agent.sandbox-id"]
            )
            return all(
                str(
                    self.workspaces.host_path(
                        identifier, str(item["Destination"]).rsplit("/", 1)[1]
                    )
                )
                == str(item.get("Source", ""))
                for item in mounts
            )
        except (KeyError, OSError, GitHubToolAgentError):
            return False

    def start(self, runtime_id: str) -> RuntimeSandboxState:
        self._require_managed(runtime_id)
        self.client.request("POST", f"/containers/{runtime_id}/start")
        return self.inspect(runtime_id)

    def stop(self, runtime_id: str, timeout_seconds: int) -> RuntimeSandboxState:
        data = self._require_managed(runtime_id)
        state = data.get("State", {})
        if state.get("Running") is False or str(state.get("Status", "")).lower() in {
            "created",
            "dead",
            "exited",
            "stopped",
        }:
            return self.inspect(runtime_id)
        self.client.request(
            "POST", f"/containers/{runtime_id}/stop", params={"t": str(timeout_seconds)}
        )
        return self.inspect(runtime_id)

    def execute(self, request: RuntimeExecutionRequest) -> RuntimeExecutionResult:
        container = self._require_managed(request.runtime_id)
        self._assert_execution_container(container, request)
        created = (
            self.client.request(
                "POST",
                f"/containers/{request.runtime_id}/exec",
                payload={
                    "AttachStdin": False,
                    "AttachStdout": True,
                    "AttachStderr": True,
                    "DetachKeys": "",
                    "Tty": False,
                    "Privileged": False,
                    "User": request.user,
                    "WorkingDir": request.working_directory,
                    "Env": [f"{name}={value}" for name, value in sorted(request.environment)],
                    "Cmd": list(request.command),
                },
            )
            or {}
        )
        execution_id = str(created.get("Id", ""))
        if (
            not execution_id
            or len(execution_id) > 200
            or not execution_id[0].isalnum()
            or any(not (character.isalnum() or character in "_.:-") for character in execution_id)
        ):
            raise SandboxRuntimeUnsafe("Docker returned an invalid managed execution identity.")
        started_at = Timestamp(datetime.now(UTC))
        started_clock = monotonic()
        timed_out = False
        wire = b""
        wire_truncated = False
        try:
            response = self.client.raw_request(
                "POST",
                f"/exec/{execution_id}/start",
                payload={"Detach": False, "Tty": False},
                timeout_seconds=request.timeout_seconds,
                maximum_response_bytes=request.maximum_output_bytes + 64 * 1024,
            )
            wire, wire_truncated = response.content, response.truncated
        except SandboxRuntimeError as error:
            if error.details.get("timed_out") is not True:
                raise
            timed_out = True
            self._terminate_timed_out_execution(request.runtime_id)
        execution = self.client.request("GET", f"/exec/{execution_id}/json") or {}
        if bool(execution.get("Running", False)):
            raise SandboxRuntimeUnsafe("Managed execution remained active after collection.")
        exit_value = execution.get("ExitCode")
        if isinstance(exit_value, bool) or not isinstance(exit_value, int):
            if not timed_out:
                raise SandboxRuntimeUnsafe("Docker omitted the managed execution exit code.")
            exit_code = None
        else:
            exit_code = exit_value
        stdout, stderr, output_truncated = self._decode_multiplexed(
            wire,
            request.maximum_output_bytes,
            wire_truncated,
        )
        completed_at = Timestamp(datetime.now(UTC))
        return RuntimeExecutionResult(
            request.runtime_id,
            execution_id,
            exit_code,
            stdout,
            stderr,
            started_at,
            completed_at,
            max(0.0, monotonic() - started_clock),
            timed_out,
            output_truncated,
            self._resource_evidence(request.runtime_id),
        )

    def remove(self, runtime_id: str, force: bool) -> None:
        data = self.client.request("GET", f"/containers/{runtime_id}/json", allow_missing=True)
        if data is None:
            return
        self._assert_managed(data)
        self._clean_workspace_contents(runtime_id, data)
        self.client.request(
            "DELETE", f"/containers/{runtime_id}", params={"force": str(force).lower()}
        )

    def _clean_workspace_contents(self, runtime_id: str, data: dict[str, Any]) -> None:
        mounts = data.get("Mounts", [])
        if not isinstance(mounts, list):
            return
        destinations = sorted(
            {
                str(item.get("Destination", ""))
                for item in mounts
                if isinstance(item, dict)
                and item.get("RW") is True
                and str(item.get("Destination", "")).startswith("/workspace/")
            }
        )
        if not destinations:
            return
        state = data.get("State")
        running = isinstance(state, dict) and bool(state.get("Running", False))
        if not running:
            try:
                self.client.request("POST", f"/containers/{runtime_id}/start")
            except GitHubToolAgentError:
                return
            deadline = monotonic() + (
                self.settings.docker_timeout_seconds if self.settings is not None else 10.0
            )
            running = False
            while monotonic() < deadline:
                current = self.client.request("GET", f"/containers/{runtime_id}/json") or {}
                state = current.get("State")
                if isinstance(state, dict) and bool(state.get("Running", False)):
                    running = True
                    break
                sleep(0.05)
            if not running:
                return
        config = data.get("Config")
        configured_user = str(config.get("User", "")) if isinstance(config, dict) else ""
        if configured_user:
            user = configured_user
        elif self.settings is not None:
            user = f"{self.settings.effective_uid}:{self.settings.effective_gid}"
        else:
            user = None
        for destination in destinations:
            payload: dict[str, Any] = {
                "AttachStdin": False,
                "AttachStdout": False,
                "AttachStderr": False,
                "Tty": False,
                "Cmd": ["find", destination, "-mindepth", "1", "-delete"],
            }
            if user is not None:
                payload["User"] = user
            try:
                created = (
                    self.client.request("POST", f"/containers/{runtime_id}/exec", payload=payload)
                    or {}
                )
                execution_id = str(created.get("Id", ""))
                if (
                    not execution_id
                    or len(execution_id) > 200
                    or not execution_id[0].isalnum()
                    or any(
                        not (character.isalnum() or character in "_.:-")
                        for character in execution_id
                    )
                ):
                    continue
                self.client.request(
                    "POST", f"/exec/{execution_id}/start", payload={"Detach": True, "Tty": False}
                )
                deadline = monotonic() + (
                    self.settings.docker_timeout_seconds if self.settings is not None else 10.0
                )
                while monotonic() < deadline:
                    status = (
                        self.client.request("GET", f"/exec/{execution_id}/json", allow_missing=True)
                        or {}
                    )
                    if status.get("ExitCode") is not None:
                        break
                    sleep(0.05)
            except GitHubToolAgentError:
                continue

    def list_managed(self) -> tuple[RuntimeSandbox, ...]:
        data = (
            self.client.request(
                "GET",
                "/containers/json",
                params={
                    "all": "true",
                    "filters": '{"label":["github-tool-agent.managed=true"]}',
                },
            )
            or {}
        )
        rows = data if isinstance(data, list) else []
        return tuple(
            RuntimeSandbox(
                RuntimeInstanceId(str(item["Id"])),
                SandboxSessionId(
                    str(item.get("Labels", {}).get("github-tool-agent.sandbox-id", ""))
                ),
                str(item.get("State", "unknown")),
            )
            for item in rows
        )

    def _require_managed(self, runtime_id: str) -> dict[str, Any]:
        data = self.client.request("GET", f"/containers/{runtime_id}/json") or {}
        self._assert_managed(data)
        return data

    def _terminate_timed_out_execution(self, runtime_id: str) -> None:
        data = self._require_managed(runtime_id)
        if bool(data.get("State", {}).get("Running", False)):
            self.client.request("POST", f"/containers/{runtime_id}/kill")

    @classmethod
    def _assert_execution_container(
        cls,
        data: dict[str, Any],
        request: RuntimeExecutionRequest,
    ) -> None:
        cls._assert_managed(data)
        config, host = data.get("Config", {}), data.get("HostConfig", {})
        state = data.get("State", {})
        security = tuple(str(item) for item in host.get("SecurityOpt") or ())
        cap_drop = tuple(str(item).upper() for item in host.get("CapDrop") or ())
        mounts = {
            str(item.get("Destination", "")): bool(item.get("RW", False))
            for item in data.get("Mounts") or ()
        }
        if (
            str(state.get("Status", "")).lower() != "running"
            or str(config.get("User", "")) != request.user
            or bool(host.get("Privileged", False))
            or not bool(host.get("ReadonlyRootfs", False))
            or str(host.get("NetworkMode", "")).lower() != "none"
            or "ALL" not in cap_drop
            or bool(host.get("CapAdd"))
            or bool(host.get("Devices"))
            or str(host.get("PidMode", "")).lower() == "host"
            or str(host.get("IpcMode", "")).lower() == "host"
            or not any(item.startswith("no-new-privileges") for item in security)
            or mounts.get("/workspace/source") is not False
            or "/workspace/build" not in mounts
        ):
            raise SandboxRuntimeUnsafe("Managed container is not safe for structured execution.")

    def _resource_evidence(self, runtime_id: str) -> RuntimeResourceEvidence:
        data = self._require_managed(runtime_id)
        try:
            stats = (
                self.client.request(
                    "GET",
                    f"/containers/{runtime_id}/stats",
                    params={"stream": "false", "one-shot": "true"},
                )
                or {}
            )
        except SandboxRuntimeError:
            stats = {}
        state = data.get("State", {})
        host = data.get("HostConfig", {})
        memory = stats.get("memory_stats", {})
        cpu = stats.get("cpu_stats", {}).get("cpu_usage", {})
        pids = stats.get("pids_stats", {})
        network_received, network_transmitted = self._network_totals(stats.get("networks"))
        memory_usage = self._optional_non_negative_int(memory.get("usage"))
        return RuntimeResourceEvidence(
            str(state.get("Status", "unknown")),
            bool(state.get("OOMKilled", False)),
            memory_usage,
            self._optional_non_negative_int(memory.get("max_usage")) or memory_usage,
            self._optional_non_negative_int(memory.get("limit"))
            or self._optional_non_negative_int(host.get("Memory")),
            self._optional_non_negative_int(cpu.get("total_usage")),
            self._optional_non_negative_int(pids.get("current")),
            self._io_total(stats.get("blkio_stats"), "read"),
            self._io_total(stats.get("blkio_stats"), "write"),
            network_received,
            network_transmitted,
        )

    @staticmethod
    def _optional_non_negative_int(value: object) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value

    @classmethod
    def _io_total(cls, value: object, operation: str) -> int | None:
        if not isinstance(value, dict):
            return None
        rows = value.get("io_service_bytes_recursive")
        if not isinstance(rows, list):
            return None
        total = 0
        found = False
        for row in rows:
            if not isinstance(row, dict) or str(row.get("op", "")).casefold() != operation:
                continue
            amount = cls._optional_non_negative_int(row.get("value"))
            if amount is not None:
                total += amount
                found = True
        return total if found else None

    @classmethod
    def _network_totals(cls, value: object) -> tuple[int, int]:
        if not isinstance(value, dict):
            return 0, 0
        received, transmitted = 0, 0
        for counters in value.values():
            if not isinstance(counters, dict):
                continue
            received += cls._optional_non_negative_int(counters.get("rx_bytes")) or 0
            transmitted += cls._optional_non_negative_int(counters.get("tx_bytes")) or 0
        return received, transmitted

    @staticmethod
    def _decode_multiplexed(
        payload: bytes,
        maximum_output_bytes: int,
        wire_truncated: bool,
    ) -> tuple[bytes, bytes, bool]:
        stdout, stderr = bytearray(), bytearray()
        cursor = 0
        remaining = maximum_output_bytes
        truncated = wire_truncated
        while cursor < len(payload):
            if len(payload) - cursor < 8:
                if wire_truncated:
                    truncated = True
                    break
                raise SandboxRuntimeError("Docker returned a malformed execution stream.")
            stream = payload[cursor]
            if payload[cursor + 1 : cursor + 4] != b"\0\0\0" or stream not in {1, 2}:
                raise SandboxRuntimeError("Docker returned an unsafe execution stream.")
            frame_size = int.from_bytes(payload[cursor + 4 : cursor + 8], "big")
            cursor += 8
            available = min(frame_size, len(payload) - cursor)
            if available < frame_size and not wire_truncated:
                raise SandboxRuntimeError("Docker returned an incomplete execution stream.")
            frame = payload[cursor : cursor + available]
            retained = frame[:remaining]
            if stream == 1:
                stdout.extend(retained)
            else:
                stderr.extend(retained)
            remaining -= len(retained)
            if len(frame) > len(retained) or available < frame_size:
                truncated = True
            cursor += available
            if available < frame_size:
                break
        return bytes(stdout), bytes(stderr), truncated

    @classmethod
    def _assert_managed(cls, data: dict[str, Any]) -> None:
        labels = data.get("Config", {}).get("Labels", {})
        if labels.get(cls._MANAGED) != "true":
            raise SandboxRuntimeUnsafe("Refusing to operate on an unmanaged container.")
