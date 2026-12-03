from __future__ import annotations

import httpx
import pytest

from github_tool_agent.application.ports.sandbox_runtime import BaseImageRequest
from github_tool_agent.application.services.sandbox import RuntimeVerifier
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    RuntimeHealthStatus,
    RuntimeInstanceId,
    SandboxSessionId,
)
from github_tool_agent.domain.shared.errors import (
    SandboxRuntimeError,
    SandboxRuntimeUnavailable,
    SandboxRuntimeUnsafe,
)
from github_tool_agent.infrastructure.sandbox.docker_client import DockerApiClient
from github_tool_agent.infrastructure.sandbox.docker_runtime import DockerSandboxRuntime
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore
from tests.phase4.test_workspace_and_verifier import specification


def test_docker_api_client_normalizes_errors_and_payloads() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/missing":
            return httpx.Response(404, json={"message": "sensitive daemon detail"})
        if request.url.path == "/error":
            return httpx.Response(500, json={"message": "credential=secret"})
        if request.url.path == "/bad-json":
            return httpx.Response(200, content=b"not-json")
        if request.url.path == "/scalar":
            return httpx.Response(200, json="bad")
        if request.url.path == "/empty":
            return httpx.Response(204)
        if request.url.path == "/images/create":
            if request.url.params.get("fromImage") == "bad":
                return httpx.Response(200, content=b'{"error":"registry credential leaked"}\n')
            return httpx.Response(200, content=b'{"status":"pulling"}\n{"status":"done"}\n')
        return httpx.Response(200, json=[{"Id": "one"}])

    adapter = DockerApiClient("http://docker", 1)
    adapter.client.close()
    adapter.client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://docker")
    assert adapter.request("GET", "/ok") == [{"Id": "one"}]
    assert adapter.request("GET", "/empty") == {}
    assert adapter.request("POST", "/images/create") == {}
    with pytest.raises(SandboxRuntimeError) as image_error:
        adapter.request("POST", "/images/create", params={"fromImage": "bad"})
    assert "credential" not in image_error.value.safe_message
    assert adapter.request("GET", "/missing", allow_missing=True) is None
    with pytest.raises(SandboxRuntimeError) as captured:
        adapter.request("GET", "/error")
    assert "secret" not in captured.value.safe_message
    with pytest.raises(SandboxRuntimeError):
        adapter.request("GET", "/bad-json")
    with pytest.raises(SandboxRuntimeError):
        adapter.request("GET", "/scalar")
    adapter.close()


def test_docker_api_unavailable_is_typed() -> None:
    def unavailable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no daemon", request=request)

    adapter = DockerApiClient("http://docker", 1)
    adapter.client.close()
    adapter.client = httpx.Client(
        transport=httpx.MockTransport(unavailable), base_url="http://docker"
    )
    with pytest.raises(SandboxRuntimeUnavailable):
        adapter.request("GET", "/version")


class Api:
    base_url = "unix:///managed/docker.sock"

    def __init__(self):
        self.removed = False
        self.created = None
        self.missing_image = False
        self.workspaces = None
        self.host_architecture = "amd64"
        self.execs = []
        self.started = 0
        self.exec_status_calls = 0

    def request(self, method, path, **kwargs):
        if path == "/version":
            return {"ApiVersion": "1.47", "Platform": {"Name": "Docker Engine"}}
        if path == "/info":
            return {
                "OSType": "linux",
                "Architecture": self.host_architecture,
                "MemoryLimit": True,
                "CpuCfsQuota": True,
                "PidsLimit": True,
                "Driver": "overlay2",
                "CgroupDriver": "systemd",
                "SecurityOptions": ["name=seccomp", "name=apparmor", "name=rootless"],
            }
        if path.startswith("/images/"):
            if self.missing_image and kwargs.get("allow_missing"):
                return None
            return {
                "RepoDigests": ["debian@sha256:" + "a" * 64],
                "Architecture": "amd64",
                "Os": "linux",
            }
        if path == "/images/create":
            self.missing_image = False
            return {}
        if path == "/containers/create":
            self.created = kwargs["payload"]
            return {"Id": "runtime-1"}
        if path == "/containers/json":
            return [
                {
                    "Id": "runtime-1",
                    "Labels": {"github-tool-agent.sandbox-id": "sbx_" + "1" * 32},
                    "State": "created",
                }
            ]
        if path.startswith("/containers/runtime-1/json"):
            if self.removed and kwargs.get("allow_missing"):
                return None
            spec = specification()
            return {
                "Image": "sha256:" + "a" * 64,
                "Config": {
                    "Image": spec.image.pinned_reference,
                    "User": str(spec.user),
                    "Env": [f"{k}={v}" for k, v in spec.environment.items()],
                    "Labels": spec.labels,
                },
                "HostConfig": {
                    "Privileged": False,
                    "ReadonlyRootfs": True,
                    "NetworkMode": "none",
                    "CapDrop": ["ALL"],
                    "CapAdd": [],
                    "SecurityOpt": ["no-new-privileges", "seccomp=default"],
                    "Memory": int(spec.memory.value),
                    "NanoCpus": 1_000_000_000,
                    "PidsLimit": int(spec.pids.value),
                    "Ulimits": [
                        {
                            "Name": "nofile",
                            "Soft": int(spec.file_descriptors.value),
                            "Hard": int(spec.file_descriptors.value),
                        }
                    ],
                    "Tmpfs": spec.tmpfs,
                    "Devices": [],
                    "RestartPolicy": {"Name": "no"},
                    "AutoRemove": False,
                    "PidMode": "",
                    "IpcMode": "private",
                },
                "Mounts": [
                    {
                        "Destination": x.destination,
                        "Source": str(
                            self.workspaces.host_path(
                                __import__(
                                    "github_tool_agent.domain.sandbox.models",
                                    fromlist=["WorkspaceIdentifier"],
                                ).WorkspaceIdentifier("sbx_" + "1" * 32),
                                x.destination.rsplit("/", 1)[1],
                            )
                        ),
                        "RW": not x.read_only,
                    }
                    for x in spec.mounts
                ],
                "State": {"Status": "created", "Running": self.started > 0},
            }
        if path == "/containers/runtime-1/start":
            self.started += 1
            return {}
        if path == "/containers/runtime-1/exec":
            self.execs.append(kwargs["payload"])
            return {"Id": "exec-cleanup-1"}
        if path == "/exec/exec-cleanup-1/start":
            return {}
        if path == "/exec/exec-cleanup-1/json":
            self.exec_status_calls += 1
            if self.exec_status_calls == 1:
                return {"Running": True, "ExitCode": None}
            return {"Running": False, "ExitCode": 0}
        if method == "DELETE":
            self.removed = True
        return {}


def runtime(tmp_path):
    workspaces = FileSystemWorkspaceStore(tmp_path / "work")
    source = tmp_path / "source"
    source.mkdir()
    (source / "file").write_text("data")
    workspaces.prepare(
        __import__(
            "github_tool_agent.domain.sandbox.models", fromlist=["WorkspaceIdentifier"]
        ).WorkspaceIdentifier("sbx_" + "1" * 32),
        source,
    )
    api = Api()
    api.workspaces = workspaces
    settings = SandboxSettings(workspace_root=tmp_path / "work")
    return DockerSandboxRuntime(api, workspaces, settings), api


def test_docker_runtime_health_image_create_inspect_and_cleanup(tmp_path) -> None:
    adapter, api = runtime(tmp_path)
    assert adapter.doctor().status is RuntimeHealthStatus.HEALTHY
    api.missing_image = True
    image = adapter.ensure_base_image(
        BaseImageRequest(BaseImageReference("debian:bookworm-slim"), "amd64")
    )
    assert str(image.digest).startswith("sha256:")
    spec = specification()
    created = adapter.create(spec)
    assert created.runtime_id == RuntimeInstanceId("runtime-1")
    inspected = adapter.inspect("runtime-1")
    assert inspected.read_only_root and inspected.network_mode == "none"
    assert RuntimeVerifier().verify(spec, inspected, spec.image.resolved_at).passed
    adapter.start("runtime-1")
    adapter.stop("runtime-1", 10)
    assert adapter.list_managed()[0].sandbox_id == SandboxSessionId("sbx_" + "1" * 32)
    adapter.remove("runtime-1", True)
    adapter.remove("runtime-1", True)
    cleanup = [execution for execution in api.execs if execution["Cmd"][0] == "find"]
    assert cleanup
    assert api.exec_status_calls >= 2
    settings = adapter.settings
    assert settings is not None
    assert all(execution["Cmd"][1].startswith("/workspace/") for execution in cleanup)
    assert all(
        execution["User"] == f"{settings.effective_uid}:{settings.effective_gid}"
        for execution in cleanup
    )
    assert api.created["HostConfig"]["Privileged"] is False
    assert api.created["HostConfig"]["NetworkMode"] == "none"
    assert api.created["HostConfig"]["CapDrop"] == ["ALL"]


def test_docker_default_seccomp_is_left_to_engine_and_reported(tmp_path) -> None:
    adapter, api = runtime(tmp_path)

    adapter.create(specification())
    assert api.created["HostConfig"]["SecurityOpt"] == ["no-new-privileges"]
    assert adapter.inspect("runtime-1").seccomp_profile == "default"


def test_docker_health_is_healthy_when_missing_advisories_are_optional(tmp_path) -> None:
    adapter, api = runtime(tmp_path)
    original_request = api.request

    def without_optional_security_features(method, path, **kwargs):
        result = original_request(method, path, **kwargs)
        if path == "/info":
            result["SecurityOptions"] = ["name=seccomp"]
        return result

    api.request = without_optional_security_features
    adapter.settings = SandboxSettings(
        workspace_root=tmp_path / "configured-work",
        require_apparmor=False,
        rootless_preferred=True,
    )

    health = adapter.doctor()

    assert health.status is RuntimeHealthStatus.HEALTHY
    assert set(health.warnings) == {
        "USERNS_NOT_DETECTED",
        "APPARMOR_NOT_DETECTED",
        "ROOTLESS_NOT_DETECTED",
    }


def test_docker_runtime_rejects_incompatible_image_and_unmanaged(tmp_path) -> None:
    adapter, api = runtime(tmp_path)
    with pytest.raises(SandboxRuntimeUnsafe):
        adapter.ensure_base_image(
            BaseImageRequest(BaseImageReference("debian:bookworm-slim"), "arm64")
        )
    bad = specification()
    with pytest.raises(SandboxRuntimeUnsafe):
        adapter.create(__import__("dataclasses").replace(bad, labels={}))
    api.base_url = "http://insecure-daemon"
    assert adapter.doctor().status is RuntimeHealthStatus.UNSAFE


def test_docker_runtime_normalizes_uname_style_architecture(tmp_path) -> None:
    adapter, api = runtime(tmp_path)
    api.host_architecture = "x86_64"

    assert adapter.doctor().architecture == "amd64"
    image = adapter.ensure_base_image(
        BaseImageRequest(BaseImageReference("debian:bookworm-slim"), "amd64")
    )
    assert image.architecture == "amd64"
