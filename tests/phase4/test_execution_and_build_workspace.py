from __future__ import annotations

import os
from dataclasses import replace
from stat import S_IMODE

import httpx
import pytest

from github_tool_agent.application.ports.sandbox_runtime import RuntimeExecutionRequest
from github_tool_agent.application.ports.workspace import BuildTreeLimits
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import (
    SandboxPolicyError,
    SandboxRuntimeError,
    SandboxRuntimeUnavailable,
    SandboxRuntimeUnsafe,
    WorkspaceSafetyError,
)
from github_tool_agent.infrastructure.acquisition.content_hasher import CanonicalContentHasher
from github_tool_agent.infrastructure.sandbox import docker_client as docker_client_module
from github_tool_agent.infrastructure.sandbox.docker_client import (
    DockerApiClient,
    DockerRawResponse,
)
from github_tool_agent.infrastructure.sandbox.docker_runtime import DockerSandboxRuntime
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore


def execution_request(**changes: object) -> RuntimeExecutionRequest:
    request = RuntimeExecutionRequest(
        runtime_id="runtime-1",
        executable_id="python",
        executable="/usr/local/bin/python",
        argv=("-m", "build", "--wheel", "--outdir", "/workspace/output"),
        working_directory="/workspace/build",
        environment=(
            ("HOME", "/workspace/build"),
            ("LANG", "C.UTF-8"),
            ("PATH", "/usr/local/bin:/usr/bin"),
        ),
        user="65532:65532",
        timeout_seconds=30,
        maximum_output_bytes=1024,
    )
    return replace(request, **changes)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("executable", "/bin/sh"),
        ("executable", "python"),
        ("working_directory", "/workspace/source"),
        ("working_directory", "/workspace/build/../source"),
        ("user", "0:0"),
        ("user", "not-a-user"),
        ("timeout_seconds", 0),
        ("maximum_output_bytes", 0),
        ("argv", ("bad\x00argument",)),
        ("environment", (("GITHUB_TOKEN", "secret"),)),
        ("environment", (("HOME", "/one"), ("HOME", "/two"))),
    ],
)
def test_execution_request_rejects_untrusted_shapes(field: str, value: object) -> None:
    with pytest.raises(SandboxPolicyError):
        execution_request(**{field: value})


def test_execution_request_is_structured_and_immutable() -> None:
    request = execution_request()
    assert request.command[:2] == ("/usr/local/bin/python", "-m")
    with pytest.raises((AttributeError, TypeError)):
        request.argv += ("unsafe",)


def test_workspace_creates_validated_writable_build_copy(tmp_path) -> None:
    source = tmp_path / "source"
    (source / "pkg").mkdir(parents=True)
    (source / "main.py").write_text("print('safe')")
    (source / "pkg" / "module.py").write_text("VALUE = 1")
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "1" * 32)
    store.prepare(identifier, source)
    result = store.copy_source_to_build(
        identifier,
        BuildTreeLimits(10, 10_000, 5_000, 10),
    )
    build = store.host_path(identifier, "build")
    source_digest, _, _ = CanonicalContentHasher().hash_tree(source)
    assert (build / "main.py").read_text() == "print('safe')"
    assert result.file_count == 2 and result.directory_count == 1
    assert result.total_bytes > 0 and result.content_digest == str(source_digest)
    assert S_IMODE(build.stat().st_mode) == 0o777
    assert S_IMODE((build / "main.py").stat().st_mode) == 0o666
    assert S_IMODE(store.host_path(identifier, "source").stat().st_mode) == 0o555
    with pytest.raises(WorkspaceSafetyError, match="not empty"):
        store.copy_source_to_build(identifier, BuildTreeLimits())


def test_workspace_prepares_only_trusted_output_directories(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "4" * 32)
    store.prepare(identifier, source)
    prepared = store.prepare_output_directories(
        identifier,
        ("python", "node/packages", "java"),
    )
    output = store.host_path(identifier, "output")
    assert prepared == ("java", "node/packages", "python")
    assert S_IMODE(output.stat().st_mode) == 0o777
    assert S_IMODE((output / "node" / "packages").stat().st_mode) == 0o777
    assert store.prepare_output_directories(identifier, ("python", "python")) == ("python",)


@pytest.mark.parametrize(
    "relative",
    ("", ".", "/absolute", "../escape", "nested/../escape", ".hidden", "bad name"),
)
def test_workspace_rejects_unsafe_output_directories(tmp_path, relative: str) -> None:
    source = tmp_path / "source"
    source.mkdir()
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "5" * 32)
    store.prepare(identifier, source)
    with pytest.raises(WorkspaceSafetyError):
        store.prepare_output_directories(identifier, (relative,))


def test_workspace_output_directories_reject_links_files_and_case_collisions(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "6" * 32)
    store.prepare(identifier, source)
    output = store.host_path(identifier, "output")
    (output / "file").write_text("occupied")
    with pytest.raises(WorkspaceSafetyError, match="file"):
        store.prepare_output_directories(identifier, ("file",))
    (output / "link").symlink_to(output / "file")
    with pytest.raises(WorkspaceSafetyError, match="link"):
        store.prepare_output_directories(identifier, ("link/child",))
    (output / "Python").mkdir()
    with pytest.raises(WorkspaceSafetyError, match="case collision"):
        store.prepare_output_directories(identifier, ("python",))
    with pytest.raises(WorkspaceSafetyError, match="case collision"):
        store.prepare_output_directories(identifier, ("Java", "java"))


def test_workspace_copy_applies_limits(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "one").write_text("1")
    (source / "two").write_text("22")
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "2" * 32)
    store.prepare(identifier, source)
    with pytest.raises(WorkspaceSafetyError, match="file-count"):
        store.copy_source_to_build(identifier, BuildTreeLimits(1, 100, 100, 5))
    with pytest.raises(WorkspaceSafetyError, match="oversized"):
        store.copy_source_to_build(identifier, BuildTreeLimits(10, 100, 1, 5))
    with pytest.raises(WorkspaceSafetyError, match="byte limit"):
        store.copy_source_to_build(identifier, BuildTreeLimits(10, 2, 2, 5))
    with pytest.raises(WorkspaceSafetyError):
        BuildTreeLimits(0, 100, 100, 5)
    with pytest.raises(WorkspaceSafetyError):
        BuildTreeLimits(1, 10, 11, 5)


@pytest.mark.parametrize("unsafe_kind", ["symlink", "hardlink", "fifo", "setid", "collision"])
def test_workspace_rejects_unsafe_source_entries(tmp_path, unsafe_kind: str) -> None:
    source = tmp_path / unsafe_kind
    source.mkdir()
    item = source / "item"
    item.write_text("data")
    if unsafe_kind == "symlink":
        item.unlink()
        item.symlink_to(source / "missing")
    elif unsafe_kind == "hardlink":
        os.link(item, source / "linked")
    elif unsafe_kind == "fifo":
        item.unlink()
        os.mkfifo(item)
    elif unsafe_kind == "setid":
        item.chmod(0o4644)
    else:
        (source / "ITEM").write_text("collision")
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    with pytest.raises(WorkspaceSafetyError):
        store.prepare(WorkspaceIdentifier("sbx_" + "3" * 32), source)


def _frame(stream: int, value: bytes) -> bytes:
    return bytes((stream, 0, 0, 0)) + len(value).to_bytes(4, "big") + value


class ExecutionApi:
    base_url = "unix:///managed/docker.sock"

    def __init__(self, *, timeout: bool = False) -> None:
        self.timeout = timeout
        self.created: dict[str, object] | None = None
        self.killed = False
        self.managed = True
        self.network_mode = "none"
        self.execution_id = "exec-1"
        self.execution_running = False
        self.exit_code: object = 0
        self.raw_error: SandboxRuntimeError | None = None
        self.stats_error = False

    def _container(self) -> dict[str, object]:
        running = not self.killed
        return {
            "Config": {
                "Labels": {
                    "github-tool-agent.managed": "true" if self.managed else "false",
                    "github-tool-agent.sandbox-id": "sbx_" + "1" * 32,
                },
                "User": "65532:65532",
            },
            "HostConfig": {
                "Privileged": False,
                "ReadonlyRootfs": True,
                "NetworkMode": self.network_mode,
                "CapDrop": ["ALL"],
                "CapAdd": [],
                "SecurityOpt": ["no-new-privileges", "seccomp=default"],
                "Devices": [],
                "PidMode": "",
                "IpcMode": "private",
                "Memory": 1024,
            },
            "Mounts": [
                {"Destination": "/workspace/source", "RW": False},
                {"Destination": "/workspace/build", "RW": True},
            ],
            "State": {
                "Status": "running" if running else "exited",
                "Running": running,
                "OOMKilled": False,
            },
        }

    def request(self, method: str, path: str, **kwargs: object) -> object:
        if path == "/containers/runtime-1/json":
            return self._container()
        if path == "/containers/runtime-1/exec":
            self.created = kwargs["payload"]  # type: ignore[assignment]
            return {"Id": self.execution_id}
        if path == f"/exec/{self.execution_id}/json":
            return {
                "Running": self.execution_running,
                "ExitCode": 137 if self.killed else self.exit_code,
            }
        if path == "/containers/runtime-1/stats":
            if self.stats_error:
                raise SandboxRuntimeError("stats unavailable")
            return {
                "memory_stats": {"usage": 256, "limit": 1024},
                "cpu_stats": {"cpu_usage": {"total_usage": 900}},
                "pids_stats": {"current": 3},
                "blkio_stats": {
                    "io_service_bytes_recursive": [
                        {"op": "read", "value": 11},
                        {"op": "write", "value": 12},
                    ]
                },
                "networks": {},
            }
        if path == "/containers/runtime-1/kill":
            self.killed = True
            return {}
        raise AssertionError((method, path, kwargs))

    def raw_request(self, method: str, path: str, **kwargs: object) -> DockerRawResponse:
        assert method == "POST" and path == f"/exec/{self.execution_id}/start"
        if self.raw_error is not None:
            raise self.raw_error
        if self.timeout:
            raise SandboxRuntimeError("timeout", details={"timed_out": True})
        return DockerRawResponse(
            _frame(1, b"wheel built\n") + _frame(2, b"warning\n"),
            False,
            "application/vnd.docker.raw-stream",
        )


def test_docker_runtime_executes_structured_command_and_normalizes_evidence(tmp_path) -> None:
    api = ExecutionApi()
    runtime = DockerSandboxRuntime(api, FileSystemWorkspaceStore(tmp_path / "work"))
    result = runtime.execute(execution_request())
    assert result.exit_code == 0 and result.stdout == b"wheel built\n"
    assert result.stderr == b"warning\n" and not result.timed_out
    assert result.resources.memory_usage_bytes == 256
    assert result.resources.cpu_total_usage_ns == 900
    assert result.resources.process_count == 3 and not result.oom_killed
    assert result.resources.block_read_bytes == 11
    assert result.resources.block_written_bytes == 12
    assert result.resources.network_received_bytes == 0
    assert api.created is not None
    assert api.created["Cmd"][:2] == ["/usr/local/bin/python", "-m"]
    assert api.created["Tty"] is False and api.created["Privileged"] is False


def test_docker_runtime_timeout_kills_only_managed_container(tmp_path) -> None:
    api = ExecutionApi(timeout=True)
    runtime = DockerSandboxRuntime(api, FileSystemWorkspaceStore(tmp_path / "work"))
    result = runtime.execute(execution_request())
    assert result.timed_out and api.killed and result.exit_code == 137
    assert result.resources.container_status == "exited"
    assert runtime.stop("runtime-1", 1).status == "exited"


def test_docker_runtime_exec_fails_closed_on_drift_and_bad_stream(tmp_path) -> None:
    api = ExecutionApi()
    runtime = DockerSandboxRuntime(api, FileSystemWorkspaceStore(tmp_path / "work"))
    api.network_mode = "bridge"
    with pytest.raises(SandboxRuntimeUnsafe):
        runtime.execute(execution_request())
    api.network_mode = "none"
    api.managed = False
    with pytest.raises(SandboxRuntimeUnsafe):
        runtime.execute(execution_request())
    with pytest.raises(SandboxRuntimeError, match="malformed"):
        runtime._decode_multiplexed(b"short", 10, False)
    stdout, stderr, truncated = runtime._decode_multiplexed(_frame(1, b"12345"), 3, False)
    assert stdout == b"123" and stderr == b"" and truncated


def test_docker_runtime_rejects_invalid_exec_protocol_results(tmp_path) -> None:
    api = ExecutionApi()
    runtime = DockerSandboxRuntime(api, FileSystemWorkspaceStore(tmp_path / "work"))
    api.execution_id = "../unsafe"
    with pytest.raises(SandboxRuntimeUnsafe, match="identity"):
        runtime.execute(execution_request())
    api.execution_id = "exec-1"
    api.execution_running = True
    with pytest.raises(SandboxRuntimeUnsafe, match="remained active"):
        runtime.execute(execution_request())
    api.execution_running = False
    api.exit_code = "not-an-integer"
    with pytest.raises(SandboxRuntimeUnsafe, match="exit code"):
        runtime.execute(execution_request())
    api.exit_code = 0
    api.raw_error = SandboxRuntimeError("raw failure")
    with pytest.raises(SandboxRuntimeError, match="raw failure"):
        runtime.execute(execution_request())


def test_docker_runtime_resource_fallbacks_and_decoder_edges(tmp_path) -> None:
    api = ExecutionApi()
    api.stats_error = True
    runtime = DockerSandboxRuntime(api, FileSystemWorkspaceStore(tmp_path / "work"))
    result = runtime.execute(execution_request())
    assert result.resources.memory_usage_bytes is None
    assert result.resources.memory_limit_bytes == 1024
    assert runtime._io_total(None, "read") is None
    assert runtime._io_total({}, "read") is None
    assert runtime._io_total({"io_service_bytes_recursive": [None]}, "read") is None
    assert runtime._network_totals(None) == (0, 0)
    assert runtime._network_totals({"eth0": None, "eth1": {"rx_bytes": -1}}) == (0, 0)
    with pytest.raises(SandboxRuntimeError, match="unsafe"):
        runtime._decode_multiplexed(b"\x03\0\0\0\0\0\0\0", 10, False)
    with pytest.raises(SandboxRuntimeError, match="incomplete"):
        runtime._decode_multiplexed(_frame(1, b"data")[:-1], 10, False)
    stdout, _, truncated = runtime._decode_multiplexed(_frame(1, b"data")[:-1], 10, True)
    assert stdout == b"dat" and truncated


def test_docker_raw_request_is_streamed_bounded_and_timeout_typed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/timeout":
            raise httpx.ReadTimeout("late", request=request)
        return httpx.Response(
            200,
            content=b"abcdef",
            headers={"content-type": "application/octet-stream"},
        )

    adapter = DockerApiClient("http://docker", 1)
    adapter.client.close()
    adapter.client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://docker")
    response = adapter.raw_request(
        "POST",
        "/raw",
        payload={"safe": True},
        timeout_seconds=1,
        maximum_response_bytes=3,
    )
    assert response.content == b"abc" and response.truncated
    assert response.content_type == "application/octet-stream"
    with pytest.raises(SandboxRuntimeError) as captured:
        adapter.raw_request(
            "POST",
            "/timeout",
            payload={},
            timeout_seconds=1,
            maximum_response_bytes=3,
        )
    assert captured.value.details["timed_out"] is True
    adapter.close()


def test_docker_raw_request_rejects_errors_and_hard_deadline(monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/error":
            return httpx.Response(500)
        if request.url.path == "/unavailable":
            raise httpx.ConnectError("offline", request=request)
        return httpx.Response(200, content=b"chunk")

    adapter = DockerApiClient("http://docker", 1)
    adapter.client.close()
    adapter.client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://docker")
    with pytest.raises(SandboxRuntimeError, match="bounds"):
        adapter.raw_request("POST", "/raw", payload={}, timeout_seconds=0, maximum_response_bytes=1)
    with pytest.raises(SandboxRuntimeError, match="rejected"):
        adapter.raw_request(
            "POST", "/error", payload={}, timeout_seconds=1, maximum_response_bytes=1
        )
    with pytest.raises(SandboxRuntimeUnavailable, match="unavailable"):
        adapter.raw_request(
            "POST", "/unavailable", payload={}, timeout_seconds=1, maximum_response_bytes=1
        )
    moments = iter((0.0, 2.0))
    monkeypatch.setattr(docker_client_module, "monotonic", lambda: next(moments))
    with pytest.raises(SandboxRuntimeError) as captured:
        adapter.raw_request(
            "POST", "/raw", payload={}, timeout_seconds=1, maximum_response_bytes=10
        )
    assert captured.value.details["timed_out"] is True
    adapter.close()
