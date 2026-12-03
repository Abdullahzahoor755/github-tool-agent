from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from typer.testing import CliRunner

from github_tool_agent.config.settings import BuildSettings
from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactKind,
    BuildCacheKind,
    BuildNetworkMode,
    BuildRuntime,
    BuildStrategy,
    CacheVerificationState,
)
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    ImageDigest,
    NetworkMode,
    RuntimeHealthStatus,
)
from github_tool_agent.domain.shared.errors import BuildArtifactError, ConfigurationError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.interfaces.cli import main

runner = CliRunner()


class _Result:
    __slots__ = ("attempt", "job_id", "operation", "sandbox_id", "state")

    def __init__(
        self,
        *,
        job_id: str = "bld_" + "1" * 32,
        sandbox_id: str = "sbx_" + "2" * 32,
        state: str = "SUCCEEDED",
        operation: str = "completed",
        attempt: int = 1,
    ) -> None:
        self.job_id = job_id
        self.sandbox_id = sandbox_id
        self.state = state
        self.operation = operation
        self.attempt = attempt


class _Session:
    def __init__(self, *, migration: str = "0013_catalog_canonical_identity") -> None:
        self.migration = migration
        self.commits = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        return None

    def execute(self, _statement) -> None:
        return None

    def scalar(self, _statement) -> str:
        return self.migration

    def commit(self) -> None:
        self.commits += 1


class _SessionFactory:
    def __init__(self, session: _Session | None = None) -> None:
        self.session = session or _Session()
        self.kw = {"bind": object()}

    def __call__(self) -> _Session:
        return self.session


def _correlation_provider() -> SimpleNamespace:
    return SimpleNamespace(
        ids=SimpleNamespace(new_correlation_id=lambda: SimpleNamespace(value="cor_" + "9" * 32))
    )


def _job() -> SimpleNamespace:
    now = Timestamp(datetime.now(UTC))
    return SimpleNamespace(
        job_id="bld_" + "1" * 32,
        tool_id="tool_" + "2" * 32,
        source_artifact_id="src_" + "3" * 32,
        commit_sha="4" * 40,
        source_digest="sha256:" + "5" * 64,
        state=BuildState.AWAITING_APPROVAL,
        attempt=1,
        plan_id="bpl_" + "6" * 32,
        sandbox_id=None,
        failure_code=None,
        created_at=now,
        completed_at=None,
    )


def _plan() -> SimpleNamespace:
    return SimpleNamespace(
        plan_id="bpl_" + "6" * 32,
        digest="sha256:" + "8" * 64,
        source_digest="sha256:" + "5" * 64,
        commit_sha="4" * 40,
        runtime=BuildRuntime.GO,
        runtime_version="1.24",
        strategy=BuildStrategy.GO_VENDOR_BUILD,
        base_image="golang:1.24-bookworm",
        base_image_digest="sha256:" + "7" * 64,
        manifests=("go.mod",),
        lockfiles=("vendor/modules.txt",),
        risk_flags=("NATIVE_BUILD",),
        approval_required=True,
        steps=(
            SimpleNamespace(
                step_id="step_build",
                executable_id="go",
                argv=("build", "-o", "/workspace/output/tool"),
                network_mode=BuildNetworkMode.NONE,
                timeout_seconds=300,
            ),
        ),
        artifacts=(
            SimpleNamespace(
                path="/workspace/output/tool",
                kind=ArtifactKind.NATIVE_BINARY,
                required=True,
            ),
        ),
    )


def _sandbox_item(*, retryable: bool = True) -> SimpleNamespace:
    now = Timestamp(datetime.now(UTC))
    return SimpleNamespace(
        sandbox_id="sbx_" + "a" * 32,
        tool_id="tool_" + "b" * 32,
        source_artifact_id="src_" + "c" * 32,
        state=SimpleNamespace(value="READY"),
        runtime_backend=SimpleNamespace(value="DOCKER"),
        runtime_instance_id="runtime-1",
        base_image_reference="golang:1.24-bookworm",
        base_image_digest="sha256:" + "d" * 64,
        policy_id="strict",
        policy_version="sandbox-v1",
        network_mode=SimpleNamespace(value="NONE"),
        root_filesystem_mode=SimpleNamespace(value="READ_ONLY"),
        effective_user="65532:65532",
        cpu_limit=SimpleNamespace(value=1.0),
        memory_limit=SimpleNamespace(value=1024),
        process_limit=SimpleNamespace(value=128),
        workspace_identifier="workspace-a",
        created_at=now,
        ready_at=now,
        failure_code=None,
        retryable=retryable,
        revision=4,
    )


def test_build_help_exposes_operational_commands() -> None:
    result = runner.invoke(main.app, ["build", "--help"])

    assert result.exit_code == 0
    for command in (
        "create",
        "plan",
        "approve",
        "start",
        "cancel",
        "destroy-sandbox",
        "reconcile",
        "cache",
        "strategies",
        "runtimes",
    ):
        assert command in result.stdout


def test_build_strategy_and_runtime_json_are_policy_derived(monkeypatch) -> None:
    container = SimpleNamespace(settings=SimpleNamespace(build=BuildSettings()))
    monkeypatch.setattr(main, "build_container", lambda: container)

    strategies = runner.invoke(main.app, ["build", "strategies", "--json"])
    runtimes = runner.invoke(main.app, ["build", "runtimes", "--json"])
    strategies_table = runner.invoke(main.app, ["build", "strategies"])
    runtimes_table = runner.invoke(main.app, ["build", "runtimes"])

    assert strategies.exit_code == 0
    strategy_payload = json.loads(strategies.stdout)
    assert next(item for item in strategy_payload if item["strategy"] == "GO_VENDOR_BUILD")[
        "enabled"
    ]
    assert not next(item for item in strategy_payload if item["strategy"] == "JAVA_GRADLE_BUILD")[
        "enabled"
    ]
    assert runtimes.exit_code == 0
    assert {item["runtime"] for item in json.loads(runtimes.stdout)} == {
        runtime.value for runtime in BuildRuntime
    }
    assert strategies_table.exit_code == runtimes_table.exit_code == 0
    assert "GO_VENDOR_BUILD" in strategies_table.stdout
    assert "PYTHON" in runtimes_table.stdout


def test_build_create_outputs_required_plan_summary(monkeypatch) -> None:
    now = Timestamp(datetime.now(UTC))
    job = SimpleNamespace(
        job_id="bld_" + "1" * 32,
        tool_id="tool_" + "2" * 32,
        source_artifact_id="src_" + "3" * 32,
        commit_sha="4" * 40,
        source_digest="sha256:" + "5" * 64,
        state=BuildState.AWAITING_APPROVAL,
        attempt=1,
        plan_id="bpl_" + "6" * 32,
        sandbox_id=None,
        failure_code=None,
        created_at=now,
        completed_at=None,
    )
    plan = SimpleNamespace(
        runtime=BuildRuntime.GO,
        runtime_version="1.24",
        strategy=BuildStrategy.GO_VENDOR_BUILD,
        base_image="golang:1.24-bookworm",
        base_image_digest="sha256:" + "7" * 64,
        steps=(SimpleNamespace(network_mode=BuildNetworkMode.NONE),),
        lockfiles=("vendor/modules.txt",),
        risk_flags=(),
        approval_required=False,
        digest="sha256:" + "8" * 64,
    )
    operations = SimpleNamespace(get=lambda _job_id: job, plan=lambda _job_id: plan)
    container = SimpleNamespace(
        initialize_acquisition=SimpleNamespace(
            ids=SimpleNamespace(new_correlation_id=lambda: SimpleNamespace(value="cor_" + "9" * 32))
        ),
        request_build=lambda _command: SimpleNamespace(job_id=job.job_id),
        build_operations=operations,
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    result = runner.invoke(main.app, ["build", "create", job.tool_id, "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["runtime"] == "GO"
    assert payload["strategy"] == "GO_VENDOR_BUILD"
    assert payload["source_digest"] == job.source_digest
    assert payload["base_image_digest"] == plan.base_image_digest
    assert payload["network_required"] is False
    assert payload["lockfile_status"] == "LOCKED"
    assert payload["risk_flags"] == []
    assert payload["approval_required"] is False
    assert payload["plan_digest"] == plan.digest
    assert payload["state"] == "AWAITING_APPROVAL"


def test_build_read_commands_expose_plan_logs_and_artifacts(monkeypatch) -> None:
    job = _job()
    plan = _plan()
    now = Timestamp(datetime.now(UTC))
    operations = SimpleNamespace(
        get=lambda _job_id: job,
        plan=lambda _job_id: plan,
        list=lambda _state: [job],
        evidence=lambda _job_id: [
            SimpleNamespace(evidence_type="strategy_selection", value="vendor lock present")
        ],
        logs=lambda _job_id: [
            SimpleNamespace(
                stream="STDOUT",
                sequence=1,
                sanitized_text="build complete",
                raw_digest="sha256:" + "a" * 64,
                truncated=False,
                created_at=now,
            )
        ],
        artifacts=lambda _job_id: [
            SimpleNamespace(
                artifact_id="bar_" + "b" * 32,
                relative_path="tool",
                kind=ArtifactKind.NATIVE_BINARY,
                digest="sha256:" + "c" * 64,
                size_bytes=42,
                detected_format="ELF",
                structurally_verified=True,
            )
        ],
    )
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(build_operations=operations),
    )

    listed = runner.invoke(main.app, ["build", "list", "--json"])
    shown = runner.invoke(main.app, ["build", "show", job.job_id, "--json"])
    planned = runner.invoke(main.app, ["build", "plan", job.job_id, "--json"])
    logs = runner.invoke(main.app, ["build", "logs", job.job_id, "--json"])
    artifacts = runner.invoke(main.app, ["build", "artifacts", job.job_id, "--json"])
    listed_table = runner.invoke(main.app, ["build", "list"])
    logs_table = runner.invoke(main.app, ["build", "logs", job.job_id])
    artifacts_table = runner.invoke(main.app, ["build", "artifacts", job.job_id])

    assert listed.exit_code == shown.exit_code == planned.exit_code == 0
    assert logs.exit_code == artifacts.exit_code == 0
    assert json.loads(listed.stdout)[0]["build_job_id"] == job.job_id
    assert json.loads(shown.stdout)["risk_flags"] == ["NATIVE_BUILD"]
    plan_payload = json.loads(planned.stdout)
    assert plan_payload["steps"][0]["argv"] == [
        "build",
        "-o",
        "/workspace/output/tool",
    ]
    assert plan_payload["artifacts"][0]["kind"] == "NATIVE_BINARY"
    assert json.loads(logs.stdout)[0]["text"] == "build complete"
    assert json.loads(artifacts.stdout)[0]["format"] == "ELF"
    assert listed_table.exit_code == logs_table.exit_code == artifacts_table.exit_code == 0
    assert "STDOUT" in logs_table.stdout
    assert "NATIVE_BINARY" in artifacts_table.stdout


def test_build_mutating_commands_dispatch_typed_requests(monkeypatch) -> None:
    calls: list[tuple[str, object]] = []

    def record(name: str):
        def operation(command):
            calls.append((name, command))
            return _Result(operation=name)

        return operation

    operations = SimpleNamespace(
        decide=record("decide"),
        cancel=record("cancel"),
        destroy_sandbox=record("destroy_sandbox"),
    )
    container = SimpleNamespace(
        initialize_acquisition=_correlation_provider(),
        execute_build=record("start"),
        retry_build=record("retry"),
        build_operations=operations,
        build_reconciler=SimpleNamespace(
            reconcile=lambda dry_run, job_id: _Result(operation=f"reconcile:{dry_run}:{job_id}")
        ),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    job_id = "bld_" + "1" * 32

    commands = (
        ["build", "approve", job_id, "--reason", "reviewed", "--json"],
        ["build", "reject", job_id, "--reason", "unsafe", "--json"],
        ["build", "start", job_id, "--json"],
        ["build", "retry", job_id, "--idempotency-key", "retry-key", "--json"],
        ["build", "cancel", job_id, "--json"],
        ["build", "destroy-sandbox", job_id, "--json"],
        ["build", "reconcile", "--apply", "--job-id", job_id, "--json"],
    )
    results = [runner.invoke(main.app, command) for command in commands]

    assert all(result.exit_code == 0 for result in results)
    assert [name for name, _ in calls] == [
        "decide",
        "decide",
        "start",
        "retry",
        "cancel",
        "destroy_sandbox",
    ]
    approve = calls[0][1]
    reject = calls[1][1]
    retry = calls[3][1]
    assert approve.approve is True and approve.reasons == ("reviewed",)
    assert reject.approve is False and reject.reasons == ("unsafe",)
    assert retry.idempotency_key == "retry-key"
    assert "reconcile:False" in results[-1].stdout


def test_build_plan_missing_and_safe_domain_failure(monkeypatch) -> None:
    missing = SimpleNamespace(plan=lambda _job_id: None)
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(build_operations=missing),
    )
    result = runner.invoke(main.app, ["build", "plan", "bld_missing"])

    assert result.exit_code == 2
    assert "Build plan was not generated" in result.output

    def raise_error(_job_id):
        raise BuildArtifactError("redacted build failure")

    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(
            build_operations=SimpleNamespace(get=raise_error),
        ),
    )
    failed = runner.invoke(main.app, ["build", "show", "bld_failure"])

    assert failed.exit_code == 1
    assert "BUILD_ARTIFACT_ERROR" in failed.stdout
    assert "redacted build failure" in failed.stdout


def test_build_mutation_and_observability_failures_use_safe_error_contract(monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise BuildArtifactError("safe build error")

    operations = SimpleNamespace(
        plan=fail,
        decide=fail,
        logs=fail,
        artifacts=fail,
        cancel=fail,
        destroy_sandbox=fail,
    )
    container = SimpleNamespace(
        initialize_acquisition=_correlation_provider(),
        request_build=fail,
        execute_build=fail,
        retry_build=fail,
        build_operations=operations,
        build_reconciler=SimpleNamespace(reconcile=fail),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    job_id = "bld_" + "f" * 32
    commands = (
        ["build", "create", "tool_" + "a" * 32],
        ["build", "plan", job_id],
        ["build", "approve", job_id],
        ["build", "reject", job_id],
        ["build", "start", job_id],
        ["build", "logs", job_id],
        ["build", "artifacts", job_id],
        ["build", "retry", job_id],
        ["build", "cancel", job_id],
        ["build", "destroy-sandbox", job_id],
        ["build", "reconcile", "--job-id", job_id],
    )

    results = [runner.invoke(main.app, command) for command in commands]

    assert all(result.exit_code == 1 for result in results)
    assert all("[BUILD_ARTIFACT_ERROR] safe build error" in result.stdout for result in results)


def test_sandbox_create_read_and_lifecycle_commands(monkeypatch) -> None:
    item = _sandbox_item()
    calls: list[tuple[str, object]] = []

    def operation(name: str):
        def invoke(command):
            calls.append((name, command))
            return _Result(operation=name)

        return invoke

    operations = SimpleNamespace(
        list=lambda: [item],
        get=lambda _sandbox_id: item,
        evidence=lambda _sandbox_id: [
            SimpleNamespace(
                evidence_type="network_mode",
                expected_value="NONE",
                actual_value="NONE",
                passed=True,
            )
        ],
        start=operation("start"),
        stop=operation("stop"),
        destroy=operation("destroy"),
    )

    def create(command):
        calls.append(("create", command))
        return _Result(operation="create")

    container = SimpleNamespace(
        initialize_acquisition=_correlation_provider(),
        create_sandbox=create,
        sandbox_operations=operations,
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    commands = (
        [
            "sandbox",
            "create",
            item.tool_id,
            "--source-artifact-id",
            item.source_artifact_id,
            "--idempotency-key",
            "sandbox-key",
            "--json",
        ],
        ["sandbox", "list", "--json"],
        ["sandbox", "show", item.sandbox_id, "--json"],
        ["sandbox", "inspect", item.sandbox_id, "--json"],
        ["sandbox", "start", item.sandbox_id, "--json"],
        ["sandbox", "stop", item.sandbox_id, "--json"],
        ["sandbox", "destroy", item.sandbox_id, "--json"],
    )
    results = [runner.invoke(main.app, command) for command in commands]
    listed_table = runner.invoke(main.app, ["sandbox", "list"])
    inspected_table = runner.invoke(main.app, ["sandbox", "inspect", item.sandbox_id])

    assert all(result.exit_code == 0 for result in results)
    create_command = calls[0][1]
    assert create_command.idempotency_key == "sandbox-key"
    assert create_command.source_artifact_id == item.source_artifact_id
    assert json.loads(results[1].stdout)[0]["security_verification"] == "PASSED"
    assert json.loads(results[2].stdout)["repository_code_executed"] is False
    assert json.loads(results[3].stdout)[0]["passed"] is True
    assert [name for name, _ in calls[-3:]] == ["start", "stop", "destroy"]
    assert listed_table.exit_code == inspected_table.exit_code == 0
    assert "Repository Code Executed" in listed_table.stdout
    assert "network_mode" in inspected_table.stdout


def test_sandbox_failures_use_safe_error_contract(monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise BuildArtifactError("safe sandbox error")

    container = SimpleNamespace(
        initialize_acquisition=_correlation_provider(),
        create_sandbox=fail,
        sandbox_operations=SimpleNamespace(
            get=fail,
            evidence=fail,
            start=fail,
        ),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    sandbox_id = "sbx_" + "f" * 32
    commands = (
        ["sandbox", "create", "tool_" + "a" * 32],
        ["sandbox", "show", sandbox_id],
        ["sandbox", "inspect", sandbox_id],
        ["sandbox", "start", sandbox_id],
    )

    results = [runner.invoke(main.app, command) for command in commands]

    assert all(result.exit_code == 1 for result in results)
    assert all("[BUILD_ARTIFACT_ERROR] safe sandbox error" in result.stdout for result in results)


def test_sandbox_retry_reconcile_cleanup_and_nonretryable(monkeypatch) -> None:
    item = _sandbox_item()
    created: list[object] = []
    reconciliations: list[bool] = []

    def create(command):
        created.append(command)
        return _Result(operation="retry")

    def reconcile(dry_run: bool):
        reconciliations.append(dry_run)
        return _Result(operation="reconcile")

    container = SimpleNamespace(
        initialize_acquisition=_correlation_provider(),
        create_sandbox=create,
        sandbox_operations=SimpleNamespace(get=lambda _sandbox_id: item),
        sandbox_reconciler=SimpleNamespace(reconcile=reconcile),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    retried = runner.invoke(main.app, ["sandbox", "retry", item.sandbox_id])
    reconciled = runner.invoke(main.app, ["sandbox", "reconcile", "--dry-run", "--json"])
    cleaned = runner.invoke(main.app, ["sandbox", "cleanup", "--dry-run"])

    assert retried.exit_code == reconciled.exit_code == cleaned.exit_code == 0
    assert created[0].idempotency_key.endswith("-5")
    assert reconciliations == [True, True]

    container.sandbox_operations = SimpleNamespace(
        get=lambda _sandbox_id: _sandbox_item(retryable=False)
    )
    refused = runner.invoke(main.app, ["sandbox", "retry", item.sandbox_id])
    assert refused.exit_code == 2
    assert "not retryable" in refused.output


def test_sandbox_policy_images_and_digest_refresh(monkeypatch) -> None:
    image = "golang:1.24-bookworm"
    old_digest = ImageDigest("sha256:" + "1" * 64)
    new_digest = ImageDigest("sha256:" + "2" * 64)
    cached = SimpleNamespace(
        reference=BaseImageReference(image),
        digest=old_digest,
        architecture="amd64",
    )
    resolved = SimpleNamespace(
        reference=BaseImageReference(image),
        digest=new_digest,
        architecture="amd64",
    )
    requests: list[object] = []

    def ensure_base_image(request):
        requests.append(request)
        return resolved

    sandbox_settings = SimpleNamespace(
        default_policy="strict",
        policy_version="sandbox-v1",
        network_mode=NetworkMode.NONE,
        effective_uid=65532,
        effective_gid=65532,
        allowed_images=(image, "debian:bookworm-slim"),
    )
    container = SimpleNamespace(
        settings=SimpleNamespace(sandbox=sandbox_settings),
        sandbox_operations=SimpleNamespace(images=lambda: [cached]),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(architecture="amd64"),
            ensure_base_image=ensure_base_image,
        ),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    policies = runner.invoke(main.app, ["sandbox", "policies", "--json"])
    images = runner.invoke(main.app, ["sandbox", "images", "--json"])
    images_table = runner.invoke(main.app, ["sandbox", "images"])
    refreshed = runner.invoke(main.app, ["sandbox", "image", "refresh", image])

    assert policies.exit_code == images.exit_code == refreshed.exit_code == 0
    assert json.loads(policies.stdout)["network"] == "NONE"
    image_payload = json.loads(images.stdout)
    assert image_payload[0]["cached_digest"] == str(old_digest)
    assert image_payload[1]["cached_digest"] is None
    assert "Approval Required" in refreshed.stdout
    assert "True" in refreshed.stdout
    assert images_table.exit_code == 0
    assert "golang:1.24" in images_table.stdout
    assert requests[0].refresh is True
    assert str(requests[0].reference) == image

    untrusted = runner.invoke(
        main.app,
        ["sandbox", "image", "refresh", "untrusted:latest"],
    )
    assert untrusted.exit_code == 2
    assert "not trusted" in untrusted.output


def test_sandbox_image_refresh_requires_runtime_architecture(monkeypatch) -> None:
    container = SimpleNamespace(
        settings=SimpleNamespace(sandbox=SimpleNamespace(allowed_images=("golang:1.24-bookworm",))),
        sandbox_runtime=SimpleNamespace(
            doctor=lambda: SimpleNamespace(architecture=None),
        ),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    result = runner.invoke(
        main.app,
        ["sandbox", "image", "refresh", "golang:1.24-bookworm"],
    )

    assert result.exit_code == 2
    assert "architecture is unavailable" in result.output


def _cache_entry(
    suffix: str,
    *,
    created_at: datetime,
    last_used_at: datetime,
    state: CacheVerificationState,
    size: int = 40,
) -> SimpleNamespace:
    return SimpleNamespace(
        cache_id="bce_" + suffix * 32,
        cache_key="sha256:" + suffix * 64,
        cache_kind=BuildCacheKind.FINAL_RESULT,
        content_digest="sha256:" + suffix * 64,
        relative_path=f"entries/{suffix}",
        size_bytes=size,
        verification_state=state,
        created_at=Timestamp(created_at),
        last_used_at=Timestamp(last_used_at),
    )


class _CacheRepository:
    def __init__(self, entries: list[SimpleNamespace]) -> None:
        self.entries = entries
        self.saved: list[str] = []
        self.removed: list[str] = []

    def list_all(self) -> list[SimpleNamespace]:
        return list(self.entries)

    def save(self, item: SimpleNamespace) -> None:
        self.saved.append(item.cache_id)

    def remove(self, cache_id: str) -> None:
        self.removed.append(cache_id)
        self.entries = [item for item in self.entries if item.cache_id != cache_id]


def test_build_cache_list_and_prune_apply_age_integrity_and_lru(monkeypatch) -> None:
    now = datetime.now(UTC)
    entries = [
        _cache_entry(
            "1",
            created_at=now,
            last_used_at=now - timedelta(minutes=3),
            state=CacheVerificationState.INVALID,
        ),
        _cache_entry(
            "2",
            created_at=now - timedelta(hours=2),
            last_used_at=now - timedelta(minutes=2),
            state=CacheVerificationState.VERIFIED,
        ),
        _cache_entry(
            "3",
            created_at=now,
            last_used_at=now - timedelta(minutes=1),
            state=CacheVerificationState.VERIFIED,
        ),
        _cache_entry(
            "4",
            created_at=now,
            last_used_at=now,
            state=CacheVerificationState.VERIFIED,
        ),
    ]
    repository = _CacheRepository(entries)
    session = _Session()
    removed_paths: list[str] = []
    container = SimpleNamespace(
        session_factory=_SessionFactory(session),
        settings=SimpleNamespace(
            build=SimpleNamespace(
                cache_ttl_seconds=3600,
                maximum_cache_size_bytes=40,
            )
        ),
        build_cache_store=SimpleNamespace(remove=removed_paths.append),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    monkeypatch.setattr(main, "SqlAlchemyBuildCacheRepository", lambda _session: repository)

    listed = runner.invoke(main.app, ["build", "cache", "list", "--json"])
    listed_table = runner.invoke(main.app, ["build", "cache", "list"])
    pruned = runner.invoke(main.app, ["build", "cache", "prune", "--json"])

    assert listed.exit_code == pruned.exit_code == 0
    assert len(json.loads(listed.stdout)) == 4
    assert listed_table.exit_code == 0
    assert "FINAL_RESULT" in listed_table.stdout
    payload = json.loads(pruned.stdout)
    assert payload["removed_count"] == 3
    assert {item["reason"] for item in payload["removed_entries"]} == {
        "UNVERIFIED",
        "MAXIMUM_AGE",
        "LEAST_RECENTLY_USED",
    }
    assert repository.removed == [
        "bce_" + "1" * 32,
        "bce_" + "2" * 32,
        "bce_" + "3" * 32,
    ]
    assert removed_paths == ["entries/1", "entries/2", "entries/3"]
    assert session.commits == 2


def test_build_cache_prune_all_and_reports_store_failure(monkeypatch) -> None:
    now = datetime.now(UTC)
    entry = _cache_entry(
        "a",
        created_at=now,
        last_used_at=now,
        state=CacheVerificationState.VERIFIED,
    )
    repository = _CacheRepository([entry])
    container = SimpleNamespace(
        session_factory=_SessionFactory(),
        settings=SimpleNamespace(
            build=SimpleNamespace(
                cache_ttl_seconds=3600,
                maximum_cache_size_bytes=1024,
            )
        ),
        build_cache_store=SimpleNamespace(
            remove=lambda _path: (_ for _ in ()).throw(BuildArtifactError("cache busy"))
        ),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    monkeypatch.setattr(main, "SqlAlchemyBuildCacheRepository", lambda _session: repository)

    failed = runner.invoke(main.app, ["build", "cache", "prune", "--all", "--json"])

    assert failed.exit_code == 1
    assert "BUILD_ARTIFACT_ERROR" in failed.stdout
    assert repository.saved == [entry.cache_id]
    assert repository.removed == []


def test_doctor_json_reports_build_and_sandbox_readiness(monkeypatch, tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    cache_root = tmp_path / "cache"
    data_root.mkdir()
    cache_root.mkdir()
    image = "golang:1.24-bookworm"
    health = SimpleNamespace(
        status=RuntimeHealthStatus.HEALTHY,
        architecture="amd64",
        checks={"api": True, "userns": True},
    )
    settings = SimpleNamespace(
        data_directory=data_root,
        sandbox=SimpleNamespace(
            allowed_images=(image,),
            require_image_digest=True,
            policy_version="sandbox-v1",
        ),
        build=SimpleNamespace(
            enabled=True,
            cache_root=cache_root,
            maximum_cache_size_bytes=1024,
            trusted_base_images={BuildStrategy.GO_VENDOR_BUILD: image},
            allowed_registries=("proxy.golang.org",),
            allowed_strategies=(BuildStrategy.GO_VENDOR_BUILD,),
        ),
    )
    container = SimpleNamespace(
        settings=settings,
        session_factory=_SessionFactory(),
        sandbox_runtime=SimpleNamespace(doctor=lambda: health),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)
    monkeypatch.setattr(
        main,
        "inspect",
        lambda _bind: SimpleNamespace(get_table_names=lambda: ["alembic_version", "build_jobs"]),
    )
    monkeypatch.setattr(main.shutil, "which", lambda name: f"/usr/bin/{name}")

    result = runner.invoke(main.app, ["doctor", "--json"])
    table_result = runner.invoke(main.app, ["doctor"])

    assert result.exit_code == 0
    checks = {item["check"]: item for item in json.loads(result.stdout)}
    assert checks["migrations"]["status"] == "PASS"
    assert checks["sandbox_runtime"]["status"] == "PASS"
    assert checks["sandbox_api"]["status"] == "PASS"
    assert checks["build_trusted_images"]["status"] == "PASS"
    assert checks["build_network_policy"]["status"] == "WARNING"
    assert checks["build_toolchain_attestation"]["status"] == "WARNING"
    assert table_result.exit_code == 0
    assert "Configured image identity" in table_result.stdout


def test_doctor_fails_closed_when_startup_configuration_is_invalid(monkeypatch) -> None:
    def fail_startup():
        raise ConfigurationError("unsafe local configuration")

    monkeypatch.setattr(main, "build_container", fail_startup)
    monkeypatch.setattr(main.shutil, "which", lambda _name: None)

    result = runner.invoke(main.app, ["doctor", "--json"])

    assert result.exit_code == 1
    checks = {item["check"]: item for item in json.loads(result.stdout)}
    assert checks["startup"] == {
        "check": "startup",
        "status": "FAIL",
        "detail": "unsafe local configuration",
    }
    assert checks["git"]["status"] == "WARNING"
    assert checks["docker_cli"]["status"] == "WARNING"
