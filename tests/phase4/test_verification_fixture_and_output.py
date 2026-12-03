from datetime import UTC, datetime
from pathlib import Path

import pytest

from github_tool_agent.application.services.verification_registry import (
    golden_verification_registry,
)
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.errors import VerificationIntegrityError
from github_tool_agent.domain.verification.models import (
    VerificationInterface,
    VerificationPlan,
    VerificationSession,
    VerificationStep,
    VerificationStepType,
)
from github_tool_agent.infrastructure.verification.fixture_store import (
    FileSystemTrustedFixtureMaterializer,
)
from github_tool_agent.infrastructure.verification.output_collector import (
    SafeVerificationOutputCollector,
)


class Workspace:
    def __init__(self, root: Path) -> None:
        self.root = root
        for name in ("input", "output"):
            (root / "sbx_1" / name).mkdir(parents=True, exist_ok=True)

    def host_path(self, identifier: WorkspaceIdentifier, component: str) -> Path:
        assert str(identifier) == "sbx_1"
        return self.root / "sbx_1" / component


NOW = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
DIGEST = "sha256:" + "a" * 64


def _session() -> VerificationSession:
    return VerificationSession(
        "ver_1",
        "tool_1",
        "snap_1",
        "src_1",
        "insp_1",
        "bld_1",
        "plan_1",
        ("art_1",),
        ("cap_1",),
        "idem",
        "tester",
        CorrelationId("cor_" + "1" * 32),
        NOW,
        NOW,
    )


def _plan(step: VerificationStep) -> VerificationPlan:
    return VerificationPlan(
        "vplan_1",
        1,
        "tool_1",
        "bld_1",
        DIGEST,
        (DIGEST,),
        DIGEST,
        "inspection-v1",
        ("cap_1",),
        VerificationInterface.CLI,
        "STDIN_STDOUT_RUN",
        "TRUSTED",
        "CSV_TO_JSON",
        "v1",
        (),
        (step,),
        ("result.json",),
        ("JSON_PARSE",),
        ("CSV_JSON_RECORDS",),
        (),
        "fs-v1",
        "NO_CHILDREN",
        "NONE",
        (("memory", 1),),
        30,
        1,
        "score-v1",
        DIGEST,
        "security-v1",
        "agent-v1",
        "amd64",
        False,
    )


def _step() -> VerificationStep:
    return VerificationStep(
        "step_capability",
        VerificationStepType.CAPABILITY_TEST,
        "STDIN_STDOUT_RUN",
        ("tool",),
        "/workspace/run",
        (),
        ("result.json",),
        (),
        "NONE",
        "safe",
        "NO_CHILDREN",
        1,
        1,
        1,
        1024,
        1024,
        1,
        1,
        (0,),
        (),
        "BLOCK_LATER_STEPS",
    )


def test_platform_owned_fixture_is_atomically_materialized(tmp_path: Path) -> None:
    registry = golden_verification_registry()
    fixture = registry.fixtures[0]
    store = FileSystemTrustedFixtureMaterializer(Workspace(tmp_path))
    evidence = store.materialize("sbx_1", fixture)
    assert evidence.fixture_id == fixture.fixture_id
    assert evidence.digest == fixture.content_digest
    assert (tmp_path / "sbx_1" / "input").glob("*.csv")


def test_fixture_digest_mismatch_is_rejected_without_publication(tmp_path: Path) -> None:
    registry = golden_verification_registry()
    fixture = registry.fixtures[0]
    broken = type(fixture)(
        fixture.fixture_id,
        fixture.version,
        "sha256:" + "0" * 64,
        fixture.media_type,
        fixture.logical_purpose,
        fixture.expected_size_bytes,
    )
    root = tmp_path / "sbx_1" / "input"
    with pytest.raises(VerificationIntegrityError):
        FileSystemTrustedFixtureMaterializer(Workspace(tmp_path)).materialize("sbx_1", broken)
    assert not root.exists() or not list(root.iterdir())


def test_declared_json_output_is_collected_and_undeclared_is_rejected(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path)
    output = tmp_path / "sbx_1" / "output"
    (output / "result.json").write_text('{"rows": 2}', encoding="utf-8")
    collector = SafeVerificationOutputCollector(workspace)
    evidence = collector.collect(_session(), _plan(_step()), _step(), "sbx_1")
    assert evidence[0].relative_path == "result.json"
    assert dict(evidence[0].provenance)["structural_validation"] == "PENDING"
    (output / "unexpected.txt").write_text("no", encoding="utf-8")
    with pytest.raises(VerificationIntegrityError, match="UNDECLARED_OUTPUT"):
        collector.collect(_session(), _plan(_step()), _step(), "sbx_1")


def test_output_symlink_is_rejected(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path)
    output = tmp_path / "sbx_1" / "output"
    (output / "result.json").symlink_to("/etc/passwd")
    with pytest.raises(VerificationIntegrityError):
        SafeVerificationOutputCollector(workspace).collect(
            _session(), _plan(_step()), _step(), "sbx_1"
        )


def test_cli_smoke_fixture_is_an_empty_platform_marker(tmp_path: Path) -> None:
    registry = golden_verification_registry()
    fixture = next(item for item in registry.fixtures if item.fixture_id == "fixture_cli_smoke")
    evidence = FileSystemTrustedFixtureMaterializer(Workspace(tmp_path)).materialize(
        "sbx_1", fixture
    )
    assert evidence.fixture_id == "fixture_cli_smoke"
    assert evidence.size_bytes == 0
    assert evidence.digest == fixture.content_digest
