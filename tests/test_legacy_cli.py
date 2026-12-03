from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace

from typer.testing import CliRunner

from github_tool_agent.application.commands.acquisition import InitializeAcquisitionCommand
from github_tool_agent.application.commands.discovery import (
    DiscoverAcquireInspectToolCommand,
    InspectSourceCommand,
)
from github_tool_agent.application.commands.repository_acquisition import (
    AcquireRepositoryCommand,
    ResolveRepositoryCommand,
    VerifySourceCommand,
)
from github_tool_agent.domain.shared.errors import ConfigurationError
from github_tool_agent.infrastructure.persistence.sqlalchemy import (
    phase2_repositories,
    phase3_repositories,
)
from github_tool_agent.interfaces.cli import main

runner = CliRunner()
ACQUISITION_ID = "acq_" + "1" * 32
TOOL_ID = "tool_" + "2" * 32
CORRELATION_ID = "cor_" + "3" * 32


class _Session:
    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        return None


class _SessionFactory:
    def __call__(self) -> _Session:
        return _Session()


class _Initializer:
    def __init__(self) -> None:
        self.commands: list[InitializeAcquisitionCommand] = []
        self.ids = SimpleNamespace(new_correlation_id=lambda: SimpleNamespace(value=CORRELATION_ID))

    def __call__(self, command: InitializeAcquisitionCommand) -> SimpleNamespace:
        self.commands.append(command)
        return SimpleNamespace(
            acquisition_id=ACQUISITION_ID,
            repository_url=command.repository_url,
            stage="REQUESTED",
            correlation_id=CORRELATION_ID,
            requested_at=datetime(2026, 1, 2, tzinfo=UTC),
        )


class _CommandResult:
    __slots__ = ("acquisition_id", "operation", "status")

    def __init__(self, operation: str) -> None:
        self.acquisition_id = ACQUISITION_ID
        self.operation = operation
        self.status = "SUCCEEDED"


def test_database_upgrade_uses_configured_database(monkeypatch) -> None:
    observed: dict[str, object] = {}

    class FakeConfig:
        def __init__(self, path: str) -> None:
            observed["path"] = path

        def set_main_option(self, key: str, value: str) -> None:
            observed[key] = value

    monkeypatch.setattr(main, "Config", FakeConfig)
    monkeypatch.setattr(
        main.command,
        "upgrade",
        lambda config, revision: observed.update(config=config, revision=revision),
    )
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(settings=SimpleNamespace(database_url="sqlite:///managed.db")),
    )

    result = runner.invoke(main.app, ["db", "upgrade"])

    assert result.exit_code == 0
    assert "Database upgraded" in result.stdout
    assert observed == {
        "path": "migrations.ini",
        "sqlalchemy.url": "sqlite:///managed.db",
        "config": observed["config"],
        "revision": "head",
    }


def test_acquisition_workflow_commands_dispatch_typed_requests(monkeypatch) -> None:
    initializer = _Initializer()
    calls: list[object] = []

    def resolve(command: ResolveRepositoryCommand) -> _CommandResult:
        calls.append(command)
        return _CommandResult("resolved")

    def acquire(command: AcquireRepositoryCommand) -> _CommandResult:
        calls.append(command)
        return _CommandResult("acquired")

    def verify(command: VerifySourceCommand) -> None:
        calls.append(command)

    container = SimpleNamespace(
        initialize_acquisition=initializer,
        resolve_repository=resolve,
        acquire_repository=acquire,
        verify_source=verify,
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    created = runner.invoke(
        main.app,
        ["acquisition", "create", "https://github.com/example/tool", "--json"],
    )
    resolved = runner.invoke(
        main.app,
        ["acquisition", "resolve", ACQUISITION_ID, "--ref", "v1.2.3", "--json"],
    )
    acquired = runner.invoke(
        main.app,
        ["acquisition", "acquire", ACQUISITION_ID, "--retain-failed", "--json"],
    )
    completed = runner.invoke(
        main.app,
        [
            "acquisition",
            "run",
            "https://github.com/example/another-tool",
            "--ref",
            "main",
            "--json",
        ],
    )
    verified = runner.invoke(main.app, ["source", "verify", "src_" + "4" * 32])

    assert all(
        result.exit_code == 0 for result in (created, resolved, acquired, completed, verified)
    )
    assert json.loads(created.stdout)["stage"] == "REQUESTED"
    assert json.loads(resolved.stdout)["operation"] == "resolved"
    assert json.loads(acquired.stdout)["operation"] == "acquired"
    assert json.loads(completed.stdout)["operation"] == "acquired"
    assert "Source integrity verified" in verified.stdout
    assert len(initializer.commands) == 2
    assert isinstance(calls[0], ResolveRepositoryCommand)
    assert calls[0].requested_reference == "v1.2.3"
    assert isinstance(calls[1], AcquireRepositoryCommand)
    assert isinstance(calls[2], ResolveRepositoryCommand)
    assert calls[2].requested_reference == "main"
    assert isinstance(calls[3], AcquireRepositoryCommand)
    assert isinstance(calls[4], VerifySourceCommand)


def test_acquisition_failure_uses_safe_error_contract(monkeypatch) -> None:
    def fail(_command: InitializeAcquisitionCommand) -> None:
        raise ConfigurationError("safe configuration detail")

    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(initialize_acquisition=fail),
    )

    result = runner.invoke(
        main.app,
        ["acquisition", "create", "https://github.com/example/tool"],
    )

    assert result.exit_code == 1
    assert "CONFIGURATION_ERROR" in result.stdout
    assert "safe configuration detail" in result.stdout


def test_legacy_mutation_failures_share_the_safe_error_contract(monkeypatch) -> None:
    class FailingInitializer:
        ids = SimpleNamespace(new_correlation_id=lambda: SimpleNamespace(value=CORRELATION_ID))

        def __call__(self, _command: InitializeAcquisitionCommand) -> None:
            raise ConfigurationError("safe legacy failure")

    def fail(_command: object) -> None:
        raise ConfigurationError("safe legacy failure")

    container = SimpleNamespace(
        initialize_acquisition=FailingInitializer(),
        resolve_repository=fail,
        acquire_repository=fail,
        verify_source=fail,
        discover_tool=fail,
        inspect_source=fail,
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    results = (
        runner.invoke(main.app, ["acquisition", "resolve", ACQUISITION_ID]),
        runner.invoke(main.app, ["acquisition", "acquire", ACQUISITION_ID]),
        runner.invoke(main.app, ["acquisition", "run", "https://github.com/example/tool"]),
        runner.invoke(main.app, ["source", "verify", "src_" + "4" * 32]),
        runner.invoke(main.app, ["discover", "safe formatter"]),
        runner.invoke(main.app, ["inspect", "source", "src_" + "4" * 32]),
    )

    assert all(result.exit_code == 1 for result in results)
    assert all("CONFIGURATION_ERROR" in result.stdout for result in results)
    assert all("safe legacy failure" in result.stdout for result in results)


def test_resolve_serializes_mapping_backed_results(monkeypatch) -> None:
    initializer = _Initializer()
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(
            initialize_acquisition=initializer,
            resolve_repository=lambda _command: SimpleNamespace(
                acquisition_id=ACQUISITION_ID,
                operation="resolved-from-mapping",
            ),
        ),
    )

    result = runner.invoke(
        main.app,
        ["acquisition", "resolve", ACQUISITION_ID, "--json"],
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout)["operation"] == "resolved-from-mapping"


def test_phase_one_and_two_registry_read_commands(monkeypatch) -> None:
    now = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    acquisition = SimpleNamespace(
        acquisition_id=ACQUISITION_ID,
        requested_repository_url="https://github.com/example/tool",
        stage=SimpleNamespace(value="ACQUIRED"),
        requester_identity="cli-user",
        correlation_id=CORRELATION_ID,
    )
    acquisition_repo = SimpleNamespace(get_by_id=lambda _identifier: acquisition)
    tools = [
        SimpleNamespace(
            tool_id=TOOL_ID,
            name="example-tool",
            status=SimpleNamespace(value="PENDING_VERIFICATION"),
            repository_url="https://github.com/example/tool",
            commit_sha="5" * 40,
            risk=SimpleNamespace(value="LOW"),
        )
    ]
    tool_repo = SimpleNamespace(
        list_by_status=lambda: tools,
        get_by_id=lambda _identifier: tools[0],
    )
    evidence_repo = SimpleNamespace(
        list_by_acquisition=lambda _identifier: [
            SimpleNamespace(
                evidence_type="REFERENCE_RESOLVED",
                outcome="PASSED",
                timestamp=now,
                error_code=None,
            )
        ]
    )
    source_repo = SimpleNamespace(
        list_all=lambda: [
            SimpleNamespace(
                artifact_id="src_" + "4" * 32,
                content_digest="sha256:" + "6" * 64,
                integrity_status=SimpleNamespace(value="VERIFIED"),
            )
        ]
    )
    monkeypatch.setattr(main, "SqlAlchemyAcquisitionRepository", lambda _session: acquisition_repo)
    monkeypatch.setattr(main, "SqlAlchemyRegisteredToolRepository", lambda _session: tool_repo)
    monkeypatch.setattr(
        phase2_repositories,
        "SqlAlchemyAcquisitionEvidenceRepository",
        lambda _session: evidence_repo,
    )
    monkeypatch.setattr(
        phase2_repositories,
        "SqlAlchemySourceArtifactRepository",
        lambda _session: source_repo,
    )
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(session_factory=_SessionFactory()),
    )

    shown = runner.invoke(main.app, ["acquisition", "show", ACQUISITION_ID, "--json"])
    evidence_json = runner.invoke(main.app, ["acquisition", "evidence", ACQUISITION_ID, "--json"])
    evidence_table = runner.invoke(main.app, ["acquisition", "evidence", ACQUISITION_ID])
    source_json = runner.invoke(main.app, ["source", "list", "--json"])
    source_table = runner.invoke(main.app, ["source", "list"])
    tools_json = runner.invoke(main.app, ["tools", "list", "--json"])
    tools_table = runner.invoke(main.app, ["tools", "list"])
    tool = runner.invoke(main.app, ["tools", "show", TOOL_ID, "--json"])

    assert all(
        result.exit_code == 0
        for result in (
            shown,
            evidence_json,
            evidence_table,
            source_json,
            source_table,
            tools_json,
            tools_table,
            tool,
        )
    )
    assert json.loads(shown.stdout)["stage"] == "ACQUIRED"
    assert json.loads(evidence_json.stdout)[0]["type"] == "REFERENCE_RESOLVED"
    assert "REFERENCE_RESOLVED" in evidence_table.stdout
    assert json.loads(source_json.stdout)[0]["integrity"] == "VERIFIED"
    assert "VERIFIED" in source_table.stdout
    assert json.loads(tools_json.stdout)[0]["name"] == "example-tool"
    assert "PENDING_VERIFICATION" in tools_table.stdout
    assert json.loads(tool.stdout)["risk"] == "LOW"


def test_discovery_and_inspection_commands_expose_results(monkeypatch) -> None:
    initializer = _Initializer()
    calls: list[object] = []
    discovery = SimpleNamespace(
        discovery_id="dsc_" + "7" * 32,
        state=SimpleNamespace(value="COMPLETED"),
        original_request="safe json formatter",
        discovered_candidate_count=1,
        selected_candidate_id="can_" + "8" * 32,
        final_recommendation="SELECTED",
    )
    candidate = SimpleNamespace(
        candidate_id="can_" + "8" * 32,
        full_name="example/tool",
        stars=321,
        license_identifier="Apache-2.0",
    )
    discovery_repo = SimpleNamespace(
        get_by_id=lambda _identifier: discovery,
        list_candidates=lambda _identifier: [candidate],
    )
    report = SimpleNamespace(
        report_id="ins_" + "9" * 32,
        primary_language="Python",
        classification=SimpleNamespace(value="LIBRARY"),
        risk=SimpleNamespace(level=SimpleNamespace(value="LOW")),
        recommendation=SimpleNamespace(value="APPROVE"),
        findings=(
            SimpleNamespace(
                rule_id="EXEC_CALL",
                severity=SimpleNamespace(value="MEDIUM"),
                path="src/tool.py",
                line=12,
                redacted_evidence="exec(<redacted>)",
            ),
        ),
        capabilities=(
            SimpleNamespace(
                capability_id="cap-json",
                name="JSON formatting",
                confidence=0.95,
            ),
        ),
    )
    inspection_repo = SimpleNamespace(get_by_id=lambda _identifier: report)

    def discover(command: DiscoverAcquireInspectToolCommand) -> _CommandResult:
        calls.append(command)
        return _CommandResult("discovered")

    def inspect(command: InspectSourceCommand) -> SimpleNamespace:
        calls.append(command)
        return report

    monkeypatch.setattr(
        phase3_repositories,
        "SqlAlchemyDiscoveryRepository",
        lambda _session: discovery_repo,
    )
    monkeypatch.setattr(
        phase3_repositories,
        "SqlAlchemyInspectionRepository",
        lambda _session: inspection_repo,
    )
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(
            initialize_acquisition=initializer,
            discover_tool=discover,
            inspect_source=inspect,
            session_factory=_SessionFactory(),
        ),
    )

    discovered = runner.invoke(
        main.app,
        [
            "discover",
            "safe json formatter",
            "--max-candidates",
            "7",
            "--shortlist-size",
            "2",
            "--json",
        ],
    )
    discovery_json = runner.invoke(
        main.app, ["discovery", "show", discovery.discovery_id, "--json"]
    )
    candidates_json = runner.invoke(
        main.app, ["discovery", "candidates", discovery.discovery_id, "--json"]
    )
    candidates_table = runner.invoke(main.app, ["discovery", "candidates", discovery.discovery_id])
    explained = runner.invoke(main.app, ["discovery", "explain", discovery.discovery_id])
    inspected = runner.invoke(main.app, ["inspect", "source", "src_" + "4" * 32, "--json"])
    report_json = runner.invoke(main.app, ["inspect", "show", report.report_id, "--json"])
    findings = runner.invoke(main.app, ["inspect", "findings", report.report_id])
    capabilities = runner.invoke(main.app, ["inspect", "capabilities", report.report_id])

    assert all(
        result.exit_code == 0
        for result in (
            discovered,
            discovery_json,
            candidates_json,
            candidates_table,
            explained,
            inspected,
            report_json,
            findings,
            capabilities,
        )
    )
    assert json.loads(discovered.stdout)["operation"] == "discovered"
    assert isinstance(calls[0], DiscoverAcquireInspectToolCommand)
    assert calls[0].maximum_candidates == 7
    assert calls[0].shortlist_size == 2
    assert json.loads(discovery_json.stdout)["candidate_count"] == 1
    assert json.loads(candidates_json.stdout)[0]["stars"] == 321
    assert "example/tool" in candidates_table.stdout
    assert "Selected" in explained.stdout
    assert isinstance(calls[1], InspectSourceCommand)
    assert json.loads(inspected.stdout)["recommendation"] == "APPROVE"
    assert json.loads(report_json.stdout)["classification"] == "LIBRARY"
    assert "exec(<redacted>)" in findings.stdout
    assert "JSON formatting" in capabilities.stdout


def test_missing_registry_records_are_reported_as_usage_errors(monkeypatch) -> None:
    empty = SimpleNamespace(
        get_by_id=lambda _identifier: None,
        list_candidates=lambda _identifier: [],
    )
    monkeypatch.setattr(main, "SqlAlchemyAcquisitionRepository", lambda _session: empty)
    monkeypatch.setattr(main, "SqlAlchemyRegisteredToolRepository", lambda _session: empty)
    monkeypatch.setattr(
        phase3_repositories,
        "SqlAlchemyDiscoveryRepository",
        lambda _session: empty,
    )
    monkeypatch.setattr(
        phase3_repositories,
        "SqlAlchemyInspectionRepository",
        lambda _session: empty,
    )
    monkeypatch.setattr(
        main,
        "build_container",
        lambda: SimpleNamespace(session_factory=_SessionFactory()),
    )

    results = (
        runner.invoke(main.app, ["acquisition", "show", ACQUISITION_ID]),
        runner.invoke(main.app, ["tools", "show", TOOL_ID]),
        runner.invoke(main.app, ["discovery", "show", "missing"]),
        runner.invoke(main.app, ["inspect", "show", "missing"]),
        runner.invoke(main.app, ["inspect", "findings", "missing"]),
        runner.invoke(main.app, ["inspect", "capabilities", "missing"]),
    )

    assert all(result.exit_code == 2 for result in results)
    assert "Acquisition was not found" in results[0].output
    assert "Tool was not found" in results[1].output
    assert "Discovery was not found" in results[2].output
    assert all("Inspection report was not found" in result.output for result in results[3:])

    invalid_identifier = runner.invoke(main.app, ["acquisition", "show", "invalid"])
    assert invalid_identifier.exit_code == 1
    assert "DOMAIN_ERROR" in invalid_identifier.stdout
    assert "Invalid acquisition ID" in invalid_identifier.stdout


def test_catalog_list_explains_empty_catalog_with_pending_failures(monkeypatch) -> None:
    from github_tool_agent.application.queries.tool_status import (
        CatalogEmptyState,
        ToolStatusView,
    )

    state = CatalogEmptyState(
        registered_tools=0,
        pending_tools=1,
        failed_tools=0,
        blocked_tools=1,
        pending=(
            ToolStatusView(
                tool_id="tool_pending",
                name="json-formatter-cli",
                status="APPROVED_FOR_BUILD",
                risk="LOW",
                failure_reason="SANDBOX_POLICY_BLOCKED",
            ),
        ),
    )
    container = SimpleNamespace(
        catalog_queries=SimpleNamespace(list_tools=lambda: ()),
        tool_status_queries=SimpleNamespace(catalog_empty_state=lambda: state),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    result = runner.invoke(main.app, ["catalog", "list", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["count"] == 0
    assert "not yet registered" in payload["message"]
    assert payload["pending"][0]["failure_reason"] == "SANDBOX_POLICY_BLOCKED"


def test_catalog_list_renders_pending_table(monkeypatch) -> None:
    from github_tool_agent.application.queries.tool_status import (
        CatalogEmptyState,
        ToolStatusView,
    )

    state = CatalogEmptyState(
        registered_tools=0,
        pending_tools=1,
        failed_tools=1,
        blocked_tools=0,
        pending=(
            ToolStatusView(
                tool_id="tool_failed",
                name="yj",
                status="BUILD_FAILED",
                risk="LOW",
                failure_reason="BUILD_POLICY_ERROR",
            ),
        ),
    )
    container = SimpleNamespace(
        catalog_queries=SimpleNamespace(list_tools=lambda: ()),
        tool_status_queries=SimpleNamespace(catalog_empty_state=lambda: state),
    )
    monkeypatch.setattr(main, "build_container", lambda: container)

    result = runner.invoke(main.app, ["catalog", "list"])

    assert result.exit_code == 0
    assert "No verified tools" in result.stdout
    assert "yj" in result.stdout
    assert "BUILD_POLICY_ERROR" in result.stdout
