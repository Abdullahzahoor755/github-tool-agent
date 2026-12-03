from __future__ import annotations

from types import SimpleNamespace

from github_tool_agent.application.services.verification_orchestrator import (
    VerificationPlanMaterializer,
)
from github_tool_agent.application.services.verification_registry import (
    SMOKE_ARGV_CANDIDATES,
    golden_verification_registry,
)
from github_tool_agent.domain.verification.models import (
    VerificationInterface,
    VerificationStepType,
)
from tests.phase4.test_verification_environment import DIGEST, session


def materialize(pack):
    return VerificationPlanMaterializer().materialize(
        session(),
        SimpleNamespace(digest=DIGEST, source_digest=DIGEST),
        (SimpleNamespace(digest=DIGEST),),
        (SimpleNamespace(capability_id="cap_1", inspection_version="inspection-v1"),),
        pack,
        "SMOKE_ARGS_RUN",
        "TRUSTED_RUNTIME_LAUNCHER",
        DIGEST,
        "agent-v1",
    )


def test_general_cli_pack_materializes_only_safe_help_probes() -> None:
    pack = golden_verification_registry().resolve_pack(
        "OCR_TEXT_EXTRACTION", VerificationInterface.CLI
    )
    plan = materialize(pack)
    assert plan.pack_id == "CLI_SMOKE"
    assert plan.pack_version == "v1"
    assert [step.argv for step in plan.steps] == list(SMOKE_ARGV_CANDIDATES)
    assert [step.step_type for step in plan.steps] == [VerificationStepType.STARTUP_PROBE] * 3
    assert all(step.failure_policy == "FALLBACK_ALTERNATIVE" for step in plan.steps)
    assert all(step.expected_exit_codes == (0,) for step in plan.steps)
    assert all(step.validators == ("CLI_HELP_BOUNDED", "CLI_USAGE_TEXT") for step in plan.steps)


def test_specialized_pack_keeps_capability_and_negative_steps() -> None:
    pack = golden_verification_registry().resolve_pack(
        "DATA_CSV_TO_JSON", VerificationInterface.CLI
    )
    plan = materialize(pack)
    assert plan.pack_id == "CSV_TO_JSON"
    assert [step.step_type for step in plan.steps] == [
        VerificationStepType.INTERFACE_PROBE,
        VerificationStepType.STARTUP_PROBE,
        VerificationStepType.CAPABILITY_TEST,
        VerificationStepType.NEGATIVE_TEST,
    ]
    assert all(step.failure_policy != "FALLBACK_ALTERNATIVE" for step in plan.steps)
