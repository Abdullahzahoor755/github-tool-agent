from datetime import UTC, datetime

import pytest

from github_tool_agent.domain.shared.value_objects import CorrelationId, Timestamp
from github_tool_agent.domain.verification.errors import InvalidVerificationTransition
from github_tool_agent.domain.verification.lifecycle import VerificationState
from github_tool_agent.domain.verification.models import (
    FindingSeverity,
    VerificationInterface,
    VerificationPlan,
    VerificationRecommendation,
    VerificationSession,
    VerificationStep,
    VerificationStepType,
)
from github_tool_agent.domain.verification.scoring import (
    VerificationScorer,
    recommend,
)

NOW = Timestamp(datetime(2026, 1, 1, tzinfo=UTC))
DIGEST = "sha256:" + "a" * 64


def session() -> VerificationSession:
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
        "idem-1",
        "tester",
        CorrelationId("cor_" + "1" * 32),
        NOW,
        NOW,
    )


def test_lifecycle_rejects_skips_and_terminal_mutation() -> None:
    item = session()
    with pytest.raises(InvalidVerificationTransition):
        item.transition(VerificationState.PLANNING, NOW, "bad")
    item.transition(VerificationState.VALIDATING_BUILD, NOW, "VerificationBuildValidationStarted")
    item.fail(VerificationState.POLICY_BLOCKED, "INTEGRITY", "blocked", NOW)
    with pytest.raises(InvalidVerificationTransition):
        item.transition(VerificationState.ANALYZING_CAPABILITY, NOW, "bad")


def test_verification_plan_digest_is_canonical_and_ignores_plan_identifier() -> None:
    step = VerificationStep(
        "step_probe",
        VerificationStepType.INTERFACE_PROBE,
        "NATIVE_BINARY_RUN",
        ("/workspace/artifacts/tool", "--help"),
        "/workspace/run",
        (),
        ("probe.json",),
        ("LANG",),
        "NONE",
        "ARTIFACTS_READ_ONLY",
        "NO_CHILDREN",
        1,
        1024,
        2,
        1024,
        1024,
        5,
        2,
        (0,),
        ("json-v1",),
        "FAIL_SESSION",
    )
    values = dict(
        schema_version=1,
        tool_id="tool_1",
        build_job_id="bld_1",
        build_plan_digest=DIGEST,
        build_artifact_digests=(DIGEST,),
        source_digest=DIGEST,
        inspection_version="inspection-v1",
        capability_claim_ids=("cap_1",),
        detected_interface=VerificationInterface.NATIVE_EXECUTABLE,
        invocation_adapter="native-v1",
        executable_identity="NATIVE_BINARY_RUN",
        pack_id="pack_1",
        pack_version="v1",
        fixture_versions=(("fixture_1", "v1"),),
        steps=(step,),
        expected_outputs=("probe.json",),
        structural_validators=("json-v1",),
        semantic_validators=("capability-v1",),
        security_observations=("process-v1",),
        filesystem_policy="verification-fs-v1",
        process_policy="verification-process-v1",
        network_policy="none-v1",
        resource_limits=(("memory", 1024),),
        total_timeout_seconds=30,
        determinism_run_count=2,
        scoring_policy_version="score-v1",
        runtime_image_digest=DIGEST,
        security_policy_version="security-v1",
        agent_version="agent-v1",
        architecture="amd64",
        approval_required=False,
    )
    assert (
        VerificationPlan(plan_id="vplan_1", **values).digest
        == VerificationPlan(plan_id="vplan_2", **values).digest
    )


def test_scoring_separates_confidence_and_quarantines_critical_findings() -> None:
    scorer = VerificationScorer((("capability", 70), ("security", 30)))
    scores = scorer.score({"capability": 100, "security": 90}, 55)
    assert scores.functional == 97
    assert scores.confidence == 55
    assert (
        recommend(scores, (FindingSeverity.CRITICAL,), 80, 80, True)
        is VerificationRecommendation.QUARANTINED
    )
