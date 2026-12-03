from dataclasses import dataclass

from github_tool_agent.domain.verification.errors import VerificationPolicyError
from github_tool_agent.domain.verification.models import (
    FindingSeverity,
    VerificationRecommendation,
)


@dataclass(frozen=True, slots=True)
class VerificationScores:
    functional: int
    confidence: int


class VerificationScorer:
    def __init__(self, weights: tuple[tuple[str, int], ...]) -> None:
        if sum(weight for _, weight in weights) != 100 or any(weight < 0 for _, weight in weights):
            raise VerificationPolicyError("Verification scoring weights must total 100 percent.")
        self.weights = weights

    def score(self, dimensions: dict[str, int], confidence: int) -> VerificationScores:
        if any(not 0 <= value <= 100 for value in (*dimensions.values(), confidence)):
            raise VerificationPolicyError("Verification dimensions must be between zero and 100.")
        functional = sum(dimensions.get(name, 0) * weight for name, weight in self.weights) // 100
        return VerificationScores(functional, confidence)


def recommend(
    scores: VerificationScores,
    severities: tuple[FindingSeverity, ...],
    minimum_score: int,
    minimum_confidence: int,
    core_capability_passed: bool,
) -> VerificationRecommendation:
    if FindingSeverity.CRITICAL in severities:
        return VerificationRecommendation.QUARANTINED
    if not core_capability_passed or FindingSeverity.HIGH in severities:
        return VerificationRecommendation.FAILED_VERIFICATION
    if scores.functional >= minimum_score and scores.confidence >= minimum_confidence:
        return VerificationRecommendation.VERIFIED
    if scores.functional >= minimum_score:
        return VerificationRecommendation.CONDITIONALLY_VERIFIED
    return VerificationRecommendation.MANUAL_REVIEW_REQUIRED
