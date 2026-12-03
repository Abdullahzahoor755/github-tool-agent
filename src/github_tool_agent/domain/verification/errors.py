from github_tool_agent.domain.shared.errors import DomainError


class VerificationError(DomainError):
    code = "VERIFICATION_ERROR"


class InvalidVerificationTransition(VerificationError):
    code = "INVALID_VERIFICATION_TRANSITION"


class VerificationPolicyError(VerificationError):
    code = "VERIFICATION_POLICY_INVALID"


class VerificationIntegrityError(VerificationError):
    code = "VERIFICATION_INTEGRITY_FAILED"


class VerificationNotFoundError(VerificationError):
    code = "VERIFICATION_NOT_FOUND"


class VerificationPreparationCancelled(VerificationPolicyError):
    code = "VERIFICATION_PREPARATION_CANCELLED"
