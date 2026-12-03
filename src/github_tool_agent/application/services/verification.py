from __future__ import annotations

from dataclasses import dataclass

from github_tool_agent.domain.build.lifecycle import BuildState
from github_tool_agent.domain.build.models import (
    ArtifactVerificationState,
    BuildArtifact,
    BuildCacheEntry,
    BuildJob,
    BuildPlan,
    CacheVerificationState,
)
from github_tool_agent.domain.inspection.models import InspectionReport
from github_tool_agent.domain.verification.errors import VerificationIntegrityError
from github_tool_agent.domain.verification.models import (
    CapabilityClaim,
    InterfaceDetection,
    VerificationInterface,
)


@dataclass(frozen=True, slots=True)
class BuildIntegrityEvidence:
    build_job_id: str
    plan_digest: str
    artifact_digests: tuple[str, ...]
    source_digest: str
    policy_version: str


class BuildIntegrityGate:
    """Revalidate persisted Phase 4.2 evidence without repairing or rebuilding it."""

    def validate(
        self,
        job: BuildJob,
        plan: BuildPlan,
        artifacts: tuple[BuildArtifact, ...],
        cache_entries: tuple[BuildCacheEntry, ...] = (),
    ) -> BuildIntegrityEvidence:
        if job.state is not BuildState.SUCCEEDED:
            raise VerificationIntegrityError("BUILD_NOT_SUCCESSFUL")
        if job.plan_id != plan.plan_id or job.source_digest != plan.source_digest:
            raise VerificationIntegrityError("BUILD_PLAN_INTEGRITY_FAILED")
        if not artifacts:
            raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED")
        expected = {
            "base_image_digest": plan.base_image_digest,
            "plan_digest": plan.digest,
            "source_artifact_id": job.source_artifact_id,
            "source_digest": plan.source_digest,
        }
        for artifact in artifacts:
            if (
                artifact.job_id != job.job_id
                or not artifact.structurally_verified
                or artifact.verification_state is not ArtifactVerificationState.VERIFIED
                or dict(artifact.provenance) != expected
            ):
                raise VerificationIntegrityError("ARTIFACT_INTEGRITY_FAILED")
        if any(
            entry.verification_state is not CacheVerificationState.VERIFIED
            for entry in cache_entries
        ):
            raise VerificationIntegrityError("CACHE_EVIDENCE_INVALID")
        return BuildIntegrityEvidence(
            job.job_id,
            plan.digest,
            tuple(sorted(item.digest for item in artifacts)),
            plan.source_digest,
            plan.policy_version,
        )


class CapabilityClaimNormalizer:
    """Translate Phase 3 structured evidence; repository marketing text is insufficient."""

    def normalize(self, report: InspectionReport) -> tuple[CapabilityClaim, ...]:
        claims = []
        for capability in report.capabilities:
            strong_entrypoints = tuple(
                sorted(
                    item.source_evidence
                    for item in report.entrypoints
                    if not item.from_documentation and not item.shell_required
                )
            )
            evidence = tuple(sorted(set(capability.evidence)))
            if not evidence or not strong_entrypoints:
                continue
            claims.append(
                CapabilityClaim(
                    capability.capability_id,
                    capability.name.upper().replace("-", "_").replace(" ", "_"),
                    tuple(sorted(capability.input_types)),
                    tuple(sorted(capability.output_types)),
                    tuple(sorted(capability.interface_types)),
                    strong_entrypoints,
                    (),
                    (),
                    (("description", capability.description[:500]),),
                    evidence,
                    round(capability.confidence * 100),
                    report.scanner_version,
                )
            )
        return tuple(sorted(claims, key=lambda item: item.capability_id))


class InterfaceDetector:
    _INTERFACES = {
        "CLI": VerificationInterface.CLI,
        "COMMAND_LINE": VerificationInterface.CLI,
        "PYTHON_MODULE": VerificationInterface.PYTHON_MODULE,
        "PYTHON_CONSOLE_SCRIPT": VerificationInterface.PYTHON_CONSOLE_SCRIPT,
        "NODE_CLI": VerificationInterface.NODE_CLI,
        "JAVA_EXECUTABLE_JAR": VerificationInterface.JAVA_EXECUTABLE_JAR,
        "NATIVE_EXECUTABLE": VerificationInterface.NATIVE_EXECUTABLE,
        "STDIN_STDOUT": VerificationInterface.STDIN_STDOUT_PROCESS,
        "LOCAL_HTTP_API": VerificationInterface.LOCAL_HTTP_SERVICE,
        "HTTP": VerificationInterface.LOCAL_HTTP_SERVICE,
        "LIBRARY": VerificationInterface.TRUSTED_LIBRARY_HARNESS,
    }
    _INVOCATIONS = {
        VerificationInterface.CLI: "STDIN_STDOUT_RUN",
        VerificationInterface.PYTHON_MODULE: "PYTHON_MODULE_RUN",
        VerificationInterface.PYTHON_CONSOLE_SCRIPT: "PYTHON_CONSOLE_SCRIPT_RUN",
        VerificationInterface.NODE_CLI: "NODE_CLI_RUN",
        VerificationInterface.JAVA_EXECUTABLE_JAR: "JAVA_JAR_RUN",
        VerificationInterface.NATIVE_EXECUTABLE: "NATIVE_BINARY_RUN",
        VerificationInterface.STDIN_STDOUT_PROCESS: "STDIN_STDOUT_RUN",
        VerificationInterface.LOCAL_HTTP_SERVICE: "LOCAL_HTTP_SERVICE_RUN",
        VerificationInterface.TRUSTED_LIBRARY_HARNESS: "PYTHON_LIBRARY_HARNESS",
    }

    def detect(self, claims: tuple[CapabilityClaim, ...]) -> InterfaceDetection:
        detected = {
            self._INTERFACES[value.upper()]
            for claim in claims
            for value in claim.interface_evidence
            if value.upper() in self._INTERFACES
        }
        if len(detected) != 1:
            return InterfaceDetection(
                None,
                0,
                (),
                (),
                tuple(sorted(item.value for item in detected)),
                ("SUPPORTED_INTERFACE_NOT_UNAMBIGUOUS",),
            )
        interface = next(iter(detected))
        confidence = min(claim.confidence for claim in claims) if claims else 0
        evidence = tuple(sorted({item for claim in claims for item in claim.entry_point_evidence}))
        return InterfaceDetection(
            interface,
            confidence,
            evidence,
            (self._INVOCATIONS[interface],),
        )
