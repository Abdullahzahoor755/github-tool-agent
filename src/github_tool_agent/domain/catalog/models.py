"""Immutable internal catalog records for successfully verified artifacts."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from enum import StrEnum

from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import Timestamp

_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
_RESERVED = frozenset(
    {
        "system",
        "admin",
        "root",
        "internal",
        "docker",
        "shell",
        "bash",
        "host",
        "runtime",
        "registry",
    }
)


class CatalogStatus(StrEnum):
    REGISTERED_INACTIVE = "REGISTERED_INACTIVE"
    REVOKED = "REVOKED"
    SUPERSEDED = "SUPERSEDED"


def normalize_tool_name(value: str) -> tuple[str, str]:
    canonical = unicodedata.normalize("NFKC", value).strip()
    if not canonical or len(canonical) > 80 or any(ord(char) < 32 for char in canonical):
        raise DomainError("TOOL_NAME_INVALID")
    if "/" in canonical or "\\" in canonical:
        raise DomainError("TOOL_NAME_INVALID")
    normalized = re.sub(r"[_.\s-]+", "-", canonical.casefold())
    if not _NAME.fullmatch(normalized):
        raise DomainError("TOOL_NAME_INVALID")
    if normalized in _RESERVED:
        raise DomainError("TOOL_NAME_RESERVED")
    return canonical, normalized


@dataclass(frozen=True, slots=True)
class Tool:
    tool_id: str
    owner_id: str
    source_identity: str
    canonical_name: str
    normalized_name: str
    created_at: Timestamp
    revision: int = 1

    def __post_init__(self) -> None:
        canonical, normalized = normalize_tool_name(self.canonical_name)
        if (
            not self.owner_id
            or len(self.owner_id) > 200
            or self.normalized_name != normalized
            or self.revision < 1
            or not self.source_identity
            or canonical != self.canonical_name
        ):
            raise DomainError("CATALOG_TOOL_INTEGRITY_FAILED")


@dataclass(frozen=True, slots=True)
class ToolVersion:
    tool_version_id: str
    tool_id: str
    version_number: int
    artifact_id: str
    artifact_digest: str
    build_job_id: str
    source_snapshot_id: str
    verification_session_id: str
    verification_report_id: str
    verification_report_digest: str
    verification_plan_id: str
    verification_plan_version: str
    registered_at: Timestamp
    status: CatalogStatus = CatalogStatus.REGISTERED_INACTIVE
    schema_version: int = 1

    def __post_init__(self) -> None:
        if (
            not self.tool_id
            or self.version_number <= 0
            or self.status is not CatalogStatus.REGISTERED_INACTIVE
            or self.schema_version != 1
            or any(
                _DIGEST.fullmatch(value) is None
                for value in (self.artifact_digest, self.verification_report_digest)
            )
        ):
            raise DomainError("CATALOG_VERSION_INTEGRITY_FAILED")


@dataclass(frozen=True, slots=True)
class RegistrationEvidence:
    registration_id: str
    request_id: str
    tool_id: str
    tool_version_id: str
    verification_session_id: str
    verification_report_id: str
    verification_report_digest: str
    artifact_id: str
    artifact_digest: str
    build_job_id: str
    source_snapshot_id: str
    owner_id: str
    policy_version: str
    registered_at: Timestamp

    def __post_init__(self) -> None:
        if (
            self.policy_version != "catalog-v1"
            or not self.request_id
            or any(
                not value
                for value in (
                    self.tool_id,
                    self.tool_version_id,
                    self.artifact_id,
                    self.build_job_id,
                    self.source_snapshot_id,
                )
            )
            or any(
                _DIGEST.fullmatch(value) is None
                for value in (self.artifact_digest, self.verification_report_digest)
            )
        ):
            raise DomainError("REGISTRATION_EVIDENCE_INTEGRITY_FAILED")

    @property
    def digest(self) -> str:
        data = asdict(self)
        data.pop("registration_id")
        data["registered_at"] = self.registered_at.value.isoformat()
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return "sha256:" + hashlib.sha256(encoded.encode()).hexdigest()
