from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from github_tool_agent.domain.catalog.models import RegistrationEvidence, Tool, ToolVersion


@dataclass(frozen=True, slots=True)
class CatalogRegistration:
    tool: Tool
    version: ToolVersion
    evidence: RegistrationEvidence


@dataclass(frozen=True, slots=True)
class CatalogToolIdentity:
    tool_id: str
    owner_id: str
    source_identity: str
    canonical_name: str
    normalized_name: str


@dataclass(frozen=True, slots=True)
class CatalogVersionMetadata:
    tool_id: str
    tool_version_id: str
    version_number: int
    status: str
    verification_outcome: str
    artifact_id: str
    artifact_digest: str
    verification_session_id: str
    verification_report_id: str
    verification_plan_id: str
    registration_request_id: str
    registration_id: str
    registered_at: str
    canonical_name: str = ""
    owner_id: str = ""
    source_identity: str = ""
    registration_digest: str = ""
    registration_evidence: RegistrationEvidence | None = None
    registration_policy_version: str = ""
    registration_owner_id: str = ""


class CatalogReadPort(Protocol):
    def by_tool_id(self, tool_id: str) -> CatalogVersionMetadata | None: ...
    def latest_version(self, tool_id: str) -> CatalogVersionMetadata | None: ...
    def version_by_number(
        self, tool_id: str, version_number: int
    ) -> CatalogVersionMetadata | None: ...
    def list_versions(self, tool_id: str) -> tuple[CatalogVersionMetadata, ...]: ...
    def list_tools(self) -> tuple[CatalogVersionMetadata, ...]: ...


class ToolCatalogStore(Protocol):
    def register(self, registration: CatalogRegistration) -> CatalogRegistration: ...
    def by_request(self, request_id: str) -> CatalogRegistration | None: ...
    def by_report(self, report_id: str) -> CatalogRegistration | None: ...
    def by_artifact_digest(self, artifact_digest: str) -> CatalogRegistration | None: ...
    def identity(
        self, source_identity: str, normalized_name: str
    ) -> CatalogToolIdentity | None: ...
