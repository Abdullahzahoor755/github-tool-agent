from __future__ import annotations

from dataclasses import dataclass

from github_tool_agent.application.queries.catalog import CatalogQueryHandler
from github_tool_agent.domain.shared.errors import CatalogNotFoundError, ToolSelectionError


@dataclass(frozen=True, slots=True)
class ResolveToolSelectionRequest:
    request_id: str
    owner_id: str
    tool_id: str | None = None
    canonical_name: str | None = None
    requested_version: int | None = None


@dataclass(frozen=True, slots=True)
class ResolvedToolSelection:
    request_id: str
    owner_id: str
    tool_id: str
    canonical_name: str
    tool_version_id: str
    version_number: int
    status: str
    artifact_id: str
    artifact_digest: str
    verification_report_id: str
    verification_outcome: str
    registration_request_id: str
    registered_at: str
    selection_policy: str
    source_identity: str = ""
    registration_digest: str = ""


@dataclass(frozen=True, slots=True)
class ResolveToolSelectionHandler:
    catalog: CatalogQueryHandler

    def __call__(self, request: ResolveToolSelectionRequest) -> ResolvedToolSelection:
        if not request.request_id or not request.owner_id:
            raise ToolSelectionError("TOOL_SELECTION_REQUEST_INVALID")
        if request.tool_id is None and request.canonical_name is None:
            raise ToolSelectionError("TOOL_SELECTION_REQUEST_INVALID")
        if request.requested_version is not None and request.requested_version <= 0:
            raise ToolSelectionError("TOOL_SELECTION_REQUEST_INVALID")
        if request.tool_id is None:
            raise ToolSelectionError("TOOL_SELECTION_REQUEST_INVALID")
        try:
            metadata = (
                self.catalog.version_by_number(request.tool_id, request.requested_version)
                if request.requested_version is not None
                else self.catalog.latest_version(request.tool_id)
            )
        except CatalogNotFoundError as error:
            code = (
                "TOOL_VERSION_NOT_FOUND"
                if request.requested_version is not None
                else "CATALOG_TOOL_NOT_FOUND"
            )
            raise ToolSelectionError(code) from error
        if request.canonical_name is not None and request.canonical_name != metadata.canonical_name:
            raise ToolSelectionError("CATALOG_TOOL_IDENTITY_CONFLICT")
        if metadata.status != "REGISTERED_INACTIVE":
            raise ToolSelectionError("TOOL_VERSION_NOT_SELECTABLE")
        if (
            not metadata.artifact_id
            or not metadata.artifact_digest
            or metadata.verification_outcome != "VERIFIED"
        ):
            raise ToolSelectionError("TOOL_VERSION_BINDING_INVALID")
        return ResolvedToolSelection(
            request_id=request.request_id,
            owner_id=metadata.owner_id,
            tool_id=metadata.tool_id,
            canonical_name=metadata.canonical_name,
            tool_version_id=metadata.tool_version_id,
            version_number=metadata.version_number,
            status=metadata.status,
            artifact_id=metadata.artifact_id,
            artifact_digest=metadata.artifact_digest,
            verification_report_id=metadata.verification_report_id,
            verification_outcome=metadata.verification_outcome,
            registration_request_id=metadata.registration_request_id,
            registered_at=metadata.registered_at,
            selection_policy="explicit" if request.requested_version is not None else "latest",
            source_identity=metadata.source_identity,
            registration_digest=metadata.registration_digest,
        )
