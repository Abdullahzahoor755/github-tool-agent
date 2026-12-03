from __future__ import annotations

from dataclasses import dataclass

from github_tool_agent.application.ports.tool_catalog import (
    CatalogReadPort,
    CatalogVersionMetadata,
)
from github_tool_agent.domain.shared.errors import CatalogNotFoundError


@dataclass(frozen=True, slots=True)
class CatalogQueryHandler:
    catalog: CatalogReadPort

    def by_tool_id(self, tool_id: str) -> CatalogVersionMetadata:
        value = self.catalog.by_tool_id(tool_id)
        if value is None:
            raise CatalogNotFoundError("CATALOG_TOOL_NOT_FOUND")
        return value

    def latest_version(self, tool_id: str) -> CatalogVersionMetadata:
        value = self.catalog.latest_version(tool_id)
        if value is None:
            raise CatalogNotFoundError("CATALOG_TOOL_NOT_FOUND")
        return value

    def version_by_number(self, tool_id: str, version_number: int) -> CatalogVersionMetadata:
        value = self.catalog.version_by_number(tool_id, version_number)
        if value is None:
            raise CatalogNotFoundError("CATALOG_VERSION_NOT_FOUND")
        return value

    def list_versions(self, tool_id: str) -> tuple[CatalogVersionMetadata, ...]:
        values = self.catalog.list_versions(tool_id)
        if not values:
            raise CatalogNotFoundError("CATALOG_TOOL_NOT_FOUND")
        return values

    def list_tools(self) -> tuple[CatalogVersionMetadata, ...]:
        return self.catalog.list_tools()
