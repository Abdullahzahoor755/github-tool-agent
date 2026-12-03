from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import Connection, text


@dataclass(frozen=True, slots=True)
class CatalogDeduplicationResult:
    groups: int
    tools_removed: int
    versions_removed: int
    registrations_removed: int


def deduplicate_catalog(connection: Connection) -> CatalogDeduplicationResult:
    """Collapse legacy duplicate catalog identities onto their canonical tool.

    Catalog identity is the immutable source snapshot plus normalized tool name.
    Two tool rows are also treated as duplicates when they share a verified
    artifact digest. The oldest tool row in each duplicate group is canonical;
    its versions and registration evidence are preserved.
    """
    tools = list(
        connection.execute(
            text("SELECT tool_id,source_identity,normalized_name,created_at FROM catalog_tools")
        ).mappings()
    )
    if not tools:
        return CatalogDeduplicationResult(0, 0, 0, 0)
    versions = list(
        connection.execute(
            text("SELECT tool_id,artifact_digest FROM catalog_tool_versions")
        ).mappings()
    )
    parent = {str(row["tool_id"]): str(row["tool_id"]) for row in tools}

    def find(value: str) -> str:
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    identities: dict[tuple[str, str], str] = {}
    for row in tools:
        key = (str(row["source_identity"]), str(row["normalized_name"]))
        first = identities.setdefault(key, str(row["tool_id"]))
        union(first, str(row["tool_id"]))
    artifacts: dict[str, str] = {}
    for row in versions:
        first = artifacts.setdefault(str(row["artifact_digest"]), str(row["tool_id"]))
        union(first, str(row["tool_id"]))

    groups: dict[str, list[dict[str, Any]]] = {}
    for row in tools:
        groups.setdefault(find(str(row["tool_id"])), []).append(dict(row))
    removed: list[str] = []
    for members in groups.values():
        canonical = min(members, key=lambda row: (str(row["created_at"]), str(row["tool_id"])))
        removed.extend(
            str(row["tool_id"])
            for row in members
            if str(row["tool_id"]) != str(canonical["tool_id"])
        )

    versions_removed = registrations_removed = 0
    for tool_id in removed:
        registrations_removed += int(
            connection.execute(
                text("DELETE FROM tool_registrations WHERE tool_id=:tool"),
                {"tool": tool_id},
            ).rowcount
        )
        versions_removed += int(
            connection.execute(
                text("DELETE FROM catalog_tool_versions WHERE tool_id=:tool"),
                {"tool": tool_id},
            ).rowcount
        )
        connection.execute(text("DELETE FROM catalog_tools WHERE tool_id=:tool"), {"tool": tool_id})
    connection.execute(
        text(
            "UPDATE catalog_tools SET next_version=COALESCE("
            "(SELECT MAX(version_number) FROM catalog_tool_versions "
            "WHERE tool_id=catalog_tools.tool_id),0)"
        )
    )
    return CatalogDeduplicationResult(
        len(groups), len(removed), versions_removed, registrations_removed
    )
