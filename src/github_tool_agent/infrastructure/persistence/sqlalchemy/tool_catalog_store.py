from __future__ import annotations

from datetime import datetime
from typing import Any, cast

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, NoResultFound, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from github_tool_agent.application.ports.tool_catalog import (
    CatalogRegistration,
    CatalogToolIdentity,
    CatalogVersionMetadata,
)
from github_tool_agent.domain.catalog.models import (
    CatalogStatus,
    RegistrationEvidence,
    Tool,
    ToolVersion,
)
from github_tool_agent.domain.shared.errors import (
    CatalogIntegrityViolation,
    DomainError,
    PersistenceError,
)
from github_tool_agent.domain.shared.value_objects import Timestamp


class SqlAlchemyToolCatalogStore:
    """Small SQL boundary for immutable catalog registration records."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self.session_factory = session_factory

    def by_request(self, request_id: str) -> CatalogRegistration | None:
        return self._load("SELECT * FROM tool_registrations WHERE request_id=:value", request_id)

    def by_report(self, report_id: str) -> CatalogRegistration | None:
        return self._load(
            "SELECT * FROM tool_registrations WHERE verification_report_id=:value", report_id
        )

    def by_artifact_digest(self, artifact_digest: str) -> CatalogRegistration | None:
        return self._load(
            "SELECT r.* FROM tool_registrations r "
            "JOIN catalog_tool_versions v ON v.tool_version_id=r.tool_version_id "
            "WHERE v.artifact_digest=:value "
            "ORDER BY v.registered_at, r.registration_id LIMIT 1",
            artifact_digest,
        )

    def identity(self, source_identity: str, normalized_name: str) -> CatalogToolIdentity | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT tool_id,owner_id,source_identity,canonical_name,normalized_name "
                        "FROM catalog_tools WHERE source_identity=:source "
                        "AND normalized_name=:normalized"
                    ),
                    {"source": source_identity, "normalized": normalized_name},
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                return None
            return CatalogToolIdentity(
                str(row["tool_id"]),
                str(row["owner_id"]),
                str(row["source_identity"]),
                str(row["canonical_name"]),
                str(row["normalized_name"]),
            )

    def by_tool_id(self, tool_id: str) -> CatalogVersionMetadata | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT * FROM catalog_tool_versions "
                        "WHERE tool_id=:tool ORDER BY version_number LIMIT 1"
                    ),
                    {"tool": tool_id},
                )
                .mappings()
                .one_or_none()
            )
            return self._metadata_in(session, row) if row is not None else None

    def latest_version(self, tool_id: str) -> CatalogVersionMetadata | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT * FROM catalog_tool_versions "
                        "WHERE tool_id=:tool ORDER BY version_number DESC LIMIT 1"
                    ),
                    {"tool": tool_id},
                )
                .mappings()
                .one_or_none()
            )
            return self._metadata_in(session, row) if row is not None else None

    def version_by_number(self, tool_id: str, version_number: int) -> CatalogVersionMetadata | None:
        with self.session_factory() as session:
            row = (
                session.execute(
                    text(
                        "SELECT * FROM catalog_tool_versions "
                        "WHERE tool_id=:tool AND version_number=:version"
                    ),
                    {"tool": tool_id, "version": version_number},
                )
                .mappings()
                .one_or_none()
            )
            return self._metadata_in(session, row) if row is not None else None

    def list_versions(self, tool_id: str) -> tuple[CatalogVersionMetadata, ...]:
        with self.session_factory() as session:
            rows = session.execute(
                text(
                    "SELECT * FROM catalog_tool_versions "
                    "WHERE tool_id=:tool ORDER BY version_number ASC"
                ),
                {"tool": tool_id},
            ).mappings()
            return tuple(self._metadata_in(session, row) for row in rows)

    def list_tools(self) -> tuple[CatalogVersionMetadata, ...]:
        with self.session_factory() as session:
            rows = session.execute(
                text(
                    "SELECT v.* FROM catalog_tool_versions v "
                    "JOIN (SELECT tool_id, MAX(version_number) AS max_version "
                    "FROM catalog_tool_versions GROUP BY tool_id) latest "
                    "ON v.tool_id=latest.tool_id AND v.version_number=latest.max_version "
                    "ORDER BY v.tool_id"
                )
            ).mappings()
            return tuple(self._metadata_in(session, row) for row in rows)

    @staticmethod
    def _metadata_in(session: Session, row: object) -> CatalogVersionMetadata:
        values = cast(dict[str, Any], row)
        registration = (
            session.execute(
                text(
                    "SELECT registration_id,request_id,registration_digest FROM tool_registrations "
                    "WHERE tool_version_id=:version"
                ),
                {"version": values["tool_version_id"]},
            )
            .mappings()
            .one_or_none()
        )
        if registration is None:
            raise CatalogIntegrityViolation("catalog ToolVersion has no registration result")
        # Reconstruct the authoritative registration (including evidence) rather than
        # trusting a projection assembled from copied columns.  _load_in performs all
        # relationship, schema and digest checks through the domain constructors.
        authoritative = SqlAlchemyToolCatalogStore._load_in(
            session,
            "SELECT * FROM tool_registrations WHERE registration_id=:value",
            registration["registration_id"],
        )
        if authoritative is None:  # pragma: no cover - guarded by the query above
            raise CatalogIntegrityViolation("catalog registration disappeared")
        tool = (
            session.execute(
                text(
                    "SELECT canonical_name,owner_id,source_identity "
                    "FROM catalog_tools WHERE tool_id=:tool"
                ),
                {"tool": values["tool_id"]},
            )
            .mappings()
            .one_or_none()
        )
        if tool is None:
            raise CatalogIntegrityViolation("catalog ToolVersion has no Tool identity")
        return CatalogVersionMetadata(
            tool_id=values["tool_id"],
            tool_version_id=values["tool_version_id"],
            version_number=values["version_number"],
            status=values["status"],
            verification_outcome="VERIFIED",
            artifact_id=values["artifact_id"],
            artifact_digest=values["artifact_digest"],
            verification_session_id=values["verification_session_id"],
            verification_report_id=values["verification_report_id"],
            verification_plan_id=values["verification_plan_id"],
            registration_request_id=registration["request_id"],
            registration_id=registration["registration_id"],
            registered_at=values["registered_at"],
            canonical_name=tool["canonical_name"],
            owner_id=tool["owner_id"],
            source_identity=tool["source_identity"],
            registration_digest=registration["registration_digest"],
            registration_evidence=authoritative.evidence,
            registration_policy_version=authoritative.evidence.policy_version,
            registration_owner_id=authoritative.evidence.owner_id,
        )

    def register(self, item: CatalogRegistration) -> CatalogRegistration:
        existing = self.by_request(item.evidence.request_id)
        conflict_code = "REGISTRATION_REQUEST_CONFLICT"
        if existing is None:
            existing = self.by_report(item.evidence.verification_report_id)
            conflict_code = "REGISTRATION_REPORT_CONFLICT"
        if existing is not None:
            if existing.evidence.verification_report_id != item.evidence.verification_report_id:
                raise PersistenceError(conflict_code)
            return existing
        existing = self.by_artifact_digest(item.version.artifact_digest)
        if existing is not None:
            return existing
        try:
            with self.session_factory.begin() as session:
                # A stable namespace gets one tool. The unique constraint is the concurrency guard.
                session.execute(
                    text("""INSERT INTO catalog_tools
                    (tool_id,owner_id,source_identity,canonical_name,normalized_name,status,revision,created_at,updated_at)
                    VALUES (:id,:owner,:source,:name,:normalized,'REGISTERED_INACTIVE',1,:at,:at)
                    ON CONFLICT DO NOTHING"""),
                    {
                        "id": item.tool.tool_id,
                        "owner": item.tool.owner_id,
                        "source": item.tool.source_identity,
                        "name": item.tool.canonical_name,
                        "normalized": item.tool.normalized_name,
                        "at": _iso(item.tool.created_at),
                    },
                )
                row = session.execute(
                    text(
                        "SELECT tool_id FROM catalog_tools "
                        "WHERE source_identity=:source AND normalized_name=:normalized"
                    ),
                    {
                        "source": item.tool.source_identity,
                        "normalized": item.tool.normalized_name,
                    },
                ).scalar_one()
                self._validate_history(session, row)
                version = item.version
                existing_digest = session.execute(
                    text(
                        "SELECT tool_version_id FROM catalog_tool_versions "
                        "WHERE tool_id=:tool AND artifact_digest=:digest"
                    ),
                    {"tool": row, "digest": version.artifact_digest},
                ).scalar_one_or_none()
                if existing_digest is not None:
                    existing = self._load_in(
                        session,
                        "SELECT * FROM tool_registrations WHERE tool_version_id=:value",
                        existing_digest,
                    )
                    if existing is not None:
                        return existing
                    raise PersistenceError("TOOL_VERSION_CONFLICT")
                next_version = session.execute(
                    text(
                        "UPDATE catalog_tools SET next_version=next_version+1 "
                        "WHERE tool_id=:tool RETURNING next_version"
                    ),
                    {"tool": row},
                ).scalar_one()
                session.execute(
                    text("""INSERT INTO catalog_tool_versions
                 (tool_version_id,tool_id,version_number,artifact_id,artifact_digest,build_job_id,source_snapshot_id,
                  verification_session_id,verification_report_id,verification_report_digest,verification_plan_id,
                  verification_plan_version,status,schema_version,registered_at,created_at)
                 VALUES (:id,:tool,:number,:artifact,:digest,:build,:source,:session,:report,
                  :report_digest,:plan,:plan_version,
                  'REGISTERED_INACTIVE',1,:at,:at)"""),
                    {
                        "id": version.tool_version_id,
                        "tool": row,
                        "number": next_version,
                        "artifact": version.artifact_id,
                        "digest": version.artifact_digest,
                        "build": version.build_job_id,
                        "source": version.source_snapshot_id,
                        "session": version.verification_session_id,
                        "report": version.verification_report_id,
                        "report_digest": version.verification_report_digest,
                        "plan": version.verification_plan_id,
                        "plan_version": version.verification_plan_version,
                        "at": _iso(version.registered_at),
                    },
                )
                evidence = item.evidence
                session.execute(
                    text("""INSERT INTO tool_registrations
                  (registration_id,request_id,tool_id,tool_version_id,verification_report_id,registration_digest,
                   policy_version,registered_by,created_at)
                  VALUES (:id,:request,:tool,:version,:report,:digest,:policy,:owner,:at)"""),
                    {
                        "id": evidence.registration_id,
                        "request": evidence.request_id,
                        "tool": row,
                        "version": version.tool_version_id,
                        "report": evidence.verification_report_id,
                        "digest": evidence.digest,
                        "policy": evidence.policy_version,
                        "owner": evidence.owner_id,
                        "at": _iso(evidence.registered_at),
                    },
                )
        except IntegrityError as error:
            existing = self.by_request(item.evidence.request_id)
            conflict_code = "REGISTRATION_REQUEST_CONFLICT"
            if existing is None:
                existing = self.by_report(item.evidence.verification_report_id)
                conflict_code = "REGISTRATION_REPORT_CONFLICT"
            if existing is not None:
                if existing.evidence.verification_report_id == item.evidence.verification_report_id:
                    return existing
                raise PersistenceError(conflict_code) from error
            existing = self.by_artifact_digest(item.version.artifact_digest)
            if existing is not None:
                return existing
            raise PersistenceError("CATALOG_PERSISTENCE_FAILED") from error
        except SQLAlchemyError as error:
            raise PersistenceError("CATALOG_PERSISTENCE_FAILED") from error
        return self.by_request(item.evidence.request_id) or item

    def _load(self, query: str, value: str) -> CatalogRegistration | None:
        try:
            with self.session_factory() as session:
                return self._load_in(session, query, value)
        except PersistenceError:
            raise
        except (DomainError, ValueError, TypeError, NoResultFound) as error:
            raise PersistenceError("CATALOG_RECONSTRUCTION_INTEGRITY_FAILED") from error

    @classmethod
    def _load_in(cls, session: Session, query: str, value: str) -> CatalogRegistration | None:
        registration = session.execute(text(query), {"value": value}).mappings().one_or_none()
        if registration is None:
            return None
        version = (
            session.execute(
                text("SELECT * FROM catalog_tool_versions WHERE tool_version_id=:value"),
                {"value": registration["tool_version_id"]},
            )
            .mappings()
            .one_or_none()
        )
        if version is None:
            raise CatalogIntegrityViolation(
                "catalog registration references a missing ToolVersion",
                details={
                    "request_id": registration["request_id"],
                    "tool_version_id": registration["tool_version_id"],
                    "invariant": "registration_tool_version_exists",
                },
            )
        if (
            registration["tool_id"] != version["tool_id"]
            or registration["verification_report_id"] != version["verification_report_id"]
        ):
            raise CatalogIntegrityViolation(
                "CATALOG_LINK_INTEGRITY_FAILED: catalog registration binding does not "
                "match its ToolVersion",
                details={
                    "request_id": registration["request_id"],
                    "tool_version_id": version["tool_version_id"],
                    "expected_report_id": version["verification_report_id"],
                    "persisted_report_id": registration["verification_report_id"],
                    "invariant": "registration_version_binding",
                },
            )
        tool = (
            session.execute(
                text("SELECT * FROM catalog_tools WHERE tool_id=:value"),
                {"value": registration["tool_id"]},
            )
            .mappings()
            .one_or_none()
        )
        if tool is None:
            raise CatalogIntegrityViolation(
                "catalog registration references a missing Tool",
                details={
                    "request_id": registration["request_id"],
                    "tool_id": registration["tool_id"],
                    "invariant": "registration_tool_exists",
                },
            )
        at = Timestamp(datetime.fromisoformat(version["registered_at"]))
        maximum = session.execute(
            text(
                "SELECT COALESCE(MAX(version_number),0) FROM catalog_tool_versions "
                "WHERE tool_id=:value"
            ),
            {"value": tool["tool_id"]},
        ).scalar_one()
        if tool["next_version"] != maximum:
            raise CatalogIntegrityViolation(
                "CATALOG_COUNTER_INTEGRITY_FAILED: CATALOG_RECONSTRUCTION_INTEGRITY_FAILED: "
                "catalog version counter does not match persisted history",
                details={
                    "tool_id": tool["tool_id"],
                    "persisted_next_version": tool["next_version"],
                    "observed_maximum_version": maximum,
                    "invariant": "next_version_equals_maximum_version",
                },
            )
        domain_tool = Tool(
            tool["tool_id"],
            tool["owner_id"],
            tool["source_identity"],
            tool["canonical_name"],
            tool["normalized_name"],
            Timestamp(datetime.fromisoformat(tool["created_at"])),
            tool["revision"],
        )
        domain_version = ToolVersion(
            version["tool_version_id"],
            version["tool_id"],
            version["version_number"],
            version["artifact_id"],
            version["artifact_digest"],
            version["build_job_id"],
            version["source_snapshot_id"],
            version["verification_session_id"],
            version["verification_report_id"],
            version["verification_report_digest"],
            version["verification_plan_id"],
            version["verification_plan_version"],
            at,
            CatalogStatus(version["status"]),
            version["schema_version"],
        )
        evidence = RegistrationEvidence(
            registration["registration_id"],
            registration["request_id"],
            tool["tool_id"],
            version["tool_version_id"],
            version["verification_session_id"],
            registration["verification_report_id"],
            version["verification_report_digest"],
            version["artifact_id"],
            version["artifact_digest"],
            version["build_job_id"],
            version["source_snapshot_id"],
            registration["registered_by"],
            registration["policy_version"],
            Timestamp(datetime.fromisoformat(registration["created_at"])),
        )
        if (
            evidence.tool_id != registration["tool_id"]
            or evidence.tool_version_id != registration["tool_version_id"]
        ):
            raise CatalogIntegrityViolation(
                "reconstructed registration evidence does not match persisted links",
                details={
                    "request_id": registration["request_id"],
                    "tool_version_id": registration["tool_version_id"],
                    "invariant": "evidence_link_binding",
                },
            )
        if evidence.digest != registration["registration_digest"]:
            raise CatalogIntegrityViolation(
                "REGISTRATION_EVIDENCE_INTEGRITY_FAILED: registration evidence digest "
                "does not match immutable evidence",
                details={
                    "request_id": registration["request_id"],
                    "tool_version_id": registration["tool_version_id"],
                    "invariant": "registration_evidence_digest",
                },
            )
        return CatalogRegistration(domain_tool, domain_version, evidence)

    @staticmethod
    def _validate_history(session: Session, tool_id: str) -> None:
        row = (
            session.execute(
                text("SELECT next_version FROM catalog_tools WHERE tool_id=:tool"),
                {"tool": tool_id},
            )
            .mappings()
            .one()
        )
        maximum = session.execute(
            text(
                "SELECT COALESCE(MAX(version_number),0) FROM catalog_tool_versions "
                "WHERE tool_id=:tool"
            ),
            {"tool": tool_id},
        ).scalar_one()
        if row["next_version"] != maximum:
            raise CatalogIntegrityViolation(
                "CATALOG_COUNTER_INTEGRITY_FAILED: CATALOG_RECONSTRUCTION_INTEGRITY_FAILED: "
                "catalog version counter does not match persisted history",
                details={
                    "tool_id": tool_id,
                    "persisted_next_version": row["next_version"],
                    "observed_maximum_version": maximum,
                    "invariant": "next_version_equals_maximum_version",
                },
            )


def _iso(value: Timestamp) -> str:
    return value.value.isoformat()
