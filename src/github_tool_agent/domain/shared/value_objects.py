"""Immutable, infrastructure-independent value objects."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import ClassVar, Self
from urllib.parse import urlsplit, urlunsplit

from github_tool_agent.domain.shared.errors import DomainError


@dataclass(frozen=True, slots=True)
class StringValue:
    value: str
    pattern: ClassVar[re.Pattern[str] | None] = None
    label: ClassVar[str] = "value"

    def __post_init__(self) -> None:
        value = self.value.strip()
        if not value or (self.pattern is not None and self.pattern.fullmatch(value) is None):
            raise DomainError(f"Invalid {self.label}.")
        object.__setattr__(self, "value", value)

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, value: str) -> Self:
        return cls(value)


class ToolId(StringValue):
    label = "tool ID"
    pattern = re.compile(r"tool_[0-9a-f]{32}")


class AcquisitionId(StringValue):
    label = "acquisition ID"
    pattern = re.compile(r"acq_[0-9a-f]{32}")


class AuditEventId(StringValue):
    label = "audit event ID"
    pattern = re.compile(r"aud_[0-9a-f]{32}")


class ExecutionId(StringValue):
    label = "execution ID"
    pattern = re.compile(r"exe_[0-9a-f]{32}")


class CorrelationId(StringValue):
    label = "correlation ID"
    pattern = re.compile(r"cor_[0-9a-f]{32}")


class RepositoryOwner(StringValue):
    label = "repository owner"
    pattern = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")


class RepositoryName(StringValue):
    label = "repository name"
    pattern = re.compile(r"[A-Za-z0-9_.-]{1,100}")


class CommitSha(StringValue):
    label = "commit SHA"
    pattern = re.compile(r"[0-9a-fA-F]{40}")

    def __post_init__(self) -> None:
        super().__post_init__()
        object.__setattr__(self, "value", self.value.lower())


class ToolName(StringValue):
    label = "tool name"
    pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")

    def __post_init__(self) -> None:
        normalized = re.sub(r"[^a-z0-9]+", "-", self.value.strip().lower()).strip("-")
        object.__setattr__(self, "value", normalized)
        super().__post_init__()


class SemanticVersion(StringValue):
    label = "semantic version"
    pattern = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?")


class ContentDigest(StringValue):
    label = "content digest"
    pattern = re.compile(r"sha256:[0-9a-f]{64}")


class ImageDigest(ContentDigest):
    label = "image digest"


class LicenseIdentifier(StringValue):
    label = "license identifier"
    pattern = re.compile(r"[A-Za-z0-9-.+]{1,80}")


@dataclass(frozen=True, slots=True)
class Timestamp:
    value: datetime

    def __post_init__(self) -> None:
        if self.value.tzinfo is None or self.value.utcoffset() is None:
            raise DomainError("Timestamp must include a timezone.")
        object.__setattr__(self, "value", self.value.astimezone(UTC))

    def isoformat(self) -> str:
        return self.value.isoformat()


@dataclass(frozen=True, slots=True)
class RepositoryUrl:
    value: str

    def __post_init__(self) -> None:
        parts = urlsplit(self.value.strip())
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise DomainError("Repository URL must be an HTTPS URL without credentials.")
        path = parts.path.rstrip("/")
        if path.endswith(".git"):
            path = path[:-4]
        segments = [segment for segment in path.split("/") if segment]
        if len(segments) != 2:
            raise DomainError("Repository URL must identify an owner and repository.")
        normalized = urlunsplit(
            ("https", parts.hostname.lower(), f"/{segments[0]}/{segments[1]}", "", "")
        )
        object.__setattr__(self, "value", normalized)

    @property
    def host(self) -> str:
        return urlsplit(self.value).hostname or ""

    @property
    def owner(self) -> RepositoryOwner:
        return RepositoryOwner(urlsplit(self.value).path.split("/")[1])

    @property
    def name(self) -> RepositoryName:
        return RepositoryName(urlsplit(self.value).path.split("/")[2])

    def __str__(self) -> str:
        return self.value
