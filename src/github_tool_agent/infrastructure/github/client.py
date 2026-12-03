from __future__ import annotations

import hashlib
import random
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from github_tool_agent.config.settings import AcquisitionSettings, GitHubSettings
from github_tool_agent.domain.acquisition.source_models import CommitMetadata, RepositoryMetadata
from github_tool_agent.domain.shared.errors import (
    ArchiveDownloadError,
    ArchiveTooLargeError,
    CommitNotFoundError,
    GitHubAuthenticationError,
    GitHubProtocolError,
    GitHubRateLimitError,
    GitHubServerError,
    ReferenceNotFoundError,
    RepositoryAccessDeniedError,
    RepositoryNotFoundError,
    UnexpectedRedirectError,
)
from github_tool_agent.domain.shared.value_objects import CommitSha, ContentDigest, Timestamp


class HttpxGitHubClient:
    downloader_version = "httpx-stream-v1"

    def __init__(
        self,
        settings: GitHubSettings,
        acquisition: AcquisitionSettings,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings, self.acquisition = settings, acquisition
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": settings.user_agent,
            "X-GitHub-Api-Version": settings.api_version,
        }
        if settings.token:
            headers["Authorization"] = f"Bearer {settings.token}"
        timeout = httpx.Timeout(
            settings.request_timeout_seconds,
            connect=settings.connect_timeout_seconds,
            read=settings.read_timeout_seconds,
        )
        self.client = httpx.Client(
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
            max_redirects=settings.maximum_redirects,
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def get_repository(self, owner: str, repository: str) -> RepositoryMetadata:
        response = self._get(f"/repos/{quote(owner)}/{quote(repository)}")
        data = self._json(response)
        license_data = data.get("license") or {}
        return RepositoryMetadata(
            repository_id=int(data["id"]),
            node_id=data.get("node_id"),
            owner=str(data["owner"]["login"]),
            name=str(data["name"]),
            full_name=str(data["full_name"]),
            canonical_url=str(data["html_url"]),
            default_branch=str(data["default_branch"]),
            visibility=str(data.get("visibility", "public")),
            archived=bool(data["archived"]),
            disabled=bool(data["disabled"]),
            fork=bool(data["fork"]),
            reported_size_kb=int(data["size"]),
            license_identifier=license_data.get("spdx_id"),
            primary_language=data.get("language"),
            created_at=self._timestamp(data["created_at"]),
            updated_at=self._timestamp(data["updated_at"]),
            pushed_at=self._timestamp(data["pushed_at"]),
            etag=response.headers.get("etag"),
        )

    def resolve_reference(self, owner: str, repository: str, reference: str) -> str:
        response = self._get(
            f"/repos/{quote(owner)}/{quote(repository)}/commits/{quote(reference, safe='')}",
            reference=True,
        )
        sha = str(self._json(response).get("sha", ""))
        return str(CommitSha(sha))

    def get_commit(self, owner: str, repository: str, commit_sha: str) -> CommitMetadata:
        response = self._get(
            f"/repos/{quote(owner)}/{quote(repository)}/commits/{commit_sha}", commit=True
        )
        data = self._json(response)
        commit = data["commit"]
        verification = commit.get("verification") or {}
        return CommitMetadata(
            CommitSha(str(data["sha"])),
            self._timestamp(commit["committer"]["date"]),
            CommitSha(str(commit["tree"]["sha"])),
            commit.get("author", {}).get("name"),
            commit.get("committer", {}).get("name"),
            str(verification.get("verified")),
            verification.get("reason"),
        )

    def download_archive(
        self, owner: str, repository: str, commit_sha: str, destination: Path
    ) -> tuple[ContentDigest, int]:
        url = (
            f"{self.settings.api_base_url}/repos/{quote(owner)}/"
            f"{quote(repository)}/tarball/{commit_sha}"
        )
        digest = hashlib.sha256()
        received = redirects = 0
        try:
            while True:
                with self.client.stream("GET", url) as response:
                    if response.is_redirect:
                        redirects += 1
                        location = response.headers.get("location", "")
                        target = urljoin(url, location)
                        if (
                            redirects > self.settings.maximum_redirects
                            or urlsplit(target).hostname not in self.settings.allowed_redirect_hosts
                        ):
                            raise UnexpectedRedirectError("Archive redirect target is not allowed.")
                        url = target
                        continue
                    self._raise_for_status(response)
                    mime = response.headers.get("content-type", "").split(";", 1)[0].lower()
                    if mime and mime not in self.acquisition.permitted_archive_mime_types:
                        raise ArchiveDownloadError(
                            "GitHub returned an unsupported archive content type."
                        )
                    with destination.open("xb") as output:
                        for chunk in response.iter_bytes(self.acquisition.download_chunk_bytes):
                            received += len(chunk)
                            if received > self.acquisition.maximum_compressed_archive_bytes:
                                raise ArchiveTooLargeError(
                                    "Repository archive exceeds the compressed-size limit."
                                )
                            digest.update(chunk)
                            output.write(chunk)
                    return ContentDigest(f"sha256:{digest.hexdigest()}"), received
        except (httpx.HTTPError, OSError) as error:
            destination.unlink(missing_ok=True)
            raise ArchiveDownloadError("Repository archive download failed.") from error
        except (ArchiveDownloadError, UnexpectedRedirectError):
            destination.unlink(missing_ok=True)
            raise

    def _get(self, path: str, *, reference: bool = False, commit: bool = False) -> httpx.Response:
        url = f"{self.settings.api_base_url.rstrip('/')}{path}"
        for attempt in range(self.settings.maximum_retry_attempts):
            try:
                response = self.client.get(url)
                self._raise_for_status(response, reference=reference, commit=commit)
                return response
            except GitHubServerError:
                if attempt + 1 >= self.settings.maximum_retry_attempts:
                    raise
                delay = min(
                    self.settings.retry_backoff_maximum_seconds,
                    self.settings.retry_backoff_base_seconds * (2**attempt),
                )
                time.sleep(delay * random.uniform(0.5, 1.5))
            except httpx.HTTPError as error:
                if attempt + 1 >= self.settings.maximum_retry_attempts:
                    raise GitHubServerError("GitHub request failed temporarily.") from error
        raise GitHubServerError("GitHub request failed temporarily.")

    def _json(self, response: httpx.Response) -> dict[str, Any]:
        if len(response.content) > self.acquisition.maximum_metadata_response_bytes:
            raise GitHubProtocolError("GitHub metadata response exceeded the size limit.")
        try:
            data = response.json()
        except ValueError as error:
            raise GitHubProtocolError("GitHub returned malformed metadata.") from error
        if not isinstance(data, dict):
            raise GitHubProtocolError("GitHub returned an unexpected metadata shape.")
        return data

    def _raise_for_status(
        self, response: httpx.Response, *, reference: bool = False, commit: bool = False
    ) -> None:
        status = response.status_code
        if status < 400:
            return
        if status == 404:
            if commit:
                raise CommitNotFoundError("Commit was not found.")
            if reference:
                raise ReferenceNotFoundError("Repository reference was not found.")
            raise RepositoryNotFoundError("Repository was not found.")
        if status == 401:
            raise GitHubAuthenticationError("GitHub authentication failed.")
        if status == 403:
            if response.headers.get("x-ratelimit-remaining") == "0":
                error = GitHubRateLimitError("GitHub API rate limit was reached.")
                error.retry_after = response.headers.get("x-ratelimit-reset")
                raise error
            raise RepositoryAccessDeniedError("GitHub denied repository access.")
        if status == 429:
            error = GitHubRateLimitError("GitHub API rate limit was reached.")
            error.retry_after = response.headers.get("retry-after")
            raise error
        if status >= 500:
            raise GitHubServerError("GitHub service returned a temporary error.")
        raise GitHubProtocolError(f"GitHub returned HTTP status {status}.")

    @staticmethod
    def _timestamp(value: str) -> Timestamp:
        try:
            return Timestamp(datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError:
            try:
                return Timestamp(parsedate_to_datetime(value).astimezone(UTC))
            except ValueError as error:
                raise GitHubProtocolError("GitHub returned an invalid timestamp.") from error
