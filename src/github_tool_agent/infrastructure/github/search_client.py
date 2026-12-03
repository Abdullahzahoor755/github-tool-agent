from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from github_tool_agent.config.settings import AcquisitionSettings, GitHubSettings
from github_tool_agent.domain.discovery.models import RepositoryCandidate
from github_tool_agent.domain.shared.errors import (
    GitHubAuthenticationError,
    GitHubProtocolError,
    GitHubRateLimitError,
    GitHubServerError,
)
from github_tool_agent.domain.shared.value_objects import RepositoryUrl, Timestamp


class HttpxGitHubSearchClient:
    def __init__(
        self,
        settings: GitHubSettings,
        limits: AcquisitionSettings,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings, self.limits = settings, limits
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": settings.user_agent,
            "X-GitHub-Api-Version": settings.api_version,
        }
        if settings.token:
            headers["Authorization"] = f"Bearer {settings.token}"
        self.client = httpx.Client(
            base_url=settings.api_base_url,
            headers=headers,
            timeout=httpx.Timeout(
                settings.request_timeout_seconds,
                connect=settings.connect_timeout_seconds,
                read=settings.read_timeout_seconds,
            ),
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def search_repositories(
        self,
        search_query: str,
        page: int,
        per_page: int,
        sort: str = "best-match",
        order: str = "desc",
    ) -> list[RepositoryCandidate]:
        if not page >= 1 or not 1 <= per_page <= 100:
            raise GitHubProtocolError("Invalid GitHub search pagination.")
        response = self.client.get(
            "/search/repositories",
            params={
                "q": search_query,
                "page": page,
                "per_page": per_page,
                "sort": "" if sort == "best-match" else sort,
                "order": order,
            },
        )
        self._raise(response)
        if len(response.content) > self.limits.maximum_metadata_response_bytes:
            raise GitHubProtocolError("GitHub search response exceeded the size limit.")
        try:
            payload = response.json()
            items = payload["items"]
        except (ValueError, KeyError, TypeError) as error:
            raise GitHubProtocolError("GitHub returned malformed search metadata.") from error
        if not isinstance(items, list):
            raise GitHubProtocolError("GitHub returned malformed search results.")
        return [self._candidate(item) for item in items if isinstance(item, dict)]

    @staticmethod
    def _candidate(item: dict[str, Any]) -> RepositoryCandidate:
        license_data = item.get("license") or {}
        owner = item.get("owner") or {}
        repository_id = int(item["id"])
        return RepositoryCandidate(
            f"gh_{repository_id}",
            repository_id,
            str(owner["login"]),
            str(item["name"]),
            str(item["full_name"]),
            RepositoryUrl(str(item["html_url"])),
            str(item.get("description") or ""),
            tuple(str(topic) for topic in item.get("topics", [])),
            int(item.get("stargazers_count", 0)),
            int(item.get("forks_count", 0)),
            int(item.get("watchers_count", 0)),
            int(item.get("open_issues_count", 0)),
            str(item["language"]) if item.get("language") else None,
            str(license_data["spdx_id"]) if license_data.get("spdx_id") else None,
            bool(item.get("archived")),
            bool(item.get("disabled")),
            bool(item.get("fork")),
            str(item.get("default_branch", "main")),
            Timestamp(datetime.fromisoformat(str(item["created_at"]).replace("Z", "+00:00"))),
            Timestamp(datetime.fromisoformat(str(item["updated_at"]).replace("Z", "+00:00"))),
            Timestamp(datetime.fromisoformat(str(item["pushed_at"]).replace("Z", "+00:00"))),
            int(item.get("size", 0)),
            str(item.get("visibility", "public")),
            float(item["score"]) if item.get("score") is not None else None,
        )

    @staticmethod
    def _raise(response: httpx.Response) -> None:
        if response.status_code < 400:
            return
        if response.status_code == 401:
            raise GitHubAuthenticationError("GitHub authentication failed.")
        if response.status_code in {403, 429}:
            error = GitHubRateLimitError("GitHub search rate limit was reached.")
            error.retry_after = response.headers.get("x-ratelimit-reset") or response.headers.get(
                "retry-after"
            )
            raise error
        if response.status_code >= 500:
            raise GitHubServerError("GitHub search is temporarily unavailable.")
        raise GitHubProtocolError(f"GitHub search returned HTTP status {response.status_code}.")
