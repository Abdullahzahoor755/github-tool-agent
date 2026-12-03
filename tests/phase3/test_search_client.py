import httpx
import pytest

from github_tool_agent.config.settings import AcquisitionSettings, GitHubSettings
from github_tool_agent.domain.shared.errors import (
    GitHubProtocolError,
    GitHubRateLimitError,
    GitHubServerError,
)
from github_tool_agent.infrastructure.github.search_client import HttpxGitHubSearchClient


def payload() -> dict[str, object]:
    item = {
        "id": 1,
        "owner": {"login": "owner"},
        "name": "pdf2docx",
        "full_name": "owner/pdf2docx",
        "html_url": "https://github.com/owner/pdf2docx",
        "description": "PDF to DOCX CLI",
        "topics": ["pdf", "docx"],
        "stargazers_count": 20,
        "forks_count": 2,
        "watchers_count": 4,
        "open_issues_count": 1,
        "language": "Python",
        "license": {"spdx_id": "MIT"},
        "archived": False,
        "disabled": False,
        "fork": False,
        "default_branch": "main",
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "pushed_at": "2026-01-01T00:00:00Z",
        "size": 100,
        "visibility": "public",
        "score": 1.0,
    }
    return {"total_count": 1, "items": [item]}


def test_mocked_search_maps_candidate() -> None:
    client = HttpxGitHubSearchClient(
        GitHubSettings(),
        AcquisitionSettings(),
        httpx.MockTransport(lambda request: httpx.Response(200, json=payload())),
    )
    results = client.search_repositories("pdf docx", 1, 10)
    assert results[0].full_name == "owner/pdf2docx" and results[0].license_identifier == "MIT"
    client.close()


@pytest.mark.parametrize("status,error", [(403, GitHubRateLimitError), (500, GitHubServerError)])
def test_search_typed_failures(status: int, error: type[Exception]) -> None:
    client = HttpxGitHubSearchClient(
        GitHubSettings(),
        AcquisitionSettings(),
        httpx.MockTransport(lambda request: httpx.Response(status)),
    )
    with pytest.raises(error):
        client.search_repositories("query", 1, 10)
    client.close()


def test_search_rejects_bad_pagination_and_payload() -> None:
    client = HttpxGitHubSearchClient(
        GitHubSettings(),
        AcquisitionSettings(),
        httpx.MockTransport(lambda request: httpx.Response(200, json={"items": "bad"})),
    )
    with pytest.raises(GitHubProtocolError):
        client.search_repositories("query", 0, 10)
    with pytest.raises(GitHubProtocolError):
        client.search_repositories("query", 1, 10)
    client.close()
