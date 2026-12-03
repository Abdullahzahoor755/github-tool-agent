from pathlib import Path

import httpx
import pytest

from github_tool_agent.config.settings import AcquisitionSettings, GitHubSettings
from github_tool_agent.domain.shared.errors import (
    ArchiveDownloadError,
    ArchiveTooLargeError,
    GitHubAuthenticationError,
    GitHubProtocolError,
    GitHubRateLimitError,
    GitHubServerError,
    RepositoryNotFoundError,
    UnexpectedRedirectError,
)
from github_tool_agent.infrastructure.github.client import HttpxGitHubClient


def repository_payload() -> dict[str, object]:
    return {
        "id": 1,
        "node_id": "n",
        "owner": {"login": "a"},
        "name": "b",
        "full_name": "a/b",
        "html_url": "https://github.com/a/b",
        "default_branch": "main",
        "visibility": "public",
        "archived": False,
        "disabled": False,
        "fork": False,
        "size": 10,
        "license": {"spdx_id": "MIT"},
        "language": "Python",
        "created_at": "2025-01-01T00:00:00Z",
        "updated_at": "2025-01-02T00:00:00Z",
        "pushed_at": "2025-01-03T00:00:00Z",
    }


def test_metadata_and_commit_resolution() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/commits/main"):
            return httpx.Response(200, json={"sha": "a" * 40})
        if request.url.path.endswith("/commits/" + "a" * 40):
            return httpx.Response(
                200,
                json={
                    "sha": "a" * 40,
                    "commit": {
                        "committer": {"date": "2025-01-01T00:00:00Z", "name": "c"},
                        "author": {"name": "a"},
                        "tree": {"sha": "b" * 40},
                        "verification": {"verified": True, "reason": "valid"},
                    },
                },
            )
        return httpx.Response(200, json=repository_payload(), headers={"etag": "x"})

    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(),
        httpx.MockTransport(handler),
    )
    assert client.get_repository("a", "b").default_branch == "main"
    assert client.resolve_reference("a", "b", "main") == "a" * 40
    assert str(client.get_commit("a", "b", "a" * 40).tree_sha) == "b" * 40
    client.close()


@pytest.mark.parametrize(
    "status,error", [(404, RepositoryNotFoundError), (403, GitHubRateLimitError)]
)
def test_typed_http_errors(status: int, error: type[Exception]) -> None:
    headers = {"x-ratelimit-remaining": "0"} if status == 403 else {}
    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(),
        httpx.MockTransport(lambda request: httpx.Response(status, headers=headers)),
    )
    with pytest.raises(error):
        client.get_repository("a", "b")
    client.close()


def test_archive_redirect_host_rejected(tmp_path: Path) -> None:
    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(),
        httpx.MockTransport(
            lambda request: httpx.Response(
                302, headers={"location": "https://evil.example/archive"}
            )
        ),
    )
    with pytest.raises(UnexpectedRedirectError):
        client.download_archive("a", "b", "a" * 40, tmp_path / "x")
    assert not (tmp_path / "x").exists()
    client.close()


def test_archive_streaming_and_size_limit(tmp_path: Path) -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, content=b"archive", headers={"content-type": "application/gzip"}
        )
    )
    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1), AcquisitionSettings(), transport
    )
    digest, size = client.download_archive("a", "b", "a" * 40, tmp_path / "archive")
    assert size == 7 and str(digest).startswith("sha256:")
    client.close()
    small = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(maximum_compressed_archive_bytes=2),
        transport,
    )
    with pytest.raises(ArchiveTooLargeError):
        small.download_archive("a", "b", "a" * 40, tmp_path / "large")
    assert not (tmp_path / "large").exists()
    small.close()


@pytest.mark.parametrize(
    "status,error", [(401, GitHubAuthenticationError), (500, GitHubServerError)]
)
def test_authentication_and_server_errors(status: int, error: type[Exception]) -> None:
    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(),
        httpx.MockTransport(lambda request: httpx.Response(status)),
    )
    with pytest.raises(error):
        client.get_repository("a", "b")
    client.close()


def test_protocol_size_shape_and_content_type_errors(tmp_path: Path) -> None:
    clients = [
        HttpxGitHubClient(
            GitHubSettings(maximum_retry_attempts=1),
            AcquisitionSettings(maximum_metadata_response_bytes=2),
            httpx.MockTransport(lambda request: httpx.Response(200, content=b"{}x")),
        ),
        HttpxGitHubClient(
            GitHubSettings(maximum_retry_attempts=1),
            AcquisitionSettings(),
            httpx.MockTransport(lambda request: httpx.Response(200, json=[])),
        ),
    ]
    for client in clients:
        with pytest.raises(GitHubProtocolError):
            client.get_repository("a", "b")
        client.close()
    client = HttpxGitHubClient(
        GitHubSettings(maximum_retry_attempts=1),
        AcquisitionSettings(),
        httpx.MockTransport(
            lambda request: httpx.Response(200, content=b"x", headers={"content-type": "text/html"})
        ),
    )
    with pytest.raises(ArchiveDownloadError):
        client.download_archive("a", "b", "a" * 40, tmp_path / "bad")
    client.close()
