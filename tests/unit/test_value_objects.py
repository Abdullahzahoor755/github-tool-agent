from datetime import UTC, datetime

import pytest

from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import (
    CommitSha,
    RepositoryUrl,
    Timestamp,
    ToolName,
)


def test_repository_url_normalizes() -> None:
    url = RepositoryUrl("https://GitHub.com/Owner/repo.git/")
    assert url.value == "https://github.com/Owner/repo"
    assert url.host == "github.com" and str(url.owner) == "Owner" and str(url.name) == "repo"


@pytest.mark.parametrize(
    "value", ["http://github.com/a/b", "https://user:x@github.com/a/b", "https://github.com/a"]
)
def test_repository_url_rejects_unsafe_shapes(value: str) -> None:
    with pytest.raises(DomainError):
        RepositoryUrl(value)


def test_commit_tool_name_and_timestamp_validation() -> None:
    assert str(CommitSha("A" * 40)) == "a" * 40
    assert str(ToolName(" My Useful_Tool ")) == "my-useful-tool"
    with pytest.raises(DomainError):
        CommitSha("abc")
    with pytest.raises(DomainError):
        Timestamp(datetime.now())
    assert Timestamp(datetime.now(UTC)).value.tzinfo is UTC
