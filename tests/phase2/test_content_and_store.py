import json
from pathlib import Path

from github_tool_agent.domain.acquisition.source_models import ProvenanceManifest
from github_tool_agent.infrastructure.acquisition.content_hasher import CanonicalContentHasher
from github_tool_agent.infrastructure.acquisition.source_store import FileSystemSourceStore


def manifest(relative: str) -> ProvenanceManifest:
    return ProvenanceManifest(
        1,
        "acq_x",
        "cor_x",
        "github",
        1,
        "https://github.com/a/b",
        "a",
        "b",
        None,
        "default",
        "a" * 40,
        "2026-01-01T00:00:00+00:00",
        "b" * 40,
        "github_commit_tarball",
        "sha256:" + "1" * 64,
        10,
        "sha256:" + "2" * 64,
        1,
        1,
        4,
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:00+00:00",
        "public",
        False,
        False,
        "MIT",
        "Python",
        "v1",
        "v1",
        "v1",
        {},
        (),
        relative,
    )


def test_digest_is_deterministic_and_path_sensitive(tmp_path: Path) -> None:
    first, second = tmp_path / "one", tmp_path / "two"
    first.mkdir()
    second.mkdir()
    (first / "b.txt").write_text("b")
    (first / "a.txt").write_text("a")
    (second / "a.txt").write_text("a")
    (second / "b.txt").write_text("b")
    hasher = CanonicalContentHasher(2)
    one, inventory, summary = hasher.hash_tree(first)
    two, _, _ = hasher.hash_tree(second)
    assert one == two and summary.file_count == 2 and len(inventory) == 2
    (second / "b.txt").write_text("changed")
    assert hasher.hash_tree(second)[0] != one


def test_source_store_finalizes_atomically(tmp_path: Path) -> None:
    store = FileSystemSourceStore(tmp_path / "sources", tmp_path / "tmp")
    with store.staging_directory() as staging:
        (staging / "source").mkdir()
        (staging / "source" / "x").write_text("x")
        location = store.finalize(
            staging, "Owner", "Repo", "a" * 40, manifest("github/owner/repo/" + "a" * 40), []
        )
    assert store.exists("Owner", "Repo", "a" * 40)
    assert (
        json.loads((store.source_path(location).parent / "provenance.json").read_text())[
            "source_provider"
        ]
        == "github"
    )
