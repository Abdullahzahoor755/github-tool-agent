import io
import tarfile
from pathlib import Path

import pytest

from github_tool_agent.domain.shared.errors import UnsafeArchiveError
from github_tool_agent.infrastructure.acquisition.safe_extractor import (
    ExtractionLimits,
    SafeTarExtractor,
)


def extractor(**overrides: int | float) -> SafeTarExtractor:
    values = dict(
        maximum_total_bytes=1024,
        maximum_single_file_bytes=512,
        maximum_file_count=10,
        maximum_depth=5,
        maximum_path_length=100,
        maximum_filename_length=30,
        maximum_compression_ratio=20,
    )
    values.update(overrides)
    return SafeTarExtractor(ExtractionLimits(**values))


def archive(path: Path, entries: list[tuple[str, bytes, str]]) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, content, kind in entries:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            if kind == "symlink":
                item.type = tarfile.SYMTYPE
                item.linkname = "../../outside"
            elif kind == "hardlink":
                item.type = tarfile.LNKTYPE
                item.linkname = "target"
            elif kind == "fifo":
                item.type = tarfile.FIFOTYPE
            tar.addfile(item, io.BytesIO(content) if kind == "file" else None)


@pytest.mark.parametrize(
    "name",
    [
        "../../outside.txt",
        "/tmp/outside.txt",
        "a/../../../outside",
        "C:/outside.txt",
        "\\\\host\\share",
    ],
)
def test_unsafe_paths_never_escape(tmp_path: Path, name: str) -> None:
    packed, output = tmp_path / "bad.tar.gz", tmp_path / "output"
    archive(packed, [(name, b"owned", "file")])
    with pytest.raises(UnsafeArchiveError):
        extractor().extract(packed, output)
    assert not output.exists()
    assert not (tmp_path.parent / "outside.txt").exists()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo"])
def test_links_and_special_files_rejected(tmp_path: Path, kind: str) -> None:
    packed, output = tmp_path / "bad.tar.gz", tmp_path / "output"
    archive(packed, [("repo/item", b"", kind)])
    with pytest.raises(UnsafeArchiveError):
        extractor().extract(packed, output)
    assert not output.exists()


def test_duplicate_case_collision_and_limits(tmp_path: Path) -> None:
    cases = [
        [("repo/A", b"1", "file"), ("repo/a", b"2", "file")],
        [("repo/" + "a" * 40, b"1", "file")],
        [("repo/a/b/c/d/e/f", b"1", "file")],
        [("repo/large", b"x" * 600, "file")],
    ]
    for index, entries in enumerate(cases):
        packed, output = tmp_path / f"bad{index}.tar.gz", tmp_path / f"out{index}"
        archive(packed, entries)
        with pytest.raises(UnsafeArchiveError):
            extractor().extract(packed, output)


def test_successful_extraction_strips_github_root(tmp_path: Path) -> None:
    packed, output = tmp_path / "ok.tar.gz", tmp_path / "output"
    archive(packed, [("owner-repo-sha/readme.txt", b"safe", "file")])
    extractor(maximum_compression_ratio=100).extract(packed, output)
    assert (output / "readme.txt").read_bytes() == b"safe"
