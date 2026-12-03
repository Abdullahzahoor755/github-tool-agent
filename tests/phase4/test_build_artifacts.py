import io
import os
import stat
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from github_tool_agent.domain.build.models import ArtifactDeclaration, ArtifactKind
from github_tool_agent.domain.sandbox.models import WorkspaceIdentifier
from github_tool_agent.domain.shared.errors import BuildArtifactError
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.build.artifact_collector import (
    StructuralArtifactCollector,
)
from github_tool_agent.infrastructure.build.cache_store import FileSystemBuildCache
from github_tool_agent.infrastructure.sandbox.workspace_store import FileSystemWorkspaceStore

NOW = Timestamp(datetime.now(UTC))
ELF64_HEADER = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x02\x00\x3e\x00"


class Ids:
    count = 0

    def new_build_artifact_id(self):
        self.count += 1
        return f"bar_{self.count:032x}"


def workspace(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "main.py").write_text("repository bytes")
    store = FileSystemWorkspaceStore(tmp_path / "workspaces")
    identifier = WorkspaceIdentifier("sbx_" + "1" * 32)
    store.prepare(identifier, source)
    return store, identifier, store.host_path(identifier, "output")


def collector(store, count=10, size=1024):
    return StructuralArtifactCollector(store, Ids(), count, size)


def test_valid_wheel_jar_elf_and_directory_are_structurally_recorded(tmp_path) -> None:
    store, identifier, output = workspace(tmp_path)
    wheel = output / "tool.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("tool-1.dist-info/WHEEL", "Wheel-Version: 1.0")
    jar = output / "tool.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0")
    binary = output / "tool"
    binary.write_bytes(ELF64_HEADER + b"payload")
    binary.chmod(0o755)
    directory = output / "dist"
    directory.mkdir()
    (directory / "index.js").write_text("export default 1")
    records = collector(store).collect(
        "bld_" + "2" * 32,
        identifier,
        (
            ArtifactDeclaration("/workspace/output/tool.whl", ArtifactKind.PYTHON_WHEEL),
            ArtifactDeclaration("/workspace/output/tool.jar", ArtifactKind.JAVA_ARCHIVE),
            ArtifactDeclaration("/workspace/output/tool", ArtifactKind.NATIVE_BINARY),
            ArtifactDeclaration("/workspace/output/dist", ArtifactKind.DIRECTORY),
        ),
        NOW,
    )
    assert len(records) == 4 and all(item.structurally_verified for item in records)
    assert {item.detected_format for item in records} == {"zip", "elf", "directory"}


@pytest.mark.parametrize("attack", ["symlink", "hardlink", "setid", "world_writable", "fifo"])
def test_malicious_artifact_entries_are_rejected(tmp_path, attack) -> None:
    store, identifier, output = workspace(tmp_path)
    target = output / "artifact"
    if attack == "symlink":
        outside = tmp_path / "outside"
        outside.write_text("secret")
        target.symlink_to(outside)
    elif attack == "hardlink":
        original = output / "original"
        original.write_text("data")
        os.link(original, target)
    elif attack == "fifo":
        os.mkfifo(target)
    else:
        target.write_bytes(b"data")
        target.chmod(0o4755 if attack == "setid" else 0o777)
    with pytest.raises(BuildArtifactError):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/artifact", ArtifactKind.FILE),),
            NOW,
        )


def test_missing_invalid_oversized_and_excess_artifacts_fail_closed(tmp_path) -> None:
    store, identifier, output = workspace(tmp_path)
    with pytest.raises(BuildArtifactError):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/missing", ArtifactKind.FILE),),
            NOW,
        )
    bad_wheel = output / "bad.whl"
    bad_wheel.write_text("not a zip")
    with pytest.raises(BuildArtifactError):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/bad.whl", ArtifactKind.PYTHON_WHEEL),),
            NOW,
        )
    (output / "large").write_bytes(b"x" * 20)
    with pytest.raises(BuildArtifactError):
        collector(store, size=10).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/large", ArtifactKind.FILE),),
            NOW,
        )
    (output / "one").write_text("1")
    (output / "two").write_text("2")
    with pytest.raises(BuildArtifactError):
        collector(store, count=1).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/*", ArtifactKind.FILE),),
            NOW,
        )


def test_managed_cache_seals_verifies_restores_and_removes(tmp_path) -> None:
    source = tmp_path / "result"
    source.mkdir()
    (source / "artifact").write_text("verified bytes")
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)
    key = "sha256:" + "a" * 64
    stored = cache.seal(key, source)
    assert cache.seal(key, source) == stored
    destination = tmp_path / "restore"
    destination.mkdir()
    materialized = cache.restore(stored.relative_path, stored.digest, destination)
    assert materialized == stored
    assert (destination / "artifact").read_text() == "verified bytes"
    assert (cache.root / stored.relative_path / "artifact").read_text() == "verified bytes"
    assert cache.list_relative_paths() == (stored.relative_path,)
    cache.remove(stored.relative_path)
    assert cache.list_relative_paths() == ()


def test_managed_cache_rejects_bad_keys_limits_entries_and_integrity_drift(tmp_path) -> None:
    source = tmp_path / "result"
    source.mkdir()
    (source / "artifact").write_bytes(b"0123456789")
    cache = FileSystemBuildCache(tmp_path / "cache", 5)
    with pytest.raises(BuildArtifactError):
        cache.seal("bad", source)
    with pytest.raises(BuildArtifactError):
        cache.seal("sha256:" + "a" * 64, source)

    safe_cache = FileSystemBuildCache(tmp_path / "safe-cache", 100)
    stored = safe_cache.seal("sha256:" + "b" * 64, source)
    cached_file = safe_cache.root / stored.relative_path / "artifact"
    cached_file.write_text("tampered")
    destination = tmp_path / "restore"
    destination.mkdir()
    with pytest.raises(BuildArtifactError):
        safe_cache.restore(stored.relative_path, stored.digest, destination)
    with pytest.raises(BuildArtifactError, match="unavailable"):
        safe_cache.verify("cache-" + "f" * 64, stored.digest)
    with pytest.raises(BuildArtifactError):
        FileSystemBuildCache(Path("/"), 1)


def test_managed_cache_digest_binds_file_modes(tmp_path) -> None:
    source = tmp_path / "result"
    source.mkdir()
    artifact = source / "artifact"
    artifact.write_text("verified bytes")
    artifact.chmod(0o600)
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)
    stored = cache.seal("sha256:" + "c" * 64, source)
    cached_artifact = cache.root / stored.relative_path / "artifact"
    cached_artifact.chmod(0o700)

    with pytest.raises(BuildArtifactError, match="digest verification"):
        cache.verify(stored.relative_path, stored.digest)


def test_managed_cache_restore_stages_before_replacing_destination(tmp_path, monkeypatch) -> None:
    source = tmp_path / "result"
    source.mkdir()
    (source / "artifact").write_text("verified bytes")
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)
    stored = cache.seal("sha256:" + "d" * 64, source)
    cached_artifact = cache.root / stored.relative_path / "artifact"
    original_verify = cache.verify

    def verify_then_tamper(relative_path: str, expected_digest: str):
        verified = original_verify(relative_path, expected_digest)
        cached_artifact.write_text("tampered bytes")
        return verified

    monkeypatch.setattr(cache, "verify", verify_then_tamper)
    destination = tmp_path / "restore"
    destination.mkdir()
    with pytest.raises(BuildArtifactError, match="integrity verification"):
        cache.restore(stored.relative_path, stored.digest, destination)

    assert destination.is_dir()
    assert not any(destination.iterdir())
    assert not any(path.name.startswith(".build-cache-restore-") for path in tmp_path.iterdir())


def test_artifact_collector_rejects_invalid_limits_empty_and_conflicting_declarations(
    tmp_path,
) -> None:
    store, identifier, output = workspace(tmp_path)
    with pytest.raises(BuildArtifactError, match="limits must be positive"):
        StructuralArtifactCollector(store, Ids(), 0, 1)
    with pytest.raises(BuildArtifactError, match="must produce verified artifacts"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/optional", ArtifactKind.FILE, False),),
            NOW,
        )

    (output / "bundle.js").write_text("export default 1")
    with pytest.raises(BuildArtifactError, match="disagree about output type"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (
                ArtifactDeclaration("/workspace/output/bundle.js", ArtifactKind.FILE),
                ArtifactDeclaration("/workspace/output/bundle.js", ArtifactKind.NODE_DISTRIBUTION),
            ),
            NOW,
        )


def test_artifact_collector_rejects_native_and_directory_type_mismatches(tmp_path) -> None:
    store, identifier, output = workspace(tmp_path)
    native = output / "native"
    native.write_bytes(b"not-elf")
    native.chmod(0o755)
    with pytest.raises(BuildArtifactError, match="not a Linux ELF"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/native", ArtifactKind.NATIVE_BINARY),),
            NOW,
        )

    native.write_bytes(ELF64_HEADER + b"payload")
    native.chmod(0o600)
    with pytest.raises(BuildArtifactError, match="not marked executable"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/native", ArtifactKind.NATIVE_BINARY),),
            NOW,
        )

    regular = output / "not-a-directory"
    regular.write_text("bytes")
    with pytest.raises(BuildArtifactError, match="resolved to a regular file"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/not-a-directory", ArtifactKind.DIRECTORY),),
            NOW,
        )


def test_artifact_collector_enforces_archive_member_safety_and_metadata(tmp_path) -> None:
    store, identifier, output = workspace(tmp_path)

    unsafe = output / "unsafe.whl"
    with zipfile.ZipFile(unsafe, "w") as archive:
        archive.writestr("../escape", "bytes")
        archive.writestr("tool.dist-info/WHEEL", "Wheel-Version: 1.0")
    with pytest.raises(BuildArtifactError, match="unsafe member path"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/unsafe.whl", ArtifactKind.PYTHON_WHEEL),),
            NOW,
        )

    link_archive = output / "link.whl"
    with zipfile.ZipFile(link_archive, "w") as archive:
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "target")
        archive.writestr("tool.dist-info/WHEEL", "Wheel-Version: 1.0")
    with pytest.raises(BuildArtifactError, match="structural safety bounds"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/link.whl", ArtifactKind.PYTHON_WHEEL),),
            NOW,
        )

    missing_metadata = output / "missing.whl"
    with zipfile.ZipFile(missing_metadata, "w") as archive:
        archive.writestr("package.py", "value = 1")
    with pytest.raises(BuildArtifactError, match="wheel metadata is missing"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/missing.whl", ArtifactKind.PYTHON_WHEEL),),
            NOW,
        )

    empty_jar = output / "empty.jar"
    with zipfile.ZipFile(empty_jar, "w"):
        pass
    with pytest.raises(BuildArtifactError, match="Java archive is empty"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/empty.jar", ArtifactKind.JAVA_ARCHIVE),),
            NOW,
        )


def _write_tar(path: Path, name: str, payload: bytes, *, kind: bytes | None = None) -> None:
    with tarfile.open(path, "w:gz") as archive:
        member = tarfile.TarInfo(name)
        member.size = len(payload)
        if kind is not None:
            member.type = kind
        archive.addfile(member, io.BytesIO(payload))


def test_node_distribution_validation_accepts_inert_outputs_and_rejects_unsafe_archives(
    tmp_path,
) -> None:
    store, identifier, output = workspace(tmp_path)
    package = output / "package.tgz"
    _write_tar(package, "package/index.js", b"export default 1")
    script = output / "bundle.cjs"
    script.write_text("module.exports = 1")

    records = collector(store, size=4096).collect(
        "bld_" + "2" * 32,
        identifier,
        (
            ArtifactDeclaration("/workspace/output/package.tgz", ArtifactKind.NODE_DISTRIBUTION),
            ArtifactDeclaration("/workspace/output/bundle.cjs", ArtifactKind.NODE_DISTRIBUTION),
        ),
        NOW,
    )
    assert {(item.detected_format, item.media_type) for item in records} == {
        ("tar-gzip", "application/gzip"),
        ("cjs", "application/javascript"),
    }

    invalid = output / "invalid.tgz"
    invalid.write_text("not a tar archive")
    with pytest.raises(BuildArtifactError, match="not a valid gzip tar"):
        collector(store, size=4096).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/invalid.tgz", ArtifactKind.NODE_DISTRIBUTION),),
            NOW,
        )

    empty = output / "empty.tgz"
    with tarfile.open(empty, "w:gz"):
        pass
    with pytest.raises(BuildArtifactError, match="member count is invalid"):
        collector(store, size=4096).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/empty.tgz", ArtifactKind.NODE_DISTRIBUTION),),
            NOW,
        )

    unsafe = output / "unsafe.tgz"
    _write_tar(unsafe, "../escape", b"bytes")
    with pytest.raises(BuildArtifactError, match="contains an unsafe member"):
        collector(store, size=4096).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/unsafe.tgz", ArtifactKind.NODE_DISTRIBUTION),),
            NOW,
        )

    unexpected = output / "package.txt"
    unexpected.write_text("not JavaScript")
    with pytest.raises(BuildArtifactError, match="unexpected structure"):
        collector(store, size=4096).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/package.txt", ArtifactKind.NODE_DISTRIBUTION),),
            NOW,
        )


def test_artifact_collector_rejects_directory_and_output_tree_bounds(tmp_path) -> None:
    store, identifier, output = workspace(tmp_path)
    directory = output / "dist"
    directory.mkdir()
    (directory / "one").write_bytes(b"1234")
    (directory / "two").write_bytes(b"5678")
    with pytest.raises(BuildArtifactError, match="directory exceeds the size bound"):
        collector(store, count=10, size=5).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/dist", ArtifactKind.DIRECTORY),),
            NOW,
        )

    aggregate = output / "aggregate"
    aggregate.mkdir()
    (aggregate / "a").write_bytes(b"1234")
    (aggregate / "b").write_bytes(b"5678")
    with pytest.raises(BuildArtifactError, match="aggregate artifact bound"):
        collector(store, count=1, size=10).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/aggregate", ArtifactKind.DIRECTORY),),
            NOW,
        )

    (output / "Case").write_text("one")
    (output / "case").write_text("two")
    with pytest.raises(BuildArtifactError, match="case-colliding path"):
        collector(store).collect(
            "bld_" + "2" * 32,
            identifier,
            (ArtifactDeclaration("/workspace/output/*", ArtifactKind.FILE),),
            NOW,
        )


@pytest.mark.parametrize("relative_path", ["../escape", "/absolute", "nested/cache", "bad"])
def test_managed_cache_rejects_unmanaged_paths(tmp_path, relative_path) -> None:
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)
    with pytest.raises(BuildArtifactError, match="managed identifier"):
        cache.verify(relative_path, "sha256:" + "a" * 64)


def test_managed_cache_rejects_invalid_sources_destinations_and_conflicting_content(
    tmp_path,
) -> None:
    cache = FileSystemBuildCache(tmp_path / "cache", 32)
    with pytest.raises(BuildArtifactError, match="size must be positive"):
        FileSystemBuildCache(tmp_path / "bad-cache", 0)
    with pytest.raises(BuildArtifactError, match="unavailable"):
        cache.seal("sha256:" + "a" * 64, tmp_path / "missing")
    regular = tmp_path / "regular"
    regular.write_text("bytes")
    with pytest.raises(BuildArtifactError, match="directory can be cached"):
        cache.seal("sha256:" + "a" * 64, regular)
    with pytest.raises(BuildArtifactError, match="sha256 digest"):
        cache.seal("sha256:" + "z" * 64, tmp_path)

    first = tmp_path / "first"
    first.mkdir()
    (first / "artifact").write_bytes(b"first")
    second = tmp_path / "second"
    second.mkdir()
    (second / "artifact").write_bytes(b"different")
    key = "sha256:" + "b" * 64
    stored = cache.seal(key, first)
    with pytest.raises(BuildArtifactError, match="Existing cache content"):
        cache.seal(key, second)

    missing_destination = tmp_path / "missing-destination"
    with pytest.raises(BuildArtifactError, match="destination is unavailable"):
        cache.restore(stored.relative_path, stored.digest, missing_destination)
    nonempty = tmp_path / "nonempty"
    nonempty.mkdir()
    (nonempty / "existing").write_text("preserve")
    with pytest.raises(BuildArtifactError, match="empty managed directory"):
        cache.restore(stored.relative_path, stored.digest, nonempty)
    assert (nonempty / "existing").read_text() == "preserve"


def test_managed_cache_enforces_aggregate_size_and_unsafe_tree_metadata(tmp_path) -> None:
    cache = FileSystemBuildCache(tmp_path / "cache", 15)
    first = tmp_path / "first"
    first.mkdir()
    (first / "artifact").write_bytes(b"0123456789")
    cache.seal("sha256:" + "1" * 64, first)
    with pytest.raises(BuildArtifactError, match="total size bound"):
        cache.seal("sha256:" + "2" * 64, first)

    for name, prepare, message in (
        (
            "symlink",
            lambda root: (root / "artifact").symlink_to(tmp_path / "outside"),
            "unsafe filesystem entry",
        ),
        (
            "fifo",
            lambda root: os.mkfifo(root / "artifact"),
            "unsafe filesystem entry",
        ),
        (
            "world-writable-executable",
            lambda root: (root / "artifact").write_bytes(b"run"),
            "unsafe file metadata",
        ),
    ):
        root = tmp_path / name
        root.mkdir()
        if name == "symlink":
            (tmp_path / "outside").write_text("outside")
        prepare(root)
        if name == "world-writable-executable":
            (root / "artifact").chmod(0o777)
        isolated = FileSystemBuildCache(tmp_path / f"cache-{name}", 1024)
        with pytest.raises(BuildArtifactError, match=message):
            isolated.seal("sha256:" + "3" * 64, root)


def test_managed_cache_detects_case_collisions_hardlinks_and_escaped_entries(tmp_path) -> None:
    collision = tmp_path / "collision"
    collision.mkdir()
    (collision / "Case").write_text("one")
    (collision / "case").write_text("two")
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)
    with pytest.raises(BuildArtifactError, match="case-colliding"):
        cache.seal("sha256:" + "4" * 64, collision)

    hardlinks = tmp_path / "hardlinks"
    hardlinks.mkdir()
    original = hardlinks / "original"
    original.write_text("same inode")
    os.link(original, hardlinks / "alias")
    with pytest.raises(BuildArtifactError, match="unsafe file metadata"):
        cache.seal("sha256:" + "5" * 64, hardlinks)

    outside = tmp_path / "outside-cache"
    outside.mkdir(exist_ok=True)
    managed_name = "cache-" + "a" * 64
    (cache.root / managed_name).symlink_to(outside, target_is_directory=True)
    with pytest.raises(BuildArtifactError, match="escaped its managed root"):
        cache.verify(managed_name, "sha256:" + "a" * 64)


def test_managed_cache_wraps_atomic_write_restore_and_remove_errors(tmp_path, monkeypatch) -> None:
    source = tmp_path / "source-cache"
    source.mkdir()
    (source / "artifact").write_text("bytes")
    cache = FileSystemBuildCache(tmp_path / "cache", 1024)

    def fail_replace(*_args):
        raise OSError("replace failed")

    monkeypatch.setattr(
        "github_tool_agent.infrastructure.build.cache_store.os.replace", fail_replace
    )
    with pytest.raises(BuildArtifactError, match="cache write failed"):
        cache.seal("sha256:" + "6" * 64, source)

    monkeypatch.undo()
    stored = cache.seal("sha256:" + "7" * 64, source)
    destination = tmp_path / "destination"
    destination.mkdir()
    monkeypatch.setattr(
        "github_tool_agent.infrastructure.build.cache_store.os.replace", fail_replace
    )
    with pytest.raises(BuildArtifactError, match="cache restore failed"):
        cache.restore(stored.relative_path, stored.digest, destination)

    monkeypatch.undo()

    def fail_remove(*_args, **_kwargs):
        raise OSError("remove failed")

    monkeypatch.setattr(
        "github_tool_agent.infrastructure.build.cache_store.shutil.rmtree", fail_remove
    )
    with pytest.raises(BuildArtifactError, match="cache removal failed"):
        cache.remove(stored.relative_path)
