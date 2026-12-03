from __future__ import annotations

import threading
from dataclasses import replace
from pathlib import Path

from sqlalchemy import text

from tests.phase5.test_tool_catalog_store import registration, store


def test_real_store_concurrent_seeded_subsequent_versions_allocate_consecutively(
    tmp_path: Path,
) -> None:
    catalog = store(tmp_path)
    seed = catalog.register(registration())
    seed_values = (seed.version.tool_version_id, seed.version.artifact_digest, seed.evidence.digest)
    with catalog.session_factory() as session:
        assert {
            row[0]
            for row in session.execute(text("SELECT version_number FROM catalog_tool_versions"))
        } == {1}
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 1

    def variant(key: str):
        digest = "sha256:" + key * 64
        version = replace(
            seed.version,
            tool_version_id="ctv_" + key * 32,
            artifact_id="bar_" + key * 32,
            artifact_digest=digest,
            verification_report_id=f"rep-{key}",
        )
        return replace(
            seed,
            version=version,
            evidence=replace(
                seed.evidence,
                registration_id="ctr_" + key * 32,
                request_id=f"req-{key}",
                tool_version_id=version.tool_version_id,
                verification_report_id=version.verification_report_id,
                artifact_id=version.artifact_id,
                artifact_digest=digest,
            ),
        )

    barrier, outcomes, errors = threading.Barrier(2), [], []

    def worker(value) -> None:
        try:
            barrier.wait()
            outcomes.append(catalog.register(value))
        except Exception as error:
            errors.append(error)

    threads = [
        threading.Thread(target=worker, args=(item,)) for item in (variant("c"), variant("d"))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert not errors and {item.version.version_number for item in outcomes} == {2, 3}
    with catalog.session_factory() as session:
        rows = list(
            session.execute(
                text("SELECT version_number,artifact_digest,status FROM catalog_tool_versions")
            )
        )
        assert {row[0] for row in rows} == {1, 2, 3}
        assert {row[1] for row in rows} == {"sha256:" + key * 64 for key in "acd"}
        assert {row[2] for row in rows} == {"REGISTERED_INACTIVE"}
        assert session.execute(text("SELECT COUNT(*) FROM catalog_tools")).scalar_one() == 1
        assert (
            session.execute(
                text("SELECT MAX(version_number) FROM catalog_tool_versions")
            ).scalar_one()
            == 3
        )
        assert session.execute(text("SELECT COUNT(*) FROM tool_registrations")).scalar_one() == 3
        assert session.execute(text("SELECT next_version FROM catalog_tools")).scalar_one() == 3
    assert seed_values == (
        seed.version.tool_version_id,
        seed.version.artifact_digest,
        seed.evidence.digest,
    )
