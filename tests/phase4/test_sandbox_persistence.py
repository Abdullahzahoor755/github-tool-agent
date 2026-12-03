from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from github_tool_agent.domain.sandbox.models import RuntimeEvidence
from github_tool_agent.domain.shared.value_objects import Timestamp
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base
from github_tool_agent.infrastructure.persistence.sqlalchemy.sandbox_repositories import (
    SqlAlchemySandboxImageRepository,
    SqlAlchemySandboxRepository,
)
from tests.phase4.test_sandbox_domain import session
from tests.phase4.test_workspace_and_verifier import specification


def test_sandbox_repository_round_trip_and_evidence(tmp_path) -> None:
    engine = create_database_engine(f"sqlite:///{tmp_path / 'sandbox.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    item = session()
    with factory() as db:
        db.execute(text("PRAGMA foreign_keys=OFF"))
        repo = SqlAlchemySandboxRepository(db)
        repo.add(item)
        db.commit()
        loaded = repo.get_by_id(str(item.sandbox_id))
        assert loaded is not None and loaded.request_fingerprint == "fingerprint"
        assert repo.get_by_idempotency_key("key") is not None
        assert len(repo.list_active()) == len(repo.list_all()) == 1
        evidence = RuntimeEvidence(
            "read_only_root", "True", "True", True, Timestamp(datetime.now(UTC))
        )
        repo.add_evidence(str(item.sandbox_id), evidence)
        db.commit()
        assert repo.list_evidence(str(item.sandbox_id))[0].passed
        loaded.transition(
            __import__(
                "github_tool_agent.domain.sandbox.lifecycle", fromlist=["SandboxState"]
            ).SandboxState.VALIDATING,
            Timestamp(datetime.now(UTC)),
        )
        repo.save(loaded)
        db.commit()
        assert repo.get_by_id(str(item.sandbox_id)).state.value == "VALIDATING"
        images = SqlAlchemySandboxImageRepository(db)
        image = specification().image
        images.add(image, "sandbox-v1")
        db.commit()
        assert images.get(str(image.reference), image.architecture) == image
        assert images.list_all() == [image]
    engine.dispose()
