import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from github_tool_agent.application.commands.acquisition import (
    InitializeAcquisitionCommand,
    InitializeAcquisitionHandler,
)
from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.infrastructure.clock.system import SystemClock
from github_tool_agent.infrastructure.ids.uuid_generator import UuidIdentifierGenerator
from github_tool_agent.infrastructure.persistence.sqlalchemy.engine import create_database_engine
from github_tool_agent.infrastructure.persistence.sqlalchemy.models import (
    AcquisitionSessionModel,
    AuditEventModel,
    Base,
    DomainEventModel,
)
from github_tool_agent.infrastructure.persistence.sqlalchemy.unit_of_work import (
    SqlAlchemyUnitOfWork,
)


@pytest.fixture
def factory(tmp_path):
    engine = create_database_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)


def test_acquisition_state_audit_and_event_commit_atomically(factory) -> None:
    handler = InitializeAcquisitionHandler(
        lambda: SqlAlchemyUnitOfWork(factory),
        SystemClock(),
        UuidIdentifierGenerator(),
        ("github.com",),
    )
    result = handler(InitializeAcquisitionCommand("https://github.com/example/tool", "tester"))
    with factory() as session:
        assert session.get(AcquisitionSessionModel, result.acquisition_id) is not None
        assert session.scalar(select(func.count()).select_from(AuditEventModel)) == 1
        assert session.scalar(select(func.count()).select_from(DomainEventModel)) == 1


def test_unit_of_work_rolls_back(factory) -> None:
    ids, clock = UuidIdentifierGenerator(), SystemClock()
    from github_tool_agent.domain.acquisition.models import AcquisitionSession

    acquisition = AcquisitionSession.start(
        acquisition_id=ids.new_acquisition_id(),
        repository_url=__import__(
            "github_tool_agent.domain.shared.value_objects", fromlist=["RepositoryUrl"]
        ).RepositoryUrl("https://github.com/a/b"),
        requester_identity="test",
        requested_at=clock.now(),
        correlation_id=ids.new_correlation_id(),
    )
    with pytest.raises(RuntimeError), SqlAlchemyUnitOfWork(factory) as uow:
        uow.acquisitions.add(acquisition)
        raise RuntimeError("forced")
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(AcquisitionSessionModel)) == 0


def test_unsupported_host_never_commits(factory) -> None:
    handler = InitializeAcquisitionHandler(
        lambda: SqlAlchemyUnitOfWork(factory),
        SystemClock(),
        UuidIdentifierGenerator(),
        ("github.com",),
    )
    with pytest.raises(DomainError):
        handler(InitializeAcquisitionCommand("https://evil.example/a/b", "tester"))
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(AcquisitionSessionModel)) == 0
