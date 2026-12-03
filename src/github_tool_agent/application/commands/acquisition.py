from collections.abc import Callable
from dataclasses import dataclass

from github_tool_agent.application.dto.results import AcquisitionResult
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.domain.acquisition.models import AcquisitionSession
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.shared.errors import DomainError
from github_tool_agent.domain.shared.value_objects import CorrelationId, RepositoryUrl


@dataclass(frozen=True, slots=True)
class InitializeAcquisitionCommand:
    repository_url: str
    requester_identity: str
    requested_capability: str | None = None
    correlation_id: str | None = None


class InitializeAcquisitionHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        clock: Clock,
        ids: IdentifierGenerator,
        allowed_hosts: tuple[str, ...],
    ) -> None:
        self.uow_factory, self.clock, self.ids, self.allowed_hosts = (
            uow_factory,
            clock,
            ids,
            allowed_hosts,
        )

    def __call__(self, command: InitializeAcquisitionCommand) -> AcquisitionResult:
        url = RepositoryUrl(command.repository_url)
        if url.host not in self.allowed_hosts:
            raise DomainError(f"Repository host '{url.host}' is not allowed.")
        now, acquisition_id = self.clock.now(), self.ids.new_acquisition_id()
        correlation = (
            CorrelationId(command.correlation_id)
            if command.correlation_id
            else self.ids.new_correlation_id()
        )
        acquisition = AcquisitionSession.start(
            acquisition_id=acquisition_id,
            repository_url=url,
            requester_identity=command.requester_identity,
            requested_at=now,
            correlation_id=correlation,
            requested_capability=command.requested_capability,
        )
        audit = AuditEvent(
            self.ids.new_audit_event_id(),
            correlation,
            ActorType.USER,
            command.requester_identity,
            "acquisition.create",
            "AcquisitionSession",
            str(acquisition_id),
            now,
            AuditOutcome.SUCCESS,
            metadata={"repository_host": url.host},
        )
        with self.uow_factory() as uow:
            uow.acquisitions.add(acquisition)
            uow.audit_events.append(audit)
            uow.domain_events.append_many(acquisition.pull_events())
            uow.commit()
        return AcquisitionResult(
            str(acquisition_id), str(url), acquisition.stage.value, str(correlation), now.value
        )
