from __future__ import annotations

import hashlib
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass

from github_tool_agent.application.ports.acquisition import SourceStorePort
from github_tool_agent.application.ports.sandbox_runtime import BaseImageRequest, SandboxRuntime
from github_tool_agent.application.ports.services import Clock, IdentifierGenerator, UnitOfWork
from github_tool_agent.application.ports.workspace import WorkspaceStore
from github_tool_agent.application.services.sandbox import (
    RuntimeVerifier,
    SandboxApprovalGuard,
    SandboxPolicyResolver,
    WorkspacePreparer,
    build_specification,
)
from github_tool_agent.config.settings import SandboxSettings
from github_tool_agent.domain.audit.models import ActorType, AuditEvent, AuditOutcome
from github_tool_agent.domain.sandbox.lifecycle import SandboxState
from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    ImageDigest,
    RuntimeHealthStatus,
    SandboxSession,
    SandboxSessionId,
    WorkspaceIdentifier,
    WorkspaceReservation,
)
from github_tool_agent.domain.sandbox.policies import SandboxSecurityPolicy
from github_tool_agent.domain.shared.errors import (
    GitHubToolAgentError,
    SandboxIdempotencyConflict,
    SandboxPolicyBlocked,
    SandboxRuntimeUnavailable,
    SandboxRuntimeUnsafe,
    ToolNotFoundError,
)
from github_tool_agent.domain.shared.value_objects import CorrelationId, ToolId


@dataclass(frozen=True, slots=True)
class CreateSandboxCommand:
    tool_id: str
    requester: str
    correlation_id: str
    idempotency_key: str
    source_artifact_id: str | None = None
    policy_id: str | None = None
    base_image_override: str | None = None
    owner_build_job_id: str | None = None
    owner_verification_session_id: str | None = None
    verification_plan_digest: str | None = None
    verification_pack_id: str | None = None
    verification_pack_version: str | None = None
    prepared_workspace: WorkspaceReservation | None = None
    allow_verified_execution: bool = False


@dataclass(frozen=True, slots=True)
class SandboxResult:
    sandbox_id: str
    tool_id: str
    source_artifact_id: str
    state: str
    runtime_backend: str
    runtime_instance_id: str | None
    image_reference: str
    image_digest: str
    policy_id: str
    policy_version: str
    repository_code_executed: bool = False


class CreateSandboxHandler:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        runtime: SandboxRuntime,
        source_store: SourceStorePort,
        workspace_store: WorkspaceStore,
        source_verifier: Callable[[str, str, str], None],
        policy_resolver: SandboxPolicyResolver,
        approval_guard: SandboxApprovalGuard,
        runtime_verifier: RuntimeVerifier,
        clock: Clock,
        ids: IdentifierGenerator,
        settings: SandboxSettings,
    ) -> None:
        self.uow_factory, self.runtime, self.source_store = uow_factory, runtime, source_store
        self.workspace_store, self.source_verifier = workspace_store, source_verifier
        self.policy_resolver, self.approval_guard = policy_resolver, approval_guard
        self.runtime_verifier, self.clock, self.ids, self.settings = (
            runtime_verifier,
            clock,
            ids,
            settings,
        )

    def __call__(self, command: CreateSandboxCommand) -> SandboxResult:
        fingerprint = self._fingerprint(command)
        with self.uow_factory() as uow:
            duplicate = uow.sandboxes.get_by_idempotency_key(command.idempotency_key)
            if duplicate:
                if duplicate.request_fingerprint != fingerprint:
                    raise SandboxIdempotencyConflict(
                        "Idempotency key was already used with different parameters."
                    )
                return self._result(duplicate)
            tool = uow.registered_tools.get_by_id(ToolId(command.tool_id))
            if tool is None:
                raise ToolNotFoundError("Tool was not found.")
            artifact = (
                uow.source_artifacts.get_by_id(command.source_artifact_id)
                if command.source_artifact_id
                else uow.source_artifacts.get_by_content_digest(tool.content_digest)
            )
            if artifact is None:
                raise SandboxPolicyBlocked("Tool source artifact was not found.")
            if command.owner_build_job_id is not None:
                build_job = uow.build_jobs.get_by_id(command.owner_build_job_id)
                if (
                    build_job is None
                    or build_job.tool_id != command.tool_id
                    or build_job.source_artifact_id != artifact.artifact_id
                    or (
                        command.owner_verification_session_id is None
                        and command.idempotency_key != f"build-sandbox-{command.owner_build_job_id}"
                    )
                ):
                    raise SandboxPolicyBlocked(
                        "Build sandbox ownership does not match persisted build evidence."
                    )
            report = uow.inspections.get_by_source_version(
                artifact.artifact_id, self.approval_guard.accepted_scanner_version
            )
            if report is None:
                raise SandboxPolicyBlocked("Required source inspection report was not found.")
        policy = self.policy_resolver.resolve(command.policy_id)
        with self.uow_factory() as uow:
            if any(
                item.tool_id == command.tool_id
                and item.source_artifact_id == artifact.artifact_id
                and item.policy_id == policy.policy_id
                for item in uow.sandboxes.list_active()
            ):
                raise SandboxPolicyBlocked(
                    "An active sandbox already exists for this tool, source, and policy."
                )
        try:
            self.approval_guard.validate(
                tool,
                artifact,
                report,
                allow_verified_execution=(
                    command.allow_verified_execution
                    or command.owner_verification_session_id is not None
                ),
            )
        except SandboxPolicyBlocked as error:
            return self._persist_blocked(
                command, fingerprint, artifact.artifact_id, report.report_id, policy, error
            )
        self.source_verifier(artifact.artifact_id, command.requester, command.correlation_id)
        now = self.clock.now()
        sandbox_id = SandboxSessionId(self.ids.new_sandbox_id())
        workspace = (
            command.prepared_workspace.workspace_id
            if command.prepared_workspace is not None
            else WorkspaceIdentifier(str(sandbox_id))
        )
        if command.prepared_workspace is not None:
            self.workspace_store.validate_reservation(
                command.prepared_workspace,
                command.prepared_workspace.owner_id,
                command.prepared_workspace.purpose,
            )
            self.workspace_store.attach_reservation(command.prepared_workspace, str(sandbox_id))
        image_ref = self.policy_resolver.select_image(report, command.base_image_override)
        labels = self._labels(
            sandbox_id,
            command.tool_id,
            artifact.artifact_id,
            str(policy.version),
            command.owner_build_job_id,
            command.owner_verification_session_id,
            command.verification_plan_digest,
            command.verification_pack_id,
            command.verification_pack_version,
            command.prepared_workspace,
        )
        session = SandboxSession(
            sandbox_id=sandbox_id,
            tool_id=command.tool_id,
            source_artifact_id=artifact.artifact_id,
            inspection_report_id=report.report_id,
            runtime_backend=policy.backend,
            base_image_reference=image_ref,
            base_image_digest=ImageDigest("sha256:" + "0" * 64),
            policy_id=policy.policy_id,
            policy_version=policy.version,
            workspace_identifier=workspace,
            network_mode=policy.network_mode,
            root_filesystem_mode=policy.root_filesystem_mode,
            effective_user=policy.user,
            cpu_limit=policy.cpu,
            memory_limit=policy.memory,
            process_limit=policy.pids,
            file_descriptor_limit=policy.file_descriptors,
            temporary_storage_limit=policy.temporary_storage,
            lifetime=policy.maximum_lifetime,
            idempotency_key=command.idempotency_key,
            request_fingerprint=fingerprint,
            correlation_id=CorrelationId(command.correlation_id),
            created_at=now,
            updated_at=now,
            labels=labels,
        )
        with self.uow_factory() as uow:
            uow.sandboxes.add(session)
            self._audit(uow, session, command.requester, "sandbox.requested", AuditOutcome.SUCCESS)
            uow.commit()
        specification = None
        try:
            self._transition(session, SandboxState.VALIDATING)
            health = self.runtime.doctor()
            if health.status is RuntimeHealthStatus.UNAVAILABLE:
                raise SandboxRuntimeUnavailable("Sandbox runtime is unavailable.")
            if health.status is RuntimeHealthStatus.UNSAFE:
                raise SandboxRuntimeUnsafe("Sandbox runtime failed mandatory security checks.")
            if self.settings.require_apparmor and "APPARMOR_NOT_DETECTED" in health.warnings:
                raise SandboxRuntimeUnsafe("Required AppArmor enforcement is unavailable.")
            architecture = health.architecture or "amd64"
            image = self.runtime.ensure_base_image(BaseImageRequest(image_ref, architecture))
            with self.uow_factory() as uow:
                cached = uow.sandbox_images.get(str(image_ref), architecture)
                if cached and cached.digest != image.digest:
                    raise SandboxPolicyBlocked(
                        "Trusted image tag digest changed and requires explicit policy approval."
                    )
                if cached is None:
                    uow.sandbox_images.add(image, str(policy.version))
                    uow.commit()
            session.base_image_digest = image.digest
            self._transition(session, SandboxState.PREPARING_WORKSPACE)
            source_path = self.source_store.source_path(artifact.relative_source_path)
            preparer = WorkspacePreparer(self.workspace_store)
            if command.prepared_workspace is None:
                preparer.prepare(workspace, source_path)
            specification = build_specification(
                policy,
                image,
                workspace,
                preparer.mounts(
                    workspace,
                    verification=command.owner_verification_session_id is not None,
                ),
                labels,
                self.settings.stop_timeout_seconds,
                self.settings.idle_commands[image_ref.value.split("@", 1)[0]],
            )
            self._transition(session, SandboxState.CREATING)
            runtime = self.runtime.create(specification)
            session.attach_runtime(runtime.runtime_id)
            self._transition(session, SandboxState.CREATED)
            self._transition(session, SandboxState.VERIFYING)
            actual = self.runtime.inspect(str(runtime.runtime_id))
            verified = self.runtime_verifier.verify(specification, actual, self.clock.now())
            with self.uow_factory() as uow:
                for evidence in verified.evidence:
                    uow.sandboxes.add_evidence(str(session.sandbox_id), evidence)
                session.transition(SandboxState.READY, self.clock.now())
                uow.sandboxes.save(session)
                uow.domain_events.append_many(session.pull_events())
                self._audit(uow, session, command.requester, "sandbox.ready", AuditOutcome.SUCCESS)
                uow.commit()
            return self._result(session)
        except GitHubToolAgentError as error:
            if command.prepared_workspace is not None:
                self.workspace_store.release_reservation(command.prepared_workspace)
            self._cleanup_partial(session)
            if isinstance(error, SandboxPolicyBlocked):
                session.block(self.clock.now(), error.code, error.safe_message)
            elif error.code == "SANDBOX_VERIFICATION_FAILED":
                session.block(self.clock.now(), "RUNTIME_CONFIGURATION_DRIFT", error.safe_message)
            else:
                session.fail(self.clock.now(), error.code, error.safe_message, error.retryable)
            with self.uow_factory() as uow:
                uow.sandboxes.save(session)
                uow.domain_events.append_many(session.pull_events())
                self._audit(
                    uow,
                    session,
                    command.requester,
                    "sandbox.failed",
                    AuditOutcome.FAILURE,
                    error.code,
                )
                uow.commit()
            return self._result(session)

    def _transition(self, session: SandboxSession, state: SandboxState) -> None:
        session.transition(state, self.clock.now())
        with self.uow_factory() as uow:
            uow.sandboxes.save(session)
            uow.domain_events.append_many(session.pull_events())
            uow.commit()

    def _cleanup_partial(self, session: SandboxSession) -> None:
        if session.runtime_instance_id:
            with suppress(GitHubToolAgentError):
                self.runtime.remove(str(session.runtime_instance_id), True)
        with suppress(GitHubToolAgentError):
            self.workspace_store.remove(session.workspace_identifier)

    def _persist_blocked(
        self,
        command: CreateSandboxCommand,
        fingerprint: str,
        artifact_id: str,
        report_id: str,
        policy: SandboxSecurityPolicy,
        error: SandboxPolicyBlocked,
    ) -> SandboxResult:
        now = self.clock.now()
        sandbox_id = SandboxSessionId(self.ids.new_sandbox_id())
        session = SandboxSession(
            sandbox_id=sandbox_id,
            tool_id=command.tool_id,
            source_artifact_id=artifact_id,
            inspection_report_id=report_id,
            runtime_backend=policy.backend,
            base_image_reference=BaseImageReference(self.settings.neutral_image),
            base_image_digest=ImageDigest("sha256:" + "0" * 64),
            policy_id=policy.policy_id,
            policy_version=policy.version,
            workspace_identifier=WorkspaceIdentifier(str(sandbox_id)),
            network_mode=policy.network_mode,
            root_filesystem_mode=policy.root_filesystem_mode,
            effective_user=policy.user,
            cpu_limit=policy.cpu,
            memory_limit=policy.memory,
            process_limit=policy.pids,
            file_descriptor_limit=policy.file_descriptors,
            temporary_storage_limit=policy.temporary_storage,
            lifetime=policy.maximum_lifetime,
            idempotency_key=command.idempotency_key,
            request_fingerprint=fingerprint,
            correlation_id=CorrelationId(command.correlation_id),
            created_at=now,
            updated_at=now,
        )
        session.block(now, "APPROVAL_GUARD_BLOCKED", error.safe_message)
        with self.uow_factory() as uow:
            uow.sandboxes.add(session)
            uow.domain_events.append_many(session.pull_events())
            self._audit(
                uow,
                session,
                command.requester,
                "sandbox.policy_blocked",
                AuditOutcome.DENIED,
                error.code,
            )
            uow.commit()
        return self._result(session)

    def _audit(
        self,
        uow: UnitOfWork,
        session: SandboxSession,
        actor: str,
        action: str,
        outcome: AuditOutcome,
        error_code: str | None = None,
    ) -> None:
        uow.audit_events.append(
            AuditEvent(
                self.ids.new_audit_event_id(),
                session.correlation_id,
                ActorType.AGENT,
                actor,
                action,
                "SandboxSession",
                str(session.sandbox_id),
                self.clock.now(),
                outcome,
                metadata={
                    "tool_id": session.tool_id,
                    "source_artifact_id": session.source_artifact_id,
                    "policy_version": str(session.policy_version),
                    "state": session.state.value,
                    "image_digest": str(session.base_image_digest),
                },
                error_code=error_code,
            )
        )

    @staticmethod
    def _labels(
        sandbox_id: SandboxSessionId,
        tool_id: str,
        source_id: str,
        policy_version: str,
        owner_build_job_id: str | None,
        owner_verification_session_id: str | None = None,
        verification_plan_digest: str | None = None,
        verification_pack_id: str | None = None,
        verification_pack_version: str | None = None,
        prepared_workspace: WorkspaceReservation | None = None,
    ) -> dict[str, str]:
        labels = {
            "github-tool-agent.managed": "true",
            "github-tool-agent.sandbox-id": str(sandbox_id),
            "github-tool-agent.tool-id": tool_id,
            "github-tool-agent.source-artifact-id": source_id,
            "github-tool-agent.policy-version": policy_version,
        }
        if owner_build_job_id is not None:
            labels["github-tool-agent.build-job-id"] = owner_build_job_id
        if owner_verification_session_id is not None:
            if not all((verification_plan_digest, verification_pack_id, verification_pack_version)):
                raise SandboxPolicyBlocked("Verification sandbox labels are incomplete.")
            assert verification_plan_digest is not None
            assert verification_pack_id is not None
            assert verification_pack_version is not None
            labels.update(
                {
                    "github-tool-agent.verification-session-id": owner_verification_session_id,
                    "github-tool-agent.verification-plan-digest": verification_plan_digest,
                    "github-tool-agent.verification-pack-id": verification_pack_id,
                    "github-tool-agent.verification-pack-version": verification_pack_version,
                    "github-tool-agent.resource-purpose": "verification",
                }
            )
        if prepared_workspace is not None:
            labels.update(
                {
                    "github-tool-agent.workspace-id": str(prepared_workspace.workspace_id),
                    "github-tool-agent.workspace-reservation-id": prepared_workspace.reservation_id,
                    "github-tool-agent.workspace-owner-id": prepared_workspace.owner_id,
                    "github-tool-agent.workspace-purpose": prepared_workspace.purpose,
                    "github-tool-agent.workspace-version": str(prepared_workspace.version),
                }
            )
        return labels

    @staticmethod
    def _fingerprint(command: CreateSandboxCommand) -> str:
        raw = "\0".join(
            (
                command.tool_id,
                command.source_artifact_id or "",
                command.policy_id or "",
                command.base_image_override or "",
                command.owner_build_job_id or "",
                command.owner_verification_session_id or "",
                command.verification_plan_digest or "",
                command.verification_pack_id or "",
                command.verification_pack_version or "",
                command.prepared_workspace.reservation_id if command.prepared_workspace else "",
                "verified-execution" if command.allow_verified_execution else "",
            )
        )
        return hashlib.sha256(raw.encode()).hexdigest()

    @staticmethod
    def _result(session: SandboxSession) -> SandboxResult:
        return SandboxResult(
            str(session.sandbox_id),
            session.tool_id,
            session.source_artifact_id,
            session.state.value,
            session.runtime_backend.value,
            str(session.runtime_instance_id) if session.runtime_instance_id else None,
            str(session.base_image_reference),
            str(session.base_image_digest),
            str(session.policy_id),
            str(session.policy_version),
        )
