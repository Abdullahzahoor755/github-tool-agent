from uuid import uuid4

from github_tool_agent.domain.shared.value_objects import (
    AcquisitionId,
    AuditEventId,
    CorrelationId,
    ExecutionId,
    ToolId,
)


class UuidIdentifierGenerator:
    def new_tool_id(self) -> ToolId:
        return ToolId(f"tool_{uuid4().hex}")

    def new_acquisition_id(self) -> AcquisitionId:
        return AcquisitionId(f"acq_{uuid4().hex}")

    def new_audit_event_id(self) -> AuditEventId:
        return AuditEventId(f"aud_{uuid4().hex}")

    def new_execution_id(self) -> ExecutionId:
        return ExecutionId(f"exe_{uuid4().hex}")

    def new_correlation_id(self) -> CorrelationId:
        return CorrelationId(f"cor_{uuid4().hex}")

    def new_snapshot_id(self) -> str:
        return f"snap_{uuid4().hex}"

    def new_source_artifact_id(self) -> str:
        return f"src_{uuid4().hex}"

    def new_evidence_id(self) -> str:
        return f"evd_{uuid4().hex}"

    def new_discovery_id(self) -> str:
        return f"dis_{uuid4().hex}"

    def new_sandbox_id(self) -> str:
        return f"sbx_{uuid4().hex}"

    def new_build_id(self) -> str:
        return f"bld_{uuid4().hex}"

    def new_build_plan_id(self) -> str:
        return f"bpl_{uuid4().hex}"

    def new_build_artifact_id(self) -> str:
        return f"bar_{uuid4().hex}"

    def new_build_cache_id(self) -> str:
        return f"bce_{uuid4().hex}"

    def new_build_step_execution_id(self) -> str:
        return f"bse_{uuid4().hex}"
