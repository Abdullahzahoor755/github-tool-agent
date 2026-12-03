from __future__ import annotations

from github_tool_agent.application.ports.build_runtime import BuildNetworkEvidence
from github_tool_agent.domain.build.models import BuildNetworkMode
from github_tool_agent.domain.shared.errors import BuildRuntimeError


class DisabledBuildNetworkController:
    """Fail-closed controller used when an allowlisting egress proxy is unavailable."""

    def prepare(
        self,
        runtime_id: str,
        mode: BuildNetworkMode,
        allowed_registries: tuple[str, ...],
        allowed_git_hosts: tuple[str, ...],
    ) -> BuildNetworkEvidence:
        if not runtime_id:
            raise BuildRuntimeError("Managed runtime identifier is required.")
        if mode is not BuildNetworkMode.NONE:
            raise BuildRuntimeError(
                "Controlled dependency network capability is unavailable.",
                details={"mode": mode.value},
            )
        return BuildNetworkEvidence(mode, (), (), "container-network-none", True)

    def disable(self, runtime_id: str) -> BuildNetworkEvidence:
        if not runtime_id:
            raise BuildRuntimeError("Managed runtime identifier is required.")
        return BuildNetworkEvidence(
            BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
            (),
            (),
            "container-network-none",
            True,
        )
