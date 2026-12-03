import os

import pytest


@pytest.mark.docker_integration
@pytest.mark.skipif(
    os.environ.get("GTA_RUN_DOCKER_INTEGRATION") != "1",
    reason="Set GTA_RUN_DOCKER_INTEGRATION=1 to run trusted live Docker checks.",
)
def test_live_docker_security_capabilities() -> None:
    from github_tool_agent.bootstrap.container import build_container
    from github_tool_agent.domain.sandbox.models import RuntimeHealthStatus

    health = build_container().sandbox_runtime.doctor()
    assert health.status in {RuntimeHealthStatus.HEALTHY, RuntimeHealthStatus.DEGRADED}
    assert health.checks["linux"]
    assert health.checks["memory_limit"]
    assert health.checks["cpu_limit"]
    assert health.checks["pids_limit"]
    assert health.checks["seccomp"]
