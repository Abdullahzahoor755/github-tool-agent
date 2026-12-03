import pytest
from pydantic import ValidationError

from github_tool_agent.config.settings import Settings, ensure_data_directory
from github_tool_agent.domain.security.models import ExecutionPolicy, NetworkPolicy
from github_tool_agent.domain.shared.errors import ConfigurationError, UnsafeExecutionPolicy


def test_safe_execution_policy() -> None:
    ExecutionPolicy().validate()


def test_unsafe_policy_rejected() -> None:
    with pytest.raises(UnsafeExecutionPolicy):
        ExecutionPolicy(network_policy=NetworkPolicy.UNRESTRICTED).validate()
    with pytest.raises(UnsafeExecutionPolicy):
        ExecutionPolicy(cpu_limit=0).validate()


def test_unsafe_production_settings_rejected(tmp_path) -> None:
    with pytest.raises((ConfigurationError, ValidationError, ValueError)):
        Settings(
            environment="production",
            data_directory=tmp_path,
            security={"allow_privileged_containers": True},
        )


def test_data_directory_is_created_and_normalized(tmp_path) -> None:
    target = tmp_path / "nested" / "data"
    result = ensure_data_directory(Settings(data_directory=target))
    assert result == target.resolve()
    assert result.is_dir()
