from __future__ import annotations

import pytest

from github_tool_agent.config import settings as settings_module
from github_tool_agent.config.settings import SandboxSettings, Settings

DEFAULT_IDENTITY = 65532


def test_non_root_posix_host_uses_host_uid_and_gid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings_module.os, "getuid", lambda: 1234)
    monkeypatch.setattr(settings_module.os, "getgid", lambda: 2345)

    settings = SandboxSettings()

    assert (settings.effective_uid, settings.effective_gid) == (1234, 2345)


def test_root_host_falls_back_to_safe_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings_module.os, "getuid", lambda: 0)
    monkeypatch.setattr(settings_module.os, "getgid", lambda: 0)

    settings = SandboxSettings()

    assert (settings.effective_uid, settings.effective_gid) == (
        DEFAULT_IDENTITY,
        DEFAULT_IDENTITY,
    )


def test_missing_posix_identity_apis_fall_back_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(settings_module.os, "getuid", raising=False)
    monkeypatch.delattr(settings_module.os, "getgid", raising=False)

    settings = SandboxSettings()

    assert (settings.effective_uid, settings.effective_gid) == (
        DEFAULT_IDENTITY,
        DEFAULT_IDENTITY,
    )


def test_explicit_environment_identity_overrides_win(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings_module.os, "getuid", lambda: 1234)
    monkeypatch.setattr(settings_module.os, "getgid", lambda: 2345)
    monkeypatch.setenv("GTA_SANDBOX__EFFECTIVE_UID", "4242")
    monkeypatch.setenv("GTA_SANDBOX__EFFECTIVE_GID", "4343")

    settings = Settings(_env_file=None)

    assert (settings.sandbox.effective_uid, settings.sandbox.effective_gid) == (4242, 4343)
