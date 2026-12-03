from __future__ import annotations

import logging
import re
from collections.abc import MutableMapping
from typing import Any

import structlog

_SENSITIVE_KEYS = frozenset({"token", "password", "secret", "credential", "authorization"})
_PROVIDER_TOKEN = re.compile(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b")


def redact_secret_text(value: object) -> str:
    """Redact provider tokens before diagnostic text crosses an interface boundary."""
    return _PROVIDER_TOKEN.sub("[REDACTED TOKEN]", str(value))


def redact_secrets(
    _logger: object, _method: str, event: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    return {
        key: "[REDACTED]" if any(word in key.lower() for word in _SENSITIVE_KEYS) else value
        for key, value in event.items()
    }


def configure_logging(level: str, log_format: str) -> None:
    renderer = (
        structlog.processors.JSONRenderer()
        if log_format == "json"
        else structlog.dev.ConsoleRenderer()
    )
    logging.basicConfig(level=level.upper(), format="%(message)s")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            redact_secrets,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.add_log_level,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(level.upper())),
    )
