from __future__ import annotations

import json
from dataclasses import dataclass
from time import monotonic
from typing import Any

import httpx

from github_tool_agent.domain.shared.errors import (
    SandboxRuntimeError,
    SandboxRuntimeUnavailable,
)


@dataclass(frozen=True, slots=True)
class DockerRawResponse:
    content: bytes
    truncated: bool
    content_type: str


class _DeadlineExceeded(Exception):
    pass


class DockerApiClient:
    """Narrow Docker Engine API client; never invokes a host command."""

    def __init__(self, base_url: str, timeout_seconds: float) -> None:
        self.base_url = base_url
        if base_url.startswith("unix://"):
            transport = httpx.HTTPTransport(uds=base_url.removeprefix("unix://"))
            self.client = httpx.Client(
                transport=transport, base_url="http://docker", timeout=timeout_seconds
            )
        else:
            self.client = httpx.Client(base_url=base_url, timeout=timeout_seconds)

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
        allow_missing: bool = False,
    ) -> Any:
        try:
            response = self.client.request(method, path, params=params, json=payload)
        except httpx.HTTPError as error:
            raise SandboxRuntimeUnavailable("Docker daemon is unavailable.") from error
        if allow_missing and response.status_code == 404:
            return None
        if response.status_code >= 400:
            raise SandboxRuntimeError(
                "Docker Engine rejected a managed operation.",
                details={"status": response.status_code, "operation": method},
            )
        if not response.content:
            return {}
        if path == "/images/create":
            for line in response.text.splitlines():
                try:
                    event = json.loads(line)
                except ValueError as error:
                    raise SandboxRuntimeError(
                        "Docker Engine returned an invalid image response."
                    ) from error
                if isinstance(event, dict) and event.get("error"):
                    raise SandboxRuntimeError("Docker Engine failed to resolve the trusted image.")
            return {}
        try:
            value = response.json()
        except ValueError as error:
            raise SandboxRuntimeError("Docker Engine returned an invalid response.") from error
        if isinstance(value, (dict, list)):
            return value
        raise SandboxRuntimeError("Docker Engine returned an unexpected response type.")

    def raw_request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any],
        timeout_seconds: float,
        maximum_response_bytes: int,
    ) -> DockerRawResponse:
        """Stream one bounded binary Docker response without buffering daemon output."""
        if timeout_seconds <= 0 or maximum_response_bytes <= 0:
            raise SandboxRuntimeError("Docker raw request bounds are invalid.")
        deadline = monotonic() + timeout_seconds
        retained = bytearray()
        truncated = False
        try:
            with self.client.stream(
                method,
                path,
                json=payload,
                timeout=timeout_seconds,
            ) as response:
                if response.status_code >= 400:
                    raise SandboxRuntimeError(
                        "Docker Engine rejected a managed operation.",
                        details={"status": response.status_code, "operation": method},
                    )
                content_type = response.headers.get("content-type", "")
                for chunk in response.iter_bytes():
                    if monotonic() > deadline:
                        raise _DeadlineExceeded
                    remaining = maximum_response_bytes - len(retained)
                    if remaining > 0:
                        retained.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        truncated = True
                return DockerRawResponse(bytes(retained), truncated, content_type)
        except (httpx.TimeoutException, _DeadlineExceeded) as error:
            raise SandboxRuntimeError(
                "Docker managed operation exceeded its timeout.",
                details={"operation": method, "timed_out": True},
            ) from error
        except httpx.HTTPError as error:
            raise SandboxRuntimeUnavailable("Docker daemon is unavailable.") from error

    def close(self) -> None:
        self.client.close()
