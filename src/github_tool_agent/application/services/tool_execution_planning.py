from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from github_tool_agent.application.queries.tool_selection import (
    ResolveToolSelectionHandler,
    ResolveToolSelectionRequest,
)
from github_tool_agent.domain.shared.errors import ToolExecutionPlanningError


class TrustedArgumentType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    NUMBER = "number"
    BOOLEAN = "boolean"
    ENUM = "enum"
    STRING_LIST = "string_list"
    INTEGER_LIST = "integer_list"


@dataclass(frozen=True, slots=True)
class TrustedArgumentDeclaration:
    name: str
    argument_type: TrustedArgumentType
    required: bool = False
    default_value: object | None = None
    allowed_values: tuple[object, ...] = ()
    minimum: int | float | None = None
    maximum: int | float | None = None
    minimum_length: int | None = None
    maximum_length: int | None = 200
    minimum_items: int | None = None
    maximum_items: int | None = 10

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.name):
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if self.argument_type is TrustedArgumentType.ENUM and not self.allowed_values:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if self.required and self.default_value is not None:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if self.minimum_length is not None and self.minimum_length < 0:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if self.maximum_length is not None and self.maximum_length < 1:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if (
            self.minimum_length is not None
            and self.maximum_length is not None
            and self.minimum_length > self.maximum_length
        ):
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        if (
            self.minimum_items is not None
            and self.maximum_items is not None
            and self.minimum_items > self.maximum_items
        ):
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        try:
            if self.default_value is not None:
                _validate_value(self, self.default_value, "INVALID_TRUSTED_ARGUMENT_DECLARATION")
            if self.argument_type is TrustedArgumentType.ENUM:
                for value in self.allowed_values:
                    if not isinstance(value, str):
                        raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")
        except ToolExecutionPlanningError as error:
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION") from error


@dataclass(frozen=True, slots=True)
class TrustedExecutionDescriptor:
    descriptor_id: str = "catalog-default"
    descriptor_digest: str = "sha256:" + "0" * 64
    allowed_network: bool = False
    default_timeout_seconds: int = 300
    maximum_timeout_seconds: int = 600
    allowed_secret_targets: tuple[str, ...] = ()
    argument_declarations: tuple[TrustedArgumentDeclaration, ...] = (
        TrustedArgumentDeclaration("x", TrustedArgumentType.INTEGER),
        TrustedArgumentDeclaration("y", TrustedArgumentType.STRING),
    )

    def __post_init__(self) -> None:
        names = [item.name for item in self.argument_declarations]
        if len(names) != len(set(names)):
            raise ToolExecutionPlanningError("INVALID_TRUSTED_ARGUMENT_DECLARATION")


@dataclass(frozen=True, slots=True)
class PrepareToolExecutionPlanRequest:
    request_id: str
    owner_id: str
    tool_id: str | None = None
    canonical_name: str | None = None
    requested_version: int | None = None
    arguments: Mapping[str, object] = field(default_factory=dict)
    requested_timeout_seconds: int | None = None
    requested_network: bool | None = None
    secret_references: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolExecutionPlan:
    request_id: str
    owner_id: str
    tool_id: str
    tool_version_id: str
    version_number: int
    artifact_id: str
    artifact_digest: str
    verification_report_id: str
    selection_policy: str
    descriptor_id: str
    descriptor_digest: str
    entrypoint: str
    arguments: tuple[tuple[str, object], ...]
    secret_bindings: tuple[tuple[str, str], ...]
    network_policy: str
    timeout_seconds: int
    workspace_policy: str
    plan_digest: str
    canonical_name: str = ""
    source_identity: str = ""
    registration_digest: str = ""


def compute_plan_digest(plan: ToolExecutionPlan) -> str:
    semantic = {
        "tool_id": plan.tool_id,
        "tool_version_id": plan.tool_version_id,
        "version": plan.version_number,
        "artifact_id": plan.artifact_id,
        "artifact_digest": plan.artifact_digest,
        "verification_report_id": plan.verification_report_id,
        "selection_policy": plan.selection_policy,
        "descriptor_id": plan.descriptor_id,
        "descriptor_digest": plan.descriptor_digest,
        "entrypoint": plan.entrypoint,
        "arguments": plan.arguments,
        "secret_bindings": plan.secret_bindings,
        "network_policy": plan.network_policy,
        "timeout_seconds": plan.timeout_seconds,
        "workspace_policy": plan.workspace_policy,
        "canonical_name": plan.canonical_name,
        "source_identity": plan.source_identity,
        "registration_digest": plan.registration_digest,
    }
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(semantic, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
    )


@dataclass(frozen=True, slots=True)
class PrepareToolExecutionPlanHandler:
    selection: ResolveToolSelectionHandler
    descriptor: TrustedExecutionDescriptor = TrustedExecutionDescriptor()

    def __call__(self, request: PrepareToolExecutionPlanRequest) -> ToolExecutionPlan:
        if not request.request_id or not request.owner_id:
            raise ToolExecutionPlanningError("EXECUTION_PLAN_REQUEST_INVALID")
        selected = self.selection(
            ResolveToolSelectionRequest(
                request.request_id,
                request.owner_id,
                request.tool_id,
                request.canonical_name,
                request.requested_version,
            )
        )
        if request.requested_timeout_seconds is None:
            timeout = self.descriptor.default_timeout_seconds
        elif 0 < request.requested_timeout_seconds <= self.descriptor.maximum_timeout_seconds:
            timeout = request.requested_timeout_seconds
        else:
            raise ToolExecutionPlanningError("TIMEOUT_OUT_OF_RANGE")
        if request.requested_network and not self.descriptor.allowed_network:
            raise ToolExecutionPlanningError("NETWORK_NOT_ALLOWED")
        if request.secret_references:
            for target, reference in request.secret_references.items():
                if target not in self.descriptor.allowed_secret_targets or not reference:
                    raise ToolExecutionPlanningError("SECRET_REFERENCE_NOT_ALLOWED")
        declarations = {item.name: item for item in self.descriptor.argument_declarations}
        unknown = set(request.arguments) - declarations.keys()
        if unknown:
            raise ToolExecutionPlanningError("UNKNOWN_ARGUMENT")
        validated: dict[str, object] = {}
        for name, declaration in declarations.items():
            if name in request.arguments:
                value = request.arguments[name]
            elif declaration.default_value is not None:
                value = declaration.default_value
            elif declaration.required:
                raise ToolExecutionPlanningError("MISSING_REQUIRED_ARGUMENT")
            else:
                continue
            _validate_value(declaration, value, "INVALID_ARGUMENT_TYPE")
            validated[name] = _canonical_value(value)
        arguments = tuple(sorted(validated.items()))
        semantic = {
            "tool_id": selected.tool_id,
            "tool_version_id": selected.tool_version_id,
            "version": selected.version_number,
            "artifact_id": selected.artifact_id,
            "artifact_digest": selected.artifact_digest,
            "verification_report_id": selected.verification_report_id,
            "selection_policy": selected.selection_policy,
            "descriptor_id": self.descriptor.descriptor_id,
            "descriptor_digest": self.descriptor.descriptor_digest,
            "entrypoint": "TRUSTED_DESCRIPTOR",
            "arguments": arguments,
            "secret_bindings": tuple(sorted(request.secret_references.items())),
            "network_policy": "REQUESTED_PENDING_APPROVAL"
            if request.requested_network
            else "DENIED",
            "timeout_seconds": timeout,
            "workspace_policy": "READ_ONLY_ARTIFACT",
            "canonical_name": selected.canonical_name,
            "source_identity": selected.source_identity,
            "registration_digest": selected.registration_digest,
        }
        digest = (
            "sha256:"
            + hashlib.sha256(
                json.dumps(semantic, sort_keys=True, separators=(",", ":"), default=str).encode()
            ).hexdigest()
        )
        return ToolExecutionPlan(
            request.request_id,
            selected.owner_id,
            selected.tool_id,
            selected.tool_version_id,
            selected.version_number,
            selected.artifact_id,
            selected.artifact_digest,
            selected.verification_report_id,
            selected.selection_policy,
            self.descriptor.descriptor_id,
            self.descriptor.descriptor_digest,
            "TRUSTED_DESCRIPTOR",
            arguments,
            tuple(sorted(request.secret_references.items())),
            str(semantic["network_policy"]),
            timeout,
            "READ_ONLY_ARTIFACT",
            digest,
            selected.canonical_name,
            selected.source_identity,
            selected.registration_digest,
        )


class _Missing:
    pass


def _canonical_value(value: object) -> object:
    if isinstance(value, list):
        return tuple(_canonical_value(item) for item in value)
    return value


def _validate_value(
    declaration: TrustedArgumentDeclaration, value: object, error_code: str
) -> None:
    kind = declaration.argument_type
    valid = (
        isinstance(value, str)
        if kind in {TrustedArgumentType.STRING, TrustedArgumentType.ENUM}
        else isinstance(value, int) and not isinstance(value, bool)
        if kind is TrustedArgumentType.INTEGER
        else isinstance(value, (int, float)) and not isinstance(value, bool)
        if kind is TrustedArgumentType.NUMBER
        else isinstance(value, bool)
        if kind is TrustedArgumentType.BOOLEAN
        else isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value)
        if kind is TrustedArgumentType.STRING_LIST
        else isinstance(value, (list, tuple))
        and all(isinstance(item, int) and not isinstance(item, bool) for item in value)
        if kind is TrustedArgumentType.INTEGER_LIST
        else False
    )
    if not valid:
        raise ToolExecutionPlanningError(error_code)
    if kind is TrustedArgumentType.ENUM and value not in declaration.allowed_values:
        raise ToolExecutionPlanningError(
            "INVALID_ARGUMENT_VALUE" if error_code == "INVALID_ARGUMENT_TYPE" else error_code
        )
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and (
            (declaration.minimum is not None and value < declaration.minimum)
            or (declaration.maximum is not None and value > declaration.maximum)
        )
    ):
        raise ToolExecutionPlanningError("ARGUMENT_OUT_OF_RANGE")
    if isinstance(value, str) and (
        (declaration.minimum_length is not None and len(value) < declaration.minimum_length)
        or (declaration.maximum_length is not None and len(value) > declaration.maximum_length)
    ):
        raise ToolExecutionPlanningError("ARGUMENT_LENGTH_OUT_OF_RANGE")
    if isinstance(value, (list, tuple)) and (
        (declaration.minimum_items is not None and len(value) < declaration.minimum_items)
        or (declaration.maximum_items is not None and len(value) > declaration.maximum_items)
    ):
        raise ToolExecutionPlanningError("ARGUMENT_ITEM_COUNT_OUT_OF_RANGE")
