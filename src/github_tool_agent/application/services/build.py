"""Deterministic static build intelligence over immutable repository source.

This module parses bounded manifests and produces trusted, structured build data.  It never
imports repository modules, invokes a package manager, or derives an executable command from
repository prose.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree

from github_tool_agent.domain.build.models import (
    ArtifactDeclaration,
    ArtifactKind,
    BuildNetworkMode,
    BuildPlan,
    BuildPolicyDecision,
    BuildRuntime,
    BuildStep,
    BuildStrategy,
    DependencyRecord,
    PolicyDecisionKind,
    ReproducibilityClass,
    RuntimeDetection,
)
from github_tool_agent.domain.shared.errors import BuildPolicyError

_MANIFEST_NAMES: dict[BuildRuntime, frozenset[str]] = {
    BuildRuntime.PYTHON: frozenset(
        {
            "pyproject.toml",
            "requirements.txt",
            "requirements-dev.txt",
            "requirements.lock",
            "setup.py",
            "setup.cfg",
            "Pipfile",
            "poetry.lock",
            "uv.lock",
        }
    ),
    BuildRuntime.NODE: frozenset(
        {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        }
    ),
    BuildRuntime.GO: frozenset({"go.mod", "go.sum"}),
    BuildRuntime.RUST: frozenset({"Cargo.toml", "Cargo.lock"}),
    BuildRuntime.JAVA: frozenset(
        {
            "pom.xml",
            "mvnw",
            "build.gradle",
            "build.gradle.kts",
            "gradlew",
            "settings.gradle",
            "settings.gradle.kts",
        }
    ),
}
_KNOWN_NAMES = frozenset().union(*_MANIFEST_NAMES.values())
_POLICY_MANIFEST_NAMES = frozenset({".npmrc", ".yarnrc.yml", "rust-toolchain.toml"})
_LOCK_NAMES = frozenset(
    {
        "requirements.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "Cargo.lock",
    }
)
_IGNORED_DIRECTORIES = frozenset(
    {".git", ".hg", ".svn", ".venv", "node_modules", "target", "dist", "build"}
)
_SHA256 = re.compile(r"sha256:[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_DEPENDENCY = re.compile(r"^([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?)\s*(.*)$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_URL_CREDENTIALS = re.compile(r"(?i)(https?://)([^/@\s:]+):([^/@\s]+)@")
_AUTHORIZATION = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s]+")
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(token|password|passwd|secret|api[_-]?key|access[_-]?key)\b(\s*[:=]\s*)"
    r"([^\s,;]+)"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PROVIDER_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b")
_HOST_RESOURCE = re.compile(
    r"(?:^|[=:\"'\s])/(?:home|root|etc|proc|sys)/(?:[^\s\"']*)|/var/run/docker\.sock"
)
_STRATEGY_RUNTIMES: dict[BuildStrategy, BuildRuntime] = {
    BuildStrategy.PYTHON_PIP_LOCKED: BuildRuntime.PYTHON,
    BuildStrategy.PYTHON_UV_LOCKED: BuildRuntime.PYTHON,
    BuildStrategy.PYTHON_POETRY_LOCKED: BuildRuntime.PYTHON,
    BuildStrategy.NODE_NPM_CI: BuildRuntime.NODE,
    BuildStrategy.NODE_PNPM_FROZEN: BuildRuntime.NODE,
    BuildStrategy.NODE_YARN_IMMUTABLE: BuildRuntime.NODE,
    BuildStrategy.GO_MODULE_BUILD: BuildRuntime.GO,
    BuildStrategy.GO_VENDOR_BUILD: BuildRuntime.GO,
    BuildStrategy.RUST_CARGO_LOCKED: BuildRuntime.RUST,
    BuildStrategy.JAVA_MAVEN_PACKAGE: BuildRuntime.JAVA,
    BuildStrategy.JAVA_GRADLE_BUILD: BuildRuntime.JAVA,
}


@dataclass(frozen=True, slots=True)
class StrategySelection:
    """Explainable result; ``strategy=None`` means fail-closed unsupported input."""

    strategy: BuildStrategy | None
    lockfile_path: str | None
    reasons: tuple[str, ...]
    network_required: bool
    approval_required: bool = False

    @property
    def supported(self) -> bool:
        return self.strategy is not None


@dataclass(frozen=True, slots=True)
class DependencyAnalysis:
    records: tuple[DependencyRecord, ...]
    decision: BuildPolicyDecision
    risk_flags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TrustedBuildImage:
    runtime: BuildRuntime
    reference: str
    digest: str
    architecture: str

    def __post_init__(self) -> None:
        if (
            not self.reference
            or not self.architecture
            or _SHA256.fullmatch(self.digest) is None
            or ("@sha256:" in self.reference and not self.reference.endswith(self.digest))
        ):
            raise BuildPolicyError("Trusted build image identity is invalid.")


@dataclass(frozen=True, slots=True)
class BuildPlanRequest:
    plan_id: str
    source_digest: str
    commit_sha: str
    detection: RuntimeDetection
    selection: StrategySelection
    dependency_analysis: DependencyAnalysis
    runtime_version: str
    image: TrustedBuildImage
    allowed_registries: tuple[str, ...]
    allowed_git_hosts: tuple[str, ...]
    resource_limits: tuple[tuple[str, int], ...]
    agent_version: str
    architecture: str
    dependency_timeout_seconds: int = 900
    build_timeout_seconds: int = 900
    secret_references: tuple[str, ...] = ()
    schema_version: int = 1
    force_approval: bool = False


@dataclass(frozen=True, slots=True)
class SanitizedLog:
    text: str
    raw_digest: str
    raw_bytes: int
    sanitized_bytes: int
    truncated: bool
    redaction_count: int
    dropped_lines: int


def _safe_root(source_root: Path) -> Path:
    try:
        root = source_root.expanduser().resolve(strict=True)
    except OSError as error:
        raise BuildPolicyError("Immutable build source is unavailable.") from error
    if not root.is_dir():
        raise BuildPolicyError("Immutable build source is not a directory.")
    return root


def _relative_path(root: Path, path: Path) -> str:
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError as error:
        raise BuildPolicyError("Manifest path escaped immutable source.") from error
    if relative in {"", "."} or ".." in PurePosixPath(relative).parts:
        raise BuildPolicyError("Manifest path is not normalized.")
    return relative


def _read_bounded(path: Path, maximum_bytes: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise BuildPolicyError("Build manifest must be a regular immutable file.")
    try:
        size = path.stat().st_size
        if size < 0 or size > maximum_bytes:
            raise BuildPolicyError("Build manifest exceeds its configured byte limit.")
        data = path.read_bytes()
    except OSError as error:
        raise BuildPolicyError("Build manifest could not be read safely.") from error
    if len(data) != size:
        raise BuildPolicyError("Build manifest changed while it was analyzed.")
    return data


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise BuildPolicyError("Build manifest is not valid UTF-8.") from error


def _numeric_version(value: str) -> tuple[int, ...] | None:
    match = re.fullmatch(r"v?(\d+(?:\.\d+){0,3})", value.strip())
    return tuple(int(item) for item in match.group(1).split(".")) if match else None


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    length = max(len(left), len(right))
    normalized_left = left + (0,) * (length - len(left))
    normalized_right = right + (0,) * (length - len(right))
    return (normalized_left > normalized_right) - (normalized_left < normalized_right)


def runtime_constraints_satisfied(
    configured_version: str, constraints: Sequence[tuple[str, str]]
) -> bool:
    """Evaluate the conservative numeric subset used by supported runtime manifests."""
    configured = _numeric_version(configured_version)
    if configured is None:
        return not constraints

    def clause_allows(expression: str, *, minimum: bool = False) -> bool:
        normalized = expression.strip().removeprefix("go")
        if normalized.casefold() in {"*", "stable", "default"}:
            return True
        if "!=" in normalized:
            return False
        tokens = re.findall(r"(>=|<=|==|>|<|~=|\^|~)?\s*v?(\d+(?:\.\d+){0,3})", normalized)
        if not tokens:
            return False
        for operator, raw in tokens:
            required = _numeric_version(raw)
            if required is None:
                return False
            comparison = _compare_versions(configured, required)
            if operator == ">=" and comparison < 0:
                return False
            if operator == ">" and comparison <= 0:
                return False
            if operator == "<=" and comparison > 0:
                return False
            if operator == "<" and comparison >= 0:
                return False
            if operator == "==" and comparison != 0:
                return False
            if operator == "^" and (comparison < 0 or configured[0] != required[0]):
                return False
            if operator in {"~", "~="} and (
                comparison < 0
                or configured[0] != required[0]
                or (len(required) >= 3 and configured[:2] != required[:2])
            ):
                return False
            if not operator:
                if minimum:
                    if comparison < 0:
                        return False
                elif configured[: len(required)] != required:
                    return False
        return True

    minimum_names = {"go.version", "go.toolchain"}
    return all(
        any(
            clause_allows(clause, minimum=name in minimum_names)
            for clause in expression.split("||")
        )
        for name, expression in constraints
    )


def _logical_requirement_lines(text: str) -> tuple[str, ...]:
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        pending = f"{pending} {stripped}".strip()
        if pending.endswith("\\"):
            pending = pending[:-1].rstrip()
            continue
        lines.append(pending)
        pending = ""
    if pending:
        lines.append(pending)
    return tuple(lines)


def _requirements_are_locked(data: bytes) -> bool:
    dependencies = [
        line
        for line in _logical_requirement_lines(_decode(data))
        if not line.startswith(("-", "--"))
    ]
    return bool(dependencies) and all(
        "==" in line and "*" not in line.split("==", 1)[1].split()[0] and "--hash=sha256:" in line
        for line in dependencies
    )


class RuntimeDetector:
    """Bounded, deterministic detector that reads only recognized manifest metadata."""

    def __init__(
        self,
        *,
        detector_version: str = "build-detector-v1",
        maximum_files: int = 20_000,
        maximum_depth: int = 30,
        maximum_manifest_bytes: int = 1024 * 1024,
        maximum_total_manifest_bytes: int = 8 * 1024 * 1024,
        maximum_manifests: int = 256,
    ) -> None:
        values = (
            maximum_files,
            maximum_depth,
            maximum_manifest_bytes,
            maximum_total_manifest_bytes,
            maximum_manifests,
        )
        if not detector_version or any(value <= 0 for value in values):
            raise BuildPolicyError("Runtime detector limits must be finite and positive.")
        self.detector_version = detector_version
        self.maximum_files = maximum_files
        self.maximum_depth = maximum_depth
        self.maximum_manifest_bytes = maximum_manifest_bytes
        self.maximum_total_manifest_bytes = maximum_total_manifest_bytes
        self.maximum_manifests = maximum_manifests

    def detect(self, source_root: Path) -> RuntimeDetection:
        root = _safe_root(source_root)
        manifests = self._collect(root)
        paths = tuple(sorted(manifests))
        detected = tuple(
            sorted(
                runtime
                for runtime, names in _MANIFEST_NAMES.items()
                if any(PurePosixPath(path).name in names for path in paths)
            )
        )
        locks = {
            path
            for path in paths
            if PurePosixPath(path).name in _LOCK_NAMES
            and PurePosixPath(path).name != "requirements.lock"
        }
        for path, data in manifests.items():
            if PurePosixPath(path).name in {
                "requirements.lock",
                "requirements.txt",
                "requirements-dev.txt",
            } and _requirements_are_locked(data):
                locks.add(path)
        if any(path.endswith("vendor/modules.txt") for path in paths):
            locks.add(next(path for path in paths if path.endswith("vendor/modules.txt")))
        manager_ambiguity = self._manager_ambiguity(paths, locks)
        ambiguous = len(detected) > 1 or manager_ambiguity
        primary = detected[0] if len(detected) == 1 and not ambiguous else None
        reasons = [f"Detected {runtime.value} from recognized manifests." for runtime in detected]
        if len(detected) > 1:
            reasons.append("Multiple build ecosystems were detected.")
        if manager_ambiguity:
            reasons.append("Conflicting dependency-manager evidence was detected.")
        if not detected:
            reasons.append("No supported runtime manifest was detected.")
        lock_paths = tuple(sorted(locks))
        manifest_paths = tuple(path for path in paths if path not in locks)
        digests = tuple(
            (path, "sha256:" + hashlib.sha256(manifests[path]).hexdigest()) for path in paths
        )
        constraints = self._runtime_constraints(manifests)
        reasons.extend(
            f"Detected runtime constraint {name}={value}." for name, value in constraints
        )
        return RuntimeDetection(
            primary,
            detected,
            manifest_paths,
            lock_paths,
            digests,
            tuple(sorted(reasons)),
            ambiguous,
            self.detector_version,
            constraints,
        )

    @staticmethod
    def _runtime_constraints(manifests: Mapping[str, bytes]) -> tuple[tuple[str, str], ...]:
        constraints: dict[str, str] = {}
        try:
            for relative, data in manifests.items():
                name = PurePosixPath(relative).name
                text = _decode(data)
                if name == "pyproject.toml":
                    document = tomllib.loads(text)
                    project = document.get("project", {})
                    if isinstance(project, dict) and isinstance(
                        project.get("requires-python"), str
                    ):
                        constraints["python.requires"] = project["requires-python"].strip()
                elif name == "package.json":
                    document = json.loads(text)
                    engines = document.get("engines", {}) if isinstance(document, dict) else {}
                    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
                        constraints["node.engines"] = engines["node"].strip()
                elif name == "go.mod":
                    for raw in text.splitlines():
                        line = raw.split("//", 1)[0].strip()
                        if line.startswith("go "):
                            constraints["go.version"] = line.split(maxsplit=1)[1].strip()
                        elif line.startswith("toolchain go"):
                            constraints["go.toolchain"] = line.removeprefix("toolchain go").strip()
                elif name == "Cargo.toml":
                    document = tomllib.loads(text)
                    package = document.get("package", {})
                    if isinstance(package, dict) and isinstance(package.get("rust-version"), str):
                        constraints["rust.version"] = package["rust-version"].strip()
                elif name == "rust-toolchain.toml":
                    document = tomllib.loads(text)
                    toolchain = document.get("toolchain", {})
                    if isinstance(toolchain, dict) and isinstance(toolchain.get("channel"), str):
                        constraints["rust.toolchain"] = toolchain["channel"].strip()
                elif name == "pom.xml":
                    xml_document = ElementTree.fromstring(text)
                    for element in xml_document.iter():
                        local = element.tag.rsplit("}", 1)[-1]
                        if (
                            local
                            in {
                                "maven.compiler.release",
                                "maven.compiler.source",
                                "maven.compiler.target",
                            }
                            and (element.text or "").strip()
                        ):
                            constraints[f"java.{local}"] = (element.text or "").strip()
                elif name in {"build.gradle", "build.gradle.kts"}:
                    for key in ("sourceCompatibility", "targetCompatibility"):
                        match = re.search(
                            rf"(?m)\b{key}\s*=\s*(?:JavaVersion\.VERSION_)?[\"']?([0-9_.]+)",
                            text,
                        )
                        if match:
                            constraints[f"java.{key}"] = match.group(1).replace("_", ".")
        except (ValueError, ElementTree.ParseError, tomllib.TOMLDecodeError):
            # Dependency analysis classifies the same bounded manifest as malformed and
            # rejects it; constraint extraction must not bypass that normalized decision.
            return ()
        return tuple(sorted((name, value) for name, value in constraints.items() if value))

    def _collect(self, root: Path) -> dict[str, bytes]:
        found: dict[str, bytes] = {}
        seen = 0
        total_bytes = 0
        for directory, directory_names, file_names in os.walk(root, followlinks=False):
            current = Path(directory)
            relative_directory = current.relative_to(root)
            depth = len(relative_directory.parts)
            if depth > self.maximum_depth:
                raise BuildPolicyError("Runtime detection exceeded the directory depth limit.")
            directory_names[:] = sorted(
                name
                for name in directory_names
                if name not in _IGNORED_DIRECTORIES and not (current / name).is_symlink()
            )
            file_names.sort()
            seen += len(directory_names) + len(file_names)
            if seen > self.maximum_files:
                raise BuildPolicyError("Runtime detection exceeded the repository file limit.")
            for name in file_names:
                path = current / name
                is_vendor_marker = name == "modules.txt" and current.name == "vendor"
                if name not in _KNOWN_NAMES | _POLICY_MANIFEST_NAMES and not is_vendor_marker:
                    continue
                if len(found) >= self.maximum_manifests:
                    raise BuildPolicyError("Runtime detection found too many manifests.")
                data = _read_bounded(path, self.maximum_manifest_bytes)
                _decode(data)
                total_bytes += len(data)
                if total_bytes > self.maximum_total_manifest_bytes:
                    raise BuildPolicyError("Runtime detection exceeded its manifest byte budget.")
                found[_relative_path(root, path)] = data
        return found

    @staticmethod
    def _manager_ambiguity(paths: Sequence[str], locks: set[str]) -> bool:
        basenames = tuple(PurePosixPath(path).name for path in paths)
        names = set(basenames)
        repeated_manager_input = any(
            basenames.count(name) > 1
            for name in {
                "pyproject.toml",
                "uv.lock",
                "poetry.lock",
                "requirements.lock",
                "requirements.txt",
                "package.json",
                "package-lock.json",
                "npm-shrinkwrap.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "go.mod",
                "Cargo.toml",
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
            }
        )
        python_managers = sum(
            bool(names & group)
            for group in (
                {"uv.lock"},
                {"poetry.lock"},
                {
                    PurePosixPath(path).name
                    for path in locks
                    if PurePosixPath(path).name.startswith("requirements")
                },
            )
        )
        node_managers = sum(
            bool(names & group)
            for group in (
                {"package-lock.json", "npm-shrinkwrap.json"},
                {"pnpm-lock.yaml"},
                {"yarn.lock"},
            )
        )
        java_managers = bool("pom.xml" in names) and bool(
            names & {"build.gradle", "build.gradle.kts"}
        )
        return repeated_manager_input or python_managers > 1 or node_managers > 1 or java_managers


class StrategySelector:
    """Selects only reproducible catalog-backed strategies; there is no unlocked fallback."""

    def select(self, detection: RuntimeDetection) -> StrategySelection:
        if detection.ambiguous or detection.primary_runtime is None:
            reason = (
                "Ambiguous runtime evidence requires an explicit future strategy."
                if detection.ambiguous
                else "No supported runtime has sufficient locked evidence."
            )
            return StrategySelection(None, None, (reason,), False)
        paths = (*detection.manifest_paths, *detection.lockfile_paths)
        names = {PurePosixPath(path).name for path in paths}
        locks = {PurePosixPath(path).name: path for path in detection.lockfile_paths}
        runtime = detection.primary_runtime
        if runtime is BuildRuntime.PYTHON:
            if "uv.lock" in locks and "pyproject.toml" in names:
                return self._selected(
                    BuildStrategy.PYTHON_UV_LOCKED,
                    locks["uv.lock"],
                    "Selected uv because pyproject.toml and uv.lock exist.",
                )
            if "poetry.lock" in locks and "pyproject.toml" in names:
                return self._selected(
                    BuildStrategy.PYTHON_POETRY_LOCKED,
                    locks["poetry.lock"],
                    "Selected Poetry because pyproject.toml and poetry.lock exist.",
                )
            requirement = next(
                (
                    path
                    for preferred in ("requirements.lock", "requirements.txt")
                    for name, path in locks.items()
                    if name == preferred
                ),
                None,
            )
            if requirement is not None:
                return self._selected(
                    BuildStrategy.PYTHON_PIP_LOCKED,
                    requirement,
                    "Selected pip because a hash-pinned requirements lock exists.",
                )
            return self._unsupported("Rejected Python build because no trusted lock exists.")
        if runtime is BuildRuntime.NODE:
            if "package-lock.json" in locks or "npm-shrinkwrap.json" in locks:
                lock = locks.get("package-lock.json", locks.get("npm-shrinkwrap.json"))
                return self._selected(
                    BuildStrategy.NODE_NPM_CI,
                    lock,
                    "Selected npm ci because an npm lockfile exists.",
                )
            if "pnpm-lock.yaml" in locks:
                return self._selected(
                    BuildStrategy.NODE_PNPM_FROZEN,
                    locks["pnpm-lock.yaml"],
                    "Selected pnpm frozen install because pnpm-lock.yaml exists.",
                )
            if "yarn.lock" in locks:
                return self._selected(
                    BuildStrategy.NODE_YARN_IMMUTABLE,
                    locks["yarn.lock"],
                    "Selected Yarn immutable install because yarn.lock exists.",
                )
            return self._unsupported("Rejected Node build because no lockfile exists.")
        if runtime is BuildRuntime.GO:
            vendor = next(
                (path for path in detection.lockfile_paths if path.endswith("vendor/modules.txt")),
                None,
            )
            if vendor:
                return StrategySelection(
                    BuildStrategy.GO_VENDOR_BUILD,
                    vendor,
                    ("Selected vendored Go build because vendor/modules.txt exists.",),
                    False,
                )
            if "go.mod" in names and "go.sum" in locks:
                return self._selected(
                    BuildStrategy.GO_MODULE_BUILD,
                    locks["go.sum"],
                    "Selected Go module build because go.mod and go.sum exist.",
                )
            if "go.mod" in names:
                return StrategySelection(
                    BuildStrategy.GO_MODULE_BUILD,
                    None,
                    (
                        "Selected offline Go module build because go.mod exists; go.sum is "
                        "optional only while the module declares no external requirements.",
                    ),
                    False,
                    False,
                )
            return self._unsupported(
                "Rejected Go build because module integrity evidence is absent."
            )
        if runtime is BuildRuntime.RUST:
            if "Cargo.toml" in names and "Cargo.lock" in locks:
                return self._selected(
                    BuildStrategy.RUST_CARGO_LOCKED,
                    locks["Cargo.lock"],
                    "Selected Cargo locked build because Cargo.lock exists.",
                )
            return self._unsupported("Rejected Rust build because Cargo.lock is absent.")
        if "pom.xml" in names:
            return self._selected(
                BuildStrategy.JAVA_MAVEN_PACKAGE,
                None,
                "Selected trusted Maven tooling because pom.xml exists.",
                approval=True,
            )
        if names & {"build.gradle", "build.gradle.kts"}:
            return self._selected(
                BuildStrategy.JAVA_GRADLE_BUILD,
                None,
                "Selected trusted Gradle tooling because a Gradle build manifest exists.",
                approval=True,
            )
        return self._unsupported("Rejected Java build because no supported manifest exists.")

    @staticmethod
    def _selected(
        strategy: BuildStrategy,
        lockfile: str | None,
        reason: str,
        *,
        approval: bool = False,
    ) -> StrategySelection:
        return StrategySelection(strategy, lockfile, (reason,), True, approval)

    @staticmethod
    def _unsupported(reason: str) -> StrategySelection:
        return StrategySelection(None, None, (reason,), False)


@dataclass(slots=True)
class _DependencyCollector:
    records: list[DependencyRecord] = field(default_factory=list)
    risks: set[str] = field(default_factory=set)

    def add(
        self,
        ecosystem: str,
        name: str,
        version: str | None,
        source: str,
        *risk_flags: str,
        direct: bool = True,
    ) -> None:
        safe_name = name.strip()[:300]
        if not safe_name:
            return
        risks = tuple(sorted(set(risk_flags)))
        self.risks.update(risks)
        self.records.append(
            DependencyRecord(
                ecosystem, safe_name, version[:300] if version else None, source, direct, risks
            )
        )


class DependencyPolicy:
    """Static dependency classifier. It deliberately contains no online vulnerability scanner."""

    def __init__(
        self,
        *,
        allowed_registries: Sequence[str],
        allowed_git_hosts: Sequence[str] = (),
        denied_packages: Sequence[str] = (),
        deprecated_packages: Sequence[str] = (),
        protected_package_names: Sequence[str] = (),
        policy_version: str = "build-policy-v1",
        direct_url_policy: PolicyDecisionKind | str = PolicyDecisionKind.REJECT,
        install_script_policy: PolicyDecisionKind | str = PolicyDecisionKind.REQUIRE_APPROVAL,
        native_build_policy: PolicyDecisionKind | str = PolicyDecisionKind.REQUIRE_APPROVAL,
        maximum_manifest_bytes: int = 1024 * 1024,
        maximum_dependencies: int = 10_000,
    ) -> None:
        try:
            direct_policy = PolicyDecisionKind(direct_url_policy)
            script_policy = PolicyDecisionKind(install_script_policy)
            native_policy = PolicyDecisionKind(native_build_policy)
        except ValueError as error:
            raise BuildPolicyError("Unknown dependency policy decision.") from error
        if (
            not allowed_registries
            or not policy_version
            or maximum_manifest_bytes <= 0
            or maximum_dependencies <= 0
            or direct_policy
            not in {
                PolicyDecisionKind.ALLOW,
                PolicyDecisionKind.REJECT,
                PolicyDecisionKind.REQUIRE_APPROVAL,
            }
            or script_policy
            not in {
                PolicyDecisionKind.ALLOW,
                PolicyDecisionKind.REJECT,
                PolicyDecisionKind.REQUIRE_APPROVAL,
            }
            or native_policy
            not in {
                PolicyDecisionKind.ALLOW,
                PolicyDecisionKind.REJECT,
                PolicyDecisionKind.REQUIRE_APPROVAL,
            }
        ):
            raise BuildPolicyError("Dependency policy configuration is not fail-closed.")
        self.allowed_registries = self._normalize_hosts(allowed_registries)
        self.allowed_git_hosts = self._normalize_hosts(allowed_git_hosts)
        self.denied_packages = frozenset(self._package_key(name) for name in denied_packages)
        self.deprecated_packages = frozenset(
            self._package_key(name) for name in deprecated_packages
        )
        self.protected_package_names = frozenset(
            self._package_key(name) for name in protected_package_names
        )
        self.policy_version = policy_version
        self.direct_url_policy = direct_policy
        self.install_script_policy = script_policy
        self.native_build_policy = native_policy
        self.maximum_manifest_bytes = maximum_manifest_bytes
        self.maximum_dependencies = maximum_dependencies

    def analyze(self, source_root: Path, detection: RuntimeDetection) -> DependencyAnalysis:
        root = _safe_root(source_root)
        collector = _DependencyCollector()
        for relative in sorted({*detection.manifest_paths, *detection.lockfile_paths}):
            name = PurePosixPath(relative).name
            path = root.joinpath(*PurePosixPath(relative).parts)
            try:
                if not path.resolve(strict=True).is_relative_to(root):
                    raise BuildPolicyError("Manifest path escaped immutable source.")
                data = _read_bounded(path, self.maximum_manifest_bytes)
                self._parse_manifest(root, path, name, data, collector)
            except (
                OSError,
                SyntaxError,
                ValueError,
                ElementTree.ParseError,
                tomllib.TOMLDecodeError,
            ):
                collector.risks.add("MALFORMED_MANIFEST")
        if BuildRuntime.RUST in detection.detected_runtimes:
            for cargo in (root / "build.rs",):
                if cargo.exists():
                    collector.risks.add("BUILD_SCRIPT")
        if len(collector.records) > self.maximum_dependencies:
            raise BuildPolicyError("Dependency analysis exceeded its record limit.")
        classified_records: list[DependencyRecord] = []
        for record in collector.records:
            flags = set(record.risk_flags)
            package_key = re.sub(r"[-_.]+", "", record.name.casefold().strip())
            if package_key in self.denied_packages:
                flags.add("DENIED_PACKAGE")
            if package_key in self.deprecated_packages:
                flags.add("DEPRECATED_PACKAGE")
            if any(
                package_key != protected and self._edit_distance_at_most_one(package_key, protected)
                for protected in self.protected_package_names
            ):
                flags.add("TYPOSQUATTING_INDICATOR")
            collector.risks.update(flags)
            classified_records.append(
                replace(record, risk_flags=tuple(sorted(flags)))
                if flags != set(record.risk_flags)
                else record
            )
        decision = self._decide(collector.risks, bool(detection.lockfile_paths))
        unique = {
            (
                record.ecosystem,
                record.name,
                record.version,
                record.source,
                record.direct,
                record.risk_flags,
            ): record
            for record in classified_records
        }
        records = tuple(unique[key] for key in sorted(unique, key=lambda item: repr(item)))
        return DependencyAnalysis(records, decision, tuple(sorted(collector.risks)))

    def _parse_manifest(
        self,
        root: Path,
        path: Path,
        name: str,
        data: bytes,
        collector: _DependencyCollector,
    ) -> None:
        text = _decode(data)
        if name.startswith("requirements"):
            self._parse_requirements(text, collector)
        elif name == "pyproject.toml":
            self._parse_pyproject(text, collector)
        elif name == "setup.py":
            self._parse_setup_py(text, collector)
        elif name == "package.json":
            self._parse_package_json(text, collector)
        elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
            self._parse_npm_lock(text, collector)
        elif name == ".npmrc":
            self._parse_npmrc(text, collector)
        elif name == "go.mod":
            self._parse_go_mod(text, collector)
        elif name == "Cargo.toml":
            self._parse_cargo(text, collector)
            if (path.parent / "build.rs").is_file():
                collector.risks.add("BUILD_SCRIPT")
        elif name == "pom.xml":
            self._parse_maven(text, collector)
        elif name in {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}:
            self._parse_gradle(text, collector)
        elif name in {"mvnw", "gradlew"}:
            collector.risks.add("UNTRUSTED_WRAPPER_IGNORED")
        if str(root) in text or _HOST_RESOURCE.search(text):
            collector.risks.add("HOST_RESOURCE_REFERENCE")

    def _parse_requirements(self, text: str, collector: _DependencyCollector) -> None:
        for line in _logical_requirement_lines(text):
            lower = line.casefold()
            if lower.startswith(("--index-url", "--extra-index-url", "--find-links")):
                option_value = line.split(maxsplit=1)[1] if " " in line else line.split("=", 1)[-1]
                self._record_registry(option_value, collector, custom=True)
                continue
            editable = lower.startswith(("-e ", "--editable "))
            if editable:
                collector.risks.add("EDITABLE_DEPENDENCY")
                line = line.split(maxsplit=1)[1]
            if line.startswith("-"):
                raise BuildPolicyError(
                    "Requirements lock contains an unsupported package-manager option."
                )
            name, version_spec = self._split_dependency(line)
            flags = self._classify_spec(version_spec or line, collector)
            if editable:
                flags.add("EDITABLE_DEPENDENCY")
            collector.add("python", name, version_spec, self._source(flags), *flags)

    def _parse_pyproject(self, text: str, collector: _DependencyCollector) -> None:
        document = tomllib.loads(text)
        project = document.get("project", {})
        if isinstance(project, dict):
            dependencies = project.get("dependencies", [])
            if isinstance(dependencies, list):
                for dependency in dependencies:
                    if isinstance(dependency, str):
                        self._add_spec("python", dependency, collector)
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                for values in optional.values():
                    if isinstance(values, list):
                        for dependency in values:
                            if isinstance(dependency, str):
                                self._add_spec("python", dependency, collector)
        build_system = document.get("build-system", {})
        if isinstance(build_system, dict):
            backend = str(build_system.get("build-backend", ""))
            if backend and backend not in {
                "setuptools.build_meta",
                "hatchling.build",
                "flit_core.buildapi",
                "poetry.core.masonry.api",
            }:
                collector.risks.add("BUILD_SCRIPT")
            requires = build_system.get("requires", [])
            if isinstance(requires, list):
                for dependency in requires:
                    if isinstance(dependency, str):
                        self._add_spec("python-build", dependency, collector, direct=False)
        tool = document.get("tool", {})
        if isinstance(tool, dict):
            poetry = tool.get("poetry", {})
            if isinstance(poetry, dict):
                dependencies = poetry.get("dependencies", {})
                if isinstance(dependencies, dict):
                    for name, value in dependencies.items():
                        if str(name).casefold() != "python":
                            self._add_mapping_spec("python", str(name), value, collector)
            uv = tool.get("uv", {})
            if isinstance(uv, dict) and isinstance(uv.get("sources"), dict):
                for name, value in uv["sources"].items():
                    self._add_mapping_spec("python", str(name), value, collector)
            setuptools = tool.get("setuptools", {})
            if isinstance(setuptools, dict) and "ext-modules" in setuptools:
                collector.risks.add("NATIVE_BUILD")

    @staticmethod
    def _parse_setup_py(text: str, collector: _DependencyCollector) -> None:
        tree = ast.parse(text)
        collector.risks.add("BUILD_SCRIPT")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                if name.casefold() in {"extension", "cythonize", "rustextension"}:
                    collector.risks.add("NATIVE_BUILD")
                if name.casefold() in {"system", "popen", "run", "check_call", "check_output"}:
                    collector.risks.add("INSTALL_SCRIPT")

    def _parse_package_json(self, text: str, collector: _DependencyCollector) -> None:
        document = json.loads(text)
        if not isinstance(document, dict):
            raise ValueError("package.json must contain an object")
        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            values = document.get(section, {})
            if isinstance(values, dict):
                for name, value in values.items():
                    if isinstance(value, str):
                        flags = self._classify_spec(value, collector)
                        collector.add("node", str(name), value, self._source(flags), *flags)
        scripts = document.get("scripts", {})
        if isinstance(scripts, dict):
            if set(scripts) & {"preinstall", "install", "postinstall", "prepare"}:
                collector.risks.add("INSTALL_SCRIPT")
            if "build" in scripts:
                collector.risks.add("BUILD_SCRIPT")
        if document.get("gypfile") is True:
            collector.risks.add("NATIVE_BUILD")

    def _parse_npm_lock(self, text: str, collector: _DependencyCollector) -> None:
        document = json.loads(text)
        if not isinstance(document, dict) or not isinstance(document.get("lockfileVersion"), int):
            raise ValueError("npm lockfile must contain a supported object")

        def inspect_entry(entry: object) -> None:
            if not isinstance(entry, dict):
                return
            resolved = entry.get("resolved")
            if isinstance(resolved, str):
                if "${" in resolved or _URL_CREDENTIALS.search(resolved):
                    collector.risks.add("SECRET_REQUIREMENT")
                self._record_registry(resolved, collector, custom=False)
                if not entry.get("integrity") and not resolved.startswith("file:"):
                    collector.risks.add("UNSIGNED_BINARY")
            for key in ("dependencies", "packages"):
                values = entry.get(key)
                if isinstance(values, dict):
                    for child in values.values():
                        inspect_entry(child)

        inspect_entry(document)

    def _parse_npmrc(self, text: str, collector: _DependencyCollector) -> None:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if "=" not in line:
                collector.risks.add("UNSAFE_PACKAGE_MANAGER_CONFIG")
                continue
            key, value = (item.strip() for item in line.split("=", 1))
            normalized = key.casefold()
            if "${" in value or any(
                marker in normalized for marker in ("token", "password", "auth")
            ):
                collector.risks.add("SECRET_REQUIREMENT")
                continue
            if normalized == "registry" or normalized.endswith(":registry"):
                self._record_registry(value, collector, custom=True)
                continue
            collector.risks.add("UNSAFE_PACKAGE_MANAGER_CONFIG")

    def _parse_go_mod(self, text: str, collector: _DependencyCollector) -> None:
        in_require = False
        for raw in text.splitlines():
            line = raw.split("//", 1)[0].strip()
            if line == "require (":
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require "):
                line = line.removeprefix("require ").strip()
            elif not in_require:
                if line.startswith("replace ") and "=>" in line:
                    replacement = line.split("=>", 1)[1].strip().split()[0]
                    self._classify_spec(replacement, collector)
                continue
            parts = line.split()
            if len(parts) >= 2:
                flags = set() if parts[1].startswith("v") else {"UNPINNED_DEPENDENCY"}
                collector.add("go", parts[0], parts[1], "module-proxy", *flags)

    def _parse_cargo(self, text: str, collector: _DependencyCollector) -> None:
        document = tomllib.loads(text)
        package = document.get("package", {})
        if isinstance(package, dict) and package.get("build") not in {None, False}:
            collector.risks.add("BUILD_SCRIPT")
        library = document.get("lib", {})
        if isinstance(library, dict) and library.get("proc-macro") is True:
            collector.risks.add("PROCEDURAL_MACRO")
        for section, values in document.items():
            if not (isinstance(section, str) and section.endswith("dependencies")):
                continue
            if isinstance(values, dict):
                for name, value in values.items():
                    self._add_mapping_spec("rust", str(name), value, collector)

    def _parse_maven(self, text: str, collector: _DependencyCollector) -> None:
        document = ElementTree.fromstring(text)
        for dependency in document.iter():
            if self._local_name(dependency.tag) != "dependency":
                continue
            values = {
                self._local_name(child.tag): (child.text or "").strip() for child in dependency
            }
            name = ":".join(filter(None, (values.get("groupId"), values.get("artifactId"))))
            version = values.get("version")
            flags = set()
            if not version or "${" in version or "*" in version or "+" in version:
                flags.add("UNPINNED_DEPENDENCY")
            collector.add("maven", name, version, "registry", *flags)
        for element in document.iter():
            local = self._local_name(element.tag)
            value = (element.text or "").strip()
            if local == "url" and "://" in value:
                self._record_registry(value, collector, custom=True)
            if local in {"plugin", "execution"}:
                collector.risks.add("BUILD_SCRIPT")
            if local == "artifactId" and any(
                marker in value.casefold() for marker in ("native", "jni")
            ):
                collector.risks.add("NATIVE_BUILD")

    def _parse_gradle(self, text: str, collector: _DependencyCollector) -> None:
        collector.risks.add("BUILD_SCRIPT")
        for match in re.finditer(
            r"(?m)\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*"
            r"[(' \t]*[\"']([^\"']+)[\"']",
            text,
        ):
            value = match.group(1)
            parts = value.split(":")
            name = ":".join(parts[:2]) if len(parts) >= 2 else value
            version = parts[2] if len(parts) >= 3 else None
            flags = set()
            if not version or version in {"+", "latest.release", "latest.integration"}:
                flags.add("UNPINNED_DEPENDENCY")
            if version == "+":
                flags.add("WILDCARD_DEPENDENCY")
            collector.add("gradle", name, version, "registry", *flags)
        for match in re.finditer(r"https?://[^\s\"')]+", text):
            self._record_registry(match.group(0), collector, custom=True)
        if "mavenLocal()" in text or "flatDir" in text or "apply from:" in text:
            collector.risks.add("LOCAL_PATH_DEPENDENCY")
        if any(marker in text.casefold() for marker in ("cpp-library", "c-library", "jni")):
            collector.risks.add("NATIVE_BUILD")

    def _add_spec(
        self,
        ecosystem: str,
        specification: str,
        collector: _DependencyCollector,
        *,
        direct: bool = True,
    ) -> None:
        name, value = self._split_dependency(specification)
        flags = self._classify_spec(value or specification, collector)
        collector.add(ecosystem, name, value, self._source(flags), *flags, direct=direct)

    def _add_mapping_spec(
        self,
        ecosystem: str,
        name: str,
        value: object,
        collector: _DependencyCollector,
    ) -> None:
        if isinstance(value, str):
            string_flags = self._classify_spec(value, collector)
            collector.add(ecosystem, name, value, self._source(string_flags), *string_flags)
            return
        if isinstance(value, dict):
            normalized = {str(key): str(item) for key, item in value.items()}
            mapped_flags: set[str] = set()
            for key in ("git", "url", "path", "version", "registry"):
                if key in normalized:
                    mapped_flags.update(self._classify_spec(normalized[key], collector))
            if "git" in normalized:
                mapped_flags.add("GIT_DEPENDENCY")
            if "url" in normalized:
                mapped_flags.add("DIRECT_URL_DEPENDENCY")
            if "path" in normalized:
                mapped_flags.add("LOCAL_PATH_DEPENDENCY")
            collector.add(
                ecosystem,
                name,
                normalized.get("version"),
                self._source(mapped_flags),
                *mapped_flags,
            )

    @staticmethod
    def _split_dependency(specification: str) -> tuple[str, str | None]:
        value = specification.split(";", 1)[0].strip()
        if " @ " in value:
            name, source = value.split(" @ ", 1)
            return name.strip(), source.strip()
        match = _DEPENDENCY.match(value)
        if match is None:
            return value[:300], None
        remainder = match.group(2).strip()
        return match.group(1), remainder or None

    def _classify_spec(self, value: str, collector: _DependencyCollector) -> set[str]:
        normalized = value.strip()
        lower = normalized.casefold()
        flags: set[str] = set()
        if ";" in normalized:
            flags.add("PLATFORM_SPECIFIC_DEPENDENCY")
        if lower.startswith("npm:"):
            flags.add("DEPENDENCY_ALIAS")
        if lower.startswith(("git+", "git://", "ssh://")) or re.match(
            r"^(?:github|gitlab|bitbucket):", lower
        ):
            flags.add("GIT_DEPENDENCY")
            self._record_git_host(normalized, collector)
        elif lower.startswith(("http://", "https://")):
            flags.add("DIRECT_URL_DEPENDENCY")
            if PurePosixPath(urlsplit(normalized).path).suffix.casefold() in {
                ".bin",
                ".dll",
                ".dylib",
                ".exe",
                ".jar",
                ".so",
                ".tgz",
                ".whl",
                ".zip",
            }:
                flags.add("UNSIGNED_BINARY")
            self._record_registry(normalized, collector, custom=False)
        if lower.startswith(("file:", "path:")) or normalized.startswith(("./", "../", "/")):
            flags.add("LOCAL_PATH_DEPENDENCY")
            path_text = normalized.removeprefix("file:").removeprefix("path:")
            if PurePosixPath(path_text).is_absolute() or ".." in PurePosixPath(path_text).parts:
                flags.add("PATH_ESCAPE_DEPENDENCY")
        if "*" in normalized or normalized in {"", "latest", "+"}:
            flags.add("WILDCARD_DEPENDENCY")
        pinned = bool(
            re.search(r"(?:==|===)\s*[0-9]", normalized)
            or re.fullmatch(r"[~^]?[0-9]+(?:\.[0-9A-Za-z_-]+)+", normalized)
            or re.fullmatch(r"v[0-9]+(?:\.[0-9A-Za-z_-]+)+", normalized)
        )
        if not pinned and not flags & {
            "GIT_DEPENDENCY",
            "DIRECT_URL_DEPENDENCY",
            "LOCAL_PATH_DEPENDENCY",
        }:
            flags.add("UNPINNED_DEPENDENCY")
        collector.risks.update(flags)
        return flags

    def _record_registry(
        self,
        value: str,
        collector: _DependencyCollector,
        *,
        custom: bool,
    ) -> None:
        parsed = urlsplit(value.removeprefix("git+"))
        hostname = (parsed.hostname or "").casefold()
        if custom:
            collector.risks.add("CUSTOM_REGISTRY")
        if parsed.scheme == "http":
            collector.risks.add("INSECURE_HTTP_REGISTRY")
        if not hostname or hostname not in self.allowed_registries:
            collector.risks.add("UNAPPROVED_REGISTRY")

    def _record_git_host(self, value: str, collector: _DependencyCollector) -> None:
        parsed = urlsplit(value.removeprefix("git+"))
        hostname = (parsed.hostname or "").casefold()
        if not hostname or hostname not in self.allowed_git_hosts:
            collector.risks.add("UNAPPROVED_GIT_HOST")

    def _decide(self, risks: set[str], has_lockfile: bool) -> BuildPolicyDecision:
        reject = {
            "MALFORMED_MANIFEST",
            "PATH_ESCAPE_DEPENDENCY",
            "INSECURE_HTTP_REGISTRY",
            "UNAPPROVED_REGISTRY",
            "UNAPPROVED_GIT_HOST",
            "DENIED_PACKAGE",
            "HOST_RESOURCE_REFERENCE",
            "SECRET_REQUIREMENT",
            "UNSAFE_PACKAGE_MANAGER_CONFIG",
        }
        approval = {
            "GIT_DEPENDENCY",
            "EDITABLE_DEPENDENCY",
            "LOCAL_PATH_DEPENDENCY",
            "CUSTOM_REGISTRY",
            "BUILD_SCRIPT",
            "PROCEDURAL_MACRO",
            "DEPRECATED_PACKAGE",
            "TYPOSQUATTING_INDICATOR",
            "UNSIGNED_BINARY",
        }
        if self.direct_url_policy is PolicyDecisionKind.REJECT:
            reject.add("DIRECT_URL_DEPENDENCY")
        elif self.direct_url_policy is PolicyDecisionKind.REQUIRE_APPROVAL:
            approval.add("DIRECT_URL_DEPENDENCY")
        if self.install_script_policy is PolicyDecisionKind.REJECT:
            reject.add("INSTALL_SCRIPT")
        elif self.install_script_policy is PolicyDecisionKind.REQUIRE_APPROVAL:
            approval.add("INSTALL_SCRIPT")
        if self.native_build_policy is PolicyDecisionKind.REJECT:
            reject.add("NATIVE_BUILD")
        elif self.native_build_policy is PolicyDecisionKind.REQUIRE_APPROVAL:
            approval.add("NATIVE_BUILD")
        if "UNPINNED_DEPENDENCY" in risks and not has_lockfile:
            approval.add("UNPINNED_DEPENDENCY")
        rejected = sorted(risks & reject)
        approvals = sorted(risks & approval)
        warnings = sorted(risks - set(rejected) - set(approvals))
        if rejected:
            kind = PolicyDecisionKind.REJECT
            reasons = (f"Rejected dependency risks: {', '.join(rejected)}.",)
        elif approvals:
            kind = PolicyDecisionKind.REQUIRE_APPROVAL
            reasons = (f"Approval required for dependency risks: {', '.join(approvals)}.",)
        elif warnings:
            kind = PolicyDecisionKind.ALLOW_WITH_WARNING
            reasons = ("Dependencies are locked but retain normalized warnings.",)
        else:
            kind = PolicyDecisionKind.ALLOW
            reasons = ("Dependency evidence satisfies the locked-source policy.",)
        return BuildPolicyDecision(
            kind,
            reasons,
            tuple(warnings),
            self.policy_version,
            kind is PolicyDecisionKind.REQUIRE_APPROVAL,
        )

    @staticmethod
    def _source(flags: set[str]) -> str:
        if "GIT_DEPENDENCY" in flags:
            return "git"
        if "DIRECT_URL_DEPENDENCY" in flags:
            return "url"
        if "LOCAL_PATH_DEPENDENCY" in flags:
            return "path"
        return "registry"

    @staticmethod
    def _normalize_hosts(values: Sequence[str]) -> frozenset[str]:
        normalized: set[str] = set()
        for value in values:
            host = value.strip().casefold().rstrip(".")
            if not host or "*" in host or "://" in host or "/" in host:
                raise BuildPolicyError("Dependency allowlists must contain exact hostnames.")
            normalized.add(host)
        return frozenset(normalized)

    @staticmethod
    def _package_key(value: str) -> str:
        normalized = re.sub(r"[-_.]+", "", value.casefold().strip())
        if not normalized or len(normalized) > 300:
            raise BuildPolicyError("Dependency policy package name is invalid.")
        return normalized

    @staticmethod
    def _edit_distance_at_most_one(left: str, right: str) -> bool:
        if left == right:
            return True
        if abs(len(left) - len(right)) > 1:
            return False
        if len(left) > len(right):
            left, right = right, left
        index_left = index_right = differences = 0
        while index_left < len(left) and index_right < len(right):
            if left[index_left] == right[index_right]:
                index_left += 1
                index_right += 1
                continue
            differences += 1
            if differences > 1:
                return False
            if len(left) == len(right):
                index_left += 1
            index_right += 1
        return differences + (len(right) - index_right) <= 1

    @staticmethod
    def _local_name(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]


@dataclass(frozen=True, slots=True)
class _CommandRule:
    path: str
    environment_names: frozenset[str]
    network_modes: frozenset[BuildNetworkMode]
    maximum_timeout_seconds: int = 1800


class TrustedCommandCatalog:
    """Application-owned executable identities and exact strategy templates."""

    _RULES: dict[str, _CommandRule] = {
        "python": _CommandRule(
            "/usr/local/bin/python",
            frozenset({"HOME", "PYTHONNOUSERSITE"}),
            frozenset({BuildNetworkMode.NONE, BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL}),
        ),
        "python_module_pip": _CommandRule(
            "/workspace/cache/venv/bin/python",
            frozenset(
                {
                    "HOME",
                    "PIP_CONFIG_FILE",
                    "PIP_DISABLE_PIP_VERSION_CHECK",
                    "PIP_NO_INPUT",
                    "PYTHONNOUSERSITE",
                }
            ),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "uv": _CommandRule(
            "/usr/local/bin/uv",
            frozenset({"HOME", "UV_CACHE_DIR", "UV_NO_PROGRESS"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "poetry": _CommandRule(
            "/usr/local/bin/poetry",
            frozenset({"HOME", "POETRY_CACHE_DIR", "POETRY_NO_INTERACTION"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "npm": _CommandRule(
            "/usr/local/bin/npm",
            frozenset(
                {
                    "HOME",
                    "NPM_CONFIG_AUDIT",
                    "NPM_CONFIG_CACHE",
                    "NPM_CONFIG_FUND",
                    "NPM_CONFIG_UPDATE_NOTIFIER",
                }
            ),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "pnpm": _CommandRule(
            "/usr/local/bin/pnpm",
            frozenset({"HOME", "PNPM_HOME", "COREPACK_HOME"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "yarn": _CommandRule(
            "/usr/local/bin/yarn",
            frozenset({"HOME", "COREPACK_HOME", "YARN_CACHE_FOLDER"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "go": _CommandRule(
            "/usr/local/go/bin/go",
            frozenset(
                {
                    "HOME",
                    "CGO_ENABLED",
                    "GOCACHE",
                    "GOMODCACHE",
                    "GOPATH",
                    "GOPROXY",
                    "GOSUMDB",
                    "GOTOOLCHAIN",
                }
            ),
            frozenset(
                {
                    BuildNetworkMode.NONE,
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "cargo": _CommandRule(
            "/usr/local/cargo/bin/cargo",
            frozenset({"HOME", "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "mvn": _CommandRule(
            "/usr/share/maven/bin/mvn",
            frozenset({"HOME", "MAVEN_OPTS"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
        "gradle": _CommandRule(
            "/opt/gradle/bin/gradle",
            frozenset({"HOME", "GRADLE_USER_HOME"}),
            frozenset(
                {
                    BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY,
                    BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL,
                }
            ),
        ),
    }
    _FORBIDDEN_ARGUMENTS = frozenset(
        {
            "--privileged",
            "--mount",
            "--device",
            "--network=host",
            "--preserve-root",
            "--unsafe-perm",
            "--no-sandbox",
        }
    )

    def create_step(
        self,
        *,
        step_id: str,
        executable_id: str,
        arguments: Sequence[str],
        network_mode: BuildNetworkMode,
        timeout_seconds: int,
        environment_names: Sequence[str],
        declared_outputs: Sequence[str] = (),
    ) -> BuildStep:
        rule = self._RULES.get(executable_id)
        if rule is None:
            raise BuildPolicyError("Executable identity is absent from the trusted catalog.")
        step = BuildStep(
            step_id,
            executable_id,
            tuple(arguments),
            "/workspace/build",
            tuple(sorted(set(environment_names))),
            network_mode,
            timeout_seconds,
            tuple(declared_outputs),
            step_type=(
                "PREPARE"
                if step_id == "step_dependencies_00"
                else "DEPENDENCY_INSTALL"
                if step_id.startswith("step_dependencies_")
                else "BUILD"
            ),
        )
        self.validate(step)
        return step

    def resolve(self, executable_id: str) -> str:
        """Resolve a trusted identity to an image-owned absolute executable path."""

        rule = self._RULES.get(executable_id)
        if rule is None:
            raise BuildPolicyError("Executable identity is absent from the trusted catalog.")
        return rule.path

    def validate(self, step: BuildStep) -> None:
        rule = self._RULES.get(step.executable_id)
        if rule is None:
            raise BuildPolicyError("Build step has an unknown trusted executable identity.")
        if step.working_directory != "/workspace/build":
            raise BuildPolicyError("Trusted build commands run only in the managed build tree.")
        if step.network_mode not in rule.network_modes:
            raise BuildPolicyError("Build command requests a disallowed network phase.")
        if step.timeout_seconds > rule.maximum_timeout_seconds:
            raise BuildPolicyError("Build command exceeds its catalog timeout.")
        expected_type = (
            "PREPARE"
            if step.step_id == "step_dependencies_00"
            else "DEPENDENCY_INSTALL"
            if step.step_id.startswith("step_dependencies_")
            else "BUILD"
        )
        if (
            step.step_type != expected_type
            or step.filesystem_permissions != ("READ_BUILD", "WRITE_CACHE", "WRITE_OUTPUT")
            or step.expected_exit_codes != (0,)
            or step.log_policy != "BOUNDED_REDACTED"
            or step.retry_policy != "NEVER_AUTOMATIC"
        ):
            raise BuildPolicyError("Build step execution policy is not catalog-owned.")
        if not set(step.environment_names) <= rule.environment_names:
            raise BuildPolicyError("Build command requests an unapproved environment name.")
        arguments = step.argv
        if len(arguments) > 32 or sum(len(item) for item in arguments) > 4096:
            raise BuildPolicyError("Build command arguments exceed catalog bounds.")
        for argument in arguments:
            lowered = argument.casefold()
            if (
                argument in self._FORBIDDEN_ARGUMENTS
                or any(character in argument for character in ("\x00", "\n", "\r"))
                or any(operator in argument for operator in ("&&", "||", ";", "`", "$("))
                or "/var/run/docker.sock" in lowered
                or lowered.startswith(("/home/", "/etc/", "/root/", "/proc/", "/sys/"))
                or "://" in lowered
            ):
                raise BuildPolicyError("Build command contains a forbidden argument.")
            if argument.startswith("/") and not argument.startswith(("/workspace/", "/tmp/")):
                raise BuildPolicyError("Build command contains an uncontrolled absolute path.")
        if not self._known_invocation(step.executable_id, arguments):
            raise BuildPolicyError("Build command is not a catalog-owned invocation template.")

    def steps_for_strategy(
        self,
        selection: StrategySelection,
        *,
        dependency_timeout_seconds: int,
        build_timeout_seconds: int,
    ) -> tuple[BuildStep, ...]:
        if selection.strategy is None:
            raise BuildPolicyError("Unsupported strategies cannot produce executable steps.")
        dependency_timeout = min(dependency_timeout_seconds, 1800)
        build_timeout = min(build_timeout_seconds, 1800)
        if dependency_timeout <= 0 or build_timeout <= 0:
            raise BuildPolicyError("Build command timeouts must be positive.")
        strategy = selection.strategy
        lock_path = selection.lockfile_path
        build_lock = f"/workspace/build/{lock_path}" if lock_path else None
        if build_lock and ".." in PurePosixPath(build_lock).parts:
            raise BuildPolicyError("Selected lockfile escaped the managed build tree.")
        definitions = self._definitions(strategy, build_lock)
        return tuple(
            self.create_step(
                step_id=step_id,
                executable_id=executable_id,
                arguments=arguments,
                network_mode=network,
                timeout_seconds=(
                    dependency_timeout
                    if step_id.startswith("step_dependencies_")
                    else build_timeout
                ),
                environment_names=environment,
                declared_outputs=outputs,
            )
            for step_id, executable_id, arguments, network, environment, outputs in definitions
        )

    @staticmethod
    def _known_invocation(executable_id: str, arguments: Sequence[str]) -> bool:
        value = tuple(arguments)
        if executable_id == "python":
            return value == ("-I", "-m", "venv", "--clear", "/workspace/cache/venv")
        if executable_id == "python_module_pip":
            install_prefix = (
                "-I",
                "-m",
                "pip",
                "install",
                "--isolated",
                "--no-input",
                "--disable-pip-version-check",
                "--require-hashes",
                "--only-binary=:all:",
                "-r",
            )
            locked_install = (
                len(value) == len(install_prefix) + 1
                and value[: len(install_prefix)] == install_prefix
                and value[-1].startswith("/workspace/build/")
                and ".." not in PurePosixPath(value[-1]).parts
            )
            wheel = value == (
                "-I",
                "-m",
                "pip",
                "wheel",
                "--isolated",
                "--no-input",
                "--disable-pip-version-check",
                "--no-deps",
                "--no-build-isolation",
                "--wheel-dir",
                "/workspace/output/python",
                ".",
            )
            return locked_install or wheel
        known: dict[str, frozenset[tuple[str, ...]]] = {
            "uv": frozenset(
                {
                    ("sync", "--frozen", "--no-dev", "--no-progress"),
                    (
                        "build",
                        "--no-progress",
                        "--out-dir",
                        "/workspace/output/python",
                    ),
                }
            ),
            "poetry": frozenset(
                {
                    (
                        "install",
                        "--no-interaction",
                        "--no-ansi",
                        "--sync",
                        "--no-root",
                    ),
                    (
                        "build",
                        "--no-interaction",
                        "--no-ansi",
                        "--output",
                        "/workspace/output/python",
                    ),
                }
            ),
            "npm": frozenset(
                {
                    ("ci", "--ignore-scripts", "--no-audit", "--no-fund"),
                    (
                        "pack",
                        "--ignore-scripts",
                        "--pack-destination",
                        "/workspace/output/node",
                    ),
                }
            ),
            "pnpm": frozenset(
                {
                    ("install", "--frozen-lockfile", "--ignore-scripts"),
                    ("pack", "--pack-destination", "/workspace/output/node"),
                }
            ),
            "yarn": frozenset(
                {
                    ("install", "--immutable", "--mode=skip-build"),
                    ("pack", "--out", "/workspace/output/node/package.tgz"),
                }
            ),
            "go": frozenset(
                {
                    ("mod", "download"),
                    (
                        "build",
                        "-trimpath",
                        "-mod=readonly",
                        "-o",
                        "/workspace/output/tool",
                        ".",
                    ),
                    (
                        "build",
                        "-trimpath",
                        "-mod=vendor",
                        "-o",
                        "/workspace/output/tool",
                        ".",
                    ),
                }
            ),
            "cargo": frozenset(
                {
                    ("fetch", "--locked"),
                    (
                        "install",
                        "--path",
                        ".",
                        "--locked",
                        "--offline",
                        "--root",
                        "/workspace/output/rust",
                    ),
                }
            ),
            "mvn": frozenset(
                {
                    (
                        "--batch-mode",
                        "--no-transfer-progress",
                        "-Dmaven.repo.local=/workspace/cache/maven",
                        "dependency:go-offline",
                    ),
                    (
                        "--batch-mode",
                        "--no-transfer-progress",
                        "--offline",
                        "-Dmaven.repo.local=/workspace/cache/maven",
                        "-Dproject.build.directory=/workspace/output/java",
                        "package",
                    ),
                }
            ),
            "gradle": frozenset(
                {
                    (
                        "--no-daemon",
                        "--console=plain",
                        "--project-cache-dir",
                        "/workspace/cache/gradle",
                        "dependencies",
                    ),
                    (
                        "--no-daemon",
                        "--console=plain",
                        "--offline",
                        "--project-cache-dir",
                        "/workspace/cache/gradle",
                        "assemble",
                    ),
                }
            ),
        }
        return value in known.get(executable_id, frozenset())

    @staticmethod
    def _definitions(
        strategy: BuildStrategy,
        lock_path: str | None,
    ) -> tuple[
        tuple[
            str,
            str,
            tuple[str, ...],
            BuildNetworkMode,
            tuple[str, ...],
            tuple[str, ...],
        ],
        ...,
    ]:
        install = BuildNetworkMode.DEPENDENCY_REGISTRIES_ONLY
        offline = BuildNetworkMode.FULLY_DISABLED_AFTER_INSTALL
        output_python = ("/workspace/output/python",)
        if strategy is BuildStrategy.PYTHON_PIP_LOCKED:
            if lock_path is None:
                raise BuildPolicyError("Locked pip strategy requires a selected lockfile.")
            return (
                (
                    "step_dependencies_00",
                    "python",
                    ("-I", "-m", "venv", "--clear", "/workspace/cache/venv"),
                    BuildNetworkMode.NONE,
                    ("HOME", "PYTHONNOUSERSITE"),
                    (),
                ),
                (
                    "step_dependencies_01",
                    "python_module_pip",
                    (
                        "-I",
                        "-m",
                        "pip",
                        "install",
                        "--isolated",
                        "--no-input",
                        "--disable-pip-version-check",
                        "--require-hashes",
                        "--only-binary=:all:",
                        "-r",
                        lock_path,
                    ),
                    install,
                    (
                        "HOME",
                        "PIP_CONFIG_FILE",
                        "PIP_DISABLE_PIP_VERSION_CHECK",
                        "PIP_NO_INPUT",
                        "PYTHONNOUSERSITE",
                    ),
                    (),
                ),
                (
                    "step_build_01",
                    "python_module_pip",
                    (
                        "-I",
                        "-m",
                        "pip",
                        "wheel",
                        "--isolated",
                        "--no-input",
                        "--disable-pip-version-check",
                        "--no-deps",
                        "--no-build-isolation",
                        "--wheel-dir",
                        output_python[0],
                        ".",
                    ),
                    offline,
                    (
                        "HOME",
                        "PIP_CONFIG_FILE",
                        "PIP_DISABLE_PIP_VERSION_CHECK",
                        "PIP_NO_INPUT",
                        "PYTHONNOUSERSITE",
                    ),
                    ("/workspace/output/python/*.whl",),
                ),
            )
        if strategy is BuildStrategy.PYTHON_UV_LOCKED:
            return (
                (
                    "step_dependencies_01",
                    "uv",
                    ("sync", "--frozen", "--no-dev", "--no-progress"),
                    install,
                    ("HOME", "UV_CACHE_DIR", "UV_NO_PROGRESS"),
                    (),
                ),
                (
                    "step_build_01",
                    "uv",
                    ("build", "--no-progress", "--out-dir", output_python[0]),
                    offline,
                    ("HOME", "UV_CACHE_DIR", "UV_NO_PROGRESS"),
                    ("/workspace/output/python/*.whl",),
                ),
            )
        if strategy is BuildStrategy.PYTHON_POETRY_LOCKED:
            return (
                (
                    "step_dependencies_01",
                    "poetry",
                    ("install", "--no-interaction", "--no-ansi", "--sync", "--no-root"),
                    install,
                    ("HOME", "POETRY_CACHE_DIR", "POETRY_NO_INTERACTION"),
                    (),
                ),
                (
                    "step_build_01",
                    "poetry",
                    ("build", "--no-interaction", "--no-ansi", "--output", output_python[0]),
                    offline,
                    ("HOME", "POETRY_CACHE_DIR", "POETRY_NO_INTERACTION"),
                    ("/workspace/output/python/*.whl",),
                ),
            )
        if strategy is BuildStrategy.NODE_NPM_CI:
            return (
                (
                    "step_dependencies_01",
                    "npm",
                    ("ci", "--ignore-scripts", "--no-audit", "--no-fund"),
                    install,
                    (
                        "HOME",
                        "NPM_CONFIG_AUDIT",
                        "NPM_CONFIG_CACHE",
                        "NPM_CONFIG_FUND",
                        "NPM_CONFIG_UPDATE_NOTIFIER",
                    ),
                    (),
                ),
                (
                    "step_build_01",
                    "npm",
                    ("pack", "--ignore-scripts", "--pack-destination", "/workspace/output/node"),
                    offline,
                    (
                        "HOME",
                        "NPM_CONFIG_AUDIT",
                        "NPM_CONFIG_CACHE",
                        "NPM_CONFIG_FUND",
                        "NPM_CONFIG_UPDATE_NOTIFIER",
                    ),
                    ("/workspace/output/node/*.tgz",),
                ),
            )
        if strategy is BuildStrategy.NODE_PNPM_FROZEN:
            return (
                (
                    "step_dependencies_01",
                    "pnpm",
                    ("install", "--frozen-lockfile", "--ignore-scripts"),
                    install,
                    ("COREPACK_HOME", "HOME", "PNPM_HOME"),
                    (),
                ),
                (
                    "step_build_01",
                    "pnpm",
                    ("pack", "--pack-destination", "/workspace/output/node"),
                    offline,
                    ("COREPACK_HOME", "HOME", "PNPM_HOME"),
                    ("/workspace/output/node/*.tgz",),
                ),
            )
        if strategy is BuildStrategy.NODE_YARN_IMMUTABLE:
            return (
                (
                    "step_dependencies_01",
                    "yarn",
                    ("install", "--immutable", "--mode=skip-build"),
                    install,
                    ("COREPACK_HOME", "HOME", "YARN_CACHE_FOLDER"),
                    (),
                ),
                (
                    "step_build_01",
                    "yarn",
                    ("pack", "--out", "/workspace/output/node/package.tgz"),
                    offline,
                    ("COREPACK_HOME", "HOME", "YARN_CACHE_FOLDER"),
                    ("/workspace/output/node/package.tgz",),
                ),
            )
        if strategy is BuildStrategy.GO_MODULE_BUILD:
            build = (
                "step_build_01",
                "go",
                ("build", "-trimpath", "-mod=readonly", "-o", "/workspace/output/tool", "."),
                offline if lock_path else BuildNetworkMode.NONE,
                (
                    "CGO_ENABLED",
                    "GOCACHE",
                    "GOMODCACHE",
                    "GOPATH",
                    "GOPROXY",
                    "GOSUMDB",
                    "GOTOOLCHAIN",
                    "HOME",
                ),
                ("/workspace/output/tool",),
            )
            if lock_path is None:
                return (build,)
            return (
                (
                    "step_dependencies_01",
                    "go",
                    ("mod", "download"),
                    install,
                    (
                        "CGO_ENABLED",
                        "GOCACHE",
                        "GOMODCACHE",
                        "GOPATH",
                        "GOPROXY",
                        "GOSUMDB",
                        "GOTOOLCHAIN",
                        "HOME",
                    ),
                    (),
                ),
                build,
            )
        if strategy is BuildStrategy.GO_VENDOR_BUILD:
            return (
                (
                    "step_build_01",
                    "go",
                    ("build", "-trimpath", "-mod=vendor", "-o", "/workspace/output/tool", "."),
                    BuildNetworkMode.NONE,
                    (
                        "CGO_ENABLED",
                        "GOCACHE",
                        "GOMODCACHE",
                        "GOPATH",
                        "GOPROXY",
                        "GOSUMDB",
                        "GOTOOLCHAIN",
                        "HOME",
                    ),
                    ("/workspace/output/tool",),
                ),
            )
        if strategy is BuildStrategy.RUST_CARGO_LOCKED:
            return (
                (
                    "step_dependencies_01",
                    "cargo",
                    ("fetch", "--locked"),
                    install,
                    ("CARGO_HOME", "CARGO_TARGET_DIR", "HOME", "RUSTUP_HOME"),
                    (),
                ),
                (
                    "step_build_01",
                    "cargo",
                    (
                        "install",
                        "--path",
                        ".",
                        "--locked",
                        "--offline",
                        "--root",
                        "/workspace/output/rust",
                    ),
                    offline,
                    ("CARGO_HOME", "CARGO_TARGET_DIR", "HOME", "RUSTUP_HOME"),
                    ("/workspace/output/rust/bin/*",),
                ),
            )
        if strategy is BuildStrategy.JAVA_MAVEN_PACKAGE:
            return (
                (
                    "step_dependencies_01",
                    "mvn",
                    (
                        "--batch-mode",
                        "--no-transfer-progress",
                        "-Dmaven.repo.local=/workspace/cache/maven",
                        "dependency:go-offline",
                    ),
                    install,
                    ("HOME", "MAVEN_OPTS"),
                    (),
                ),
                (
                    "step_build_01",
                    "mvn",
                    (
                        "--batch-mode",
                        "--no-transfer-progress",
                        "--offline",
                        "-Dmaven.repo.local=/workspace/cache/maven",
                        "-Dproject.build.directory=/workspace/output/java",
                        "package",
                    ),
                    offline,
                    ("HOME", "MAVEN_OPTS"),
                    ("/workspace/output/java/*.jar",),
                ),
            )
        if strategy is BuildStrategy.JAVA_GRADLE_BUILD:
            return (
                (
                    "step_dependencies_01",
                    "gradle",
                    (
                        "--no-daemon",
                        "--console=plain",
                        "--project-cache-dir",
                        "/workspace/cache/gradle",
                        "dependencies",
                    ),
                    install,
                    ("GRADLE_USER_HOME", "HOME"),
                    (),
                ),
                (
                    "step_build_01",
                    "gradle",
                    (
                        "--no-daemon",
                        "--console=plain",
                        "--offline",
                        "--project-cache-dir",
                        "/workspace/cache/gradle",
                        "assemble",
                    ),
                    offline,
                    ("GRADLE_USER_HOME", "HOME"),
                    ("/workspace/output/java/*.jar",),
                ),
            )
        raise BuildPolicyError("Build strategy has no trusted command template.")


class BuildPlanGenerator:
    def __init__(self, catalog: TrustedCommandCatalog | None = None) -> None:
        self.catalog = catalog or TrustedCommandCatalog()

    def generate(self, request: BuildPlanRequest) -> BuildPlan:
        detection = request.detection
        selection = request.selection
        analysis = request.dependency_analysis
        if (
            detection.primary_runtime is None
            or selection.strategy is None
            or _STRATEGY_RUNTIMES.get(selection.strategy) is not detection.primary_runtime
            or request.image.runtime is not detection.primary_runtime
            or request.architecture != request.image.architecture
            or analysis.decision.decision is PolicyDecisionKind.REJECT
            or not request.runtime_version
            or not request.agent_version
            or not request.allowed_registries
            or _SHA256.fullmatch(request.source_digest) is None
            or _COMMIT.fullmatch(request.commit_sha) is None
        ):
            raise BuildPolicyError("Build evidence cannot produce a trusted executable plan.")
        steps = self.catalog.steps_for_strategy(
            selection,
            dependency_timeout_seconds=request.dependency_timeout_seconds,
            build_timeout_seconds=request.build_timeout_seconds,
        )
        for step in steps:
            self.catalog.validate(step)
        artifacts = self._artifacts(selection.strategy)
        risk_flags = tuple(sorted(set(analysis.risk_flags)))
        approval = (
            request.force_approval
            or selection.approval_required
            or analysis.decision.requires_approval
        )
        reproducibility = (
            ReproducibilityClass.LOCKED_WITH_RISK
            if risk_flags or approval
            else ReproducibilityClass.LOCKED
        )
        environment = tuple(sorted({name for step in steps for name in step.environment_names}))
        return BuildPlan(
            request.plan_id,
            request.source_digest,
            request.commit_sha,
            detection.primary_runtime,
            request.runtime_version,
            request.image.reference,
            request.image.digest,
            selection.strategy,
            detection.primary_runtime.value.casefold(),
            tuple(sorted(detection.manifest_paths)),
            tuple(sorted(detection.lockfile_paths)),
            steps,
            "/workspace/source",
            "/workspace/build",
            "/workspace/input",
            "/workspace/output",
            "/workspace/cache",
            "/workspace/logs",
            tuple(sorted(set(request.allowed_registries))),
            tuple(sorted(set(request.allowed_git_hosts))),
            environment,
            tuple(sorted(set(request.secret_references))),
            artifacts,
            reproducibility,
            risk_flags,
            approval,
            request.schema_version,
            analysis.decision.policy_version,
            detection.detector_version,
            request.agent_version,
            request.architecture,
            tuple(sorted(request.resource_limits)),
        )

    @staticmethod
    def _artifacts(strategy: BuildStrategy) -> tuple[ArtifactDeclaration, ...]:
        mapping = {
            BuildStrategy.PYTHON_PIP_LOCKED: (
                "/workspace/output/python/*.whl",
                ArtifactKind.PYTHON_WHEEL,
            ),
            BuildStrategy.PYTHON_UV_LOCKED: (
                "/workspace/output/python/*.whl",
                ArtifactKind.PYTHON_WHEEL,
            ),
            BuildStrategy.PYTHON_POETRY_LOCKED: (
                "/workspace/output/python/*.whl",
                ArtifactKind.PYTHON_WHEEL,
            ),
            BuildStrategy.NODE_NPM_CI: (
                "/workspace/output/node/*.tgz",
                ArtifactKind.NODE_DISTRIBUTION,
            ),
            BuildStrategy.NODE_PNPM_FROZEN: (
                "/workspace/output/node/*.tgz",
                ArtifactKind.NODE_DISTRIBUTION,
            ),
            BuildStrategy.NODE_YARN_IMMUTABLE: (
                "/workspace/output/node/package.tgz",
                ArtifactKind.NODE_DISTRIBUTION,
            ),
            BuildStrategy.GO_MODULE_BUILD: ("/workspace/output/tool", ArtifactKind.NATIVE_BINARY),
            BuildStrategy.GO_VENDOR_BUILD: ("/workspace/output/tool", ArtifactKind.NATIVE_BINARY),
            BuildStrategy.RUST_CARGO_LOCKED: (
                "/workspace/output/rust/bin/*",
                ArtifactKind.NATIVE_BINARY,
            ),
            BuildStrategy.JAVA_MAVEN_PACKAGE: (
                "/workspace/output/java/*.jar",
                ArtifactKind.JAVA_ARCHIVE,
            ),
            BuildStrategy.JAVA_GRADLE_BUILD: (
                "/workspace/output/java/*.jar",
                ArtifactKind.JAVA_ARCHIVE,
            ),
        }
        path, kind = mapping[strategy]
        return (ArtifactDeclaration(path, kind),)


class LogSanitizer:
    """Redacts common credential forms and enforces line and byte limits."""

    def __init__(
        self,
        *,
        maximum_bytes: int = 10 * 1024 * 1024,
        maximum_lines: int = 50_000,
        maximum_line_bytes: int = 16 * 1024,
        maximum_input_bytes: int = 40 * 1024 * 1024,
    ) -> None:
        if (
            min(maximum_bytes, maximum_lines, maximum_line_bytes, maximum_input_bytes) <= 0
            or maximum_input_bytes < maximum_bytes
        ):
            raise BuildPolicyError("Log bounds must be finite and positive.")
        self.maximum_bytes = maximum_bytes
        self.maximum_lines = maximum_lines
        self.maximum_line_bytes = maximum_line_bytes
        self.maximum_input_bytes = maximum_input_bytes

    def sanitize(self, value: bytes | str, *, secrets: Iterable[str] = ()) -> SanitizedLog:
        raw = value if isinstance(value, bytes) else value.encode("utf-8", errors="replace")
        raw_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        processed = raw[: self.maximum_input_bytes]
        input_truncated = len(processed) < len(raw)
        text = processed.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        redactions = 0

        def replace(pattern: re.Pattern[str], replacement: str) -> None:
            nonlocal text, redactions
            text, count = pattern.subn(replacement, text)
            redactions += count

        replace(_PRIVATE_KEY, "[REDACTED PRIVATE KEY]")
        replace(_URL_CREDENTIALS, r"\1[REDACTED]@")
        replace(_AUTHORIZATION, r"\1[REDACTED]")
        replace(_ASSIGNED_SECRET, r"\1\2[REDACTED]")
        replace(_JWT, "[REDACTED TOKEN]")
        replace(_PROVIDER_TOKEN, "[REDACTED TOKEN]")
        bounded_secrets: set[str] = set()
        secret_bytes = 0
        for index, secret in enumerate(secrets):
            if index >= 100:
                break
            if not secret:
                continue
            secret_bytes += len(secret.encode("utf-8"))
            if secret_bytes > 64 * 1024:
                raise BuildPolicyError("Log redaction secrets exceed their configured budget.")
            bounded_secrets.add(secret)
        for secret in sorted(bounded_secrets, key=len, reverse=True):
            count = text.count(secret)
            if count:
                text = text.replace(secret, "[REDACTED]")
                redactions += count
        text = _ANSI.sub("", text)
        text = _CONTROL.sub("", text)
        lines = text.splitlines()
        dropped_lines = max(0, len(lines) - self.maximum_lines)
        lines = lines[: self.maximum_lines]
        bounded_lines: list[str] = []
        truncated = input_truncated or dropped_lines > 0
        for line in lines:
            encoded = line.encode("utf-8")
            if len(encoded) > self.maximum_line_bytes:
                line = encoded[: self.maximum_line_bytes].decode("utf-8", errors="ignore")
                truncated = True
            bounded_lines.append(line)
        sanitized = "\n".join(bounded_lines)
        encoded_sanitized = sanitized.encode("utf-8")
        if len(encoded_sanitized) > self.maximum_bytes:
            sanitized = encoded_sanitized[: self.maximum_bytes].decode("utf-8", errors="ignore")
            encoded_sanitized = sanitized.encode("utf-8")
            truncated = True
        return SanitizedLog(
            sanitized,
            raw_digest,
            len(raw),
            len(encoded_sanitized),
            truncated,
            redactions,
            dropped_lines,
        )


def deterministic_cache_key(
    *,
    source_digest: str,
    commit_sha: str,
    inspection_version: str,
    plan_digest: str,
    image_digest: str,
    runtime_version: str,
    lockfile_digests: Mapping[str, str],
    policy_version: str,
    agent_version: str,
    architecture: str,
    schema_version: int = 1,
) -> str:
    digests = (source_digest, plan_digest, image_digest, *lockfile_digests.values())
    if (
        any(_SHA256.fullmatch(value) is None for value in digests)
        or _COMMIT.fullmatch(commit_sha) is None
        or schema_version <= 0
        or not all(
            (inspection_version, runtime_version, policy_version, agent_version, architecture)
        )
        or any(
            not path or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
            for path in lockfile_digests
        )
    ):
        raise BuildPolicyError("Cache key input is incomplete or mutable.")
    payload: dict[str, Any] = {
        "agent_version": agent_version,
        "architecture": architecture,
        "commit_sha": commit_sha,
        "image_digest": image_digest,
        "inspection_version": inspection_version,
        "lockfiles": dict(sorted(lockfile_digests.items())),
        "plan_digest": plan_digest,
        "policy_version": policy_version,
        "runtime_version": runtime_version,
        "schema_version": schema_version,
        "source_digest": source_digest,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()
