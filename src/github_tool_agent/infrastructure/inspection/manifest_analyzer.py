from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from github_tool_agent.domain.inspection.models import DetectedDependency, DetectedEntrypoint


class ManifestAnalyzer:
    def __init__(self, maximum_bytes: int) -> None:
        self.maximum_bytes = maximum_bytes

    def analyze(
        self, root: Path, manifests: list[Path]
    ) -> tuple[list[DetectedDependency], list[DetectedEntrypoint], list[str]]:
        dependencies: list[DetectedDependency] = []
        entrypoints: list[DetectedEntrypoint] = []
        warnings: list[str] = []
        for path in manifests:
            relative = path.relative_to(root).as_posix()
            if path.stat().st_size > self.maximum_bytes:
                warnings.append(f"MANIFEST_TRUNCATED:{relative}")
                continue
            try:
                if path.name == "pyproject.toml":
                    data = tomllib.loads(path.read_text(errors="replace"))
                    project = data.get("project", {})
                    for declaration in project.get("dependencies", []):
                        dependencies.append(self._python_dependency(str(declaration), relative))
                    for name, target in project.get("scripts", {}).items():
                        entrypoints.append(
                            DetectedEntrypoint(
                                "console_script", f"{name}", f"{relative}:{target}", 0.95, "Python"
                            )
                        )
                elif path.name.startswith("requirements"):
                    for line in path.read_text(errors="replace").splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            dependencies.append(self._python_dependency(line, relative))
                elif path.name == "package.json":
                    data = json.loads(path.read_text(errors="replace"))
                    for kind in ("dependencies", "devDependencies", "optionalDependencies"):
                        for name, version in data.get(kind, {}).items():
                            dependencies.append(
                                self._dependency(name, "npm", str(version), kind, relative)
                            )
                    binary = data.get("bin", {})
                    if isinstance(binary, str):
                        entrypoints.append(
                            DetectedEntrypoint("node_bin", binary, relative, 0.9, "Node.js")
                        )
                    elif isinstance(binary, dict):
                        for name, target in binary.items():
                            entrypoints.append(
                                DetectedEntrypoint(
                                    "node_bin", str(name), f"{relative}:{target}", 0.95, "Node.js"
                                )
                            )
                    scripts = data.get("scripts", {})
                    for hook in ("preinstall", "install", "postinstall"):
                        if hook in scripts:
                            warnings.append(f"INSTALL_HOOK:{relative}:{hook}")
                elif path.name == "Cargo.toml":
                    data = tomllib.loads(path.read_text(errors="replace"))
                    for name, version in data.get("dependencies", {}).items():
                        dependencies.append(
                            self._dependency(name, "cargo", str(version), "runtime", relative)
                        )
                elif path.name == "go.mod":
                    for name, version in re.findall(
                        r"^\s*([\w./-]+)\s+(v[^\s]+)", path.read_text(errors="replace"), re.M
                    ):
                        dependencies.append(
                            self._dependency(name, "go", version, "runtime", relative)
                        )
            except (ValueError, OSError, tomllib.TOMLDecodeError) as error:
                warnings.append(f"MANIFEST_PARSE_FAILED:{relative}:{type(error).__name__}")
        return dependencies, entrypoints, warnings

    @staticmethod
    def _python_dependency(declaration: str, source: str) -> DetectedDependency:
        name = re.split(r"[<>=!~\s;\[]", declaration, maxsplit=1)[0]
        version = declaration[len(name) :].strip() or None
        return ManifestAnalyzer._dependency(name, "pypi", version, "runtime", source)

    @staticmethod
    def _dependency(
        name: str, ecosystem: str, version: str | None, kind: str, source: str
    ) -> DetectedDependency:
        value = version or ""
        flags: list[str] = []
        if value.startswith(("http://", "https://", "git+")):
            flags.append("REMOTE_SOURCE")
        if value.startswith(("file:", "../", "./")):
            flags.append("LOCAL_PATH")
        pinned = bool(re.fullmatch(r"(?:==)?\d+(?:\.\d+){1,3}", value.lstrip("v")))
        if not pinned:
            flags.append("UNPINNED")
        return DetectedDependency(name, ecosystem, version, kind, source, pinned, tuple(flags))
