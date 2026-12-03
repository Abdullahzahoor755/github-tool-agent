from pathlib import Path

_IGNORED = frozenset(
    {"node_modules", ".git", ".venv", "venv", "dist", "build", "vendor", "__pycache__"}
)
_MANIFESTS = frozenset(
    {
        "pyproject.toml",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
    }
)
_LOCKFILES = frozenset(
    {
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.lock",
        "go.sum",
        "gradle.lockfile",
    }
)


class FileClassifier:
    def should_ignore(self, relative: Path) -> bool:
        return any(part in _IGNORED for part in relative.parts)

    def classify(self, relative: Path) -> str:
        name = relative.name
        if name in _MANIFESTS:
            return "manifest"
        if name in _LOCKFILES:
            return "lockfile"
        if name.lower().startswith(("readme", "license", "copying")):
            return "documentation" if name.lower().startswith("readme") else "license"
        if ".github" in relative.parts:
            return "ci_cd"
        if name.startswith("Dockerfile") or name in {"docker-compose.yml", "compose.yaml"}:
            return "container"
        if "test" in {part.lower() for part in relative.parts}:
            return "tests"
        if relative.suffix.lower() in {
            ".py",
            ".js",
            ".ts",
            ".go",
            ".rs",
            ".java",
            ".kt",
            ".c",
            ".cpp",
            ".cs",
            ".rb",
            ".php",
            ".sh",
            ".ps1",
        }:
            return "source"
        return "unknown"
