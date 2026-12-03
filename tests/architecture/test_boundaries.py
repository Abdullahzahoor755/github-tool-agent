import ast
from pathlib import Path


def imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    return {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)} | {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }


def test_domain_has_no_infrastructure_or_execution_imports() -> None:
    for path in Path("src/github_tool_agent/domain").rglob("*.py"):
        names = imports(path)
        assert not any(
            "infrastructure" in name
            or name.split(".")[0] in {"sqlalchemy", "docker", "subprocess", "git"}
            for name in names
        )


def test_application_does_not_import_cli_or_orm() -> None:
    for path in Path("src/github_tool_agent/application").rglob("*.py"):
        names = imports(path)
        assert not any("interfaces.cli" in name or "sqlalchemy" in name for name in names)


def test_phase3_domain_and_application_boundaries() -> None:
    for path in Path("src/github_tool_agent/domain").rglob("*.py"):
        assert not any(
            name.split(".")[0] in {"httpx", "tarfile", "tomllib"} for name in imports(path)
        )
    for path in Path("src/github_tool_agent/application").rglob("*.py"):
        assert not any(
            "infrastructure.github" in name or "infrastructure.inspection" in name
            for name in imports(path)
        )


def test_no_repository_execution_or_unsafe_extraction_primitives() -> None:
    for path in Path("src/github_tool_agent").rglob("*.py"):
        source = path.read_text()
        assert ".extractall(" not in source
        tree = ast.parse(source)
        assert not any(
            isinstance(node, (ast.Import, ast.ImportFrom))
            and any(
                alias.name == "subprocess"
                for alias in (node.names if isinstance(node, ast.Import) else [])
            )
            for node in ast.walk(tree)
        )


def test_phase4_sandbox_architecture_and_no_host_execution() -> None:
    for path in Path("src/github_tool_agent/domain/sandbox").rglob("*.py"):
        names = imports(path)
        assert not any(name.split(".")[0] in {"docker", "httpx", "sqlalchemy"} for name in names)
    for path in Path("src/github_tool_agent/application").rglob("*.py"):
        assert not any("infrastructure.sandbox" in name for name in imports(path))
    for path in Path("src/github_tool_agent").rglob("*.py"):
        source = path.read_text()
        tree = ast.parse(source)
        assert "shell=True" not in source
        assert "docker run" not in source
        assert "docker build" not in source
        assert "/var/run/docker.sock:" not in source
        assert "os.system(" not in source
        assert "subprocess." not in source
        assert not any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"eval", "exec", "__import__"}
            for node in ast.walk(tree)
        )
