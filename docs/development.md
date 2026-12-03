# Development

Use Python 3.12+, install `.[dev]`, and copy `.env.example` to `.env`. Run migrations before the CLI.
The quality gate is pytest with at least 90% branch coverage, Ruff check/format, strict MyPy, a clean
migration upgrade, and `tool-agent doctor`. Keep dependencies pointing inward and never add cloning,
installation, or untrusted execution to the domain.

Normal tests use mocked HTTP transports and synthetic tar archives; they never require GitHub or
execute extracted content. Run `alembic upgrade 0001_initial` followed by `upgrade head` when testing
Phase 1 migration compatibility.

Phase 3 uses mocked GitHub search responses and synthetic source trees. Ranking and scanner fixtures
are deterministic. Tests never import acquired modules or invoke a repository package manager.

Phase 4.1 tests use a fake runtime and temporary managed workspaces. Optional tests marked
`docker_integration` run only when `GTA_RUN_DOCKER_INTEGRATION=1`; they use trusted image commands
and never mount acquired source. Validate migration compatibility from `0003_discovery_inspection`
to head and run the sandbox architecture tests before merging runtime changes.

Phase 4.2 tests use synthetic manifest/output trees and fake structured-exec/network adapters; the
normal suite never installs repository dependencies or runs acquired code. Validate upgrades from
`0004_secure_sandbox` to migration head `0006_build_reuse`, exercise the build lifecycle and
repository round trips, and preserve at least 90% branch coverage. The mandatory local surface
checks include `tool-agent doctor --json`, `tool-agent build --help`, `tool-agent build strategies`,
and `tool-agent build runtimes`. Docker integration remains opt-in and must use only reviewed,
non-repository fixtures.
