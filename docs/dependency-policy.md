# Dependency policy

Dependency installation is code execution even when a lockfile is present. Phase 4.2 parses
recognized manifests as untrusted data and records normalized dependency identities, version
expressions, source class, directness, risk flags, decision reasons, warnings, and policy version.
It does not run a resolver during analysis and does not claim to provide a vulnerability database.

## Parsed inputs

- Python requirements, PEP 621/Poetry/uv data in `pyproject.toml`, and bounded AST inspection of
  `setup.py` without executing it.
- Node dependency sections and lifecycle scripts in `package.json`.
- Go `require` and `replace` directives.
- Cargo dependency tables, build scripts, and procedural-macro indicators.
- Maven dependency/repository/plugin metadata and Gradle repository/dependency text patterns.

Repository wrappers are treated as untrusted evidence and ignored in favor of image-owned Maven or
Gradle executables.

## Decisions

`REJECT` covers malformed manifests, path escapes, insecure HTTP registries, unapproved registry
or Git hosts, denied packages, and host-resource references. Direct URLs and install scripts are
also rejected when configured that way.

`REQUIRE_APPROVAL` covers configured direct URLs, Git dependencies, editable or local-path
dependencies, custom registries, install/build scripts, procedural macros, native builds,
unsigned binary URLs, configured deprecated packages, configured one-edit typosquatting
indicators, and an unlocked dependency set where the available evidence cannot justify automatic
use.

`ALLOW_WITH_WARNING` means the evidence is usable but retains non-escalating normalized flags such
as platform-specific or alias-related concerns. `ALLOW` means no classified dependency risk was
found under the current policy. Neither decision asserts that dependencies are benevolent,
available, uncompromised, or behaviorally correct.

Exact host allowlists contain no schemes, paths, or wildcards. Direct URLs default to `REJECT`;
install scripts and native builds default to `REQUIRE_APPROVAL`. Node install hooks are disabled by
the catalog templates even after planning. The pip strategy is isolated and non-interactive; uv
and Poetry use frozen/synchronized, non-interactive catalog templates. Go uses controlled
module/cache variables, Rust uses locked/offline phases, and Java uses controlled local
repositories with no Gradle daemon.

The denylist, deprecated-package list, and protected names used for deterministic typosquatting
checks are explicit typed configuration. They are empty by default; the agent does not pretend an
embedded list is a current vulnerability feed.

An approval records acceptance of known evidence; it never enables shell commands, repository
Dockerfiles, host paths, credentials, unrestricted network, root, added capabilities, or arbitrary
artifact exports.
