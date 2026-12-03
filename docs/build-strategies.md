# Build strategies

Strategy selection is deterministic and explainable. There is no generic “run the repository build
command” path and no unlocked fallback. Each selected strategy expands to exact catalog-owned
dependency and build argv templates rooted at `/workspace/build`, with declared outputs below
`/workspace/output`.

| Strategy | Required evidence | Dependency safeguard | Declared artifact |
| --- | --- | --- | --- |
| `PYTHON_PIP_LOCKED` | hash-pinned requirements lock | managed virtualenv; isolated, non-interactive, binary-only pip with `--require-hashes` | wheel |
| `PYTHON_UV_LOCKED` | `pyproject.toml` and `uv.lock` | `uv sync --frozen --no-dev` | wheel |
| `PYTHON_POETRY_LOCKED` | `pyproject.toml` and `poetry.lock` | non-interactive synchronized install without the root project | wheel |
| `NODE_NPM_CI` | npm lockfile | `npm ci --ignore-scripts` | package tarball |
| `NODE_PNPM_FROZEN` | `pnpm-lock.yaml` | frozen lockfile and ignored install scripts | package tarball |
| `NODE_YARN_IMMUTABLE` | `yarn.lock` | immutable install with build hooks skipped | package tarball |
| `GO_MODULE_BUILD` | `go.mod` and `go.sum` | module download, then read-only module build | ELF executable |
| `GO_VENDOR_BUILD` | `vendor/modules.txt` | vendor mode with network `NONE` | ELF executable |
| `RUST_CARGO_LOCKED` | `Cargo.toml` and `Cargo.lock` | locked fetch, then locked offline release build | output directory |
| `JAVA_MAVEN_PACKAGE` | `pom.xml` | trusted Maven, private local repository, batch mode, then offline package | JAR |
| `JAVA_GRADLE_BUILD` | Gradle manifest | trusted Gradle, no daemon, controlled cache, then offline assemble | JAR |

Maven and Gradle are approval-required because their manifests may resolve plugins and dependency
graphs without a lock model equivalent to the other strategies. Rust `build.rs`, procedural macros,
native compilation, package hooks, and custom repository evidence are escalated by dependency
policy; approval cannot change the command template or sandbox controls.

The trusted executable identities are `python`, `python_module_pip`, `uv`, `poetry`, `npm`, `pnpm`,
`yarn`, `go`, `cargo`, `mvn`, and `gradle`. Each maps to an absolute image-owned path and a finite
set of legal argv/environment/network combinations. Executable resolution never comes from PATH,
a wrapper checked into the repository, or a Dockerfile.

Most dependency steps request `DEPENDENCY_REGISTRIES_ONLY`. The default installation has no live
allowlisting egress implementation and rejects those steps. `GO_VENDOR_BUILD` is the catalog path
that is designed to remain completely network-free. See [build network policy](build-network-policy.md).

## Configured does not mean toolchain-attested

The shipped settings detect every listed strategy, but enable only pip, npm, Go module/vendor,
Cargo, and Maven strategies. Phase 4.1 resolves their configured image references to immutable
digests. Resolution proves image identity and architecture; it does not probe every catalog
executable. The executor never installs missing package managers.

The default uv and Poetry strategies share `python:3.12-slim`, while their catalog paths are
`/usr/local/bin/uv` and `/usr/local/bin/poetry`. The default pnpm and Yarn strategies share
`node:22-slim`, while their paths are `/usr/local/bin/pnpm` and `/usr/local/bin/yarn`. These paths
must be present in independently reviewed images before production use. Maven and Gradle images
must likewise be verified against `/usr/share/maven/bin/mvn` and `/opt/gradle/bin/gradle`.
The uv, Poetry, pnpm, Yarn, and Gradle strategies remain disabled until an operator supplies and
reviews suitable images and, for Gradle, a controlled artifact-export convention. Keep any
unattested strategy disabled; `doctor` and `build strategies` report configuration, not executable
attestation.
