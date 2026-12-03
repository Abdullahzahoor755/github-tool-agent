# Runtime detection

`RuntimeDetector` performs bounded static inspection of immutable source. It does not import a
module, run a package manager, execute repository scripts, or trust prose. It traverses paths in a
stable order without following directory symlinks, ignores common generated/vendor directories,
accepts only regular UTF-8 manifest files, and enforces file-count, depth, per-manifest, total-byte,
and manifest-count limits.

## Recognized evidence

| Runtime | Recognized files | Lock/integrity evidence |
| --- | --- | --- |
| Python | `pyproject.toml`, `requirements*.txt`, `requirements.lock`, `setup.py`, `setup.cfg`, `Pipfile`, `poetry.lock`, `uv.lock` | `uv.lock`, `poetry.lock`, `requirements.lock`, or a requirements file where every dependency is exact and has a SHA-256 hash |
| Node | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` | the corresponding package-manager lockfile |
| Go | `go.mod`, `go.sum` | `go.sum` or `vendor/modules.txt` |
| Rust | `Cargo.toml`, `Cargo.lock` | `Cargo.lock` |
| Java | `pom.xml`, Maven wrapper name, Gradle build/settings files, Gradle wrapper name | strategy-specific manifest evidence; Maven/Gradle selection requires approval |

Detection records relative manifest and lockfile paths, SHA-256 digests of every recognized file,
the detector version, reasons, detected ecosystems, and an ambiguity flag. It does not persist host
absolute paths.

More than one ecosystem is ambiguous. Conflicting package-manager evidence within Python or Node,
or both Maven and Gradle evidence, is also ambiguous. An ambiguous repository has no primary
runtime and therefore cannot silently choose a strategy. A monorepo-selection policy is not
implemented in this phase.

Unsupported or insufficiently locked evidence fails closed. File names are signals, not proof that
the project is safe or that a future build will work. Dependency and command policies still apply
after detection.
