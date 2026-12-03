# Build artifacts

Artifacts are untrusted inert bytes produced by untrusted build code. Collection is restricted to
trusted declarations below `/workspace/output`; repository-created paths outside that root are not
exported. A successful Phase 4.2 result requires at least one declared artifact.

The collector resolves declaration patterns relative to the managed output root, deduplicates
paths, enforces count and per-artifact/tree size limits, and records only relative paths. It rejects
symlinks, path escapes, sockets, FIFOs, devices, unsupported entry types, hard-linked regular files,
setuid/setgid bits, world-writable executables, case-colliding directory members, and content that
resolves outside the output root.

Recorded metadata includes job and artifact identifiers, kind, relative path, SHA-256 digest, byte
size, media type, executable flag, detected format, structural-verification result, verification
state, timestamp, and immutable source/plan/base-image provenance. Export happens only after the
sandbox has stopped, so repository processes cannot race the no-follow traversal.
Directories receive a deterministic tree digest that includes relative paths and permissions.

## Structural checks

- Python wheels must be ZIP containers with safe member paths and `.dist-info/WHEEL` metadata.
- Java archives must be non-empty ZIP containers with safe member paths.
- Native binaries must begin with the Linux ELF magic bytes.
- Node `.tgz` distributions must be readable gzip tar archives whose bounded members are non-empty,
  relative regular files or directories without traversal. `.js` and `.cjs` outputs receive the
  more limited suffix/type check.
- Directory outputs are walked and validated recursively.
- Generic files are hashed and recorded without being executed.

Structural verification does not prove that code is safe, correct, reproducible across independent
builds, or suitable for a user’s request. It does not import a wheel, run an executable, load a JAR,
or evaluate JavaScript. Runtime and smoke verification belongs to Phase 4.3, and no Phase 4.2
artifact is activated automatically.
