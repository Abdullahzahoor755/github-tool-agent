# Build cache

Build cache data is application-managed, content-addressed, and never an arbitrary host path. A
deterministic key hashes a canonical payload containing source digest, commit SHA, inspection
version, plan digest, base-image digest, runtime version, sorted lockfile digests, policy version,
agent version, architecture, and cache schema version. Missing or mutable identity data is
rejected.

`FileSystemBuildCache` stores one directory per SHA-256 key below the configured cache root. Sealing
copies a verified directory through private staging, recomputes its digest, and uses atomic rename.
An existing entry is accepted only if its digest and size still match. Restore verifies before and
after copying into an empty managed destination.

Cache traversal rejects symlinks, special files, hard-linked regular files, case-colliding names,
set-ID metadata, world-writable executables, path escape, oversized entries, and unsafe cache
roots. Database metadata records cache kind (`DEPENDENCY`, `BUILD`, or `FINAL_RESULT`), content and
source identity, plan/image/policy/architecture identity, verification state, timestamps, and an
optimistic revision. Only `VERIFIED` metadata is eligible for safe reuse.

Cache bytes are not an execution authority. A cache hit cannot change the trusted plan, image,
network mode, environment, command catalog, or artifact declarations.

The build executor seals the verified output tree as a `FINAL_RESULT` entry after structural
artifact collection. Before reuse it verifies the cache tree digest, TTL, successful source job,
and the source job's structurally verified artifact records. It restores into a fresh managed
workspace, repeats bounded structural collection, and compares the resulting artifact evidence
with the successful source job before recording new artifacts with current provenance.

`tool-agent build cache prune` supports age, invalid status, total-size pressure, and
least-recently-used selection; `--all` selects every validated managed entry. Deletion is two-phase:
the database entry is first committed as `INVALID`, then its managed bytes and row are removed.
Reconciliation does not prune cache entries or perform an unbounded orphan-directory sweep.
