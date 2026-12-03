# Architecture

The CLI is an inbound adapter. Application command handlers coordinate use cases through ports.
Domain aggregates own lifecycle invariants and collect events. SQLAlchemy repositories and the
unit of work are outbound adapters. ORM objects never cross the infrastructure boundary.

The explicit bootstrap container is the composition root; there is no global service locator.
Audit and domain events share the same transaction as aggregate state.

Phase 2 adds a GitHub port plus separate adapters for HTTP metadata/archive streaming, safe archive
extraction, canonical hashing, source storage, and acquisition locking. Application orchestration
uses only those ports; HTTPX, tar handling, and filesystem mechanics remain infrastructure details.

Phase 3 separates interpretation, query building, search, filtering, ranking, inspection, risk, and
recommendation. Discovery orchestration calls the Phase 2 handlers; no alternate acquisition path
exists. Static adapters receive finalized, integrity-checked source only.

Phase 4.1 adds a `SandboxSession` aggregate, typed policy/value objects, runtime/workspace ports,
application orchestration, and Docker/filesystem adapters. Docker response objects and absolute
host workspace paths do not cross into the domain. Phase 2 remains the only acquisition path and
Phase 3 approval remains a required precondition. Normal tests replace Docker with a fake runtime.

Phase 4.2 adds build jobs and immutable canonical plans, deterministic static runtime/dependency
analysis, catalog-owned structured commands, approval and execution handlers, bounded build-tree
copying, Docker Engine HTTP exec, structural artifact and cache adapters, build reconciliation, and
the build CLI. The default network adapter accepts only offline phases. Build output remains inert
and the tool stays pending Phase 4.3 behavioral verification.
