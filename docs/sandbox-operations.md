# Sandbox operations

Use `sandbox create`, `list`, `show`, `inspect`, `start`, `stop`, `destroy`, `reconcile`, `cleanup`,
`policies`, `images`, and `image refresh`. Creation requires an approved tool/source/report and an
idempotency key. Show and evidence output expose opaque workspace identifiers, never host paths.

Destroy is idempotent and removes the managed container and workspace while preserving immutable
source, inspection reports, normalized evidence, audit records, and domain events.
