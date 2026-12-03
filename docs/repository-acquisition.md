# Repository acquisition

The GitHub adapter retrieves public metadata, resolves the default branch, explicit branch, tag, or
commit through the commits API, and stores only the resulting full 40-character SHA as immutable
identity. Branches and tags remain provenance inputs because their targets can change.

The archive is requested for that SHA, streamed to a unique temporary directory, bounded while in
flight, validated entry-by-entry, extracted without `extractall`, inventoried, hashed, and atomically
renamed into immutable storage. No hook, manifest, package manager, or repository file is executed.

Autonomous discovery introduces no second download route: every shortlisted repository is resolved,
acquired, locked, and integrity-checked through these same Phase 2 adapters.
