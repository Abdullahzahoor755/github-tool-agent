# Static inspection

Finalized source passes integrity verification before bounded traversal. The engine classifies files,
detects languages, parses manifests as data, identifies dependencies and entry points, scans redacted
secrets and suspicious behavior, infers permissions, extracts evidenced capabilities, calculates
risk, and recommends the next action. It never imports repository modules, executes metadata, runs a
command, or installs dependencies.

Static analysis can produce false positives and cannot prove safety. Malformed or truncated files
become warnings that increase uncertainty and can require manual review.

