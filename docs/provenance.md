# Provenance

`provenance.json` records schema/policy/tool versions, repository identity, requested reference,
resolved commit/tree SHAs, archive/content digests, sizes, counts, timestamps, repository metadata,
applied limits, warnings, and the relative storage location. Stable sorted JSON serialization is
used. Tokens, authorization headers, signed redirect URLs, raw responses, emails, and host absolute
paths are prohibited.

The content digest sorts POSIX relative regular-file paths by bytes and hashes path, NUL, decimal
size, NUL, content, and a terminating NUL. Ownership and timestamps are excluded; executable state is
inventoried but does not change digest version 1.

