# Base-image policy

Images must match the configured registry and image allowlists and resolve to a `sha256` registry
digest compatible with the Linux runtime architecture. Containers use the digest-pinned reference;
repository Dockerfiles and repository-specified images are ignored.

Resolved image metadata is cached by reference and architecture. Local immutable content is reused.
If a trusted tag resolves to a different digest, sandbox creation blocks until trusted policy
approval; refresh cannot silently replace the approved cached digest. Registry credentials and raw
daemon responses are never persisted or logged.
