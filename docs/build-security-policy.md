# Build security policy

Build-time code is untrusted. A manifest, lockfile, package-manager hook, compiler plugin, build
script, dependency, generated file, log line, and artifact may all be malicious.

## Non-negotiable invariants

- Repository code is never imported, built, or invoked on the host.
- README instructions, repository Dockerfiles, wrappers, and arbitrary shell strings are not
  executable authority.
- The application selects an allowlisted image and resolves it to an immutable registry digest.
- Every executable is an application-owned catalog identity resolved to an absolute image path.
- Every invocation is an argv array matching an exact trusted template; shells, shell operators,
  URLs in command arguments, Docker socket paths, and uncontrolled absolute paths are rejected.
- Environment names are allowlisted and values are constructed by trusted code. The host
  environment is not forwarded wholesale.
- Execution is non-root with no privilege escalation, no added capabilities, no devices, no host
  PID/IPC/network, no Docker socket, a read-only root filesystem, and bounded CPU, memory, PID,
  file-descriptor, tmpfs, time, and output settings.
- Source remains immutable. Build code receives a validated copy in the writable build tree.
- Dependency-network phases are explicit; build and verification are offline.
- Only declared output paths are eligible for collection. Links, special files, path escapes,
  unsafe hard links, set-ID bits, and world-writable executables are rejected.
- Persisted logs are sanitized and bounded. Raw output is represented by a digest, not stored as
  an unredacted log record.
- A build cannot be treated as successful without structurally verified artifacts.
- Phase 4.2 does not activate or expose a tool for arbitrary workloads.

## Evidence is not authority

Static runtime and dependency analysis is deterministic and bounded. Its result can select from a
finite strategy and command catalog, but it cannot create a new command, image, mount, registry,
secret, user, or export path. Canonical plan hashing makes later drift detectable. The Docker
adapter revalidates effective container controls before each structured execution rather than
trusting the original create request.

## Approval and rejection

The dependency policy returns `ALLOW`, `ALLOW_WITH_WARNING`, `REQUIRE_APPROVAL`, or `REJECT` with
normalized reasons and a policy version. Unsafe paths, insecure or unapproved registries, denied
packages, host-resource references, and malformed evidence are rejected. Install/build hooks,
Git or local dependencies, custom registries, direct URLs when configured, native builds, and Rust
procedural/build code require approval or are rejected according to typed settings.

Approval is not a security bypass. It may authorize only a recorded plan and risk scope; runtime,
catalog, sandbox, resource, network, logging, and artifact invariants remain mandatory.

## Residual risk

Docker is not a perfect security boundary. Builds share the host kernel, dependency registries and
base images may be compromised, static parsing cannot determine intent, and redaction cannot
guarantee recognition of every possible secret encoding. The production response is defense in
depth, least privilege, short-lived managed resources, and a stronger isolation backend for higher
assurance—not broader Docker privileges.

A structurally valid wheel, archive, package, directory, or executable can still be malicious or
incorrect. Behavioral and smoke verification is intentionally deferred to Phase 4.3.
