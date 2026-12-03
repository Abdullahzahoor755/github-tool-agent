# Build threat model

## Scope and assets

Phase 4.2 protects the host, Docker daemon, application database, source and artifact integrity,
credentials, network boundary, audit trail, and availability while transforming hostile repository
content into inert build artifacts. The attacker may control every repository byte, manifest,
lockfile, dependency, package hook, compiler input, build output, filename, log byte, and
documentation instruction.

The attacker is assumed not to control application configuration, trusted image policy, the
command catalog, database administrator access, or the Docker daemon at the start of a build.
Compromise of those trusted components is outside the protection one container can provide.

## Threats and controls

| Threat | Primary controls | Residual risk |
| --- | --- | --- |
| Host command execution | no host subprocess path; catalog-owned argv; Docker Engine HTTP exec | Docker/kernel or daemon vulnerabilities |
| Shell or argument injection | no shell; exact executable and invocation templates; control/operator/path rejection | bugs in an allowed package manager or compiler |
| Privilege/container escape | non-root, read-only root, dropped capabilities, no-new-privileges, seccomp, resource bounds, no devices/socket/host PID/IPC/network | Docker shares the host kernel and is not a perfect boundary |
| Source or plan substitution | immutable source and commit identity, digest revalidation, canonical plan digest, trusted image digest | compromise of source storage, database, or registry trust root |
| Dependency confusion or egress | exact hosts, direct URL/Git policy, explicit network phase, default controller refuses network | registry compromise; no live allowlisting backend in this revision |
| Malicious install/build hooks | static risk classification, approval/rejection, Node hooks disabled, finite catalog | allowed compilers and approved hooks still execute hostile code |
| Denial of service | CPU, memory, PID, timeout, output, file/tree/count and cache bounds | kernel/daemon pressure and shared-host contention |
| Secret theft or leakage | no host env/keys/cloud credentials/socket; bounded allowlisted env; log redaction | unknown encodings and secrets embedded in trusted inputs |
| Terminal/log injection | ANSI/control removal, line and byte bounds, sanitized persistence, raw digest only | misleading printable text can remain |
| Artifact escape or replacement | managed output root, relative paths, link/special-file/metadata checks, hashes, structural parsing | structurally valid malicious code |
| Cache poisoning | deterministic identity key, managed paths, before/after digest checks, verified-state metadata | orchestration or trusted-storage compromise |
| Prompt/README policy bypass | repository prose has no authority in detection, planning, or execution | social engineering of human approvers |

## Security boundary statement

Docker reduces reach and makes controls inspectable, but it is not a perfect security boundary.
Untrusted builds share a kernel with the host. High-assurance production use should place the same
ports behind isolated remote workers or microVMs and should separate the Docker daemon from
sensitive host workloads.

No Phase 4.2 result is behaviorally verified. Structural artifact checks can reject malformed and
escaping output, but they cannot prove intent, runtime safety, correctness, or fitness for a user’s
request. Phase 4.3 performs controlled runtime and smoke verification. Activation remains forbidden
until later policy explicitly allows it.
