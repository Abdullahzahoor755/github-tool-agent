# Build architecture

Phase 4.2 turns approved, immutable repository source into a normalized build plan and orchestrates
that plan inside the Phase 4.1 sandbox. Build-time code is untrusted. Repository files are evidence;
they are never an authority for host commands, images, mounts, users, environment variables,
network access, secrets, or artifact export paths.

## Trust flow

The planning path is:

```text
approved tool + immutable source + accepted inspection report
    -> revalidate source digest and provenance
    -> bounded manifest detection
    -> explainable locked-strategy selection
    -> dependency-policy decision
    -> trusted image resolution
    -> catalog-owned structured steps
    -> canonical, digest-addressed BuildPlan
    -> AWAITING_APPROVAL
    -> recorded approval or strict-policy automatic approval
    -> verified Phase 4.1 sandbox and bounded build-tree copy
    -> structured dependency and offline build execution
    -> structural artifact verification and cache sealing
    -> sandbox cleanup
    -> SUCCEEDED with tool still pending behavioral verification
```

`BuildJob` owns lifecycle, attempts, failure information, idempotency, source and plan linkage,
and optimistic revision. `BuildPlan` is immutable and hashes a canonical JSON payload containing
source, commit, image, runtime, strategy, paths, structured steps, policy versions, artifact
declarations, resource limits, and architecture. A repository cannot insert a shell string into
that payload.

The execution boundary reuses `SandboxRuntime` and `WorkspaceStore` from Phase 4.1. The workspace
keeps `/workspace/source` read-only, creates a separately validated copy at `/workspace/build`,
and exposes only managed input, output, cache, and log directories. Docker execution uses Engine
HTTP exec requests with an absolute catalog-resolved executable, argv array, bounded environment,
non-root user, timeout, and output limit. It does not use `subprocess`, the Docker CLI, or a shell.

Before every exec, the Docker adapter rechecks that the container is application-managed,
running as the expected user, read-only at the root, capability-free, non-privileged, isolated
from host PID/IPC, disconnected from networking, and mounted with immutable source plus writable
build storage. It records bounded output and normalized resource evidence.

## Layers

- Domain: lifecycle, jobs, plans, policy decisions, artifacts, logs, resource evidence, cache
  entries, failures, approvals, and cleanup records.
- Application: deterministic runtime detection, strategy selection, dependency classification,
  trusted command templates, plan generation, approval, execution, cleanup, cache reuse, and
  reconciliation.
- Ports: sandbox execution, network control, artifact collection, cache storage, repositories,
  source storage, time, and identifiers.
- Infrastructure: Docker Engine HTTP adapter, filesystem workspace/cache/artifact adapters,
  fail-closed network controller, SQLAlchemy repositories, and migration `0006_build_reuse`.
- Interface: wired build lifecycle, evidence, cache, and reconciliation commands with JSON-safe
  output. It must not expose secrets or host paths.

Database writes are separated from Docker and filesystem work by application ports. The migration
stores jobs, plans and steps, runtime detections, dependency records, policy decisions, execution
evidence, sanitized logs, resource evidence, artifacts, failures, cache metadata, and cleanup
records.

## Current execution boundary

The default `DisabledBuildNetworkController` only accepts `NONE` and records the Docker
`network=none` enforcement. A plan may express `DEPENDENCY_REGISTRIES_ONLY`, but the default
installation has no allowlisting egress proxy or equivalent network backend and therefore refuses
that phase. This is intentional fail-closed behavior, not live registry enforcement. Vendored or
otherwise network-free steps can use `NONE`. Networked installation needs a separately reviewed
egress controller plus coordinated sandbox/runtime policy that can expose only that constrained
channel; replacing the controller alone is insufficient because the shipped container remains on
Docker network mode `none` and the exec adapter verifies that condition.

All runtimes and strategies are enabled in the shipped settings, but that configuration is a
policy allowlist rather than toolchain attestation. Each digest-resolved image must actually contain
the catalog executable at its exact absolute path. In particular, the default uv and Poetry
mappings use the generic Python image, and the pnpm and Yarn mappings use the generic Node image;
the orchestrator never installs those tools. Operators must use reviewed images that provision the
required paths, or disable strategies that have not been verified. Doctor and `build strategies`
validate configuration and runtime policy, not executable presence inside every image.

No artifact is activated in Phase 4.2. `SUCCEEDED` means that declared artifacts were produced,
bounded, hashed, and structurally checked, or that a verified final-result cache entry from a
successful equivalent plan was reused. It does not establish behavioral correctness or safety.
Phase 4.3 is responsible for runtime and smoke verification and any later activation decision.

Docker materially reduces exposure but is not a perfect security boundary: untrusted build code
still shares the host kernel. Higher-assurance deployments should use a stronger isolation backend
such as a dedicated remote runner or microVM while keeping the same application ports.
