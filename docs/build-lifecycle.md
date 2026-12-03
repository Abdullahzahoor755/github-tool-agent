# Build lifecycle

`BuildJob` uses guarded transitions. Terminal jobs are immutable; a retry is a new job with a new
identifier and idempotency key, an incremented attempt, and a `parent_job_id` pointing to the prior
evidence.

## Successful path

```text
REQUESTED
  -> VALIDATING_SOURCE
  -> ANALYZING
  -> PLANNING
  -> AWAITING_APPROVAL
  -> PREPARING_SANDBOX
  -> INSTALLING_DEPENDENCIES
  -> BUILDING
  -> VERIFYING_ARTIFACTS
  -> SUCCEEDED
```

- `REQUESTED` records the actor, tool, source selection, correlation, and idempotency fingerprint.
- `VALIDATING_SOURCE` requires the registered tool, immutable source artifact, repository snapshot,
  and accepted static-inspection report to agree. Source integrity is rechecked.
- `ANALYZING` reads only bounded recognized manifests and records deterministic runtime,
  dependency, lockfile, and risk evidence.
- `PLANNING` resolves an application-trusted image and creates catalog-owned structured steps.
- `AWAITING_APPROVAL` is the persisted handoff. Policy rejection never advances past it.
- `PREPARING_SANDBOX` must create the Phase 4.1 hardened workspace and container.
- `INSTALLING_DEPENDENCIES` may use only the network mode approved for that trusted step. The
  default controller refuses registry access because no constrained egress backend exists.
- `BUILDING` runs catalog-resolved argv without a shell and with networking disabled.
- `VERIFYING_ARTIFACTS` inspects only declared paths below the managed output root.
- `SUCCEEDED` means structurally verified build output exists; it does not activate the tool or
  prove behavioral correctness.

The application container and build CLI wire this lifecycle end to end. Planning still stops at the
persisted `AWAITING_APPROVAL` handoff. An explicit approval, or a recorded strict-policy automatic
approval for a plan that does not require review, advances execution. The executor then prepares
and verifies the sandbox, revalidates the build-tree copy, runs the trusted steps, records bounded
evidence, verifies declared artifacts, seals the final-result cache, and destroys the sandbox. A
verified cache hit follows the execution states without creating a new sandbox. The persisted state
remains authoritative throughout.

## Terminal states

- `POLICY_BLOCKED`: source, dependency, approval, or build policy refused the job.
- `UNSUPPORTED`: no unambiguous supported locked strategy exists.
- `FAILED`: an otherwise unmapped operational failure occurred.
- `TIMED_OUT`: a bounded step exceeded its timeout.
- `RESOURCE_EXHAUSTED`: memory, PID, CPU, disk, or related limits stopped useful progress.
- `NETWORK_BLOCKED`: the requested controlled network phase was unavailable or denied.
- `DEPENDENCY_FAILED`: an approved dependency step failed.
- `BUILD_FAILED`: a trusted build step returned failure.
- `ARTIFACT_INVALID`: required output was absent or failed path, metadata, size, or structure checks.
- `CANCELLED`: an explicit cancellation won the lifecycle race.
- `CLEANUP_FAILED`: managed cleanup could not be completed safely.

All failures retain a bounded code, the lifecycle stage, a sanitized message, retryability, and a
timestamp. Normalized domain events and audit records carry correlation and policy context without
raw commands, logs, host paths, or secrets.

Phase 4.3 begins only after Phase 4.2 output has been independently selected for runtime
verification. Phase 4.2 never changes a tool to active or ready-for-use.
