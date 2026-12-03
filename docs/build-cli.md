# Build CLI

Build CLI output must remain safe for terminals and automation: it may show normalized identifiers,
digests, lifecycle state, runtime, strategy, lock status, risk flags, approval requirement, and
failure codes, but must not print secrets, raw logs, raw Docker inspection documents, repository
commands, or host absolute paths. JSON output follows the same rule.

The implemented Phase 4.2 command surface is:

```text
tool-agent build create|list|show|plan
tool-agent build approve|reject|start
tool-agent build logs|artifacts
tool-agent build retry|cancel|destroy-sandbox|reconcile
tool-agent build cache list|prune
tool-agent build strategies|runtimes
```

Approval must bind to the recorded plan digest and policy scope. `start` must not accept a command,
image, mount, environment map, or network override. Log and artifact commands must return persisted
sanitized/relative evidence only. Reconcile and prune target application-managed identifiers.

`create` validates the registered tool, immutable source, provenance, and accepted inspection
report; performs bounded static analysis; resolves the configured image through Phase 4.1 policy;
and persists a canonical plan at `AWAITING_APPROVAL`. `start` automatically records a strict-policy
approval only when the plan does not require an explicit decision. Approval-required plans must use
`approve`; `reject` terminates the job without relaxing any sandbox or command invariant.

The execution command creates and verifies the managed sandbox, copies the source into the bounded
build tree, runs only catalog-owned structured steps, stores sanitized logs and resource evidence,
collects structural artifacts, seals the final-result cache, and cleans up. A verified final-result
cache hit can satisfy the same immutable plan without starting a new sandbox. With the shipped
fail-closed network controller, a fresh dependency step that requests registry access ends in
`NETWORK_BLOCKED`; `GO_VENDOR_BUILD` is the fresh-build strategy designed to use network `NONE`.

Typical use and surface checks are:

```bash
venv/bin/tool-agent build create tool_<id> --source-artifact-id src_<id> --json
venv/bin/tool-agent build plan bld_<id> --json
venv/bin/tool-agent build approve bld_<id> --reason "reviewed recorded plan" --json
venv/bin/tool-agent build start bld_<id> --json
venv/bin/tool-agent build logs bld_<id> --json
venv/bin/tool-agent build artifacts bld_<id> --json
venv/bin/tool-agent build reconcile --dry-run --json
venv/bin/tool-agent build cache prune --json
venv/bin/tool-agent build --help
venv/bin/tool-agent build strategies
venv/bin/tool-agent build runtimes
```

`reconcile` defaults to dry-run; `--apply` performs its bounded recovery actions. Cache pruning
removes unverified or expired entries by default, while `--all` removes every validated managed
entry. These are distinct operations: reconciliation does not currently prune cache entries.

No build CLI command in Phase 4.2 may activate a tool or run an arbitrary user workload. Those
decisions remain deferred to Phase 4.3 and later lifecycle policy.
