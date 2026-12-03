# Build recovery

Recovery must be state-driven and limited to application-owned resources. The persisted build job,
plan, sandbox identifier, executions, artifacts, failures, cache metadata, and cleanup records are
the source of truth; a container or directory name alone is never enough authority to mutate it.

Terminal build states are immutable. A retryable terminal job can create a new `REQUESTED` job with
an incremented attempt and `parent_job_id`; prior plans, logs, failures, artifacts, and audit evidence
remain attached to the original attempt. An idempotency key reused with different request inputs is
an error, and the database prevents duplicate active builds for one tool/source pair.

The wired build reconciler compares active jobs with persisted Phase 4.1 sandbox records and
application-labeled runtime resources. It reports:

- jobs that exceed the configured maximum duration;
- executing jobs whose persisted sandbox is missing;
- jobs whose persisted sandbox references a missing managed runtime;
- successful jobs with no artifact records; and
- cleanup failures encountered while applying recovery.

`tool-agent build reconcile` defaults to `--dry-run`. In `--apply` mode, expired jobs and jobs with
missing sandbox/runtime state are failed safely. If they reference a persisted application-managed
sandbox, recovery asks the Phase 4.1 operation handler to destroy it. Failure and cleanup evidence
is recorded, and a destroy failure produces `CLEANUP_FAILED`. Unmanaged containers and unrelated
filesystem paths remain untouched.

The CLI also wires `cancel`, `destroy-sandbox`, retry, and managed cache pruning. Cancel attempts to
destroy the job's referenced sandbox before recording `CANCELLED`. Cache pruning removes unverified
or expired managed entries, or all managed entries with `--all`; it is separate from reconciliation.

Current scope is intentionally narrower than full orphan repair. The build reconciler reports but
does not repair successful jobs with missing artifacts, and it does not scan for unlinked runtime
containers/workspaces, validate incomplete cache entries, implement cache locks, or enforce a
size-based eviction order. Phase 4.1 sandbox reconciliation remains the operation for its broader
managed sandbox/workspace inventory. Operators must not claim those additional recovery guarantees.
