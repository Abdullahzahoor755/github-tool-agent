# Sandbox recovery

Reconciliation compares active database sessions, application-labeled runtime resources, and
managed workspace identifiers. It reports or removes managed orphans, marks missing runtimes,
removes stale workspaces, and expires over-lifetime sessions. It never lists or mutates unrelated
containers. `--dry-run` performs the same comparison without mutation.

All cleanup targets are revalidated as one component directly beneath the configured workspace
root. Partial creation cleanup is best effort, idempotent, and retains normalized failure evidence.
