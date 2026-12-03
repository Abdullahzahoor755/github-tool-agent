# Sandbox lifecycle

Creation follows `REQUESTED → VALIDATING → PREPARING_WORKSPACE → CREATING → CREATED → VERIFYING →
READY`. Runtime operation follows `READY/STOPPED → STARTING → RUNNING → STOPPING → STOPPED`.
Destruction follows `CREATED/READY/STOPPED/FAILED → DESTROYING → DESTROYED`.

Failures are sanitized and record stage/retryability. Runtime security drift goes to terminal
`POLICY_BLOCKED` and triggers immediate managed cleanup. A retryable failure still requires an
explicit new create request and complete policy validation.
