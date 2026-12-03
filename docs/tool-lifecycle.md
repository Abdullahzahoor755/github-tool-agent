# Tool lifecycle

Tools progress through discovery, inspection, approval, build, verification, and activation states.
Failures have explicit states. Active tools can be disabled, quarantined, or deprecated. Quarantine
cannot transition directly to active. Removed is terminal. The domain transition table is the sole
authority and invalid transitions raise a typed error without mutation.

Acquisitions progress `REQUESTED → RESOLVING → RESOLVED → ACQUIRING → ACQUIRED`. Phase 3 alone may
move an acquired source to `INSPECTING`. Retryable failures can explicitly return to resolution or
the resolved acquisition boundary; policy and integrity failures are not automatically retried.

Phase 3 adds `ACQUIRED → INSPECTING → INSPECTED → AWAITING_APPROVAL`. Inspection never marks a tool
verified or active. Discovery has a separate guarded lifecycle through interpretation, search,
ranking, shortlist, acquisition, inspection, selection/no-suitable outcome, and completion.

Sandbox sessions progress `REQUESTED → VALIDATING → PREPARING_WORKSPACE → CREATING → CREATED →
VERIFYING → READY`. An explicit start runs only the trusted inert command: `READY → STARTING →
RUNNING`; stop uses `RUNNING → STOPPING → STOPPED`. Created, ready, stopped, and retryable failed
sessions can enter destruction. `DESTROYED` and `POLICY_BLOCKED` are terminal. Policy blocking is
available from every non-terminal state; direct requested-to-ready and failed-to-running transitions
are impossible.
