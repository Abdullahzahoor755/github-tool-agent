# Source storage

Final sources live under `github/<owner>/<repository>/<commit>/` with `source/`, `provenance.json`,
and `inventory.json`. Components are infrastructure-derived and normalized. A process-safe lock
coordinates each repository/commit. Finalization uses an atomic rename and never overwrites a
completed version. Database unique constraints are the final concurrency guard.

Integrity verification recomputes the canonical digest without following links and requires both
evidence files. A mismatch marks the artifact failed and blocks safe reuse by later phases.
