# Docker runtime

The adapter uses structured Docker Engine HTTP API requests over a configured connection; it never
constructs Docker CLI commands and never invokes a subprocess. Doctor checks Linux mode, API,
architecture, cgroups/resource limits, seccomp, AppArmor/rootless detection, and insecure remote
access. `UNSAFE` and `UNAVAILABLE` block creation.

Created containers are unprivileged, non-root, networkless, read-only, capability-free, bounded,
restart-disabled, and application-labeled. Start runs only the image-specific trusted inert argv.
The adapter operates on or removes only resources carrying the application ownership label.
