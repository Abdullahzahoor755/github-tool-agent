# Security model

Repositories are untrusted code regardless of stars, ownership, or popularity. Branch names are
mutable; accepted versions require a full commit SHA and content digest. Untrusted code must never
execute on the host.

Network and secret access are denied by default. Host mounts, Docker socket mounts, privileged
execution, root execution, privilege escalation, capabilities, and writable container roots are
prohibited by policy. Critical-risk tools cannot activate. Activation requires verification;
quarantined tools return only through a fresh verification workflow. Audit records are append-only,
and logging redacts secret-like fields.

Downloaded tarballs are hostile input. Extraction rejects traversal, links, devices, collisions,
archive bombs, and configured resource-limit violations before writing files. Only regular files and
directories are retained. Commit-pinned source is finalized by atomic rename and verified by a
versioned canonical digest; repository content is never executed.

Search metadata, README text, manifests, workflows, and source are untrusted. Documentation cannot
change policy. Secret evidence stores only redacted fingerprints. Critical reverse-shell,
credential-access, or private-key indicators force quarantine regardless of popularity.

Sandbox policy is deny-by-default: no network or DNS, non-root UID/GID, read-only root, drop all
capabilities, no-new-privileges, bounded CPU/memory/PIDs/files/tmpfs/lifetime, no devices, private
PID/IPC namespaces, trusted seccomp, and optional trusted AppArmor. Mount destinations are an exact
allowlist under `/workspace`; source is read-only and the Docker socket is forbidden. Runtime
inspection must exactly match policy or the container is removed and the session is blocked.

Docker shares the host kernel. These controls are defense in depth, not proof of complete isolation.
No host secret, host environment, registry credential, raw inspect document, or sensitive absolute
path is persisted or logged.
