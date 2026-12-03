# Build network policy

Network access is a per-step capability, not a property a repository can request directly. A
normalized plan can contain these modes:

- `NONE`: no network access.
- `DEPENDENCY_REGISTRIES_ONLY`: dependency retrieval from exact approved registry hosts.
- `APPROVED_GIT_HOSTS`: Git retrieval from exact approved hosts when separately approved.
- `FULLY_DISABLED_AFTER_INSTALL`: an offline post-install/build phase.

Registry and Git allowlists use exact normalized hostnames; schemes, paths, and wildcards are
invalid. Direct URLs default to rejection. The plan records the mode and host sets, while runtime
network evidence records the enforcement mechanism and whether it passed. Secrets, host proxy
variables, SSH agents, SSH keys, cloud credentials, and registry credentials are not inherited.

## Default implementation

The shipped `DisabledBuildNetworkController` is deliberately fail-closed. It accepts only `NONE`,
reports `container-network-none`, and rejects `DEPENDENCY_REGISTRIES_ONLY` and
`APPROVED_GIT_HOSTS`. Its `disable` operation records `FULLY_DISABLED_AFTER_INSTALL` with no
allowed hosts.

The Phase 4.1 Docker container also uses Docker network mode `none`, and the Docker exec adapter
refuses a container whose effective network mode has drifted. Consequently, this revision does
not provide a live registry allowlisting backend. A plan’s registry list is policy evidence, not a
claim that DNS/IP/SNI egress filtering is active. Networked dependency installation must fail with
a normalized network error until an audited egress proxy or equivalent controller and compatible
sandbox/runtime enforcement are installed. Replacing only the application network controller does
not enable egress: the shipped container remains on Docker network mode `none`, which the exec
adapter requires.

Any future controller must prevent DNS rebinding and redirects to unapproved hosts, reject proxy
bypass, constrain ports and protocols, record normalized connection evidence, and make the
transition back to offline mode verifiable before build steps begin. Falling back to unrestricted
Docker networking, host networking, mutable firewall state without verification, or repository
proxy settings is forbidden.
