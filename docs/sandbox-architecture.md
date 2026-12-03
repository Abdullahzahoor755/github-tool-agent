# Sandbox architecture

`SandboxSession` owns state, failure, limits, image identity, policy identity, and safe workspace
identity. Application handlers depend on `SandboxRuntime`, `WorkspaceStore`, repositories, clock,
and identifier ports. `DockerSandboxRuntime` and `FileSystemWorkspaceStore` implement those ports.
SQLAlchemy persists only normalized state and evidence.

The trust flow is: approved immutable source → integrity verification → trusted policy/image →
atomic workspace → hardened container → normalized runtime verification → ready. Repository files
cannot select images, commands, users, mounts, network, capabilities, or profiles.
