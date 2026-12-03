# Sandbox security policy

The production default is Docker, network `NONE`, read-only root, writable managed output/cache,
source and input read-only, UID/GID 65532, all capabilities dropped, no-new-privileges, private
PID/IPC, no devices, default seccomp required, and AppArmor preferred unless configured as required.

Defaults are 1 CPU, 1 GiB memory with swap equal to memory, 128 PIDs, 1024 open files, 512 MiB
bounded tmpfs, 30-minute maximum life, 10-minute idle life, and 10 MiB log limits. Typed settings
reject zero/unlimited limits, root, network access, mutable-only images, unsafe workspace roots,
contradictory swap, empty image allowlists, or missing trusted inert commands.
