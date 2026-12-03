from __future__ import annotations

from dataclasses import dataclass

from github_tool_agent.domain.sandbox.models import (
    BaseImageReference,
    CleanupBehavior,
    CpuLimit,
    FileDescriptorLimit,
    MemoryLimit,
    NetworkMode,
    PidLimit,
    ProtectionMode,
    RootFilesystemMode,
    RuntimeBackend,
    SandboxLifetime,
    SandboxPolicyId,
    SandboxPolicyVersion,
    SandboxUser,
    TemporaryStorageLimit,
)
from github_tool_agent.domain.shared.errors import SandboxPolicyError


@dataclass(frozen=True, slots=True)
class SandboxSecurityPolicy:
    policy_id: SandboxPolicyId
    version: SandboxPolicyVersion
    backend: RuntimeBackend
    allowed_registries: tuple[str, ...]
    allowed_base_images: tuple[BaseImageReference, ...]
    require_immutable_image_digest: bool
    network_mode: NetworkMode
    read_only_root_filesystem: bool
    writable_workspace: bool
    tmpfs_mounts: tuple[str, ...]
    user: SandboxUser
    drop_all_capabilities: bool
    no_new_privileges: bool
    seccomp_mode: ProtectionMode
    seccomp_profile: str
    apparmor_mode: ProtectionMode
    apparmor_profile: str | None
    memory: MemoryLimit
    memory_swap_bytes: int
    cpu: CpuLimit
    pids: PidLimit
    file_descriptors: FileDescriptorLimit
    temporary_storage: TemporaryStorageLimit
    maximum_lifetime: SandboxLifetime
    maximum_idle_lifetime: SandboxLifetime
    environment_allowlist: tuple[str, ...]
    allowed_mount_destinations: tuple[str, ...]
    cleanup_behavior: CleanupBehavior

    def __post_init__(self) -> None:
        if (
            self.backend is not RuntimeBackend.DOCKER
            or not self.require_immutable_image_digest
            or self.network_mode is not NetworkMode.NONE
            or not self.read_only_root_filesystem
            or not self.writable_workspace
            or not self.drop_all_capabilities
            or not self.no_new_privileges
            or self.user.uid == 0
            or self.user.gid == 0
            or self.memory_swap_bytes not in {0, int(self.memory.value)}
            or not self.allowed_registries
            or not self.allowed_base_images
        ):
            raise SandboxPolicyError("Sandbox security policy is not fail-closed.")
        expected = {
            "/workspace/source",
            "/workspace/build",
            "/workspace/input",
            "/workspace/output",
            "/workspace/cache",
            "/workspace/logs",
        }
        if not set(self.allowed_mount_destinations) <= expected:
            raise SandboxPolicyError("Policy contains an unsafe mount destination.")
        if any(image.registry not in self.allowed_registries for image in self.allowed_base_images):
            raise SandboxPolicyError("Allowed image uses an untrusted registry.")

    @property
    def root_filesystem_mode(self) -> RootFilesystemMode:
        return RootFilesystemMode.READ_ONLY

    def permits_image(self, image: BaseImageReference) -> bool:
        requested = image.value.split("@", 1)[0]
        return image.registry in self.allowed_registries and any(
            item.value.split("@", 1)[0] == requested for item in self.allowed_base_images
        )
