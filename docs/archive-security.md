# Archive security

Tar entries are validated before any file is written. Absolute, traversal, Windows-drive, UNC,
duplicate, case-colliding, overlong, and over-deep paths are rejected. Symlinks, hard links, devices,
FIFOs, sockets, unsupported types, oversized files, excessive file counts/total size, and suspicious
compression ratios fail closed. Partial extraction is removed. Ownership and special permission bits
are not preserved.

