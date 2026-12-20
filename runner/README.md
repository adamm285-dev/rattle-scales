# `runner/` (Thin Host Process Runner)

Minimal host wrapper (~150 lines) bridging what Rattle's `std` cannot currently execute (`os::linux` lacks `fork`/`execve`).

## Planned Responsibilities (Phase 2)

- Bridge Windows <-> Ubuntu 24.04 WSL2 (`G:\WSL\rattle`)
- Maintain offline content-addressed git crate store
- Pipe workspace manifests and hash state into `core/`
- Execute the deterministic `rattle` and `git` command plan emitted by `core/`
