# `native/` (Linux-Native `scales-native` Runner)

Standalone x86-64 Linux runner that executes Scales workspace validation, verified plan emission, stale-cache purge plans, deterministic SHA-256 hashing, `RLIMIT_AS` inspection, and SHA-256-pinned compiler execution with **zero Python** on Linux.

## Trust Boundary Split (ADR-001 Preserved)

| Layer | Location | FFI / Axioms | What It Does |
| :--- | :--- | :--- | :--- |
| **Proved Planner Core** | `core/src/lib.rt` (`scales_core`) | **0 FFI, 0 axioms** (proved + `rattle typing` + `antt-core --kernel both`) | Manifest safety, acyclic postorder DAG, trust closure, `PURGE_CACHE` plan ordering, contract-drift check, vacuous-spec & shadowing linters, transcript verification |
| **Proved SHA-256** | `crates/sha256/src/lib.rt` (`scales_sha256`) | **0 FFI, 0 axioms** (`#[total]` termination/bounds/length proved; NIST vectors verified) | FIPS 180-4 SHA-256 file, compiler-pin, and deterministic workspace-tree hashing |
| **Pure-Rattle Linux FS Layer** | `native/src/fs_ops.rt` | **0 FFI** (`std::fs` + `std::os::linux::prlimit64`) | Iterative non-symlink directory walk, root+ancestor+leaf `lstat` `safe_purge_cache`, regular-file reads, `RLIMIT_AS` query |
| **Audited C Spawn Shim** | `native/c/spawn_shim.c` | **1 C function** (`scales_spawn_wait`) | `open(O_NOFOLLOW | O_CLOEXEC)` + `fstat` + ELF magic check + `LD_*` env scrubbing + `fork` + `SIGPIPE`/sigmask reset + bounded `RLIMIT_AS` + `fexecve` + `EINTR`-safe `waitpid` |

Why the single C shim exists: upstream Rattle intentionally refuses `fork`, `execve`, and `wait4` as pure system-call intrinsics (`compiler/backend/refinement/model/process/src/Refusals.antt`). Following `compiler/backend/abi/ffi/README.md`, `scales-native` isolates that single operation into an audited C shim (<20 KiB stack vs. 100 KiB `--foreign-stack`, zero direct `malloc`; glibc `realpath()` may use scratch memory on paths >1 KiB) with a hardcoded basename allowlist (`rattle` or `antt-core`) checked on both the requested path and canonical `realpath()` target, ELF magic verification on the opened fd, `fexecve` execution, and optional `--sha256` / `--lock Scales.lock` binary digest verification via `scales_sha256`.

## Build (Linux / WSL2, Zero Bazel)

```bash
./native/build_native.sh
```

Outputs `native/build/scales-native`.

## Subcommands

```bash
scales-native --help
scales-native rlimit
scales-native hash <file_or_dir>
scales-native purge <workspace_dir> <rel_cache_path>
scales-native check [workspace_dir]
scales-native plan [workspace_dir] [--unproved]
scales-native purge-plan [workspace_dir] [--unproved]
scales-native exec [--mem-limit-mb <MB>] [--sha256 <64hex> | --lock <Scales.lock>] <abs_rattle_or_antt_core_elf> [args...]
```

Windows (WSL2) and macOS (Docker) continue to use the cross-platform Python `runner/` bridge. Note: `scales-native` enforces `scales_core::is_safe_rel_path` on all dependency roots (in-workspace relative path dependencies only; sibling `../` path escapes are rejected fail-closed).
