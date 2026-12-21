# `native/` (Linux-Native Minimal-TCB `scales-native` Runner)

Standalone x86-64 Linux runner compiled via `rattle verdict -O3 --whole-program --image` (zero `--unproved` flags) that executes Scales workspace validation, verified plan emission, stale-cache purge plans, deterministic SHA-256 hashing, proved ELF64 & Trojan-Source/Layer-A auditing, `RLIMIT_AS` inspection, and SHA-256-pinned compiler execution with **zero Python** on Linux.

## Trust Boundary Split (ADR-001 Preserved, `v0.4.0` Minimal-TCB)

| Layer | Location | FFI / Axioms | What It Does |
| :--- | :--- | :--- | :--- |
| **Proved Planner Core** | `core/src/lib.rt` (`scales_core`) | **0 FFI, 0 axioms** (`contracts`/`theorem`/`typing` + `antt-core --kernel both`) | Manifest safety, acyclic postorder DAG, trust closure, `PURGE_CACHE` plan ordering, contract-drift check, vacuous-spec & shadowing linters, transcript verification |
| **Proved SHA-256** | `crates/sha256/src/lib.rt` (`scales_sha256`) | **0 FFI, 0 axioms** (`#[total]` termination/bounds/length proved; NIST vectors verified) | FIPS 180-4 SHA-256 file, compiler-pin, and deterministic workspace-tree hashing |
| **Proved Manifest & Lexer** | `crates/manifest/src/lib.rt` (`scales_manifest`) | **0 FFI, 0 axioms** (`contracts`/`theorem`/`typing` + `antt-core --kernel both`) | TOML manifest/lockfile parsing, stateful Rust/Rattle and AnTT comment/string lexers, spec linting, FNV-1a canonical contract hashing |
| **Proved Security Auditor** | `crates/audit/src/lib.rt` (`scales_audit`) | **0 FFI, 0 axioms** (`contracts`/`theorem`/`typing` + `antt-core --kernel both`) | `#[total]` panic-free ELF64 static/NX/W^X linkage audit (output-flag consistency proved; byte-level semantics test-verified), strict printable ASCII `.verdict.axioms` gate, Trojan-Source bidi/homoglyph/Layer-A scanner |
| **Proved Linux FS Layer** | `crates/fs_ops/src/lib.rt` (`scales_fs`) | **0 FFI, 0 axioms** (`contracts`/`theorem`/`typing` + `antt-core --kernel both`) | Iterative non-symlink directory walk, root+ancestor+leaf `lstat` `safe_purge_cache`, TOCTOU-bounded `safe_read_regular_file` (`length bytes <= max_bytes`), `RLIMIT_AS` query |
| **Proved Native Entry** | `native/src/main.rt` (`scales_native`) | **0 Rattle axioms**, **1 C axiom** (`rattle verdict -O3 --whole-program --image`, static-pie) | Workspace discovery, CLI dispatch, cache-purge plan verification, `485,756` items dual-kernel checked + `1,421,338` items including `scales-native.cache/Program.oantt` |
| **Audited C Spawn Shim** | `native/c/spawn_shim.c` | **1 C function** (`scales_spawn_wait`) | `open(O_NOFOLLOW \| O_CLOEXEC)` + `fstat` + write-sealed `memfd` copy + ELF magic + constant-time SHA-256 pin check + `LD_*`/`MALLOC_*` env scrubbing + `fork` + `SIGPIPE`/`SIGCHLD`/sigmask reset + bounded `RLIMIT_AS` + `fexecve` + `EINTR`-safe `waitpid` |

Why the single C shim exists: upstream Rattle intentionally refuses `fork`, `execve`, and `wait4` as pure system-call intrinsics (`compiler/backend/refinement/model/process/src/Refusals.antt`). Following `compiler/backend/abi/ffi/README.md`, `scales-native` isolates that single operation into an audited C shim (<24 KiB stack vs. 100 KiB `--foreign-stack`, zero direct `malloc`; glibc `realpath()` may use scratch memory on paths >1 KiB) with a hardcoded basename allowlist (`rattle` or `antt-core`) checked on both the requested path and canonical `realpath()` target, write-sealed `memfd` copy + ELF magic + constant-time SHA-256 check (`--sha256` or `--lock Scales.lock`) before `fexecve`.

## Build (Linux / WSL2, Zero Bazel, Zero `--unproved`)

```bash
./native/build_native.sh
```

Outputs `native/build/scales-native` (`1.6 MB` static-pie ELF, verified fail-closed via `scales-native audit-elf scales-native` to have `static_clean=1 has_interp=0 dt_needed=0`) and `native/build/scales-native.axioms` (verified fail-closed to contain **exactly one axiom**: `scales_native::scales_spawn_wait`), after running `antt-core --kernel both --hashes` across all 6 crates and `antt-core --kernel new --hashes` over all 7 stdlib crates + `scales-native.cache/Program.oantt`.

## Subcommands

```bash
scales-native --help
scales-native rlimit
scales-native hash <file_or_dir>
scales-native audit-elf <elf_binary>
scales-native audit-source <rt_or_antt_file>
scales-native purge <workspace_dir> <rel_cache_path>
scales-native check [workspace_dir]
scales-native plan [workspace_dir] [--unproved]
scales-native purge-plan [workspace_dir] [--unproved]
scales-native exec [--mem-limit-mb <MB>] [--sha256 <64hex> | --lock <Scales.lock>] <abs_rattle_or_antt_core_elf> [args...]
```

Windows (WSL2) and macOS (Docker) continue to use the cross-platform Python `runner/` bridge. Note: `scales-native` enforces `scales_core::is_safe_rel_path` on all dependency roots (in-workspace relative path dependencies only; sibling `../` path escapes are rejected fail-closed).
