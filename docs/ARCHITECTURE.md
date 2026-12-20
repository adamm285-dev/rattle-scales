# Architecture: Scales (Zero-FFI Hybrid Cargo for Rattle)

## Design Constraints (Verified Against Upstream Docs)

1. **No Process Spawning in Rattle `std`:** `rattle/docs/GUIDE.md` (line 278) confirms `os::linux` lacks `fork`/`execve`, `mmap`, and `io_uring`, so a pure-Rattle binary cannot invoke `git` or `rattle` directly yet.
2. **FFI Voids End-to-End Proofs:** `rattle/docs/THREAT_MODEL.md` documents that C/Python FFI breaks end-to-end binary verification. Therefore `core/` must remain pure `#[total]` Rattle with zero FFI.
3. **Target Runtime:** x86-64 Linux ELF static binaries (no glibc). On Windows workstations, all compilation, proof checking, and execution run natively inside an Ubuntu 24.04 WSL2 distro stored on `G:\WSL\rattle` (ext4 inside `.vhdx`, never over slow `/mnt/g` 9p).

## Three-Layer Separation

```text
+-------------------------------------------------------------------+
|  User / Coding Agent CLI  (`Scales build|prove|audit ...`)          |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Layer 2: runner/  (Thin Host Process Runner, ~150 lines)         |
|  - Bridges Windows <-> WSL2                                       |
|  - Fetches pinned git sources into offline content-addressed store|
|  - Pipes manifest + workspace state -> core/ via stdin/files      |
|  - Executes exact command plan emitted by core/ (`rattle`, `git`) |
+----------------+---------------------------------+----------------+
                 | JSON / plain plan               | raw logs + .verdict.axioms
                 v                                 v
+---------------------------------+  +------------------------------+
|  Layer 1: core/                 |  |  Layer 3: sdcs_ext/          |
|  Pure #[total] Rattle + AnTT    |  |  - Gate-D Proof Distiller    |
|  - Rattle.toml parser           |  |    (--agent / --json output) |
|  - Proved-acyclic dep DAG       |  |  - SDCS_Red Spec Auditor     |
|  - Deterministic topo order     |  |    (spec-vs-intent & contract|
|  - Stale .cache invalidator     |  |     weakening checks)        |
|  - .verdict.axioms allowlist    |  |                              |
+---------------------------------+  +------------------------------+
```

## Security & Soundness Defenses Built Into the Planner

Every major soundness trap listed in `rattle/docs/THREAT_MODEL.md` maps directly to a deterministic check:

| Upstream Threat (`THREAT_MODEL.md`) | Defense in `Scales` |
| --- | --- |
| Stale AnTT `.cache` files admit false proofs after edits or file moves | `core/` hashes every source/spec/dependency input and invalidates or purges mismatched `.cache` entries before invoking `rattle` |
| Library build order affects custom axioms | `core/` emits a single canonical topological order verified acyclic in AnTT and passes identical ordering to every build and proof step |
| Unlinked libraries can hide unproved modules or false contracts | Default `prove` mode verifies a whole-program link target and checks emitted `.verdict.axioms` against an explicit allowlist |
| Misleading contracts (e.g., `Some LIMIT` binding a variable) compile silently | `sdcs_ext/` runs static pattern checks plus cold adversarial `SDCS_Red` spec audits |
| Supply-chain / untrusted third-party binaries | Zero prebuilt third-party compiler binaries; compiler built from audited official source and run offline afterward |

## Planned Manifest Schema (`Rattle.toml` + `Rattle.lock`)

Exact CLI flags and `.rti` / `.verdict.axioms` layouts will be finalized right after Phase 1 builds two standalone crates manually against our bootstrapped `build/rattle` binary.

```toml
[package]
name = "example-app"
version = "0.1.0"
rattle_abi = "2026-12"

[verification]
require_total = true
allowed_axioms = []
purge_stale_cache = true

[dependencies]
# Pinned strictly by git URL + immutable commit SHA + content hash in Rattle.lock
```
