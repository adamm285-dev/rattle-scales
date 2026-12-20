# Architecture: Scales (Zero-FFI Hybrid Cargo for Rattle)

## Design Constraints (Verified Against Upstream Docs)

1. **No Process Spawning in Rattle `std`:** `rattle/docs/GUIDE.md` (line 278) confirms `os::linux` lacks `fork`/`execve`, `mmap`, and `io_uring`, so a pure-Rattle binary cannot invoke `git` or `rattle` directly yet.
2. **FFI Voids End-to-End Proofs:** `rattle/docs/THREAT_MODEL.md` documents that C/Python FFI breaks end-to-end binary verification. Therefore `core/` must remain pure `#[total]` Rattle with zero FFI.
3. **Target Runtime:** x86-64 Linux ELF static binaries (no glibc). On Windows workstations, all compilation, proof checking, and execution run natively inside an Ubuntu 24.04 WSL2 distro stored on `G:\WSL\rattle` (ext4 inside `.vhdx`, never over slow `/mnt/g` 9p).

## Three-Layer Separation

```text
+-------------------------------------------------------------------+
|   User / Coding Agent CLI  (`scales build|prove|audit ...`)          |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Layer 2: runner/  (Thin Host Process Runner)                     |
|  - Bridges Native Linux / Windows <-> WSL2 / Docker               |
|  - Fetches pinned git sources into offline content-addressed store|
|  - Pipes bounded workspace state -> core/ via framed stdin        |
|  - Executes exact command plan emitted by core/ (`rattle`, `git`) |
|  - Sends execution transcript back to core/ (`verify-transcript`) |
+----------------+---------------------------------+----------------+
                 | JSON / plain plan               | raw logs + .verdict.axioms
                 v                                 v
+---------------------------------+  +------------------------------+
|  Layer 1: core/                 |  |  Layer 3: sdcs_ext/          |
|  Pure #[total] Rattle + AnTT    |  |  - Gate-D Proof Distiller    |
|  - Scales.toml/lock wire parser |  |    (--distill-log / --json)  |
|  - Proved-acyclic dep DAG       |  |  - Layer B Mutator (--mutate)|
|  - Deterministic topo order     |  |  - SDCS_Red Cold-Audit Packet|
|  - Stale .cache invalidator     |  |    (spec-vs-intent & drift)  |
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

## Manifest Schema (`Scales.toml` + `Scales.lock`)

```toml
[package]
name = "example_app"
version = "0.1.0"
kind = "bin"
root = "src/main.rt"
target = "x86_64-linux"

[verification]
proved = true
require_e2e_proof = true
allowed_axioms = []
allow_unproved = []
purge_stale_cache = true

[dependencies]
# Pinned strictly by https:// git URL + immutable 40-char commit SHA + tree_hash in Scales.lock
```
