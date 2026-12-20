# Formal Verification in Scales: Scope, Assumptions, and Risks

This document states exactly what **Scales** proves mathematically, what it checks deterministically outside the prover, and where a false sense of security could still enter. Its three-gap structure follows [mlkem-native](https://github.com/pq-code-package/mlkem-native/blob/main/SOUNDNESS.md) and [eth-rattle](https://github.com/jiayaoqijia/eth-rattle/blob/main/SOUNDNESS.md).

## Overview

```text
   What you want                                  What Rattle + AnTT proves
  +--------------------------------------+ Gap A +----------------------------------+
  | Build plans, lockfiles, and showcase |<.....>| Proved crates meet their AnTT    |
  | crates match security intent and     |       | contracts with 0 crate axioms    |
  | resist semantic & supply-chain bugs  |       | and no undefined behavior        |
  +--------------------------------------+       +----------------^-----------------+
                                                                  | Gap C
                                                                  | Can the proof,
                                                                  | cache, or supply
  +--------------------------------------+ Gap B                  | chain be wrong?
  | Real execution on your x86-64 CPU,   |<.....>+----------------v-----------------+
  | Linux kernel, and host OS bridge     |       | Rattle's MIR, x86-64, and Linux  |
  +--------------------------------------+       | models + AnTT dual kernels       |
                                                 +----------------------------------+
```

## Gap A: Does the Proof Match What You Actually Want?

We explicitly separate crates with **full functional equivalence specs** from crates whose current AnTT contracts prove **termination, memory/bounds safety, and targeted algebraic/canonicality invariants**:

### 1. Full Functional Contracts Proved (`0` Crate Axioms, Zero `= ⊤` Stubs)
- **`scales_core` (`core/src/lib.rt`, `38` `pub fn`s: `28` with explicit `ensures` contracts + `10` `#[total]` termination/bounds-proved helper/gate functions):** Passes `rattle contracts`, `rattle theorem`, `rattle typing`, and independent dual-kernel `antt-core --kernel both` (`new` + `proved` kernels, zero elaborator). Proves pairwise-unique safe crate names, safe relative crate roots (no leading `-`/`/`, no `..`), acyclic postorder topological sorting, strict `PURGE_CACHE` preceding every proved command (binding `cache_target` and `payload`), fail-closed `.verdict.axioms` allowlist checking, lockfile contract-hash drift detection, and bounded pattern-shadowing/vacuous-spec helpers (`is_forbidden_build_hook`, `is_hex_sha40`, `line_has_vacuous_spec`, and `line_has_pattern_shadowing` are proved `#[total]` panic-free/terminating without functional `ensures` clauses).
- **`scales_u128` (`crates/u128/src/lib.rt`, `6/6` `pub fn`s):** Exact mathematical contracts over `ℕ` for `from_u64`, `add_u128`, `sub_u128`, `mul_u64_wide`, `mul_div_floor`, and `mul_div_ceil` (`contracts`, `theorem`, `typing`, `antt-core --kernel both`, `0` axioms).
- **Showcase Crates (`examples/scales_showcase/`):**
  - `vault_ledger` (`6/6` `pub fn`s): Exact `U128` `mul_u64_wide`, `mul_div_floor`, `mul_div_ceil`, asymmetric ERC-4626 virtual-offset deposit/redeem math (`0 < result`, `result <= total_assets`).
  - `bridge_codec` (`3` `pub fn`s + `1` private helper): Canonical 64-byte big-endian encode/decode roundtrip, `src_chain != dst_chain`, append-only replay monotonicity, exact length increment on insert, and exact frame preservation on duplicate.
  - `trace_cli`: End-to-end proved static x86-64 Linux ELF (`rattle verdict`, `0` axioms, verified by `antt-core --kernel both`).

### 2. Termination, Bounds Safety & Targeted Canonicality Contracts Proved (`0` Crate Axioms)
- **`scales_eth_rlp` (`crates/eth_rlp/src/lib.rt`):** Proves `#[total]` panic-freedom on arbitrary untrusted byte slices, output/header length bounds, Ethereum Yellow Paper Appendix B canonical rejection clauses (short non-canonical `< 128`, long-form `< 56` and leading-zero length, `0x00` vs `0x80` zero encoding/decoding), and canonical `encode_u64` single-byte/zero outputs (`contracts`, `theorem`, `typing`, `antt-core --kernel both`, `0` axioms). Does *not* prove a full arbitrary-payload encode/decode byte-for-byte roundtrip theorem.
- **`scales_sha256` (`crates/sha256/src/lib.rt`):** Proves `#[total]` termination, memory/bounds safety, exact `add32` modular arithmetic (`(a + b) % 2^32`), and padding/hex output length invariants (`length padded % 64 == 0`, `length hex == 64`; `contracts`, `theorem`, `typing`, `antt-core --kernel both`, `0` axioms). Functional FIPS 180-4 digest equivalence is *not* formalized in AnTT and is verified empirically against NIST vectors in `std_pack_verify`.
- **`std_pack_verify` (`crates/std_pack_verify/src/main.rt`):** End-to-end `-O3 --whole-program` proved static x86-64 ELF (`0` axioms, `antt-core --kernel both`) exercising all three Standard Pack crates live.

### What Is NOT Formally Proved (and What Guards It Instead)
| Surface | Verification Boundary | Mitigation |
| :--- | :--- | :--- |
| **`core/src/main.rt` (`scales_cli`)** | Thin `#[unconfined]` stdio/TOML wire wrapper; compiles unproved to native ELF while delegating all invariants to proved `scales_core`. | Length-prefixed `FRAME` wire framing, duplicate-frame rejection, TOML section-order checks (`[dependencies]`/`[verification]`/`[policy]`/`[soundness]`/`[toolchain]`), `<= 4096` crate cap, adversarial live probe tests, and Waves 1 to 3 cross-model cold audits. |
| **`native/` (`scales-native` + `c/spawn_shim.c`)** | Standalone Linux-native runner (zero Python on Linux); links proved `scales_core` + proved `scales_sha256` + pure Rattle `std::fs`/`prlimit64` + ONE audited C shim (`scales_spawn_wait`, because upstream Rattle refuses `fork`/`execve`/`wait4`). | `scales_core` and `scales_sha256` remain 100% zero-FFI / 0-axiom; C shim has zero direct `malloc` (<24 KiB stack vs. 100 KiB `--foreign-stack`; glibc `realpath` may allocate scratch on paths >1 KiB), enforces `rattle`/`antt-core` allowlist, copies the opened `O_NOFOLLOW` ELF once into a write-sealed `memfd` (`F_SEAL_WRITE\|F_SEAL_SHRINK\|F_SEAL_GROW\|F_SEAL_SEAL`), verifies ELF magic and optional `--lock`/`--sha256` FIPS 180-4 SHA-256 digest in constant time on the sealed bytes before `fexecve` (zero hash-to-exec TOCTOU), scrubs all `LD_*` and `MALLOC_*` vars plus `GLIBC_TUNABLES`/`GCONV_PATH`/`LOCPATH`/`NLSPATH`/`HOSTALIASES`/`RES_OPTIONS`/`BASH_ENV`/`ENV`/`IFS`, and resets `SIGPIPE` + `SIGCHLD` + signal mask. |
| **`runner/` (Python OS bridge, policy & attestation)** | Cross-platform host OS process executor, zero-checkout git exporter, hostile-ZIP reader, policy checker, revision ledger, and factored attestation engine (unproved). | `wsl -e` direct exec (zero `/bin/sh`) with CWD-free absolute system binary resolution (`CWE-427`), `sys.executable -P` safe-path dispatch for `diff`/`audit`, hermetic compiler env (`LANG=C`, `LC_ALL=C`, `TZ=UTC`, relative paths), zero-checkout git blob export (`git ls-tree` + `cat-file --batch`, zero hooks/smudge filters), remote-to-local Origin isolation, hostile-ZIP guards (local-header parity, Zip64 validation, overlap & bomb rejection), `[policy] call_site_proof` (`used_functional` / `all`, including `use`-trees, trait impls, and `.method()` calls), SHA-256 hash-chained `[[revisions]]` contract ledger, streaming ELF64 static/NX/W^X audit, TOCTOU hashing, oldest-file cache mtime freshness, and `Scales.lock` live pinning (`rattle_toolchain_sha256`, `checked_logic_sha256`, `antt_core_sha256`, `unconfined_fns`). |
| **Spec-vs-Intent (`spec == intent`)** | Machine-checked proofs only prove `code == spec`. Case 2B demonstrates a 100% proved, 0-axiom vault whose contract still allowed an economic drain until virtual offset was added. | Semantic + whole-body degenerate mutation testing with automatic stale-proof pruning (`scales audit --deep-mutate --pr-table`), prover-backed contract inclusion & transitive AnTT spec drift detection (`scales diff --prove`), and offline cold-context `SDCS_Red` audits (`scales audit --agent`). |
| **Dual-build `.rs` crates** | Crates built via `cargo` rely on `rustc` (unproved); Rattle proofs apply only to Rattle-built `.verdict` binaries. | Always verify `scales prove --strict-core` and check `cmp build/<bin> build/<bin>.verdict` when both files exist. |

## Gap B: Does the Real Machine Match the Formal Model?

- Inherits Rattle's [THREAT_MODEL.md](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md): assumes an `x86-64-v3` CPU without hardware bugs, Linux kernel behavior matching Rattle's syscall model, and soundness of Rattle's frontend lowering into MIR.
- Does not claim constant-time execution or protection against physical/kernel-level memory tampering.

## Gap C: Can the Proof, Cache, or Supply Chain Be Wrong?

- **Stale AnTT `.cache` directories:** Upstream AnTT has historically accepted stale proofs from leftover `.cache` folders. `scales_core` mathematically proves that `PURGE_CACHE` precedes every proved step (`contracts`, `theorem`, `typing`, `verdict`), and `runner/` + `scales-native` enforce root+ancestor+leaf symlink checks before deletion.
- **Single-kernel trust & factored attestation:** `scales prove --strict-core`, `scales attest --run-kernel --strict`, and `./bootstrap.sh` re-check emitted `.contracts.cache`, `.theorem.cache`, and `.typing.cache` folders through `antt-core --kernel both --hashes` (running both the fast kernel and the independent proved kernel with zero elaborator). `scales attest` verifies cache completeness for every workspace crate, oldest-file mtime freshness against sources, streaming ELF64 linkage/NX/W^X cleanliness, pre/post TOCTOU source and artifact hashes, and fails closed on missing `antt-core` or unapproved axioms (allowlisted/pinned axioms downgrade `VERIFIED` to `CONDITIONAL`).
- **Compiler / checked-logic / kernel drift:** Pin `rattle_toolchain_sha256`, `checked_logic_sha256`, and `antt_core_sha256` plus per-crate `unconfined_fns` and `[[revisions]]` in `Scales.lock`; the Python `runner/` preflight measures the live toolchain binaries/tree using the same length-framed `hash_tree` digest across native and WSL2/Docker backends (never accepting ambient env-var overrides) and halts before executing if any pinned binary, checked-logic tree, `#[unconfined]` / `.rs`-root I/O surface, or hash-chained revision entry drifts (including symlinks, Windows NTFS junctions, duplicate entries, or unpinned new dependencies). Pass `--locked` or `--frozen` to enforce complete lockfile coverage and offline-only execution. In `scales-native`, pass `--lock Scales.lock` or `--sha256 <64hex>` to `scales-native exec` to verify the sealed ELF digest in-memory before `fexecve`.
- **Supply-chain & archive containment:** `scales fetch` exports blobs directly from a bare repository (`git ls-tree` + `git cat-file --batch`, zero `git checkout`, hooks, or smudge filters) and pins 40-char lowercase hex revisions. `scales import-zip` validates ZIP local-vs-central headers, Zip64 fields, non-overlapping spans, streaming byte caps, strict `buzztail.json` rules, and rejects build scripts. Remote receipts enforce Origin isolation so remote crates cannot escape to local `path` dependencies or `file://` URLs.
- **Binary-to-verdict integrity:** When both `build/<bin>` and `build/<bin>.verdict` exist, `scales prove` verifies streaming SHA-256 identity and rejects symlinks or mismatches (note: `rattle verdict --output build/<bin>` emits `build/<bin>` directly unless a `.verdict` sidecar is also kept).
- **Release optimization flags:** `[build] o3 = true` and `whole_program = true` in `Scales.toml` splice `-O3` / `--whole-program` onto `verdict` and `build` steps (and `-O3` onto non-baseline `object` steps); `--stage1` and `SCALES_STAGE1=1` are strictly forbidden on `scales prove`.
