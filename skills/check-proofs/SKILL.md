---
name: check-proofs
description: Reproduce and verify Scales's zero-axiom Rattle + AnTT proofs, dual-kernel antt-core checks, mutation audit, and test suite.
---

# Check Proofs in Scales (`rattle-scales`)

## Prerequisites

Before running live proof commands, confirm:
- **Linux x86-64** (native Linux or Windows WSL2 distro `rattle-ubuntu`) with AVX2, >= 16 GiB RAM.
- Self-hosted Rattle compiler at `/root/src/rattle/rattle/build/rattle` (override via `RATTLE_BIN`).
- Independent proved AnTT kernel at `/root/src/rattle/antt/target/release/antt-core` (override via `ANTT_CORE_BIN`).
- Cached logic environment at `/root/coil_build/rattle_logic_args.sh` (override via `RATTLE_LOGIC_ENV`).

## Verification Steps

1. **Bootstrap & Prove `scales_core` (`contracts`, `theorem`, `typing`, dual-kernel `antt-core --kernel both`, native `scales_cli`):**
   ```bash
   ./bootstrap.sh
   ```
   Every proved step purges its `.cache` directory first and fails closed if `antt-core` is missing (unless `SKIP_ANTT_CORE=1` is explicitly set) or if any non-allowlisted axiom appears (only upstream base logic's `Prim.Axiom.ac,Prim.Axiom.lem` are allowlisted for `antt-core --kernel both`).

2. **Build & Smoke-Test Linux-Native `scales-native` (Zero Python on Linux):**
   ```bash
   ./native/build_native.sh
   ./native/build/scales-native check examples/scales_showcase/trace_cli
   ./native/build/scales-native check crates/std_pack_verify
   ```

3. **Verify Zero Axioms & Binary Identity After `scales prove`:**
   ```bash
   test ! -f build/<bin>.verdict.axioms
   # When both build/<bin> and build/<bin>.verdict exist:
   cmp build/<bin> build/<bin>.verdict
   ```

4. **Run Offline Runner, Lockfile, Lemma-Index, Impact, and Auditor Tests:**
   ```bash
   python -m pytest -q
   ruff check runner sdcs_ext tests
   ```

5. **Check Proof Ergonomics & Spec Integrity Before Committing:**
   ```bash
   scales env-check
   scales lemmas <symbol>
   scales impact <crate>
   scales tree --io
   scales diff <old.rt> <new.rt> --prove
   scales audit --spec <file.rt> --deep-mutate --pr-table --theorem-cmd "<rattle theorem ...>" --agent
   scales attest --run-kernel --json
   ```

## AnTT Proof Patterns & Traps (Parsers, Spec Anchors & Bounded Loops)

- **Concrete golden-vector `refl` spec anchors (`proofs/Examples.antt`):** Prove concrete byte-for-byte expectations directly against `specs/*.antt` functions via `= refl` inside AnTT so abstract protocol specs stay anchored to exact wire formats inside the proof kernel (shrinking Gap A; pattern seen in `Silent-Wolf-Labs/rattle-gtpu`).
- **One-line codec round-trips:** Try `grind (with_elements)` before writing manual structural induction for `decode (encode x) ≡ Ok x`.
- **Never stuff plain proof terms into `first_of (...)`:** AnTT's `first_of` rejects ordinary proof terms (`subst ...`, `rw (...)`). When an agent tries alternative proof expressions, test candidates individually rather than wrapping them inside `first_of (...)` (pattern empirically confirmed in `archit15singh/proofbench`).
- **Base-2 inductive counter bounds (avoid opaque `16 ^ k`):** AnTT's `grind` reduces powers of `2` (`2 ^ n`) natively while leaving `16 ^ n` opaque. For hex or multi-bit accumulators, state loop invariants as `acc < 2 ^ (4 * positive_part now.k)` paired with `now.k ≤ 4` and discharge with `grind (pow-suc, one-le-pow)` (pattern validated in `Zdgsd/rattle-json`).
- **Monotonic cursor invariants on parser structs:** Pair an `in_bounds` invariant (`p.pos ≤ p.len`) with a `pos-monotone` postcondition (`old.pos ≤ new.pos`, or strict `old.pos < new.pos` on progress steps) so nested byte-parser loops discharge termination measures without manual induction.
- **Keep `PartPasses` MIR variable count small:** Split multi-step `Vec::push` builders into small `#[total]` helpers when `rattle typing` reports `PartPasses` `false`.

## Honest Reporting Rules

- **Full functional contracts proved (0 crate axioms, zero `= ⊤` stubs):** `scales_core` (`38/38` `pub fn`s: `contracts` + `theorem` + `typing` + `antt-core --kernel both`), `scales_u128` (`6/6`), `vault_ledger` (`6/6`), `bridge_codec` (`3` `pub fn`s + `1` private helper), and `trace_cli` (`verdict` + `antt-core --kernel both`).
- **Termination, bounds safety & canonicality contracts proved (0 crate axioms):** `scales_eth_rlp` (canonical Yellow Paper rejection + `encode_u64` invariants), `scales_sha256` (termination/bounds/`add32` modular spec + length invariants; FIPS 180-4 output verified empirically via NIST vectors in `std_pack_verify`), and `std_pack_verify` (`verdict -O3 --whole-program` + `antt-core --kernel both`).
- **Not formally proved:** `core/src/main.rt` (`scales_cli`), `native/` (`scales-native` + `c/spawn_shim.c`), `runner/` (Python OS bridge), `sdcs_ext/` (auditor sidecar), and any `cargo`-compiled `.rs` binary.
- Point readers to [SOUNDNESS.md](../../SOUNDNESS.md) for the complete Gap A / Gap B / Gap C breakdown. Never bypass a failing proof with `proved = false`, `--unproved`, `= ⊤`, or a custom axiom.
