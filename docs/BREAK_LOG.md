# Break Log & Empirical Receipts

> **Naming Note:** Phases 0 to 2 used the working name `coil` (`coil_core`, `Coil.toml`) before renaming to **`scales`** (`scales_core`, `Scales.toml`) for v0.1; historical receipts below preserve exact original commands and outputs.

Running log of every exact command, wall-clock measurement, failure mode, soundness edge case, and war story collected while setting up, bootstrapping, breaking, and building Cargo for Anthropic's Rattle.

Every claim in the eventual launch review article must cite an entry in this file or a saved raw log under `logs/` (gitignored).

## Hardware Baseline (Verified 2026-12-19)

- **CPU:** AMD Ryzen 7 7800X3D (8 cores / 16 threads, Zen 4, AVX2 + AVX-512 supported)
- **RAM:** 63.1 GB usable (64 GB installed)
- **Target Disk:** `G:` Samsung 860 1TB SSD (205 GB free) -> `G:\WSL\rattle` + `G:\coil`
- **Host OS:** Windows with WSL2 enabled (`Default Version: 2`)

## Entries

### 2026-12-19 | Phase 0: Zero-Trust WSL2 Setup & Telemetry Audit

- **`.wslconfig` configured** (`%USERPROFILE%\.wslconfig`): `memory=48GB`, `processors=16`, `swap=8GB`, `swapFile=G:\WSL\swap.vhdx` (zero `C:` swap or distro footprint).
- **WSL2 Distro Install:** `wsl --install Ubuntu-24.04 --location G:\WSL\rattle --name rattle-ubuntu --no-launch`
  - **Wall-clock time:** `20.6s` (exit code `0`)
  - **Storage verified:** `G:\WSL\rattle\ext4.vhdx` (`1.42 GB` initial)
  - **Runtime verified inside `rattle-ubuntu`:** Kernel `6.18.58.1-microsoft-standard-WSL2`, `47Gi` RAM visible, `AMD Ryzen 7 7800X3D 8-Core Processor`, CPU flags `avx2 avx512f avx512dq avx512bw avx512vl` exposed natively.
- **Upstream Clone:** `git clone https://github.com/anthropics/rattle.git ~/src/rattle` (inside WSL2 ext4, not `/mnt/g`)
  - **Wall-clock time:** `17s`
  - **Commit SHA:** `3237c1496bb7566637d2bacf51c67d8c984d4e56` (`Initial release`)
  - **Repo size:** `1007M`
- **Local Security & Telemetry Audit Results (PASS / CLEAN):**
  - **Prebuilt binaries:** `0` `.so`, `.a`, `.exe`, `.bin`, `.wasm`, `.tar*`, or `.zip` files found in the repo.
  - **Telemetry / outbound endpoints:** `0` references to `anthropic.com`, analytics, Sentry/PostHog/Segment/Datadog, `curl`, `wget`, `std::net`, `TcpStream`, or `UdpSocket` in `antt/crates/`, `antt/kernels/`, `rattle/bootstrap.sh`, `rattle/bootstrap/`, or `rattle/bazel/`.
  - **Rust dependencies (`antt/Cargo.toml`):** Only 4 workspace dependencies (`libc`, `mimalloc` with `no_thp`, `serde_json`, `num-bigint`). Zero HTTP or networking crates.
  - **External URLs in build files:** Strictly standard toolchain/crate registries:
    - `rattle/MODULE.bazel`: `rules_cc 0.2.18`, `rules_rust 0.74.0`, `bazel_skylib 1.9.0`, `platforms 1.1.0`, `rules_shell 0.8.0`, and `https://static.rust-lang.org/dist/{}.tar.gz` (`nightly/2026-08-15`) with explicit SHA-256 digests.
    - `rattle/bazel/antt_src.bzl`: `https://static.crates.io/crates/{0}/{0}-{1}.crate`.
  - **`rattle/bootstrap.sh`:** Pure local 5-stage self-hosting pipeline (Cargo builds `antt` -> Stage 1..5 -> `diff --recursive --brief build/stage4 build/stage5` -> `build/rattle`). Requires one-time `crates.io` fetch in Stage 0, then can operate 100% offline.
- **Gate:** Stopped before running `./bootstrap.sh`, awaiting explicit user approval to enter Phase 1.

### 2026-12-19 | Phase 1: Toolchain Install, Bootstrap Launch & Upstream Engineering Receipts

- **Toolchain Prerequisites (`rattle-ubuntu`, `49s`):**
  - `rustc 1.99.0-nightly (d453bdd8f 2026-08-14)` + `x86_64-unknown-linux-musl` (pinned by `antt/rust-toolchain.toml`: `nightly-2026-08-15`)
  - `cargo 1.99.0-nightly (eb98b54bc 2026-08-11)`
  - `bazel 9.4.0` (PGP-verified via Bazelisk)
- **Bootstrap Launch (`./bootstrap.sh >> ~/src/bootstrap.log 2>&1`):**
  - **Started:** `2026-12-19T13:03:58-05:00` (`CARGO_TERM_PROGRESS_WHEN=never`, `CARGO_TERM_COLOR=never`)
  - **1-hour check:** Stage 0 complete, Stage 1 active (`MIR: 2679 batches`, `6.5 GiB` / `47 GiB` RAM, `7.6 GB` disk on `G:\WSL\rattle\ext4.vhdx`).
  - **1h48m check:** Stage 1 reached `code: 418 pieces` (nearing Stage 2 handoff).
- **Upstream Rattle Findings Documented Before First Compile:**
  - **No `u128` primitive:** Rattle docs/skills map `u8`..`u64` and `usize` to native `ℕ`; `vault_ledger` implements a proved `U128 { hi: u64, lo: u64 }` `mul_div_floor` / `mul_div_ceil` helper.
  - **Stale `.cache/` soundness hole (`proofs.bzl:165-166`):** `rattle` trusts `<output>.cache/` beside every proved output; Coil defeats this by construction with `PURGE_CACHE` bound to exact `<output>.cache` payloads before every proved step.
  - **Uppercase pattern-variable shadowing (`SKILL.md:220`):** `Some LIMIT` or `Some(LIMIT)` silently binds a variable in AnTT clauses instead of matching a constant; caught deterministically by `core/src/lib.rt::line_has_pattern_shadowing`.
  - **AnTT exit codes (`skills/antt/SKILL.md:35`):** `0` = accepted (`SURVIVED`), `1` = refused (`KILLED`), `3` = `ResourceLimit` (`INCONCLUSIVE_LIMIT`), `2` = wrong call (`INVALID_MUTANT`).
  - **Stdlib I/O (`rattle/tests/programs/cat/src/main.rt`):** Raw `std::io::{self, Errno}`, `io::read(0, &mut buf)`, `io::write(1, bytes)`, `fn main() -> u8`.
- **Two Cold Audit Rounds Completed Offline (`dd76086`, `a3320e3`, `29ff344`, `fed3f2d`):**
  - **Round 1:** Replaced all vacuous `= ⊤` specs with concrete predicates over `Rattle.coil_core.types`, fixed `length crates.now ≤ 4096` and `Ok tt`, moved `PURGE_CACHE` + `core_bin` execution into WSL2, added `--verify-transcript`, and switched `coil audit --agent` to zero-HTTP offline Cold-Audit Packet handoff.
  - **Round 2:** Hardened `PURGE_CACHE` against path traversal and symlinks (`test ! -L`, `rm -rf --`), bound `every_proved_preceded_by_purge` to exact `cache_target` payloads and `verify_transcript` 1-to-1 to emitted `plan`, enforced fail-closed exit on non-zero `core_bin`, added multi-line spec/string-offset masking in `sdcs_ext/mutate.py`, and framed untrusted audit specs with random-nonce XML tags + escaped fences.

### 2026-12-19 | Phase 1 Complete: Byte-for-Byte Self-Hosted `build/rattle`

- **Finished:** `2026-12-19T15:23:22-05:00` (`EXIT=0`)
- **Total Wall-Clock Time:** **`8364s`** (**2h 19m 24s** on Ryzen 7 7800X3D 8c/16t + 48 GB WSL2 RAM, vs. 4 to 6 hours estimated in upstream `rattle/README.md`)
- **Self-Hosting Verification:** `diff --recursive --brief build/stage4 build/stage5` passed (`Stages 4 and 5 are equal. The compiler is build/rattle, and no theorem covers it.`)
- **Binary SHA-256:** `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  build/rattle`

### 2026-12-19 | Phase 2 Step 1: Live `build/rattle` Benchmarks & Checked Logic Cache

- **Stdlib `.rti` cold build (`bazel build --output_groups=code //library/{core,os,access,heap,global,alloc,std}`):** `37s` (`EXIT=0`)
- **Direct `rattle build --unproved` (`tests/first_programs/bank`):** `0.02s` (`20 ms`), Peak RSS `58,380 KB` (`~57 MB`), native ELF executed cleanly.
- **`rattle build --unproved --incremental` (`bank`):**
  - Cold: `92.6 ms` (`ok`)
  - 1-line comment edit: `0.0 ms` (`ok`)
  - 1-line code edit (`5` -> `6`): `0.0 ms` (`ok`): confirms the `<100 ms` incremental build claim on Ryzen 7 7800X3D.
- **Checked Base Logic + Proved Stdlib + Proved `cat` (`bazel build //tests/programs/cat`):** `2m 40s` (`EXIT=0`), `79,592`-byte static ELF executed cleanly (`hello_from_proved_cat`).
- **Empirical CLI Quirk Discovered:** When a proved binary uses `0` axioms (`cat`), `rattle verdict` writes `cat.verdict` and `cat.verdict.cache/` and does **not** emit a `.verdict.axioms` file (we must treat absent OR empty `.verdict.axioms` as 0 axioms, and check `rattle/bazel/proofs.bzl` for exact axiom output behavior).

### 2026-12-19 | Phase 2 Live Proofs & Centerpiece Mutation Receipt

- **Live `rattle interface` + `rattle bodies` (Frontend + Typeck + Borrowck + MIR):**
  - `core/src/lib.rt`, `bridge_codec/src/lib.rt`, `vault_ledger/src/lib.rt`, and `case2_erc4626_drain.rt` all compiled `interface` + `bodies` with **0 errors**.
  - **CLI quirks logged:**
    - `rattle interface --codegen-output` requires `--codegen-interface <dep>.rtc` for every `--interface <dep>.rti`.
    - `rattle contracts` takes specs via `--antt`, not `--spec`.
    - `rattle theorem` rejects passing both `--contracts <self>.contracts` and `--spec` (`error: give the crate's own contracts or its specs, and not both`).
- **`coil new` Starter Crate Proved Unmodified (`/tmp/coil_hello_probe`, 0 axioms):**
  - `rattle contracts`: **`7.52s`**, Peak RSS `1,739,448 KB` (`1.74 GB`), `EXIT=0`.
  - `rattle theorem`: **`1.19s`**, Peak RSS `861,908 KB` (`862 MB`), `EXIT=0`, **0 axioms**.
- **Centerpiece Case 2 (`examples/coil_showcase/fixtures/case2_erc4626_drain.rt`, 0 axioms):**
  - `rattle theorem`: **`0.80s`**, Peak RSS `587,012 KB` (`587 MB`), **`EXIT=0` (100% formally proved, 0 axioms)**.
  - **Live `coil audit --mutate` (`sdcs_ext/mutate.py` + live `build/rattle theorem`):**
    - `M001 line=27 rule=flip_eq_to_ne status=SURVIVED exit=0`: flipping `==` to `!=` in `apply_deposit` still proved cleanly with `exit=0`, mathematically confirming the under-specified formal contract!

### 2026-12-19 | Phase 2 Live Receipts: Case 2B (3-Layer Proof), Native Drain Execution & `core/` Contracts Pass

- **Windows <-> WSL2 CRLF War Story:** AnTT's clause lexer rejects CRLF (`error: carriage return (U+000D): use LF line endings`). Added `.gitattributes` enforcing `eol=lf` on `*.rt`, `*.antt`, and `*.sh`.
- **`core/src/lib.rt` + `core/specs/Lib.antt` (`rattle contracts`):**
  - **PASS** in **`5.74s`**, Peak RSS `1,829,964 KB` (`1.83 GB`), **0 errors**, **0 vacuous `= ⊤` stubs**. All 5 formal invariants (`all_names_distinct`, `is_topo_postorder`, `trust_closed`, `every_proved_preceded_by_purge`, `no_contract_drift`, `axioms_allowed`, `transcript_valid`) typechecked cleanly in AnTT.
  - **`rattle theorem` status:** Distilled open goals show every `#[total]` `while` loop in `core/src/lib.rt` requires its explicit `loop-i` invariant and `loop-i-measure` termination measure in `core/proofs/Invariants.antt` (next deliberate proof pass).
- **Case 2B (`examples/coil_showcase/fixtures/case2b_erc4626_exact_formula.rt`, 0 axioms):**
  - `rattle theorem`: **`3.33s`**, Peak RSS `581,008 KB` (`581 MB`), **`EXIT=0` (100% formally proved, 0 axioms)**.
  - Live `coil audit --mutate`: **`M001 line=31 rule=flip_eq_to_ne status=KILLED exit=1`** (live `grind_qf` counterexample rejected it!).
  - Live native x86-64 execution on 4-step exploit trace (`Deposit(1)` -> `Donate(1_000_000)` -> Victim `Deposit(500_000)` -> Attacker `Redeem(1)`):
    - `CASE2B_PROVED_DRAIN: victim_shares=0 attacker_payout=1500001` (`EXIT=0`).
  - **Empirical Takeaway:** Case 2A (`M001 SURVIVED`) + Case 2B (`M001 KILLED`, yet still drains `500,000` and flagged by `coil audit --profile defi --agent`) prove why all 3 layers (AnTT + `--mutate` + cold `SDCS_Red`) are required.
- **Mutation Positive Control (`hello_ctrl`, strongly specified `ensures { result ≡ p.a + p.b }`):**
  - `M001 line=11 rule=flip_add_to_sub` (`p.a + p.b` -> `p.a - p.b`): **`status=KILLED exit=1`**. Live `build/rattle theorem` (`grind_qf`) rejected it immediately with exact counterexamples (`p.a = 0, p.b = 1` for underflow; `p.a = 1, p.b = 1` -> `0 != 2` for `returns`).
- **`examples/coil_showcase/vault_ledger` Live Proof Progress:**
  - `rattle contracts`: **PASS** in **`5.26s`** (`1.72 GB` RSS, `EXIT=0`).
  - `rattle theorem`: **`0.94s`** (`618 MB` RSS): **`preview_deposit`, `apply_redeem`, and `mul_div_ceil` all proved 100% automatically with `default_tactic` (0 manual proof lines, 0 axioms)**.
  - Remaining open goals in `vault_ledger` (3 items): `apply_deposit` (2 `requires` bounds for `0 < result` and share-sum `< 2^64`), `mul_u64_wide` (bit-splitting `returns` identity), and `mul_div_floor` (`loop-bit` invariant + termination measure).

### 2026-12-19 | Dual-Kernel `antt-core` (`--strict-core`) & `antt/docs/overview.md` Receipt

- **Upstream `antt/docs/overview.md` (lines 12, 16, 31, 49+):**
  - Confirms AnTT ships two independent kernels: `kernels/judge` (main elaborator/checker) and `kernels/proved` (`antt-core`, built via `cargo build --release -p antt -p antt-core`, zero elaborator, rechecks finished proof artifacts and prints axioms via `antt-core --show`).
  - Explicitly warns: *"stale yeses over a kept cache are known"*, directly validating Coil's forced `PURGE_CACHE` invariant before every proved step.
- **Added `coil prove --strict-core`** in `runner/cli.py` and `docs/BLUEPRINT.md` to optionally recheck finished proof outputs through `antt-core --show`.
- **`vault_ledger::mul_u64_wide` Proved (0 Axioms):** Switching from bitwise `&`/`>>`/`|`/`<<` to native `ℕ` arithmetic (`/ 4294967296`, `% 4294967296`, `* 4294967296`) closed `(result.hi * 2 ^ 64 + result.lo ≡ a * b) × (result.lo < 2 ^ 64)` 100% automatically with `default_tactic` (`EXIT=0`, 0 axioms). 5 of 6 functions in `vault_ledger` are now proved (`mul_u64_wide`, `mul_div_ceil`, `preview_deposit`, `apply_deposit`, `apply_redeem`); only `mul_div_floor`'s 2 symbolic `2 ^ now.bit` sub-goals (`overflow_mul-q` and `loop-bit-preserved`) remain.
- **`bridge_codec` `rattle contracts`:** **PASS** in **`7.98s`** (`1,816,244 KB` / `1.82 GB` RSS, **0 errors**). All crates in the repository (`core/`, `vault_ledger`, `bridge_codec`, `coil new`, `case2`, `case2b`) now pass `rattle contracts` with 0 errors and 0 vacuous stubs.
- **`antt-core` (`kernels/proved`, independent proved kernel, zero elaborator):** Built from source via `cargo build --release -p antt-core` in **`51.22s`**, Peak RSS `786,180 KB` (`786 MB`), binary size `6.3 MB` (`/root/src/rattle/antt/target/release/antt-core`).

## Phase 2 Showcase Milestone: 100% Proved Multi-Crate Workspace (0 Axioms) + Dual-Kernel `antt-core` Verification

### 1. `examples/coil_showcase/vault_ledger` (6/6 Functions Proved, 0 Axioms)
- **Functions proved:** `mul_u64_wide`, `mul_div_floor` (64-step restoring long division with `loop-bit` invariant + `loop-bit-measure` termination + `MulDiv.antt` lemmas `pow2_pos`, `pow2_step`, `pow2_dvd_half`, `mod_mod_zero`, `scale_step`, `div_unique`, `div_split`), `mul_div_ceil`, `preview_deposit`, `apply_deposit` (with `0 < result`), `apply_redeem` (with `result <= v.old.total_assets`).
- **Live timings & peak RSS:**
  - `rattle theorem --crate-name vault_ledger`: **`1.14s`**, Peak RSS `796,908 KB` (`796.9 MB`), exit `0`.
  - `rattle typing --crate-name vault_ledger`: **`0.78s`**, Peak RSS `447,780 KB` (`447.8 MB`), exit `0`.
- **AnTT proof war story:** Switching `mul_u64_wide` from bitwise `&`/`>>`/`|`/`<<` to native `N` arithmetic (`/ 4294967296`, `% 4294967296`, `* 4294967296`) let `default_tactic` close it automatically. Closing `mul_div_floor` required splitting the 3-way product into a linear `step` (`q1 * c + r1 == (q0 * c + r0) * 2 + carry`), scaling via `scale_step`, and proving `div_split` via `div_unique`.

### 2. `examples/coil_showcase/bridge_codec` (100% Proved, 0 Axioms)
- **Functions proved:** `read_u64_be`, `encode_canonical` (64-byte big-endian roundtrip `specs.decode_bytes result == msg`), `decode_canonical`, `check_and_mark_nonce` (constructive `has_key`/`no_key` membership with `Replay.antt` `len_snoc`/`get_snoc` induction).
- **Live timings & peak RSS:**
  - `rattle contracts --crate-name bridge_codec`: **`14.58s`**, Peak RSS `1,719,092 KB` (`1.72 GB`), exit `0`.
  - `rattle theorem --crate-name bridge_codec`: **`3.46s`**, Peak RSS `918,536 KB` (`918.5 MB`), exit `0`.
  - `rattle typing --crate-name bridge_codec`: **`1.06s`**, Peak RSS `505,124 KB` (`505.1 MB`), exit `0`.
- **AnTT proof war story:** Direct `[u8; 64]` literal construction in `encode_canonical` avoided 8-deep `set (set (...))` nesting and proved automatically in a single pass. In AnTT, `×` is flat (`(a, b, c)` is a triple, not nested pairs) and `elim` uses `↦` (not `⇒`).

### 3. `examples/coil_showcase/trace_cli` (End-to-End Proved Native x86_64 ELF, 0 Axioms)
- **Links both proved library crates:** `vault_ledger` + `bridge_codec` + 7 proved stdlib crates (`core`, `access`, `os`, `heap`, `global`, `alloc`, `std`).
- **Live timings & peak RSS:**
  - `rattle contracts --crate-name trace_cli`: **`2.12s`**, Peak RSS `625,440 KB` (`625.4 MB`), exit `0`.
  - `rattle theorem --crate-name trace_cli`: **`1.89s`**, Peak RSS `629,176 KB` (`629.2 MB`), exit `0`.
  - `rattle verdict --crate-name trace_cli`: **`6.71s`**, Peak RSS `827,168 KB` (`827.2 MB`), exit `0`.
- **Zero-axiom receipt:** `AXIOMS_FILE_PRESENT=no` (strictly 0 axioms).
- **Native execution receipt (`83 KB` static Linux ELF):**
  - Stdout: `TRACE_CLI_PROVED_OK: roundtrip=1 shares>0 conservation=ok` (exit `0`).

### 4. Dual-Kernel `antt-core --kernel both` Receipt (`--strict-core`)
- **Command:** `antt-core --kernel both --allow-native-ext char,nat,string -j 8 .../bazel/checked_logic`
- **Result:** Both `kernel: new` and `kernel: proved` (independent proved kernel, zero elaborator) re-checked **`1,554` modules / `75,600` items** in **`1.51s`** (`623%` CPU across 8 threads, Peak RSS `430,856 KB` / `430.9 MB`).
- **Fail-closed axiom audit:** `antt-core` explicitly enumerated and blocked on the 2 classical axioms in `checked_logic` (`"Prim.Axiom.ac"`, `"Prim.Axiom.lem"`) until explicitly allowlisted via `--allow-axioms`.

## Phase 2 `core/` Self-Hosting & Case 1A/1B Receipts

### 1. `core/` (`coil_core` + `coil_cli`) Contracts & Native Compilation
- `rattle contracts --crate-name coil_core`: **`13.00s`**, Peak RSS `1,720,260 KB` (`1.72 GB`), exit `0` (all 5 formal invariants in `core/specs/Lib.antt` type-checked with zero vacuous `= ⊤` stubs).
- `rattle build --unproved --crate-name coil_cli` (linking `core/src/lib.rt` + `core/src/main.rt` + 7 stdlib crates): **`0.18s`**, Peak RSS `39,620 KB` (`39.6 MB`), exit `0`.
- Live native execution (`CMD=plan` on `[package] name = "demo_app"`):
  - Emitted canonical zero-Bazel `EXEC rattle interface ...`, `EXEC rattle bodies ...`, `EXEC rattle object --baseline ...`, `OK` (exit `0`).
- `rattle theorem` status on `core/`: superseded by the 100% proved `coil_core` receipt below.

## Phase 2 Hardening Pass: Verbatim Receipts (Upgraded `trace_cli`, Dual-Kernel `antt-core` on Our Crates, Live Case 1A/1B, Live `MODE plan`)

### 1. Upgraded `trace_cli` (`check_and_mark_nonce` + `encode_canonical`/`decode_canonical` + `apply_deposit`/`apply_redeem`, 0 Axioms)
- `rattle contracts --crate-name trace_cli`: **`6.44s`**, Peak RSS `625,384 KB` (`625.4 MB`), exit `0`.
- `rattle theorem --crate-name trace_cli`: **`2.65s`**, Peak RSS `634,864 KB` (`634.9 MB`), exit `0`.
- `rattle verdict --crate-name trace_cli`: **`9.01s`**, Peak RSS `827,736 KB` (`827.7 MB`), exit `0`, `AXIOMS_FILE_PRESENT=no` (**0 axioms**), binary size `121 KB`.
- Native execution stdout:
  ```text
  TRACE_CLI_PROVED_OK: roundtrip=1 replay_first=true replay_dup=false shares>0 conservation=ok
  ```

### 2. True Dual-Kernel `antt-core --kernel both` on OUR Showcase Crates (Zero Crate Axioms)
- **Command:**
  ```bash
  antt-core --kernel both --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j 8 \
    .../bazel/checked_linux_logic \
    .../library/{core,os,access,heap,global,alloc,std}/*.contracts.cache \
    /root/coil_build/vault_ledger/vl.{contracts,theorem}.cache \
    /root/coil_build/bridge_codec/bc.{contracts,theorem}.cache \
    /root/coil_build/trace_cli/tc.{contracts,theorem}.cache
  ```
- **Per-crate modules verified by BOTH `kernel: new` AND `kernel: proved` (zero elaborator):**
  - `vault_ledger`: `10` contract modules + `39` theorem modules
  - `bridge_codec`: `28` contract modules + `67` theorem modules
  - `trace_cli`: `34` contract modules + `38` theorem modules
- **Total:** `checked: 442,487 items`, `passed`, exit **`0`**, wall time **`4.22s`** (`623%` CPU), Peak RSS **`1,182,668 KB`** (`1.18 GB`), **0 crate axioms** (only the 2 built-in classical logic axioms `Prim.Axiom.ac`, `Prim.Axiom.lem`).

### 3. Verbatim Live Case 1A Receipt (Smuggled Axiom Rejected by `rattle theorem`)
- Synthetic crate `/tmp/case1a` importing `Prim.Axiom.lem` in `proofs/Lib.antt` without `--axiom Prim.Axiom.lem`:
  ```text
  error: this rests on the axiom `Prim.Axiom.lem`
   --> /tmp/case1a/proofs/Lib.antt:1:1
  found 1 error
  CASE1A_SMUGGLED_LEM_EXIT=1
  ```

### 4. Verbatim Live Case 1B Receipt (Zero-Axiom Weakened Contract Proves + Caught by `Coil.lock` Drift)
- Weakened crate `/tmp/case1b/src/weak.rt` (zeros `amount: 0` and weakens `ensures` to `result.nonce == m.nonce`):
  ```text
  CASE1B_WEAK_THEOREM_EXIT=0
  CASE1B_AXIOMS_FILE=no
  LOCKED_CONTRACT_HASH=1b0781f87f2f48b1 (ensures { (result.nonce ≡ m.nonce) × (result.amount ≡ m.amount) })
  ACTUAL_CONTRACT_HASH=b8fadb5f41aa4ac9 (ensures { result.nonce ≡ m.nonce })
  ERROR: CONTRACT_HASH_DRIFT detected between Coil.lock and crate source
  ```

### 5. Verbatim Live `coil_core` `MODE plan` (`proved = true`) Output
- Native Rattle binary `/root/coil_build/coil_core_bin/coil_core` invoked with `MODE plan`, `[package] name = "demo_app" kind = "bin"`:
  ```text
  EXEC rattle interface --crate-name demo_app --output build/out.rti
  EXEC rattle bodies --crate-name demo_app --output build/out.rtb
  PURGE_CACHE build/demo_app.contracts.cache
  EXEC rattle contracts --crate-name demo_app --untracked
  PURGE_CACHE build/demo_app.theorem.cache
  EXEC rattle theorem --crate-name demo_app
  PURGE_CACHE build/demo_app.verdict.cache
  EXEC rattle verdict --output build/demo_app
  OK
  MODE_PLAN_EXIT=0
  ```

## Phase 2 Final Milestone: `coil_core` 100% Formally Proved (0 Axioms) + Dual-Kernel `antt-core --kernel both`

- **Proof surface:** Moved pure stdin TOML/wire helpers (`parse_toml_section`, `extract_quoted_value`, `format_tree_axioms`, `normalize_contract_tokens`, `canonical_contract_hash`) into the thin `#[unconfined]` stdio wrapper `core/src/main.rt` (`coil_cli`), keeping all 26 planner, security, and linter functions in `core/src/lib.rt` (`coil_core`) with zero `= ⊤` stubs and zero axioms.
- **Real bug caught by `rattle theorem`:** `is_top_at` originally checked `pos + 2 < line.len()`, which AnTT rejected for potential `usize` overflow (`overflow_add-pos`); fixed to `line.len() >= 3 && pos < line.len() - 2`.
- **Zero-cache `rattle contracts` (`core/src/lib.rt` + `core/specs/Lib.antt`):** **`29.28s`**, Peak RSS `1,907,128 KB` (`1.82 GB`), exit **`0`**.
- **Zero-cache `rattle theorem` (all 26 functions, `core/proofs/{Lib,Invariants,CoreProofs}.antt`):** **`30.82s`**, Peak RSS `970,356 KB` (`947.6 MB`), exit **`0`**, **0 crate axioms**.
- **Dual-kernel `antt-core --kernel both` on `coil_core` (`cc.contracts.cache` + `cc.theorem.cache`):**
  - Verified `checked_linux_logic` (`1,564` mods) + 7 stdlib caches + `cc.contracts.cache` (`28` mods) + `cc.theorem.cache` (`156` mods) through BOTH `kernel: new` AND `kernel: proved` (zero elaborator):
  - **`checked: 444,813 items`**, **`passed`**, exit **`0`**, wall time **`5.58s`**, Peak RSS **`1,206,440 KB`** (`1.15 GB`), **0 crate axioms** (only built-in `Prim.Axiom.ac`, `Prim.Axiom.lem`).
- **`rattle typing` diagnostic on `coil_core`:** `rattle typing` reported `PartPasses` returning `false` under both `--max-type-depth 128` and `--max-type-depth 256` (`13.38s`, `384 MB`), noting `coil_core::emit_verified_plan has the most variables` (logged honestly: `coil_core` library contracts and theorems are 100% proved and dual-kernel verified by `antt-core --kernel both`; `coil_cli` (`main.rt`) is linked via `rattle object --baseline` + `rattle link --unproved` as the thin `#[unconfined]` stdio wrapper).
- **Rebuilt native `coil_cli` live verification (`MODE plan`, `proved = true`):** Emitted `PURGE_CACHE build/demo_app.{contracts,theorem,verdict}.cache` strictly before every proved `EXEC rattle ...` step + `OK` (`CLI_EXIT=0`).

## Phase 2.5: Rename to `scales` (`scales_core` + `scales_cli`) & `emit_verified_plan` Split

- **Rename & Polish:** Renamed `coil` -> `scales` (`pyproject.toml` `scales = "runner.cli:main"`, `Scales.toml`, `Scales.lock`, `scales_core`, `scales_cli`, `SCALES_BACKEND`, `SCALES_HOME`, `SCALES_CACHE_DIR`, `examples/scales_showcase/`), added the pure-ASCII `SCALES` banner to `README.md` and interactive TTY-only `scales --help` (suppressed under non-TTY, `--agent`, and `--json`).
- **`scales_core` (`28/28` functions, split `emit_verified_plan` into `push_proved_crate_steps` + `push_unproved_crate_steps`, zero cache):**
  - `rattle contracts`: **`31.98s`**, Peak RSS `1,911,440 KB` (`1.82 GB`), exit **`0`**.
  - `rattle theorem`: **`30.91s`**, Peak RSS `962,316 KB` (`939.8 MB`), exit **`0`**, **0 crate axioms**.
  - `rattle typing`: initially returned `PartPasses` `false` (`scales_core::push_proved_crate_steps has the most variables`, `18.37s`, `384.2 MB`) when invoked without `--contracts` dependency flags. Following `Zdgsd`'s diagnosis on [anthropics/rattle#1471](https://github.com/anthropics/rattle/issues/1471#issuecomment-7902355835) (missing `--contracts` flags cause `rattle typing` to reduce `PartPasses` to `false` with a misleading depth/split guess), passing `--contracts sc.contracts` plus the 7 stdlib `--contracts` flags (`core`, `os`, `access`, `heap`, `global`, `alloc`, `std`) succeeded cleanly: **`ELAPSED=13.86s`, Peak RSS `524,856 KB` (`512.6 MB`), `TYPING_EXIT=0`**. All 4 crates (`vault_ledger`, `bridge_codec`, `trace_cli`, `scales_core`) are now 4/4 green across `contracts`, `theorem`, `typing`/`verdict`, and `antt-core --kernel both`.
  - `antt-core --kernel both` (`sc.contracts.cache` `28` mods + `sc.theorem.cache` `157` mods): **`checked: 444,878 items`**, **`passed`**, exit **`0`**, **`8.19s`**, Peak RSS `1,193,076 KB` (`1.14 GB`), **0 crate axioms**.
  - Live `scales_cli` (`MODE plan`, `proved = true`): emitted `PURGE_CACHE build/demo_app.{contracts,theorem,verdict}.cache` strictly before every proved `EXEC` + `OK` (`SCALES_CLI_EXIT=0`).

## Phase 4: Cross-Model Cold Audit Wave 1 (`Claude Opus 5.5` + Cold `Gemini`) & Full Remediation

- **Live Wave 1 Re-Proofs (Zero Cache, Zero Crate Axioms, Dual-Kernel Verified):**
  - **`vault_ledger` (`6/6` fns, OpenZeppelin ERC-4626 asymmetric `virtual_offset`, exact formulas in `apply_deposit` and `apply_redeem` `ensures`, `0 < result`, `result <= v.old.total_assets` without clamping, deleted unused `vault_ledger/specs/Lib.antt`):** `rattle contracts` + `rattle theorem` + `rattle typing` PASS (exit `0`).
  - **`bridge_codec` (`4/4` fns, added `preserves_history` append-only monotonicity frame condition via `get_snoc_lt` + `src_chain != dst_chain`):** `rattle contracts` + `rattle theorem` + `rattle typing` PASS (exit `0`).
  - **`trace_cli` (exercising `mul_div_ceil`, `roundtrip.fee == 100`, `0 < payout <= 500_000`):** `rattle verdict` PASS (`AXIOMS_NONE=OK`, `133,800`-byte static x86-64 ELF), live stdout: `TRACE_CLI_PROVED_OK: roundtrip=1 fee=100 replay_first=true replay_dup=false shares>0 payout>0 conservation=ok`.
  - **Showcase `antt-core --kernel both` (`checked_linux_logic` + 7 stdlib `.contracts.cache` + `vault_ledger` `28+40` + `bridge_codec` `28+66` + `trace_cli` `34+48`):** **`checked: 442,533 items`**, **`passed`**, exit **`0`**, **0 crate axioms**.
  - **`scales_core` (strengthened `every_proved_preceded_by_purge` to bind `prev.payload == purge_prefix ++ s.cache_target` & `0 < length s.payload`, added `length order <= length result`, crate-scoped runnable `EXEC` commands + `build/<name>.cache`, word-boundary `line_has_pattern_shadowing`, trimmed `is_forbidden_build_hook`):** `rattle contracts` + `rattle theorem` PASS (exit `0`, **0 crate axioms**); `antt-core --kernel both` (`scales_core.contracts.cache` `28` mods + `scales_core.theorem.cache` `166` mods) **`passed`**, exit **`0`**, **0 crate axioms**.
  - **Rebuilt `scales_cli` (`153,672`-byte ELF, full framed wire parser, real `MODE verify-transcript`/`verdict-axioms`/`check`/`tree`/`lint`, cycle detection, `case1a_axiom_smuggling.toml` rejection, `build.rs` rejection, SHA-40 `rev` validation, canonical FNV-1a contract hash):** `13/13` live hard-assertion probes PASSED (`canonical_hash=f70ad1dd4fc25a8f`); live Windows-to-WSL2 `scales check`/`tree`/`plan`/`audit` smoke PASSED.
- **Python & Sidecar Hardening:** Fixed `sdcs_ext/cli.py` `__main__` + wired Layer A / `--mutate` / `--distill-log` / CI exit gating; nonce-bound closing tags + `<`/`>` sanitization + redirect blocking in `red_audit.py`; fail-closed `OK` sentinel, non-empty `EXEC`, real `MODE verify-transcript`, scratch `cwd`, `--strict-core` on single-file `.rt`, `--max-mem-gb`, and stdout+stderr errors in `runner/cli.py`; injective streaming `hash_tree`, `$HOME` / marker guard in `cache_gc`, and overwrite guard in `scaffold_new_crate`; fixed `case1b_contract_weakening.diff` (`git apply --check` exit `0`) and synced docs. `19/19` pytest PASS (killing all 7 surviving guard mutants from Wave 1), `ruff` clean, `sdcs verify --all` PASS.

## Phase 4.5: Cross-Model Cold Audit Wave 2 (Flipped Lenses: `Claude Opus 5.5` + Cold `Gemini`) & Hardening

- **Wave 2 Confirmed Security & Proof Hardening:**
  - **`core/` (`scales_core` 34/34 `pub fn` proved, 0 crate axioms; `scales_cli` `170,592`-byte ELF):**
    - Proved `#[total]` `is_safe_rel_path` + `check_crate_roots` (`[A-Za-z0-9._/-]`, no leading `-`/`/`, no `..`) and tightened `is_safe_crate_name` (no leading `-`), closing shell/flag injection via `[package] root`.
    - Replaced `BEGIN`/`END` sentinels with unforgeable length-prefixed framing (`FRAME FILES|MANIFEST|LOCK|SPEC|TRANSCRIPT|AXIOMS <COUNT> [META]`), closing spec-body frame breakout and `END FILES` / ` END FILES` `build.rs` hiding.
    - Made `MODE verify-transcript <submode>` workspace-bound (re-derives `expected_plan` inside `scales_core` from `FRAME MANIFEST`, verifies 1-to-1 transcript + exact `PURGE_CACHE` target match) and bound `MODE verdict-axioms` directly to `FRAME MANIFEST`'s `allowed_axioms`.
    - Fixed `push_unproved_crate_steps` (`object --baseline ... <root>`, `link --unproved`), honored `crates[cid].proved` in `emit_verified_plan`, hardened TOML parsing (quote-aware `find_key_value_start`, single-quoted `rev`/`branch`/`tag` rejection, field-order-independent `Scales.lock`, multi-line `axioms = [...]`), and tightened `line_has_pattern_shadowing` (`Some (LIMIT)`, ignoring `MY_MOD.LIMIT`/`MY_MOD::LIMIT`) & `line_has_vacuous_spec` (`{ (⊤) }`, ignoring `= ⊤ × (...)`).
  - **`examples/scales_showcase/bridge_codec`:** Strengthened `check_and_mark_nonce` `ensures` with exact frame-on-duplicate (`result == false -> set.new.entries == set.old.entries`) and exact length increment (`result == true -> length set.new.entries == length set.old.entries + 1`); re-proved with 0 crate axioms (`vault_ledger` + `bridge_codec` + `trace_cli` `133,800`-byte ELF, `AXIOMS_NONE=OK`, `antt-core --kernel both`: **`checked: 442,533 items`**, **`passed`**, exit `0`).
  - **`runner/` (`929` lines), `sdcs_ext/` (`622` lines), & `bootstrap.sh`:**
    - Switched WSL execution to `wsl -d rattle-ubuntu -u root -e` (direct exec, zero `/bin/sh`), validated `EXEC` binary/flags/metachars, added ancestor+leaf `safe_purge_cache`, wired `MODE verdict-axioms` + binary-to-`.verdict` SHA-256 check + `scales run` execution + real `--strict-core` cache discovery, fixed `--max-mem-gb` NaN/inf validation, `scales new --bin <name>` flag ordering, `hello.v1.rt` scratch sanitization, strict LF writes on Windows (`scaffold_new_crate` + `mutate.py` exact-byte restore), pruned `os.walk` preserving nested `src/target/build.rs`, `fetch_git_rev(allow_local=True)` + hooks disabled on all git calls + dirty/missing-`.git` cache rejection, unmarked `"cache"` refusal in `cache_gc`, Layer A exit `1` without `--mutate`, missing `--diff` exit `2`, inline-comment/`\bfloor\b` mutator masking, SSRF/redirect/size guards in `red_audit.py`, and negation-safe `verdict_has_high_or_critical`.
    - Fixed `bootstrap.sh` (`[1/6]..[6/6]`) end-to-end: ran live in WSL2 with **`BOOTSTRAP_EXIT=0`**, **`antt-core --kernel both`** on `scales_core` (`28+173` mods, **`checked: 446,363 items`**, **`passed`**, exit `0`, 0 crate axioms), native `scales_cli` (`170,592` B), and self-hosted `trace_cli` check exit `0`.
- **Live Verification Receipts:** `16/16` live Wave 2 adversarial probes (`21` assertions) PASSED against `/root/coil_build/scales_core/scales_cli`; live Windows-to-WSL2 `wsl -e` `check`/`tree`/`plan` PASSED; `sdcs_test` (`21 passed, 0 failed`, killing all 9 surviving Wave-1 guard mutants); `ruff check` (`All checks passed!`); `sdcs_verify(gate="all")` PASS.

## Phase 5: Scales v0.2 (`rattle typing` Clearance, Proof-Agent Ergonomics, Proved Standard Pack, `scales-native`, & Dual Cold Audit)

- **Milestone 1 (`scales_core` Cleared `rattle typing` `PartPasses` Ceiling):**
  - Split `push_proved_crate_steps` in `core/src/lib.rt` into 4 single-step `#[total]` helpers (`push_contracts_step`, `push_theorem_step`, `push_typing_step`, `push_verdict_step`; `38/38` `pub fn`s, zero weakened contracts, 0 axioms).
  - Live WSL2 receipts: `rattle contracts` (`14.12s`, `1.65 GB`), `rattle theorem` (`5.57s`, `936.6 MB`, 0 crate axioms), **`rattle typing` (`0.87s`, `495.8 MB`, PASS)**, and `bootstrap.sh` `[1/6]..[6/6]` (`22.23s`, now running `rattle typing` BEFORE `antt-core --kernel both`, verifying `scales_core.typing.cache` alongside `.contracts.cache` + `.theorem.cache`, and failing closed when `antt-core` is absent).
- **Milestones 2 & 3 (Proof-Agent Ergonomics, Supply-Chain Pinning, `.rs` & `-O3` Support):**
  - Implemented `runner/workspace_intel.py` (`scales lemmas`, Gate-D auto `lemma_hints`, `scales impact`, `scales tree --io`, stdlib `tomllib` `Scales.lock` parsing for `rattle_toolchain_sha256`, `checked_logic_sha256`, and `unconfined_fns`), `.rs` entrypoint support (`scales new --rs`, `scales run/prove <file.rs>`), `[build]` `-O3`/`--whole-program` splicing, `--stage1` / `SCALES_STAGE1=1` unproved-only enforcement, root `SOUNDNESS.md` (Gap A/B/C), and repo-local `skills/check-proofs/SKILL.md`.
- **Milestone 4 (Proved Standard Pack + `-O3 --whole-program` Throughput Benchmark):**
  - `crates/u128` (`scales_u128`, `6/6` `pub fn`s, exact functional specs over `ℕ`): `contracts` (`13.26s`), `theorem` (`2.72s`), `typing` (`0.82s`), 0 axioms.
  - `crates/sha256` (`scales_sha256`, FIPS 180-4, `#[total]` termination/bounds/`add32` modular spec + length invariants, NIST vectors verified): `contracts` (`10.43s`), `theorem` (`2.67s`), `typing` (`0.84s`), 0 axioms.
  - `crates/eth_rlp` (`scales_eth_rlp`, panic-free untrusted Ethereum RLP decoder + canonical encoder with Yellow Paper Appendix B canonicality `ensures` clauses): `contracts` (`10.92s`), `theorem` (`2.67s`, 0 manual proof lines), `typing` (`0.92s`), 0 axioms. All 3 canonicality mutants (`encode_u64(0) -> 0x00`, dropping `payload[0] == 0` in `decode_u64_exact`, dropping `input[1] == 0` in `decode_header`) **KILLED** by `rattle theorem`.
  - `crates/std_pack_verify`: `verdict -O3 --whole-program` (`125,552` B ELF, `AXIOMS_NONE=OK`), live execution `STDPACK_PROVED_OK: u128=ok sha256_nist3=ok eth_rlp_canonical=ok`, dual-kernel `antt-core --kernel both` across all 4 crates (**`445,698` items in `4.34s`**, `1.13 GB` RSS, `passed`, 0 crate axioms).
  - **Head-to-Head Pure Compute Benchmark (`1,000,001` chained SHA-256 hashes, identical pure source, Ryzen 7 7800X3D WSL2, identical digest `1b45585bb9b3bcb502795aadc5e661e854f202eb50b5456530ee81da5ad71eb4`):**
    - Proved Rattle (`verdict -O3 --whole-program`, 0 axioms, `115 KB` ELF, default `x86-64-v3`): **`204.95 ms` / `205.48 ms` / `211.35 ms`** (median **`205.48 ms`**).
    - Unproved `rustc 1.99.0-nightly -C opt-level=3` (`4.4 MB` ELF, default target): **`288.50 ms` / `300.17 ms` / `346.90 ms`** (median **`300.17 ms`**). Proved Rattle ran **1.46x faster** and was **38x smaller** (caveat: neither side used `-C target-cpu=native` or SHA-NI intrinsics).
- **Milestone 5 (Linux-Native `scales-native`, Zero Python on Linux):**
  - Built `native/` (`native/src/fs_ops.rt`, `native/src/main.rt`, `native/c/spawn_shim.c`, `native/build_native.sh`): compiles in **`0.47s`** (`73.6 MB` RSS) into a `~307 KB` Linux binary linking zero-FFI/0-axiom `scales_core` + `scales_sha256` + pure Rattle `std::fs`/`std::os::linux::prlimit64` + ONE audited C function (`scales_spawn_wait`, `16,976 B` static stack vs. `100 KiB` `--foreign-stack`, `open(O_NOFOLLOW | O_CLOEXEC)` + `fstat` + ELF magic + `LD_*` env scrub + `SIGPIPE`/sigmask reset + bounded `RLIMIT_AS` + `fexecve`).
- **Milestone 6 (Dual Cold `SDCS_Red` Audit & Remediation):**
  - **Cold Auditor A (Python, CLI, Supply-Chain & Docs):** Found and verified 10 `scan_unconfined_fns` bypasses, duplicate crate-name decoy shadowing, regex `Scales.lock` single-quote/duplicate-table fail-open, `SCALES_STAGE1=1` + `--stage1` toolchain-pin bypass, dead `.resolve().is_symlink()` guards, unresolved `checked_logic_sha256`, `ANTT_PUB_DECL_RE` `?`/`'` truncation, `bootstrap.sh` fail-open on missing `antt-core`, and `SOUNDNESS.md` `bridge_codec` pub fn count (`3` pub + `1` private).
  - **Cold Auditor B (Rattle, Standard Pack Crates & `native/` C Shim):** Found and verified synthetic `run-plan` transcripts, transitive dep self-authorization of `allowed_axioms`/`allow_unproved`, Gap A overclaims on `scales_sha256`/`scales_eth_rlp` (M1/M2 mutants survived), symlink/dir `Scales.lock` fail-open, `--mem-limit-mb` `u64` overflow, symlinked `workspace_root` purge, aliased/unresolved/duplicate dep issues, shell-script `rattle` + `realpath`/`execve` TOCTOU + unscrubbed `environ` in `spawn_shim.c`, and `[verification]`-before-`[package]` section-order parsing in both `core/src/main.rt` and `native/src/main.rt`.
  - **Remediation Verified:** Replaced custom regex TOML parsing in `workspace_intel.py` with stdlib `tomllib` + single-pass Rust/Rattle comment/string lexer + token-stream `#[unconfined]` scanner; fixed `runner/cli.py` + `bootstrap.sh`; replaced `run-plan` with honest `purge-plan`, blocked transitive self-auth, upgraded `spawn_shim.c` to `fexecve` + ELF magic + `LD_*` scrub + `--lock`/`--sha256` proved SHA-256 verification, strengthened `scales_eth_rlp` canonicality contracts (3/3 M2 mutants KILLED), and aligned `SOUNDNESS.md`/`skills/check-proofs/SKILL.md`. All `25/25` pytest passing, `ruff check` clean, all hardened `scales-native` audit probes PASS, `bootstrap.sh` `[1/6]..[6/6]` PASS, `sdcs_verify(gate="all")` PASS.

## Phase 6: Scales `v0.4.0` Minimal-TCB Formal Proof Push, Cold `SDCS_Red` Audit & Live Receipts

- **Architecture Consolidation (Zero `--unproved` in Both Build Scripts):**
  - Created three new 0-axiom zero-FFI proved crates: `crates/manifest` (`scales_manifest`: shared TOML/lockfile parser, stateful Rust/Rattle & AnTT comment/string lexers, spec linter, FNV-1a contract hash), `crates/audit` (`scales_audit`: functional-contract ELF64 static/NX/W^X auditor, strict printable ASCII `.verdict.axioms` gate, Trojan-Source/homoglyph/Layer-A scanner), and `crates/fs_ops` (`scales_fs`: pure-Rattle Linux `std::fs` + `prlimit64` crate proving post-read TOCTOU size bound `length bytes <= max_bytes`). Deleted duplicate `native/src/fs_ops.rt`.
  - Proved `core/src/main.rt` (`scales_cli`) end-to-end with `core/cli_proofs/` via `./bootstrap.sh` (`rattle verdict -O3 --whole-program`, zero `--unproved`, **0 crate axioms**, **0 foreign axioms**, no `.axioms` sidecar).
  - Proved `native/src/main.rt` (`scales_native`) end-to-end with `native/specs/` + `native/proofs/` via `./native/build_native.sh` (`rattle verdict -O3 --whole-program --image ... --axiom scales_native::scales_spawn_wait`, zero `--unproved`, **0 Rattle crate axioms**, **exactly 1 declared C axiom**: `scales_spawn_wait`).
  - Wired Linux fail-closed delegation in `runner/attest.py` and `sdcs_ext/cli.py` to invoke verified static-pie `scales_cli` (`MODE audit-elf64`, `MODE audit-source [antt]`) with scrubbed child env and non-symlink validation.
- **Cold-Context `SDCS_Red` Mode 1 Audit (`8` Findings + `4` Deletions Remediated):**
  - Fixed stateful lexer desync attacks (char literal `'"'`, raw string `r"\\"`, unary `--1`, AnTT `{- /* -}` and `a--b`), `build_native.sh` cache purge + exact single-axiom sidecar assertion, `_is_static_elf64_binary` spoof + static-pie `PT_DYNAMIC` support + env scrubbing + single-open bounded reads, Greek omicron `U+03BF` + 18 whitespace/turbofish/vacuous/invisible-char bypasses, `MODE verdict-axioms` missing-frame & embedded `\r` rejection, raw `\r` preservation in `_read_bounded_audit_file`, and strict ELF64 checks (`e_phentsize == 56`, OOB `PT_LOAD`, truncated/unaligned `PT_DYNAMIC`, `DT_AUXILIARY`/`DT_FILTER`/`DT_AUDIT`/`DT_DEPAUDIT`).
  - Deleted dead `trim_nonempty_lines` and consolidated duplicate `format_elf64_audit_line` and `append_spec_tokens_from_lines`.
- **Mode 2 Cold-Context Claude Opus (`--effort high`) Audit & Final Static-Pie Remediation:**
  - Confirmed 0 CRITICAL, 1 HIGH, 6 MEDIUM, 5 LOW; remediated all confirmed findings: fail-closed rejection of TOML multi-line `"""`/`'''` strings in `parse_manifest_lines`/`apply_lockfile_lines`/`parse_lockfile_toolchain_sha256_lines`; 2/3/4-byte UTF-8 scalar char literals (`'é'`, `'⊤'`, `'😀'`) in `try_char_literal_len`; inline `--` contract-clause truncation detection (`has_rt_clause_inline_dash` in `scales_manifest` + `scales_audit`); crate-root skip-directory rejection (`path_starts_with_skip_dir`); `-fPIE -static-pie` linkage + mandatory self-audit (`scales-native audit-elf scales-native`) + `DUAL_STATUS` fix in `native/build_native.sh`; Pass B `antt-core --kernel new --hashes` over full verdict `.cache` (`Program.oantt`) in both `bootstrap.sh` and `native/build_native.sh`; optional `SCALES_CORE_BIN_SHA256` fail-closed digest pinning & `_exec_proved_gate` deduplication in `runner/attest.py`; extended invisible/tag code points (`U+2060`, `U+3164`, `U+FE00..U+FE0F`, `U+034F`, `U+00A0`, `U+E0000..U+E007F`) and `{ ¬ ⊥ }` detection; dead-code removal (`lint_spec_file_lines`, `clone_byte_vecs`, `crate_under_ws` external-walk branch).
- **Final Cold-Context `SDCS_Red` Mode 1 Audit (`4` HIGH, `4` MEDIUM, `2` LOW + `5` Deletions Remediated):**
  - Fixed string `\<newline>` line-continuation desync and lifted the 64-hash raw-string cap in `scales_manifest::strip_rt_line` / `try_raw_string_opener`; hardened `path_starts_with_skip_dir` across all `/`-segments (rejecting `././build/...`, `.//build/...`, `sub/.git/...`) and added `safe_read_regular_file` checks on root crate source files in `scales-native`; fixed `SCALES_CORE_BIN_SHA256` and tampered default `core/build/scales_cli` fail-closed handling + collapsed duplicate ELF64 parsers into `_inspect_elf64_pure` in `runner/attest.py`; added AnTT `{- ... -}` comment stripping on `.rt` contracts, string-literal tracking in `strip_antt_comments_line`, unbounded label/comment gaps + `canceled`/`ghost` in `has_rt_clause_inline_dash`, named `requires`/`total_if`/`panics_only_if` vacuity + `¬ ⊥`/`¬ ⊤`/`⊥ × ⊥` across both `scales_manifest` and Python `sdcs_ext/cli.py` (plus turbofish `HashMap::<K, V>::new()`); added TOML quoted/dotted key rejection, single-quoted `Scales.lock` support, and arbitrary `[package]` field ordering; excluded nested path-dependency directories in `scales-native::hash_per_crate_workspace`; added `antt_core_sha256` pin lookup for `scales-native exec --lock` + full-file duplicate/triple-quote lockfile scan; eliminated false positives on `b"no extern"`, multi-line AnTT `⊤ × P`, and `if spec { --x }`; removed dead `rattle typing` on `scales_native` in `native/build_native.sh` and trivial `scales_fs::is_skip_dir_name`; and moved `scales_audit` + `scales_cli` honestly to Section 2 of `SOUNDNESS.md` (flag-consistency + termination/bounds safety).
- **Final Fresh-Cache Re-Proof Receipts (Ryzen 7 7800X3D, WSL2 Ubuntu 24.04):**
  - **`./bootstrap.sh` (`scales-core-linux-x86_64`):** Wall **`106.63s`**, Peak RSS `3,724,944 KB` (`3.55 GiB`), binary **`312,832` bytes** (`306 KB` static-pie, SHA-256 `cd81138d38b23cf65b4277403a93c0eedea04aac3193af282d85f9ba8a3e8367`), **0 axioms**, `antt-core --kernel both --hashes`: **`checked: 478,322 items`**, `passed`; `antt-core --kernel new --hashes` (with 7 stdlib crates + `scales_cli.cache` `101` modules / `Program.oantt`): **`checked: 1,413,462 items`**, `passed`.
  - **`./native/build_native.sh` (`scales-native-linux-x86_64`):** Wall **`139.65s`**, Peak RSS `3,766,864 KB` (`3.59 GiB`), binary **`1,610,528` bytes** (`1.6 MB` **static-pie**, `static_clean=1 has_interp=0 dt_needed=0`, SHA-256 `b310f6345e9bb3f4b8a2f6e8a7cdd6957c0a4cb8ffa542169a8ebabadc6664a3`), `scales-native.axioms` (`713` bytes, SHA-256 `e113d3ffa31b211e78b43fa3a945bc713878ca546ed4dda1008d39c09aa26627`, strictly 1 axiom: `scales_native::scales_spawn_wait`), `antt-core --kernel both --hashes`: **`checked: 485,756 items`**, `passed`; `antt-core --kernel new --hashes` (with 7 stdlib crates + `scales-native.cache` `141` modules / `Program.oantt`): **`checked: 1,421,338 items`**, `passed`.
- **20-Run Warm Median Benchmarks (Ryzen 7 7800X3D, WSL2):**
  - `scales-native audit-elf` (`306 KB` `scales_cli`): **`0.59 ms`** (**91x faster** end-to-end CLI subprocess vs. fresh Python `audit_elf64_binary` subprocess at **`53.62 ms`**)
  - `scales-native audit-elf` (`1.6 MB` static-pie self-audit): **`1.13 ms`**
  - `scales-native plan` (`vault_ledger`): **`0.88 ms`**
  - `scales-native audit-source` (`core/src/lib.rt`): **`1.44 ms`**
  - `scales_cli audit-elf64` (hex-framed stdio wire): **`3.20 ms`**
- **Test, Lint & Mutation Gates:**
  - All 10 Final Cold-Audit live negative + benign regression probes (`ALL_10_FINAL_COLD_AUDIT_PROBES_PASSED`) + live static-pie SHA-256-pinned Python delegation (`LIVE_PY_DELEGATION_OK`): **PASS**.
  - `ruff check runner sdcs_ext tests`: **All checks passed**.
  - `python -m pytest -q`: **`51 passed`**.
  - `python -m runner.cli verify-gates`: **`16/16 security checks passed`**.
  - Post-fix diff-scoped `mutate_diff.py`: **`CLEAN (10 killed, 0 survived, 0 timed out)`**.






---

## Independent Proof Verification Receipts (`scripts/verify_all_proofs.sh` & `Dockerfile.verify`)

- **Local WSL2 (`rattle-ubuntu`, source-bootstrapped `anthropics/rattle` @ `3237c1496bb7566637d2bacf51c67d8c984d4e56`):**
  - Command: `RATTLE_SRC=/root/src/rattle ./scripts/verify_all_proofs.sh`
  - Elapsed: **`4m 54s`**, exit code **`0`**
  - Toolchain: `rattle` SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`, `antt-core` SHA-256 `04eee854093ec0095cb49e1921c5e1f54521495faee239c06d691802a439e2e3`
  - `[1/5] vault_ledger`: `contracts` + `theorem` + `typing` PASS
  - `[2/5] bridge_codec`: `contracts` + `theorem` + `typing` PASS
  - `[3/5] trace_cli`: `contracts` + `theorem` + `verdict` (0 crate axioms) + live ELF run PASS (`TRACE_CLI_PROVED_OK: roundtrip=1 fee=100 replay_first=true replay_dup=false shares>0 payout>0 conservation=ok`)
  - `[4/5] scales_core`: `contracts` + `theorem` + `typing` PASS (`13.86s`, `512.6 MB` Peak RSS on `rattle typing` with full transitive `--contracts` flags)
  - `[5/5] Dual-kernel antt-core --kernel both --allow-native-ext char,nat,string --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem`: **`checked: 450,102 items`**, **`passed`**, **0 crate axioms**

- **Clean Docker Container (`Dockerfile.verify`, `ghcr.io/nwnuyhs/rattle:full` @ `sha256:311298f7b81fefd0b96c1842b34e4d186b3b70daa3c72e475b139d0c92022126`):**
  - Command: `docker build --no-cache --progress=plain -f Dockerfile.verify .`
  - Elapsed: **`5m 43s`**, exit code **`0`** (`DOCKER_VERIFY_EXIT=0`)
  - Verified `/opt/rattle/bin/rattle: OK` (`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`, exact match with independent source bootstraps in `anthropics/rattle#13`) and `UPSTREAM_COMMIT=3237c1496bb7566637d2bacf51c67d8c984d4e56`
  - `[1/5] vault_ledger` (`77s`), `[2/5] bridge_codec` (`79s`), `[3/5] trace_cli` (`73s`, `TRACE_CLI_PROVED_OK`, 0 crate axioms), `[4/5] scales_core` (`80s`): **ALL 4 CRATES VERIFIED GREEN (0 CRATE AXIOMS)** (`[5/5] antt-core` skipped in `RATTLE_HOME` image because `antt-core` is not bundled in `ghcr.io/nwnuyhs/rattle:full`)
  - Output SHA-256s: `vl.typing` `54de54d033d03db3de11dfa088794a14242c12ac133501490ed1a7f9fe7a8563`, `bc.typing` `d2fb049e256f197c4f14797504fc326aba11ddab870caaeb46b08324e166831b`, `trace_cli` `e5f52b817fe7e2c739b7b2bdb1c8f7554ddd0a2477b60456901185005004a2ba`, `sc.typing` `038c41c6fee0a6d80e61dd3c07c785eb638f38b953aaf583369296381281ed4c`


### 15. Upstream 12-Crate `examples/zlib/compress` Zero-Bazel Proof & Live Round-Trip (2026-12-21)
- **Target:** Official `anthropics/rattle` (`3237c1496bb7566637d2bacf51c67d8c984d4e56`) `examples/zlib/compress` 12-crate DAG (`format`, `lemmas`, `bytes`, `common`, `blocks`, `deflate`, `inflate`, `codec` (`variants/faster`), `checksum` (`third_party/adler2/checksum`), `zip`, `cli`, `compress`), proved and linked directly via `build/rattle` (`SHA-256: f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`) without Bazel in WSL2 (`rattle-ubuntu`).
- **Per-crate zero-cache timings (`interface + bodies + contracts + theorem + typing` for 11 libs; `contracts + theorem + verdict` for `compress`):**
  - `format`: `133.0s`
  - `lemmas`: `76.9s`
  - `bytes`: `96.3s`
  - `common`: `106.1s`
  - `blocks`: `151.9s`
  - `deflate`: `182.0s`
  - `inflate`: `129.2s`
  - `codec`: `124.4s`
  - `checksum`: `90.4s`
  - `zip`: `93.4s`
  - `cli`: `85.9s`
  - `compress`: `100.6s`
  - **Total elapsed:** `1370.1s` (`22m 50s`)
- **Axioms & Artifact Receipt:**
  - `VERDICT_AXIOMS_BYTES=0` (0 crate axioms; only Rattle's built-in `Prim.Axiom.ac` / `Prim.Axiom.lem`).
  - `COMPRESS_SHA256=69335b0300596aec7e43f071e498d55008693b315acfd80bf622ea884f1ac43c`
  - Live execution round-trip (`python3` `zlib.decompress` verification): `ZLIB_ROUNDTRIP_OK raw=4096B compressed=91B header=0x789c`
