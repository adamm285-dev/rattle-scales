# Scales Verified Engineering Blueprint

Grounded directly in upstream `/root/src/rattle` (`skills/rattle/SKILL.md`, `skills/antt/SKILL.md`, `rattle/docs/REFERENCE.md`, `rattle/bazel/rules.bzl`, `rattle/bazel/proofs.bzl`) and the Bug Bounty cross-chain/vault audit brief.

**Locked Decisions (2026-12-19, Strict Rattle-First Boundary):**
- **`core/` (100% of Scales's brains, pure `#[total]` Rattle + AnTT, zero FFI):** Owns ALL logic that can run without `execve`/sockets: `Scales.toml` & `Scales.lock` parsing, acyclic DAG resolution, canonical postorder, global crate-name uniqueness, zero-trust proof/axiom/foreign closure, exact zero-Bazel `rattle` command + `PURGE_CACHE` plan emission, `Scales.lock` contract-hash drift detection, `.verdict.axioms` allowlist verification, `scales tree --axioms` formatting, deterministic `SKILL.md:220` pattern-shadowing linting, and deterministic **vacuous `= ⊤` spec detection**.
- **`runner/` (thin host Python 3 runner, explicit TCB):** Zero planning, zero parsing, zero policy logic. Exists ONLY for what Rattle's `std` lacks (`fork`/`execve`, `git` fetch, WSL2/Docker bridge, memory-cap process execution). Runs native Linux/WSL2/Docker commands, executes validated `PURGE_CACHE` / `EXEC` lines from `core`'s stdout, and feeds a structured **execution transcript** (`kind_tag`, `exit_code`, `cache_absent_before`) back into `core --verify-transcript` before exiting `0` (catches accidental runner bugs; documented explicitly as part of Scales's minimal auditable TCB).
- **`sdcs_ext/` (minimal Python 3 sidecar, 100% offline by default):** Exists ONLY for process/packet operations Rattle cannot perform: running `rattle theorem` subprocesses for `scales audit --mutate`, archiving raw AnTT logs for Gate-D `--agent` distillation, and assembling a self-contained **Cold Sub-Agent Audit Packet** (`SDCS_Red`) so the user's host harness (Antigravity, Claude Code, Codex, Cursor) spawns a fresh, read-only cold sub-agent on the user's own frontier model with zero extra API keys or network calls. Optional `--ci-endpoint` supports headless CI runs (Gemini Decision 2 triage or local OpenAI-compatible server) only when explicitly invoked.

---

## 1. Ground-Truth Zero-Bazel `rattle` Pipeline (`rules.bzl` + `proofs.bzl`)

`Scales` drives `build/rattle <subcommand>` directly in topological postorder without requiring Bazel:

### Compilation Steps (Fast Unproved Dev & Object Cache)
1. `rattle interface --crate-name NAME [--interface DEP.rti ...] --codegen-output NAME.rtc --output NAME.rti src/lib.rt`
2. `rattle bodies --crate-name NAME [--interface DEP.rti ...] [--codegen-interface DEP.rtc ...] --export-output NAME.rtg --output NAME.rtb src/lib.rt`
3. Unproved dev binary: `rattle object --baseline ... --output NAME.rto` + `rattle link ... --output APP` (or whole-program unproved O3: `rattle build NAME=NAME.rti ...`).

### Proving Steps (Postorder / Link Order)
1. **Base Logic Cache (built once per toolchain):**
   `rattle logic --logic NAME=DIR ... --logic-hashes HASHES --output checked_logic_dir`
2. **Per-Library Contracts:**
   `rattle contracts --crate-name NAME --checked-logic CHECKED_LOGIC --logic-hashes HASHES --logic ... [--interface DEP.rti] [--contracts DEP.contracts] [--antt rel=path ...] --untracked --output NAME.contracts src/lib.rt`
   - Outputs: `NAME.contracts`, `NAME.contracts.below`, `NAME.contracts.layouts`, `NAME.contracts.records`.
3. **Per-Library Theorem & Typing:**
   - `rattle theorem --crate-name NAME ... --contracts NAME.contracts [--antt rel=path ...] --output NAME.theorem src/lib.rt`
   - `rattle typing --contracts DEP.contracts ... NAME.theorem --output NAME.typing`
4. **Whole-Program Verdict (Executable + Machine-Code Proof + `.verdict.axioms`):**
   - `rattle verdict [--axiom ...] --checked-logic LINUX_LOGIC [--bodies CRATE.rtb ...] DEP1.typing DEP2.typing APP.theorem --output APP`
   - Theorems MUST be passed in exact deterministic postorder (`link order`).
   - Any axioms used are written to `APP.verdict.axioms`.

### Exact Stale-Cache Hazard (`proofs.bzl:165-166`)
`rattle` reads/trusts `<output>.cache/` right beside every proved step's output file. Bazel only defeats stale proofs by declaring `<output>.cache` as a fresh output directory. `Scales` defeats this by construction: `core/` emits a `PURGE_CACHE <output>.cache` instruction strictly before every proved step (`contracts`, `theorem`, `typing`, `verdict`).

### Upstream Memory Budgets (`proofs.bzl:47-50`)
- Standard crate peaks: `contracts` ~1.9 GB (2 cores), `theorem` ~4.4 GB (5 cores), `typing` ~1.1 GB (2 cores), `verdict` ~5.0 GB.
- Large crate peaks: `contracts` ~7.5 GB, `theorem` ~12.5 GB (4 threads).
- Python `runner/` should enforce a simple memory-token budget under the 48 GB WSL2 ceiling so parallel crate builds never OOM-kill WSL2.

---

## 2. Everything Inside Pure `#[total]` Rattle `core/` (Five Proved Invariants)

Do NOT duplicate a "Python reference planner" or manifest parser in `runner/`. Keep `core/` as the sole owner of Scales's logic (using an unforgeable length-prefixed `FRAME` UTF-8 stdin/stdout wire format between `core` and the thin Python `runner/` executor) and prove these 5 invariants (+ proved safe crate-name and relative `root` path validation) in AnTT:

1. **Acyclic DAG + Canonical Postorder (`THREAT_MODEL.md` Library-Order Fix):**
   - `plan_build` is `#[total]` and proves no cycle exists and every dependency strictly precedes its dependents in a single canonical order (lexicographic tie-breaking on crate name).
2. **Global Crate-Name Uniqueness (`rules.bzl:18-19` Fix):**
   - Rattle identifies crates solely by name (`TODO(crate-ids)`). `core/` proves all crate names across the transitive closure are pairwise distinct before any build step runs.
3. **Zero-Trust Proof, Axiom & Foreign Closure (`REFERENCE.md:383-395`):**
   - Proves every crate in the graph satisfies `proved == true`, `unproved == []` (unless allowlisted), `foreign == false` (when `require_e2e_proof == true`), and `union(transitive_axioms) ⊆ root.allowed_axioms` (default `[]`).
4. **Guaranteed Pre-Step Cache Purge + Command Emission (`proofs.bzl:165` Fix):**
   - `core/` emits the exact zero-Bazel `rattle` command stream (`interface`, `bodies`, `object`, `link`, `logic`, `contracts`, `theorem`, `typing`, `verdict`) and proves every proved step is immediately preceded by `PURGE_CACHE <output>.cache`.
5. **`Scales.lock` Contract-Hash Continuity + `.verdict.axioms` + Execution Transcript Verification:**
   - `core/` compares each crate's pinned `contract_hash` (computed via canonical FNV-1a 64-bit hex over **comment-stripped, string-masked, whitespace-normalized token streams** of workspace `.rt`/`.antt` spec & source files so formatting/comment edits never cause false drift) against current hashes and emits `ContractDrift` on any semantic change.
   - `core/` verifies `unproved == []`, `proved == true`, and `axioms ⊆ allowed_axioms` on **every node in the transitive DAG** (not just the root binary), checks emitted `.verdict.axioms` against `Scales.toml`'s `allowed_axioms` (`MODE verdict-axioms`), formats `scales tree`, and re-derives the expected plan from the workspace to validate `runner/`'s post-run execution transcript (`exit_code == 0`, `cache_absent_before == true`, exact purge target match) before `scales prove` exits `0`.

---

## 3. Draft `Scales.toml` & `Scales.lock` Schemas

### `Scales.toml` (Authoring Manifest)
```toml
[package]
name = "trace_cli"
version = "0.1.0"
kind = "bin"              # "bin" or "lib"
root = "src/main.rt"
target = "x86_64-linux"

[verification]
proved = true
require_e2e_proof = true
allowed_axioms = []       # e.g. ["Prim.Axiom.lem"] only if explicitly opted in
allow_unproved = []       # default empty
purge_stale_cache = true
processor = ""            # "" or "x86-64-v3" or "x86-64-v4+vbmi2+vnni+vpopcntdq"

[audit]
profile = "general"       # "general" or "defi"
mutate_on_audit = false
# Optional headless CI only (default interactive mode is 100% offline cold-subagent packet):
# ci_endpoint = ""

[dependencies]
bridge_codec = { path = "../bridge_codec" }
vault_ledger = { path = "../vault_ledger" }
# Remote git example:
# coilcsv = { git = "https://github.com/iluebbe/coilcsv", rev = "<40-char-sha>" }
```

### `Scales.lock` (Proof-Carrying Lockfile)
Pins `rattle_toolchain_sha256` (e.g. `"f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"`), deterministic topological `link_order`, immutable `rev`, `source_hash` (SHA-256 over `src/` + `specs/` + `proofs/`), `contract_hash` (SHA-256 over exported specs + public clauses + `.contracts`), `axioms`, `unproved`, and `foreign` flags per crate.

> **Honest Scope:** Rattle proves `code == spec`; Scales proves the build plan and trust closure; nobody can formally prove `spec == intent`. `scales audit` stress-tests and falsifies specs via deterministic linters, formal contract mutation testing, and heuristic cold adversarial review.

### CLI Surface (`python -m runner.cli` / `scales`)
- `scales new <name> [--bin] [--force]` / `scales check` (scaffold LF-clean starter crate or run verified `core/` planner dry-run)
- `scales build` (fast unproved dev binary via `rattle object --baseline` + `rattle link --unproved`)
- `scales prove [--strict-core] [--max-mem-gb N]` (full zero-Bazel verified DAG with pre-step symlink-safe cache purge, binary-to-`.verdict` identity check, `.verdict.axioms` verification, and workspace-bound transcript verification; `--strict-core` rechecks finished `.contracts.cache`/`.theorem.cache` artifacts through `antt-core --kernel both`)
- `scales tree` (dependency tree showing per-crate trust footprint: `[PURE 0 axioms]` vs `[NON_PURE]`)
- `scales audit --spec <path> [--profile general|defi] [--mutate] [--agent] [--distill-log <log>] [--ci-endpoint URL]` (Layer A deterministic checks + Gate-D log distiller + optional Layer B formal contract mutation testing + Layer C offline Cold Sub-Agent Audit Packet; `--ci-endpoint` optional for headless CI only)

---

## 4. Three-Layer `scales audit` (`sdcs_ext/`)

### Layer A: Deterministic Static & Diff Checks (Zero LLM, Zero False Positives)
1. **Axiom / `unproved` / `proved = False` / Foreign Quarantine** (enforced by `core/` + verified against `.verdict.axioms`).
2. **`Scales.lock` Contract-Drift Diff Check:** Flags any `ensures` relaxation (`≡` -> `≤`/`≥`, dropped conjuncts) or `requires` tightening/bypass between commits or dependency versions.
3. **Pattern-Variable Shadowing Linter (`SKILL.md:220`):** Scans `.rt` clauses and `.antt` patterns for uppercase names that silently bind variables instead of matching constants (e.g., `Some LIMIT ↦ ...` instead of `Some types.LIMIT`).
4. **Vacuous `= ⊤` Spec Detector (`core/`):** Deterministically flags any `abbrev pub ... = ⊤` or trivially vacuous `ensures { ⊤ }` placeholder in `specs/*.antt` / `src/*.rt` so hollow specs can never pass silently.
5. **Gate-D Proof-Error Distiller (`--agent` / `--json`):** Archives full raw AnTT logs to disk and outputs compact structured open goals (`goal`, `missing_fact`, `counterexample` from `grind_qf`/`omega`).

### Layer B: Formal Contract Mutation Testing (`scales audit --mutate`)
Directly automates `skills/rattle/SKILL.md:222` (*"A contract can be too weak and still prove... break the body on purpose and check that the build refuses it"*):
- Restrict mutations strictly to **high-signal, non-equivalent semantic operators** (`+` <-> `-`, `<` <-> `<=`, `==` <-> `!=`, rounding `floor` <-> `ceil`, branch swaps, dropping an early return/guard, zeroing a fee, dropping a field write; never `x + 0` or commutative operand swaps).
- Runs `rattle theorem` per mutant (with clean `<output>.cache` purge) and maps AnTT's native exit codes (`skills/antt/SKILL.md:35`) honestly:
  - `exit 0` -> **`SURVIVED` (Weak Spec Confirmed)**
  - `exit 1` -> **`KILLED` (Contract Rejected Mutant)**
  - `exit 3` (`ResourceLimit`) or timeout -> **`INCONCLUSIVE_LIMIT` (Never miscounted as killed)**
  - `exit 2` / parse error -> **`INVALID_MUTANT`**

### Layer C: Offline Cold Sub-Agent Spec-vs-Intent Audit (`SDCS_Red` Handoff, Zero API Keys)
- **Primary Interactive Harness Mode (Default, 100% Offline):** `scales audit --agent` outputs a self-contained **Cold-Audit Packet** containing exported `specs/*.antt`, `requires`/`ensures` clauses, `Scales.lock` contract diffs, Layer A linter findings, any surviving Layer B mutants, and the active checklist (`general` or `defi`), plus an explicit directive for the host harness (Antigravity, Claude Code, Codex, Cursor) to spawn a **fresh, read-only cold sub-agent** (`SDCS_Red`) rather than self-grading in warm author context. Uses the user's existing frontier model with zero confirmation bias, zero extra API keys, and zero network calls.
- **Optional Headless CI Escape Hatch (`--ci-endpoint`):** Only when running unattended in CI with no IDE harness present, supports optional Stage 1 fast yes/no triage (Gemini Decision 2 / lightweight local model) -> Stage 2 deep break-trace generation (`http://127.0.0.1:11434/v1` or cloud).
- **Default (`general`):** Zero/empty boundaries, integer truncation/rounding asymmetry, unused parameters, dropped invariants, misleading pattern bindings.
- **Financial (`--profile defi`):**
  1. Zero-share / dust-rounding asymmetry (`assets > 0` yielding `shares == 0`, or rounding favoring caller over pool).
  2. Missing cross-chain domain-separation tuple (`src_chain`, `dst_chain`, `app_id`, `nonce` in both struct and injectivity/replay `ensures`).
  3. Success-before-side-effect (crediting/forwarding before confirmed execution).
  4. Cross-crate mid-trace reserve/price mutation.
  5. Snapshot-vs-live-membership drift (quorum/validator liveness at execution time).
  6. Post-shutdown / legacy entry-point liveness.

---

## 5. Phase 3 Showcase Blueprint (`examples/scales_showcase/`, Real Rattle Syntax)

Three pure-math static Linux crates (zero networking), aligned to real Rattle/AnTT syntax:
- Use **`u64`** (not `u128`; Rattle docs/skills map `u8`..`u64` and `usize` to native `ℕ`), plus a tiny formally proved **`U128 { hi: u64, lo: u64 }` `mul_div_floor` / `mul_div_ceil`** helper inside `vault_ledger` (like OpenZeppelin/Uniswap `FullMath.mulDiv`, proved exact against unbounded `ℕ` in AnTT!) with exact preconditions `0 < c`, `hi * 2 ^ 64 + lo ≡ a * b`, `lo < 2 ^ 64`, and `a * b < (u64_max + 1) * c` (using `×` and spaced operators) so `assets * total_shares / total_assets` handles realistic 6-decimal/18-decimal balances without overflowing `u64` (`1.84e19`).
- Include `#![targets("x86_64-linux")]` in every crate (`SKILL.md:36-39`) and `#[derive(Drop)]` / `Copy` on structs and enums (`REFERENCE.md:415-428`).
- Use real clause syntax (`&T` -> `x.now`, `&mut T` -> `x.old` / `x.new`, Unicode `≡`, `≢`, `→`, `×`, `≤`, `≥`, spaces around every operator).
- Keep `main()` thin (`println!` needs `#[unconfined]`) and place proved contracts on `#[total]` library functions (`SKILL.md:219`).

### Crates
1. **`bridge_codec` (lib):** `ChainId(u64)`, `Nonce(u64)`, `AccountId(u64)`, `CrossChainMsg` (`src_chain`, `dst_chain`, `app_id`, `nonce`, `sender`, `recipient`, `amount`), `ReplaySet`; `#[total]` `encode_canonical` (proved injective) and `check_and_mark_nonce`.
2. **`vault_ledger` (lib):** `VaultState { total_assets: u64, total_shares: u64, virtual_offset: u64 }`, `AccountBal { assets: u64, shares: u64 }`; `#[total]` `preview_deposit`, `apply_deposit`, `apply_redeem`, `apply_donate` with `u64` overflow preconditions and conservation `ensures`.
3. **`trace_cli` (bin):** Links `bridge_codec` + `vault_ledger`, executes deterministic stdin/file `Action` traces, prints final `VaultState` and conservation-check exit code.

### Three Reproducible "Try to Break It" Demonstrations
- **Test Case 1A (`rattle_logic` Axiom / `unproved` Smuggling):** Because normal crates cannot declare bare axioms (`REFERENCE.md:395`), inject a `rattle_logic` axiom or `unproved = ["domain"]` in `bridge_codec`. `scales prove` rejects it via `allowed_axioms = []` and `allow_unproved = []`.
- **Test Case 1B (Zero-Axiom Silent Contract Weakening):** Bump `bridge_codec` v0.1 -> v0.2 weakening `encode_canonical`'s `ensures` from `a ≡ b` to `a.nonce ≡ b.nonce` (dropping `src_chain`/`dst_chain`). Rattle + AnTT passes with zero axioms; `Scales.lock` contract-drift checking + `scales audit` catches it.
- **Test Case 2 (100% Formally Proved Yet Drainable Vault):** Omit `shares > 0` and `virtual_offset` from `apply_deposit`'s contract. `AnTT` proves `code == spec` down to x86-64 machine code (zero overflow, conservation holds). Then a 3-step trace (`Deposit(1)` -> `Donate(1_000_000)` -> Victim `Deposit(500_000)` -> `0` shares minted -> Attacker redeems `1` share for `1_500_001`) drains 100% of the victim's deposit. Both `scales audit --profile defi` (`SDCS_Red`) and `scales audit --mutate` catch the defect.

---

## 6. Cargo-Regret Design Laws (Locked Offline Foundation)

1. **Zero `build.rs` or Install Hooks:** Pure declarative sources only; `core/` rejects any manifest or crate containing `build.rs` or arbitrary build-time scripts.
2. **Split Global Cache from `out/`:** Content-addressed global `SCALES_CACHE_DIR` (under `SCALES_HOME`) is strictly separated from per-project `out/` (final binary + `.verdict.axioms` only), with `scales cache gc` and isolated scratch + forced `PURGE_CACHE` before every proved step.
3. **Zero Global Additive Feature Unification:** No global feature merging across transitive dependencies.
4. **Capability & Trust Surface Baked into Canonical `Scales.lock`:** Lexicographically sorted `Scales.lock` records `proved`, `foreign`, `unconfined_fns`, `axioms[]`, pinned 40-char `rev`, `tree_hash`, and `contract_hash`.
5. **`scales plan` Zero-Lock-In Escape Hatch:** Prints the exact verified shell commands without executing them.
6. **Offline-by-Default:** `scales build` and `scales prove` never touch the network; only explicit `scales fetch` / `scales vendor` do, rejecting floating branches/tags and requiring pinned 40-char hex commit SHAs + `tree_hash`.
7. **Single-File Mode:** `scales run <file.rt>` and `scales prove <file.rt>` work on standalone `.rt` files without a full workspace.
8. **Cross-Platform CLI (Zero MCP Required):** `pyproject.toml` exposes `Scales` across `bash`, `zsh`, and PowerShell with `SCALES_BACKEND=native|wsl|docker` auto-detection.
