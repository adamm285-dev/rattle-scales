# Scales Threat Model

This document defines what `rattle-scales` (`scales`) checks, which layer enforces each check, and what `scales` does **not** claim to replace.

## 1. Security Boundary: Compiler/Kernel vs. Static Analysis

`scales` separates **machine-checked proof enforcement** from **heuristic static analysis**:

| Layer | Enforcer | What It Guarantees |
| --- | --- | --- |
| **Proof & Axiom Soundness** | Official `rattle` (`contracts`, `theorem`, `typing`, `verdict`) and independent `antt-core --kernel both` | Function implementations satisfy their AnTT contracts; `NAME.verdict.axioms` lists every non-built-in axiom used across the program. |
| **Build & Trust-Closure Planning** | `scales_core` (proved in Rattle/AnTT, 0 crate axioms, dual-kernel verified) | Topological build ordering, mandatory `PURGE_CACHE` before proved steps, forbidden flag/hook rejection, and `Scales.lock` canonical `contract_hash` drift rejection. |
| **Static Spec & Surface Auditing** | `scales audit` (heuristic Python/Rust-style AST & text checks) | Early CI detection of common spec-weakening patterns, `#[unconfined]` surface growth, and narrow-integer overflow risks. **Not** a substitute for reading contracts or auditing `NAME.verdict.axioms`. |

## 2. Threat Patterns Covered

| ID | Threat Pattern | Mechanism | Where Checked |
| --- | --- | --- | --- |
| **TM-01** | **Axiom smuggling (Case 1A)** | Injecting an unallowlisted axiom or `--axiom` / `--axioms` flag into a proved crate or dependency. | `scales_core` (`check_trust_closure`, `check_verdict_axioms`) + `runner/cli.py` (`FORBIDDEN_EXEC_FLAGS`) + `NAME.verdict.axioms` check. |
| **TM-02** | **Unproved module smuggling (Case 1A)** | Passing `--unproved`, `--stage1`, `--fuel`, or `--trust-cache` into a `proved = true` build. | `scales_core` (`check_trust_closure`) + `runner/cli.py` (`FORBIDDEN_PROVED_FLAGS`). |
| **TM-03** | **Zero-axiom contract weakening (Case 1B)** | Modifying a dependency's contract (e.g., weakening `a == b` to `a.nonce == b.nonce`) so `rattle theorem` still exits `0` with `0` axioms while silently dropping the security invariant. | `scales_core` (`check_contract_drift`) comparing canonical `contract_hash` against pinned `Scales.lock`. |
| **TM-04** | **Vacuous specifications (`= ⊤`)** | Defining a spec predicate as `= ⊤` or `ensures { true }` so any implementation proves trivially. | `scales_core` (`line_has_vacuous_spec`) + `scales audit`. |
| **TM-05** | **Pattern shadowing in specs/proofs** | Shadowing a bound variable or wildcard in a match arm so a branch becomes unreachable or vacuously satisfied. | `scales_core` (`line_has_pattern_shadowing`) + `scales audit`. |
| **TM-06** | **Unconfined FFI / I/O surface creep** | Silently adding `#[unconfined]` functions to a crate that callers assume is pure/confined. | `runner/workspace_intel.py` (`scan_unconfined_fns`, `verify_lockfile_unconfined`). |
| **TM-07** | **Stale proof cache / stale binary reuse** | Reusing a poisoned `.cache` directory or leaving a previously built executable on disk after a subsequent `theorem`/`typing` failure. | Mandatory `PURGE_CACHE` before proved steps + `_cleanup_stale_outputs` in `runner/cli.py`. |
| **TM-08** | **Arbitrary build-hook / shell injection** | Injecting `build.rs`-style hooks or shell metacharacters (`;`, `|`, `&`, `$`, backticks) into manifest fields or emitted commands. | `scales_core` (`is_safe_crate_name`, `is_forbidden_build_hook`) + `runner/cli.py` (`SHELL_META_CHARS`, `validate_cache_target`). |
| **TM-09** | **Non-unique / under-specified contracts (opt-in helper)** | A function's `ensures` contract allows two distinct outputs $r_1 \neq r_2$ for the same inputs, making the spec too loose even with 0 axioms. | `scales audit --uniqueness` generates candidate AnTT uniqueness-witness obligations for functions with `ensures` clauses (does not prove them or check purity). |

## 3. Out of Scope / Explicit Non-Goals

- **Host OS, hardware, and `rattle` compiler bugs:** `scales` relies on the official `rattle` binary and `antt-core` kernel. Always pin your compiler SHA-256 (see `Dockerfile.verify` and `scripts/verify_all_proofs.sh`).
- **Built-in Rattle axioms:** Official `rattle` programs depend on `Prim.Axiom.ac` and `Prim.Axiom.lem` from Rattle's core logic. "0 crate axioms" means zero axioms introduced by your workspace crates or dependencies beyond those two built-ins.
- **Semantic completeness of heuristic audits:** `scales audit` flags known bad patterns and generates uniqueness obligations, but human review of top-level specifications and `NAME.verdict.axioms` remains mandatory.
