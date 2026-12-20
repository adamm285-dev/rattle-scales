# `core/` (Pure `#[total]` Rattle + AnTT Verified Brain)

Zero-FFI formally verified core planner written in Rattle (`scales_core`) with a thin `#[unconfined]` stdio wrapper (`scales_cli`), proved in AnTT with zero crate axioms and dual-kernel verified via `antt-core --kernel both`.

## Implemented Components

- **`core/src/lib.rt` (`scales_core`, pure `#[total]` Rattle):** Crate-name uniqueness and safety, acyclic topological postorder (`topo_sort_postorder`), zero-trust axiom/foreign closure (`check_trust_closure`), pre-step `PURGE_CACHE` command emission (`emit_verified_plan`), lockfile contract-hash continuity (`check_contract_drift`), `.verdict.axioms` checking (`check_verdict_axioms`), plan-bound transcript verification (`verify_transcript`), `build.rs` rejection (`is_forbidden_build_hook`), SHA-40 validation (`is_hex_sha40`), and vacuous-spec / pattern-shadowing linters.
- **`core/src/main.rt` (`scales_cli`, `#[unconfined]` stdio wrapper):** Framed wire parser (`BEGIN FILES` / `Scales.toml` / `Scales.lock` / `SPEC` / `TRANSCRIPT` / `VERDICT_AXIOMS`), canonical FNV-1a contract hashing, and mode routing (`check`, `tree`, `build`, `prove`, `plan`, `run`, `lint`, `verify-transcript`, `verdict-axioms`).
- **`core/specs/Lib.antt` & `core/proofs/*.antt`:** Zero-axiom AnTT specifications, loop invariants, and constructive list proofs.

Communicates exclusively via clean stdin/stdout so `scales_core` keeps zero C/Python FFI (per `rattle/docs/THREAT_MODEL.md`).
