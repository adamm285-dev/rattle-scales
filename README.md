```text
   _____ ______ ___     __     ______ _____
  / ___// ____//   |   / /    / ____// ___/
  \__ \/ /    / /| |  / /    / __/   \__ \
 ___/ / /___ / ___ | / /___ / /___  ___/ /
/____/\____//_/  |_|/_____//_____/ /____/
~~~~<><><><><><><><><><><><><><><><><><>:)~
 0-axiom builds & spec audits for Rattle
```

# Scales (`scales`)

A formally verified package manager, multi-crate build/proof planner, and adversarial specification auditor for Anthropic's [Rattle](https://github.com/anthropics/rattle) language (`scales build`, `scales prove`, `scales audit`).

> **Honest Scope:** Rattle proves `code == spec`. Scales proves the build plan, topological library order, stale-cache purge invariant, and zero-axiom trust closure. Nobody can mathematically prove `spec == human intent`, so `scales audit` stress-tests and falsifies specs via deterministic linters, formal contract mutation testing (`--mutate`), and cold adversarial review (`--agent`).

## Why This Exists

Anthropic released [Rattle](https://github.com/anthropics/rattle) on December 17, 2026 as an Apache-2.0 research preview: a Rust-like dependently typed systems language with a Cartesian cubical proof assistant (`AnTT`) and a formal x86-64 Linux model that checks proofs down to emitted machine code.

Out of the box, Rattle ships with no package manager, no crate registry, no lockfile workflow, and a Bazel-only monorepo layout. Without a Cargo-equivalent tool, developers cannot:

1. Declare, pin, and build multi-crate dependency graphs (`Scales.toml`, `Scales.lock`) outside the upstream Bazel monorepo.
2. Guarantee deterministic library build ordering across builds (required by `THREAT_MODEL.md` because library order affects custom axioms).
3. Automatically defeat stale AnTT `.cache` files after file moves or edits (which `THREAT_MODEL.md` warns can admit false proofs).
4. Enforce a strict allowlist on `.verdict.axioms` across transitive dependencies before accepting a binary as verified.
5. Stress-test formal specifications (`specs/*.antt`, `requires`/`ensures`) against human intent (the exact failure mode exposed by [Three bugs in Anthropic's verified Rattle parser](https://modulovalue.com/blog/bugs-in-a-verified-parser/)).

## Zero-FFI Hybrid Architecture

Rattle's standard library currently cannot spawn OS processes (`os::linux` lacks `fork`/`execve`), and linking C or Python FFI voids end-to-end binary verification (`rattle/docs/GUIDE.md`, `rattle/docs/THREAT_MODEL.md`). To preserve full proofs without waiting for kernel bindings, this repository splits cleanly into three layers:

1. **`core/` (Pure `#[total]` Rattle + AnTT, `scales_core` + `scales_cli`):** The formally verified planner library (`scales_core`, `38/38` `pub fn`s proved across `rattle contracts`, `rattle theorem`, `rattle typing` in `0.87s`, and dual-kernel `antt-core --kernel both` with `0` crate axioms; `scales_cli` links as a thin `#[unconfined]` stdio wrapper). Proves crate-name uniqueness/safety, acyclic topological postorder, zero-trust axiom/foreign closure, `PURGE_CACHE` + payload binding strictly before every proved step, and `Scales.lock` contract-hash continuity with zero FFI.
2. **`crates/` (Proved Standard Pack, 0 Crate Axioms):** Reusable `#[total]` verified crates (`scales_u128`, FIPS 180-4 `scales_sha256`, Yellow Paper canonical `scales_eth_rlp`, plus `-O3 --whole-program` `std_pack_verify`, all passing `contracts`, `theorem`, `typing`, and dual-kernel `antt-core --kernel both`). On identical pure Rust/Rattle code (1,000,001 chained SHA-256 hashes, Ryzen 7 7800X3D WSL2), proved Rattle `verdict -O3 --whole-program` (`115 KB` ELF, 0 axioms) ran in `205.48 ms` median vs. `rustc 1.99.0-nightly -C opt-level=3` (`4.4 MB` ELF) at `300.17 ms` median (1.46x faster, 38x smaller).
3. **`native/` (`scales-native`, Standalone Linux Binary, Zero Python on Linux):** Pure zero-FFI Rattle filesystem/prlimit/SHA-256 layer (`native/src/fs_ops.rt`) linked with proved `scales_core`, proved `scales_sha256`, and a single audited C `spawn_wait` shim (`native/c/spawn_shim.c`, `O_NOFOLLOW` + ELF magic + `LD_*` scrub + `fexecve` + `--lock`/`--sha256` binary pinning).
4. **`runner/` (Cross-Platform Host Runner & Workspace Intel):** Host OS bridge (`SCALES_BACKEND=native|wsl|docker`, `SCALES_HOME`, `SCALES_CACHE_DIR`, OS-native cache defaults with symlink/NTFS-junction & `0o700` hardening), `.rs` entrypoint support (`scales new --rs`, `[build]` `-O3`/`--whole-program`, `--stage1` / `--unproved-safe` blocked on `prove`), wildcard `.antt` lemma search (`scales lemmas`), reverse-DAG impact analysis (`scales impact`), offline security gate regression check (`scales verify-gates`), I/O surface inspection (`scales tree --io`), fail-closed `Scales.lock` pinning (`rattle_toolchain_sha256`, `checked_logic_sha256`, `unconfined_fns`, `[allowed_axiom_hashes]`), and Rust/Rattle lexer anti-cheat + `.verdict.axioms` forgery/staleness guards.
5. **`sdcs_ext/` (SDCS Gate-D + Mutation + `SDCS_Red` Spec Auditor):** Compresses raw AnTT proof-obligation failures into compact `--agent` / `--json` diagnostics with obligation semantic decoding, synthesized loop-field extraction, `first_of` / CRLF / `PartPasses` tactic hints, and automatic `lemma_hints`; runs expanded Layer-A threat-model checks, formal contract mutation testing (`scales audit --mutate`), and 4-axis directional Cold-Audit Packets (`scales audit --agent`).

## Documentation

- [Formal Soundness Scope & Threat Model (`SOUNDNESS.md`)](SOUNDNESS.md)
- [Verification Skill for Agents (`skills/check-proofs/SKILL.md`)](skills/check-proofs/SKILL.md)
- [Standalone Linux Binary Guide (`native/README.md`)](native/README.md)
- [Technical Write-Up (Standalone Web Edition)](https://adamm285-dev.github.io/rattle-scales/) / [Markdown (`docs/ARTICLE.md`)](docs/ARTICLE.md)
- [Blueprint](docs/BLUEPRINT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Ecosystem Recon](docs/ECOSYSTEM_RECON.md)
- [Break Log (Review Receipts)](docs/BREAK_LOG.md)
- [Multi-Crate Showcase (`examples/scales_showcase/`)](examples/scales_showcase/)
- [License (Apache-2.0)](LICENSE)
