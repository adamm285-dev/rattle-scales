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

1. **`core/` (Pure `#[total]` Rattle + AnTT, `scales_core` + `scales_cli`):** The formally verified planner library (`scales_core`, proved at MIR `contracts` + `theorem` with 0 crate axioms and dual-kernel verified by `antt-core --kernel both`; note that `rattle typing` currently hits an upstream `PartPasses` ceiling on multi-step command builders, so `scales_cli` links unproved). Proves crate-name uniqueness/safety, acyclic topological postorder, zero-trust axiom/foreign closure, `PURGE_CACHE` + payload binding strictly before every proved step, and `Scales.lock` contract-hash continuity with zero FFI.
2. **`runner/` (Thin Host Process Runner):** Minimal host wrapper (`SCALES_BACKEND=native|wsl|docker`, `SCALES_HOME`, `SCALES_CACHE_DIR`) that executes the OS commands emitted by `core/`, manages the offline content-addressed crate store, and bridges Windows <-> WSL2.
3. **`sdcs_ext/` (SDCS Gate-D + Mutation + `SDCS_Red` Spec Auditor):** Compresses raw AnTT proof-obligation failures into compact `--agent` / `--json` diagnostics, runs formal contract mutation testing (`scales audit --mutate`), and emits nonce-framed Cold-Audit Packets (`scales audit --agent`).

## Documentation

- [Technical Write-Up (Standalone Web Edition)](https://adamm285-dev.github.io/rattle-scales/) / [Markdown (`docs/ARTICLE.md`)](docs/ARTICLE.md)
- [Blueprint](docs/BLUEPRINT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Ecosystem Recon](docs/ECOSYSTEM_RECON.md)
- [Break Log (Review Receipts)](docs/BREAK_LOG.md)
- [Multi-Crate Showcase (`examples/scales_showcase/`)](examples/scales_showcase/)
- [License (Apache-2.0)](LICENSE)
