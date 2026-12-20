# `core/` (Pure `#[total]` Rattle + AnTT Verified Brain)

Zero-FFI formally verified core planner written in Rattle and proved in AnTT.

## Planned Modules (Phase 2)

- Manifest parser (`Rattle.toml` + `Rattle.lock`)
- Proved-acyclic dependency DAG + canonical topological library ordering
- Stale AnTT `.cache` invalidation planner
- `.verdict.axioms` allowlist auditor

Communicates exclusively via clean stdin/stdout/files so end-to-end binary verification remains intact (per `rattle/docs/THREAT_MODEL.md`).
