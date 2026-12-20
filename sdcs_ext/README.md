# `sdcs_ext/` (SDCS Gate-D + Mutation + `SDCS_Red` Spec Auditor)

Offline-by-default adversarial verification and proof-error distillation layer (`scales audit`).

## Implemented Components

- **Layer A Deterministic Scanner (`sdcs_ext/cli.py`):** Comment/string-aware detection of vacuous `= ⊤` / `{ ⊤ }` specs and unqualified uppercase pattern shadowing (`Some LIMIT`, `Ok(LIMIT)`, `Err(LIMIT)`).
- **Layer B Semantic Contract Mutator (`sdcs_ext/mutate.py`, `--mutate`):** Mutates `.rt` implementation bodies (skipping multi-line `requires`/`ensures`/`ghost` blocks and string literals), purges validated `build/*.cache` targets before each mutant, and classifies AnTT exit codes into `SURVIVED`, `KILLED`, `INCONCLUSIVE_LIMIT`, and `INVALID_MUTANT`.
- **Layer C Offline Cold-Audit Packet (`sdcs_ext/red_audit.py`):** Emits nonce-bound `<UNTRUSTED_CRATE_SPEC>` / `<UNTRUSTED_CONTRACT_DIFF>` packets for fresh read-only subagent review, plus optional redirect-blocked `--ci-endpoint` headless triage.
- **Gate-D Proof-Error Distiller (`sdcs_ext/gate_d.py`, `--distill-log`):** Archives full raw AnTT logs to disk and outputs compact `--agent` / `--json` diagnostics.
