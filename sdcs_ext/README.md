# `sdcs_ext/` (SDCS Gate-D + `SDCS_Red` Spec Auditor)

Environmental verification and adversarial review layer sitting outside the compiler.

## Planned Components (Phase 2)

- **Gate-D Proof-Error Distiller:** Compresses raw AnTT / Rattle obligation failures into compact `--agent` and `--json` diagnostics while archiving full raw logs to disk.
- **`SDCS_Red` Adversarial Spec Auditor:** Attacks `specs/*.antt` and `requires`/`ensures` contracts for spec-vs-intent bugs, misleading variable bindings (e.g., `Some LIMIT`), and weakened contracts across commits.
