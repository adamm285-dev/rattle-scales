# Ecosystem Recon (Verified December 19, 2026)

Conducted before writing code to avoid duplicating existing work or colliding on project names.

## Upstream: `anthropics/rattle`

- **Repo:** [anthropics/rattle](https://github.com/anthropics/rattle) (~18,785 stars, Apache 2.0, released Dec 17, 2026).
- **Components:** `rattle/` (Rust-like dependently typed language), `antt/` (Cartesian cubical proof assistant written in Rust), `x86-model/` (formal x86-64/Linux model).
- **Platform:** x86-64 Linux (`x86-64-v3`, AVX2) only, static musl / raw Linux syscalls (no glibc), Bazel monorepo only, no package registry.
- **Bootstrap:** `./bootstrap.sh` builds `AnTT` via Cargo -> reference compiler -> self-hosts 4x until the final two `-O3` builds match byte-for-byte into `build/rattle` (~4 to 6 hours on 12 cores, 32 GiB RAM, ~10 GB disk; full compiler test suite requires ~100 GB disk).
- **Status:** Unmaintained research preview, not security audited, known soundness holes documented in `rattle/docs/THREAT_MODEL.md`.

## Community Projects Checked

| Repository | What It Does | Gap vs. Our Tool |
| --- | --- | --- |
| [Zdgsd/rattle-pm](https://github.com/Zdgsd/rattle-pm) | Single-script prototype (`rattle-pm` + `test_content_hash.py`); fetches git tags and runs prebuilt `antt` over standalone spec twins. | Does **not** compile multi-crate Rattle dependency graphs, link `.rti` artifacts, enforce deterministic library ordering, defeat stale `.cache` files, or audit `.verdict.axioms` / specs. |
| [grandimam/fang](https://github.com/grandimam/fang) | Flask-style web framework written in Rattle. | Name `fang` is taken; we adopted `Coil` as our working name. |
| [chalfel/coil](https://github.com/chalfel/coil) | Early async runtime (`0★`). | Not a package manager; noted as a minor name collision to watch before public release. |
| `iluebbe/coil*` ([coilson](https://github.com/iluebbe/coilson), [coilcsv](https://github.com/iluebbe/coilcsv), [coilregex](https://github.com/iluebbe/coilregex), [coildiff](https://github.com/iluebbe/coildiff), etc.) | 10-repo family of small proved Rattle libraries (`0★` each). | Not a package manager; prime real-world third-party crates to test multi-crate importing and proving with `Coil` in Phase 3. |
| [EuanSmith2/rattle-assure](https://github.com/EuanSmith2/rattle-assure) | Early assurance helper. | Worth inspecting later as comparison/interop target. |
| [dhruvildarji/rattle-audit](https://github.com/dhruvildarji/rattle-audit) | Early audit helper. | Worth inspecting later; does not replace multi-crate build + `SDCS_Red` adversarial spec audit. |
| [ohernandezdev/rattlekit](https://github.com/ohernandezdev/rattlekit) | Early Rattle LSP / editor tooling. | Complementary (editor layer, not package/build/proof manager). |
| [Zdgsd/rattle-doctor](https://github.com/Zdgsd/rattle-doctor) | Environment diagnostics helper. | Complementary. |
| [lahavi/awesome-rattle](https://github.com/lahavi/awesome-rattle) & [Zdgsd/awesome-rattle](https://github.com/Zdgsd/awesome-rattle) | Curated community lists. | Good index to re-check before Phase 2 starts so we stay aware of any new PRs or tools. |

## Key Technical Critique to Address

- [Three bugs in Anthropic's verified Rattle parser](https://modulovalue.com/blog/bugs-in-a-verified-parser/) (526 pts on HN): Demonstrated three real bugs inside a 100% formally proved Rattle parser because the formal specification did not match human intent.
- **Takeaway for this project:** Machine-checked proofs prove `code == spec`; they cannot prove `spec == intent`. Combining a verified Rattle build planner (`core/`) with cold adversarial spec review (`SDCS_Red` in `sdcs_ext/`) directly targets that gap.
