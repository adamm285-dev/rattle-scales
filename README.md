```text
   _____ ______ ___     __     ______ _____
  / ___// ____//   |   / /    / ____// ___/
  \__ \/ /    / /| |  / /    / __/   \__ \
 ___/ / /___ / ___ | / /___ / /___  ___/ /
/____/\____//_/  |_|/_____//_____/ /____/
~~~~<><><><><><><><><><><><><><><><><><>:)~
 0-axiom builds & spec audits for Rattle
```

# Scales (`rattle-scales`)

[![CI](https://github.com/adamm285-dev/rattle-scales/actions/workflows/ci.yml/badge.svg)](https://github.com/adamm285-dev/rattle-scales/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/rattle-scales?color=22c55e&label=PyPI)](https://pypi.org/project/rattle-scales/)
[![Release](https://img.shields.io/github/v/release/adamm285-dev/rattle-scales?label=GitHub%20Release)](https://github.com/adamm285-dev/rattle-scales/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/adamm285-dev/rattle-scales/blob/main/LICENSE)

Scales takes a multi-crate [Rattle](https://github.com/anthropics/rattle) workspace (`Scales.toml`, `Scales.lock`, `.rt` / `.rs` sources, and AnTT proofs), computes a formally proved build and cache-purge plan without Bazel, executes it across Linux, WSL2, or Docker, and emits machine-checked attestations and spec-audit reports.

> **Honest Scope (`v0.4` Minimal-TCB):** Rattle proves `code == spec`. Scales proves its own wire CLI (`scales-core-linux-x86_64`, `306 KB` static-pie ELF, **0 axioms**, `478,322` items dual-kernel checked + `1,413,462` verdict items including `Program.oantt`), its build planner, ELF64/source security gates (`scales_audit`), manifest/lexer engine (`scales_manifest`), and Linux filesystem layer (`scales_fs`), and compiles `scales-native-linux-x86_64` (`1.6 MB` static-pie ELF passing its own `audit-elf`, `485,756` items dual-kernel checked + `1,421,338` verdict items) via `rattle verdict -O3 --whole-program` with only **1 declared C axiom** (`scales_spawn_wait`, because upstream Rattle refuses `fork`/`execve`/`wait4`). No prover can establish `spec == human intent`, so `scales audit` and `scales diff --prove` test specs directly with semantic mutations, whole-body degenerate cheats, contract-inclusion proofs, and cold adversarial review packets.

```bash
pip install rattle-scales        # installs both `scales` and `rattle-scales` (zero third-party deps)
uvx rattle-scales verify-gates   # or run zero-install directly from PyPI
```

[![Watch the Scales Deep Dive (8:18)](https://raw.githubusercontent.com/adamm285-dev/rattle-scales/main/docs/assets/scales_deep_dive_thumb.jpg)](https://github.com/adamm285-dev/rattle-scales/releases/download/v0.3.0/scales_deep_dive_16x9.mp4)

*8-minute walkthrough ([download MP4 from v0.3.0 Release](https://github.com/adamm285-dev/rattle-scales/releases/download/v0.3.0/scales_deep_dive_16x9.mp4)): why `0 axioms` still allowed a 1.5M vault drain, how Scales enforces cache and axiom boundaries, and where formal proofs stop.*

## Why This Exists

Anthropic released [Rattle](https://github.com/anthropics/rattle) on December 17, 2026 as an Apache-2.0 research preview: a dependently typed Rust-like systems language with a Cartesian cubical proof assistant (`AnTT`) that verifies code down to x86-64 Linux machine code. Out of the box, Rattle ships inside a Bazel monorepo with no package manager, no lockfile continuity, and no automated protection against three real failure modes documented in `THREAT_MODEL.md`:

1. Library build order changes custom axiom semantics, so multi-crate builds need a deterministic topological order.
2. Leftover AnTT `.cache` directories can admit false proofs after edits or file moves unless purged before every proved step.
3. Passing `rattle verdict` with `0` axioms proves the implementation matches its written contract, not that the contract captures domain or economic rules.

## Quick Start

Requires Python 3.11+ and a local Rattle toolchain (`~/.rattle`, `RATTLE_HOME`, native Linux, WSL2, or Docker):

```bash
pip install rattle-scales
scales env-check                   # verify Rattle, antt-core, CRLF hygiene, and lockfile pins
scales new my_crate                # scaffold a zero-Bazel crate (add --rs for dual Cargo/Rattle)
scales prove --strict-core --locked --jobs 4
scales attest --run-kernel --strict --output build/attestation.json
```

Zero-install via `uvx` (no virtualenv or manual install):

```bash
uvx rattle-scales env-check
uvx rattle-scales verify-gates
```

Zero-Python prebuilt Linux x86-64 verdict binaries (`scales-core-linux-x86_64` with **0 axioms**, `scales-native-linux-x86_64` with **1 declared C axiom** + `scales-native.axioms`, and `SHA256SUMS.txt`) are attached to [GitHub Releases](https://github.com/adamm285-dev/rattle-scales/releases/latest) (the PyPI package itself ships pure Python source only, with zero prebuilt binaries):

### Independent Proof Verification & CI

- **1-Command Docker Reproducer (~6 min):** Run `docker build --no-cache --progress=plain -f Dockerfile.verify .` to run `scripts/verify_all_proofs.sh` inside the digest-pinned `ghcr.io/nwnuyhs/rattle@sha256:311298f7...` image (sanity-checking `/opt/rattle/bin/rattle` SHA-256 == `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`, official commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`), checking all 4 core/showcase crates (`vault_ledger`, `bridge_codec`, `scales_core` via `contracts`/`theorem`/`typing`, and `trace_cli` via `verdict` with `0` crate axioms). For full dual-kernel `antt-core --kernel both` axiom checking across all 4 crates against your own source bootstrap, run `RATTLE_SRC=/path/to/rattle ./scripts/verify_all_proofs.sh`.
- **GitHub Actions CI & SARIF:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs two jobs on every push to `main` and every PR: `test` (`pytest`, PyPI wheel build, and binary magic-byte scan across `git ls-files` and the built wheel) and `prove` (runs `scripts/verify_all_proofs.sh` inside the digest-pinned `ghcr.io/nwnuyhs/rattle@sha256:311298f7...` container); [.github/workflows/verify-proofs.yml](.github/workflows/verify-proofs.yml) provides a `workflow_dispatch` full-from-source bootstrap job; `scales audit --sarif --spec <path>` emits SARIF 2.1.0 for GitHub Code Scanning.

```bash
# Download and verify standalone Linux x86-64 binaries from the latest release
curl -fsSLO https://github.com/adamm285-dev/rattle-scales/releases/latest/download/scales-native-linux-x86_64
curl -fsSLO https://github.com/adamm285-dev/rattle-scales/releases/latest/download/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt && chmod +x scales-native-linux-x86_64
./scales-native-linux-x86_64 plan .
./scales-native-linux-x86_64 audit-elf ./scales-native-linux-x86_64
./scales-native-linux-x86_64 audit-source core/src/lib.rt
```

Representative output on a clean workspace:

```text
[scales env-check] passed=True backend=wsl
  [PASS] toolchain: rattle=/root/src/rattle/rattle/build/rattle (source_bootstrap)
  [PASS] antt_core: /root/src/rattle/antt/target/release/antt-core
  [PASS] git_autocrlf: core.autocrlf is safe for AnTT LF parsing
  [PASS] antt_crlf: 0 .antt files contain U+000D carriage returns
[scales attest] verdict=VERIFIED schema=scales-attestation/v1
  - all static, policy, lockfile, ELF64, TOCTOU, and dual-kernel checks passed with 0 axioms and pure crates
```

## Where Formal Proofs Stop

In [examples/scales_showcase/](https://github.com/adamm285-dev/rattle-scales/tree/main/examples/scales_showcase), Case 2B passes `rattle contracts`, `rattle theorem`, `rattle typing`, and `antt-core --kernel both` with `0` crate axioms. A 63,736-byte x86-64 test harness still drains 1,500,001 tokens from the vault because the written `ensures` clause allowed a first-depositor inflation attack (`victim_shares = 0`).

![The 3-Layer Verification Boundary Matrix](https://raw.githubusercontent.com/adamm285-dev/rattle-scales/main/docs/assets/slide_boundary_matrix.jpg)

Scales v0.4 attacks weak specs on two fronts before human review:

```bash
# Inject operator flips + whole-body cheats (return 0, 1, false, None, Vec::new(), echo param)
# automatically pruning stale per-fn proof lemmas so Rattle must re-prove from scratch
scales audit --spec src/lib.rt --workspace . --deep-mutate --pr-table

# Machine-check whether a contract edit is a provable rewording or a silent weakening
scales diff old/src/lib.rt new/src/lib.rt --prove --old-workspace old/ --new-workspace new/
```

When a function's surface `ensures` clause stays identical while a helper definition in `specs/*.antt` or `proofs/Impls.antt` changes underneath it, `scales diff` flags `TRANSITIVE_SPEC_DRIFT` and exits non-zero rather than reporting `REWORDED`.

## Verification and Attestation Workflow

![The 5-Step Rattle Proof Audit Checklist](https://raw.githubusercontent.com/adamm285-dev/rattle-scales/main/docs/assets/slide_audit_checklist.jpg)

`scales attest --run-kernel --strict` separates what a workspace declares, what Scales observes on disk, and what the independent dual kernel (`antt-core --kernel both --hashes`) actually certifies. It emits a 5-state non-conflating verdict (`VERIFIED`, `CONDITIONAL`, `FAILED`, `UNCHECKED`, or `INCONCLUSIVE`) backed by ELF64 linkage/NX/W^X inspection (using pure Python on cross-platform `pip install` or delegating fail-closed to a locally installed/SHA-256-pinned 0-axiom `scales_cli` on Linux), source-to-artifact TOCTOU hashing, cache completeness and oldest-file mtime freshness checks, and `Scales.lock` toolchain pinning (`rattle_toolchain_sha256`, `checked_logic_sha256`, `antt_core_sha256`).

## CLI Reference (v0.4)

| Command | Purpose |
| :--- | :--- |
| `scales new <name> [--bin] [--rs]` | Scaffold a zero-Bazel Rattle crate (`--rs` creates a dual Cargo/Rattle layout). |
| `scales check \| build \| prove \| run` | Plan via proved `scales_core` and execute (`--strict-core`, `--locked`, `--frozen`, `--jobs N`, `--max-mem-gb`, `--stage1`, `--unproved-safe`). |
| `scales plan` | Print the verified `PURGE_CACHE` and `EXEC` plan without running commands. |
| `scales attest [--run-kernel] [--strict]` | Emit factored JSON attestation (`declared` / `observed` / `attested`) with ELF64, TOCTOU, axiom, policy, and dual-kernel checks. |
| `scales status [--run-kernel] [--strict]` | Compact JSON or terminal readiness summary over the same verification checks. |
| `scales env-check [--workspace <dir>]` | Preflight toolchain auto-detection (`~/.rattle`, `RATTLE_HOME`, PATH, WSL2), `core.autocrlf`, `.antt` CRLF scan, and lockfile pin health. |
| `scales diff <old> <new> [--prove]` | Machine-check contract inclusion via `rattle theorem --trial`, scrape solver counterexamples, and detect transitive AnTT spec drift. |
| `scales audit --spec <file> [options]` | Run Layer-A threat-model checks, `--mutate` / `--deep-mutate` with stale-proof pruning and `--pr-table`, or emit `--agent` Cold-Audit Packets. |
| `scales revise --crate <c> --reason <txt>` | Append a SHA-256 hash-chained `[[revisions]]` entry (including canonical clause snapshot) to `Scales.lock`. |
| `scales init-governance [--owner @team] [--write]` | Generate `CODEOWNERS` and CI workflow templates protecting `**/Scales.toml`, `Scales.lock`, and `specs/*.antt`. |
| `scales import-zip <pkg.zip> --dest <dir>` | Safely inspect and extract hostile `.zip` / `buzztail.json` archives (anti-zip-bomb, local-header parity, overlap rejection, origin isolation). |
| `scales fetch \| vendor \| cache` | Zero-checkout git blob export pinned to 40-char lowercase hex SHA (`git ls-tree` + `cat-file --batch`, zero hooks/smudge filters) and cache GC. |
| `scales tree \| lemmas \| impact` | Inspect dependency/I/O surface (`--io`), search `.antt` lemmas, or trace reverse-DAG blast radius. |
| `scales verify-gates` | Run the offline 16-check security regression suite (Trojan-Source bidi, `include!`, `dialect(Rust)`, origin isolation, zero-checkout git guards). |

## Architecture: How the Layers Touch Disk

Rattle's standard library does not expose `fork` or `execve`, and linking C or Python FFI voids end-to-end binary verification (`rattle/docs/THREAT_MODEL.md`). Scales splits into five clean layers:

| Layer | Path | Role and Verification Status |
| :--- | :--- | :--- |
| Verified Core & Wire CLI | [`core/`](https://github.com/adamm285-dev/rattle-scales/tree/main/core) | Pure `#[total]` `scales_core` (`38` `pub fn`s) plus end-to-end proved `scales_cli` (`306 KB` static-pie x86-64 ELF via `./bootstrap.sh` `rattle verdict -O3 --whole-program`, **0 crate axioms**, **0 foreign axioms**, `478,322` items verified by `antt-core --kernel both --hashes` + `1,413,462` items including `scales_cli.cache/Program.oantt`, zero `--unproved`). |
| Proved Shared & Standard Pack Crates | [`crates/`](https://github.com/adamm285-dev/rattle-scales/tree/main/crates) | Six reusable 0-axiom zero-FFI crates: `scales_manifest` (TOML/lockfile/stateful Rust+Rattle+AnTT lexer/vacuity-lint/contract-hash), `scales_audit` (ELF64 static/NX/W^X, strict ASCII `.verdict.axioms`, Trojan-Source/homoglyph/Layer-A scanner), `scales_fs` (TOCTOU-bounded Linux `std::fs` + `prlimit64`), `scales_u128`, FIPS 180-4 `scales_sha256`, Yellow Paper canonical `scales_eth_rlp`, plus `-O3 --whole-program` `std_pack_verify`. |
| Minimal-TCB Native Linux Runner | [`native/`](https://github.com/adamm285-dev/rattle-scales/tree/main/native) | Standalone `scales-native` (`1.6 MB` static-pie ELF passing its own `audit-elf`, zero Python on Linux) compiled via `./native/build_native.sh` `rattle verdict -O3 --whole-program --image` (`485,756` items dual-kernel checked + `1,421,338` items including `scales-native.cache/Program.oantt`, zero `--unproved`). Links 5 zero-FFI proved crates + proved `scales_native` with only **1 declared C axiom** (`native/c/spawn_shim.c::scales_spawn_wait`: `O_NOFOLLOW` write-sealed `memfd` + constant-time SHA-256 check before `fexecve`). Includes `plan`, `check`, `purge-plan`, `hash`, `audit-elf`, `audit-source`, and `exec`. |
| Host OS Runner & Policy | [`runner/`](https://github.com/adamm285-dev/rattle-scales/tree/main/runner) | Cross-platform bridge (`native`, `wsl`, `docker`), RAM-capped parallel DAG executor (`--jobs N`), hermetic compiler env (`LANG=C`, `LC_ALL=C`, `TZ=UTC`, relative paths), zero-checkout git export, origin isolation, `[policy] call_site_proof`, `[[revisions]]`, and factored attestation (optionally delegating ELF64 + Layer-A gates fail-closed to locally installed/SHA-256-pinned `scales_cli` on Linux). |
| Spec Auditor & Gate-D | [`sdcs_ext/`](https://github.com/adamm285-dev/rattle-scales/tree/main/sdcs_ext) | Gate-D AnTT error distiller (`--agent` / `--json`, tactic and lemma hints), contract-inclusion prover (`diff --prove`), semantic/whole-body mutation engine (`--deep-mutate`), and 4-axis Cold-Audit Packets. |

### Local Benchmarks (Ryzen 7 7800X3D, WSL2 Ubuntu 24.04)

All measurements below were run directly on local hardware (20 warm runs, median latency; zero GPU):

- **Native proved CLI vs. Python CLI subprocess (`306 KB` `scales_cli` ELF64 audit):** `scales-native audit-elf` median **`0.59 ms`** vs. fresh Python CLI subprocess (`audit_elf64_binary`) median **`53.62 ms`** (**91x faster** end-to-end CLI invocation); `scales-native audit-elf` self-audit (`1.6 MB` static-pie) **`1.13 ms`**; `scales_cli audit-elf64` (hex-framed stdio wire) **`3.20 ms`**; `scales-native plan` (`vault_ledger`) **`0.88 ms`**; `scales-native audit-source` (`core/src/lib.rt`) **`1.44 ms`**.
- **Pure compute throughput (`1,000,001` chained SHA-256 hashes, identical pure source):** Proved Rattle `verdict -O3 --whole-program` (`115 KB` ELF, 0 axioms, default `x86-64-v3`) median **`205.48 ms`** vs. `rustc 1.99.0-nightly -C opt-level=3` (`4.4 MB` ELF, default target) median **`300.17 ms`** (neither side used `-C target-cpu=native` or SHA-NI intrinsics; full logs in [docs/BREAK_LOG.md](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/BREAK_LOG.md)).

## Supply-Chain and Policy Guards

Remote crates imported via `scales fetch`, `scales vendor`, or `scales import-zip` are stamped with a remote origin receipt and verified fail-closed before every build. Remote manifests cannot declare `path = "..."` dependencies, `file://` URLs, or floating `branch`/`tag` refs, and `scales fetch` exports blobs directly from a bare repo (`git ls-tree` + `git cat-file --batch`) without ever invoking `git checkout`, hooks, or smudge filters.

Workspaces can also opt into call-site contract enforcement in `Scales.toml`:

```toml
[policy]
call_site_proof = "used_functional"   # off | used_functional | all
```

Under `used_functional`, every dependency function or method actually called by a workspace crate (including transitive crates, `use`-tree aliases, trait methods, and `.method()` calls) must carry a non-vacuous `ensures` clause.

## Testing and Caveats

Run the full offline test and lint suite from a local checkout:

```bash
python -m pytest
ruff check runner sdcs_ext tests
python -m runner.cli verify-gates
```

Three honest caveats to keep in mind before relying on a green build:

1. **Irreducible unproved boundary:** `scales_cli` is proved end-to-end with 0 axioms, and `scales-native` is a static-pie binary that proves 100% of its Rattle code across 6 crates with only **1 declared C axiom** (`native/c/spawn_shim.c::scales_spawn_wait`, required because upstream Rattle refuses `fork`/`execve`/`wait4`). The cross-platform Python host wrapper (`runner/` and `sdcs_ext/`, needed for Windows/WSL2, macOS/Docker, git/ZIP ingestion, and mutation/diff orchestration) remains unproved Python; on Linux it delegates ELF64 and Layer-A security checks fail-closed to a locally installed/SHA-256-pinned `scales_cli` when present (otherwise running pure-Python checks and recording `"proved_elf64_gate": false`).
2. `scales prove --strict-core` and `scales attest --run-kernel --strict` require a local `antt-core` binary and fresh `.contracts.cache`, `.theorem.cache`, and `.typing.cache` directories under `build/`. Without `--run-kernel`, offline checks never mint `VERIFIED`.
3. Upstream Rattle is an unmaintained research preview with real rough edges (including an AnTT `U+000D` CRLF lexer crash on Windows checkouts and a `PartPasses` ceiling on oversized functions). `scales env-check` catches CRLF files up front, and [SOUNDNESS.md](https://github.com/adamm285-dev/rattle-scales/blob/main/SOUNDNESS.md) documents every trust boundary in detail.

![A formal proof guarantees the binary obeys its written contract](https://raw.githubusercontent.com/adamm285-dev/rattle-scales/main/docs/assets/slide_proof_thesis.jpg)

## Documentation

- [Formal Soundness Scope & Threat Model (`SOUNDNESS.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/SOUNDNESS.md)
- [Verification Skill for Agents (`skills/check-proofs/SKILL.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/skills/check-proofs/SKILL.md)
- [Standalone Linux Binary Guide (`native/README.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/native/README.md)
- [Technical Write-Up (Web Edition)](https://adamm285-dev.github.io/rattle-scales/) / [Markdown (`docs/ARTICLE.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/ARTICLE.md)
- [Architecture (`docs/ARCHITECTURE.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/ARCHITECTURE.md)
- [Blueprint (`docs/BLUEPRINT.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/BLUEPRINT.md)
- [Ecosystem Recon (`docs/ECOSYSTEM_RECON.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/ECOSYSTEM_RECON.md)
- [Break Log (`docs/BREAK_LOG.md`)](https://github.com/adamm285-dev/rattle-scales/blob/main/docs/BREAK_LOG.md)
- [Multi-Crate Showcase (`examples/scales_showcase/`)](https://github.com/adamm285-dev/rattle-scales/tree/main/examples/scales_showcase)
- [License (Apache-2.0)](https://github.com/adamm285-dev/rattle-scales/blob/main/LICENSE)
