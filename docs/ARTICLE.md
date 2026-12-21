# I Built Cargo for Rattle, Then Tested Where Formal Proofs Stop

![5:2 dark editorial balance scale cover](assets/scales_article_cover_5x2.png)

Anthropic released Rattle with a formal proof assistant, a verified x86-64 machine model, and no package manager. Before writing anything serious in it, I read the threat model, saw that a stale build cache could admit a false proof, and built a zero-Bazel package manager in Rattle itself ([rattle-scales](https://github.com/adamm285-dev/rattle-scales)). Then I designed a deliberate vault stress test and ran the same pre-launch audit on a real Bitcoin block verifier, watching both clear zero-axiom proofs on code that still carried bugs the prover couldn't see.

The 30-second verdict after a full day of live builds: Anthropic's compiler and proof assistant are impressively fast, transparent about their own limits, and genuine fun to build with, though they're missing the packaging and cache-hygiene layer multi-crate projects require. More importantly, a machine-checked proof tells you the binary matches the contract, never that the contract matches reality.

Scope note: every measurement below comes from live builds on one Ryzen 7 7800X3D workstation inside WSL2 Ubuntu against Anthropic's December 17, 2026 preview at commit `3237c14`. If you want the controlled vault benchmark and the five-step verification checklist, jump straight to the lower half.

> **Update (`v0.4.0`, December 20, 2026):** The measurements below document the original December 19 `v0.1.0` launch build. In [`v0.4.0`](https://github.com/adamm285-dev/rattle-scales/releases/tag/v0.4.0), refactoring the command-builder function cleared the `PartPasses` typing ceiling: both `scales-core-linux-x86_64` (`306 KB` static-pie ELF, **0 axioms**, `478,322` dual-kernel items + `1,413,462` verdict items) and `scales-native-linux-x86_64` (`1.6 MB` static-pie ELF, **1 declared C axiom** `scales_spawn_wait`, `485,756` dual-kernel items + `1,421,338` verdict items) now compile end-to-end via `rattle verdict -O3 --whole-program`. See the [current README](https://github.com/adamm285-dev/rattle-scales#readme) and [SOUNDNESS.md](https://github.com/adamm285-dev/rattle-scales/blob/main/SOUNDNESS.md) for current receipts.

## Bootstrapping Rattle Without the Bazel Monorepo

Before running any code, I audited the upstream repository for telemetry, prebuilt artifacts, and hidden dependencies. Nothing questionable turned up. The tree holds zero prebuilt binaries and zero networking crates, and the proof assistant's Cargo workspace lists just four direct workspace dependencies: `libc`, `mimalloc`, `serde_json`, and `num-bigint`.

The five-stage self-hosting bootstrap finished in 2 hours, 19 minutes, and 24 seconds across 16 threads, well under the 4 to 6 hours estimated in the upstream README. At the end, the bootstrap script runs a byte-for-byte diff of Stage 4 against Stage 5 and prints a blunt verdict:

```text
Stages 4 and 5 are equal. The compiler is build/rattle, and no theorem covers it.
```

Everyday unproved builds fly. Compiling the bundled bank test program directly took 20 ms at 57 MiB peak memory. Under incremental mode, a one-line code change rebuilt in under 1 ms, confirming the sub-100 ms incremental claim on desktop hardware.

The friction starts the moment you step outside the monorepo. Rattle ships with no package manager, no lockfile, and a Bazel-only layout. Early community efforts like [rattle-pm](https://github.com/Zdgsd/rattle-pm) experiment with fetching git tags for standalone specs, yet there wasn't a clean way to resolve multi-crate dependency graphs, lock library order, and enforce cache safety outside Bazel.

## The Soundness Hole Documented in the Build Cache

Anthropic's own proof-assistant overview turns that missing packaging layer into a concrete security problem. Inside `antt/docs/overview.md`, the authors deserve real credit for stating plainly that "the cache is its weakest part" and that "stale yeses over a kept cache are known."

Their soundness record counts 31 historical cases where a false statement passed verification, and 21 of those came through the cache. Their threat model doc in `rattle/docs/THREAT_MODEL.md` spells out the exact hazard:

> "We have used an earlier fault of this kind to verify a false contract by running the prover's steps by hand."

Outside Bazel, any build script that runs the prover step by step can inherit a stale cache folder beside an output file and accept a broken proof. On top of that, Rattle tracks libraries by plain name, and library link order affects which custom axioms apply.

I didn't want a leaky Python wrapper pretending to be verified. Rattle's standard library doesn't have process-spawning syscalls yet, and linking C or Python FFI voids end-to-end binary verification. So I split the architecture cleanly. The planner brain lives in pure, total Rattle across 34 public functions proved with zero crate axioms, emitting a plain-text command plan over standard output. A small Python host runner handles OS execution, pinned git fetches, and workspace-bound transcript checks in 929 lines, backed by 622 lines for the optional mutation and audit-packet sidecar. Before exiting zero, the runner feeds its execution transcript right back into the planner (alongside the workspace frames) so the planner re-derives its own expected plan and verifies every step.

At the MIR theorem level, the planner library proves five invariants before touching disk: globally unique safe crate names and safe relative crate-root paths, an acyclic dependency graph in topological postorder, zero-trust axiom and foreign-code closure, an exact cache-purge directive before every proved step, and lockfile contract-hash continuity. The sort loop also breaks ties lexicographically in code for deterministic library order.

![Zero-FFI hybrid architecture separating the proved Rattle planner from the thin host runner](assets/fig1_zero_ffi_architecture.png)

## Where the Proofs Paid Off and Where They Hit a Wall

Rattle caught a real bug in my own planner code on the very first proof pass. While writing a UTF-8 byte scanner to flag vacuous top-level specs, I checked slice bounds with `pos + 2 < line.len()`. The prover rejected it on the spot for unsigned overflow on `pos + 2`. Rewriting the guard as `line.len() >= 3 && pos < line.len() - 2` fixed it.

Building a three-crate financial showcase surfaced a practical gap: Rattle doesn't have a 128-bit integer primitive. Standard vault math overflows 64-bit integers quickly at realistic token amounts. Rather than capping the demo to toy numbers, I wrote a verified 128-bit multiply-and-divide library in pure Rattle using 64-step restoring long division. Switching the wide multiplication helper from bitwise shifts to native division and modulo let the default tactic close it automatically. The long-division loop needed a 10-lemma arithmetic helper file (one inductive power-of-two lemma and nine algebraic helpers), and the whole six-function vault crate cleared theorem proving in 1.14 seconds.

Rattle's own MIR typing pass still hit an internal ceiling on the planner library even after both proof kernels verified every theorem. All 34 public functions in `scales_core` cleared contract checking and theorem proving with zero crate axioms (baseline 28-function measurement: 31.98 seconds for contracts and 30.91 seconds for theorem). Anthropic's separate proved kernel, compiled from source with zero elaborator, then rechecked all 446,363 items across both kernels and passed (baseline 444,878-item dual-kernel run: 8.19 seconds). Yet `rattle typing` still returned `PartPasses` false on the command-builder function, reporting that it had the most variables even after I split it into two helpers. My three financial demo crates cleared every stage down to a verified 133,800-byte static binary with zero crate axioms (442,533 items dual-kernel verified), while the planner's thin stdio wrapper still links unproved until that upstream typing limit lifts.

![Measured Rattle compile, proof, and dual-kernel timings versus peak RSS on Ryzen 7 7800X3D](assets/fig3_measured_timings_rss.png)

## Probing the Exact Boundary of Formal Proofs

Closing cache and axiom loopholes still leaves a deeper engineering boundary: a 100% proved contract can faithfully encode broken economics. The write-up [Three bugs in Anthropic's verified Rattle parser](https://modulovalue.com/blog/bugs-in-a-verified-parser/) demonstrated real bugs inside a formally proved parser where the spec drifted from intent, and Anthropic's own Rattle skill file warns directly:

> "A contract can be too weak and still prove. Cover each case of the result and the new state, then break the body on purpose and check that the build refuses it."

Trust checks stop smuggled axioms and silent contract weakening on a controlled benchmark suite. When a test dependency imported the excluded-middle axiom without allowlisting it, the prover exited 1 and named the axiom verbatim. When another dependency zeroed a payout field and weakened its postcondition so it still proved without adding any axioms, hashing the normalized contract tokens against the lockfile caught the semantic drift immediately: `1b0781f87f2f48b1` versus `b8fadb5f41aa4ac9`.

Automated contract mutation catches under-specified postconditions. My first benchmark vault checked total asset conservation and total share addition, deliberately omitting the exact share formula. It cleared theorem proving in 0.80 seconds, axiom-free. Then my mutator flipped `==` to `!=` on line 27, routing normal deposits onto the initial-deposit branch. The proof still passed. On a tightly specified addition control (`result ≡ p.a + p.b`), flipping `+` to `-` failed immediately with native counterexamples.

Formal proofs and mutation testing both stop when a flaw is written straight into the formula. In my second benchmark fixture, I tightened the vault's postcondition to pin down the exact integer-floor division while deliberately leaving out a nonzero-share guarantee:

```rust
ensures {
    (v.new.total_assets ≡ v.old.total_assets + assets)
        × (v.new.total_shares ≡ v.old.total_shares + result)
        × ((v.old.total_shares ≡ 0 → result ≡ assets)
            × (0 < v.old.total_shares → 0 < v.old.total_assets
                → result ≡ (assets * v.old.total_shares) / v.old.total_assets))
}
```

That tighter function cleared MIR verification in 3.33 seconds with no axioms, and now the mutator killed the `==` to `!=` flip. Then I executed it inside a separate unproved x86-64 test harness running a classic four-step first-depositor inflation trace: the attacker deposits 1 unit, donates 1,000,000 units straight to the vault, a victim deposits 500,000 units, and the attacker redeems one share.

```text
CASE2B_PROVED_DRAIN: victim_shares=0 attacker_payout=1500001
```

Because `0 < result` wasn't part of the contract, the prover verified the rounding-to-zero behavior as specified. Mutation couldn't flag it because the code matched the flawed formula. Catching it took handing the exported contract to a cold adversarial reviewer with zero warm author context and one mandate: hunt missing economic invariants.

![Empirical 3-layer verification boundary across Case 1A, 1B, 2A, 2B, and UMine jackpot-guard](assets/fig2_three_layer_boundary.png)

## What Pre-Launch Cold Review Caught on a Real Bitcoin Binary

Unlike the controlled vault benchmark, the second lesson came from production code I hadn't seeded with bugs. For my solo Bitcoin mining pool, I built an 84,352-byte static pre-hash coinbase verifier in Rattle that checks compact difficulty targets, block weight reserves, BIP34 block-height encoding, BIP141 witness commitments, and exact satoshi payout conservation before a job goes out.

The binary cleared full machine-code verification with zero axioms and zero open goals. Crucially, though, only three helper functions carried explicit postconditions: weight bounds, payout sum conservation, and witness prefix length. The three consensus-parsing functions were proved memory-safe, panic-free, and terminating, yet carried zero functional Bitcoin specifications.

A cold review before commit caught five real gaps the green machine-code verdict couldn't see. Three were live Bitcoin consensus mismatches: BIP34 signed minimal script-number encoding where `[0x01, 0x80]` passed for height 128, zero-shift compact difficulty targets, and latching on the first witness commitment output instead of Bitcoin's BIP141 last-output rule. The other two were trailing frame bytes and a stale prover cache directory left inside the git tree. All five were fixed, re-proved cleanly, and locked down with 14 audit regression tests inside a 60-test passing suite before anything shipped.

## How to Tell If a Rattle Proof Actually Means Anything

If you're auditing a Rattle crate or testing formal verification on your own machine, five concrete checks separate real assurance from formal-verification theater:

1. Purge every cache folder beside the output before each contracts, theorem, typing, and verdict step, or pass `--no-cache`. Don't trust a warm cache for a verdict of record.
2. Recheck finished cache directories through Anthropic's separate proved kernel using `antt-core --kernel both` with an explicit `--allow-axioms` allowlist so the 410,000-line elaborator sits outside your trust chain.
3. Inspect emitted axiom files across the whole transitive dependency graph, and pin normalized contract token hashes in a lockfile so a dependency can't weaken its guarantees without breaking the build.
4. Mutate operators and branch conditions inside function bodies and rerun theorem checking. Any surviving mutant exposes a contract too weak to constrain its implementation.
5. Hand the exported contracts to a fresh reviewer who never saw your implementation reasoning, and ask for valid inputs that satisfy every postcondition while breaking domain reality. Flag any function that only proves memory safety without a functional spec.

Anthropic built something rare in Rattle: a fast, open, unusually candid testbed for machine-checked systems code. Two open questions will decide if a verified package layer grows into a real ecosystem: will Anthropic lift Rattle's MIR typing limit on multi-step functions, and will engineers outside systems and finance actually maintain loop invariants for everyday software?

## Appendix: Reproducibility and References

All runs executed on December 19, 2026 on one Ryzen 7 7800X3D workstation in WSL2 Ubuntu 24.04 (48 GB WSL2 cap out of 64 GB RAM) against upstream [anthropics/rattle](https://github.com/anthropics/rattle) at commit `3237c14` (`build/rattle` SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`). Full per-crate commands, memory peaks, and build logs live in [docs/BREAK_LOG.md](BREAK_LOG.md) inside [adamm285-dev/rattle-scales](https://github.com/adamm285-dev/rattle-scales).

Proof-scope notes: both controlled vault fixtures cleared MIR verification with zero axioms while the four-step drain executed in a separate unproved 63,736-byte harness; dual-kernel checks via `antt-core` reported no crate-level axioms above the two built-in classical logic axioms used by Rattle's base Linux logic cache (`Prim.Axiom.ac` and `Prim.Axiom.lem`).

References: [anthropics/rattle](https://github.com/anthropics/rattle), [Three bugs in Anthropic's verified Rattle parser](https://modulovalue.com/blog/bugs-in-a-verified-parser/), and [Zdgsd/rattle-pm](https://github.com/Zdgsd/rattle-pm). Source code, proofs, and tests live at [github.com/adamm285-dev/rattle-scales](https://github.com/adamm285-dev/rattle-scales); formal-methods and Rust compiler engineers are welcome to pull it and try to break the invariants, cache-purge proof, or mutation rules.
