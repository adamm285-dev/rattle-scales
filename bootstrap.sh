#!/bin/sh
# Auditable zero-Bazel POSIX bootstrap for Scales core/ (pure #[total] Rattle + AnTT).
# Note: Pass LOGIC_ARGS / STD_IF / STD_CG / STD_CT from your Rattle checkout if not using Bazel defaults.
set -eu

RATTLE_BIN="${RATTLE_BIN:-/root/src/rattle/rattle/build/rattle}"
OUT_DIR="${OUT_DIR:-core/build}"
mkdir -p "$OUT_DIR"

if [ ! -x "$RATTLE_BIN" ]; then
  echo "bootstrap.sh: rattle binary not found or not executable at $RATTLE_BIN" >&2
  exit 1
fi

echo "[1/6] Compiling scales_core library (lib.rt) & binary (main.rt) interfaces/bodies..."
"$RATTLE_BIN" interface --crate-name scales_core --codegen-output "$OUT_DIR/scales_core.rtc" --output "$OUT_DIR/scales_core.rti" core/src/lib.rt
"$RATTLE_BIN" bodies --crate-name scales_core --export-output "$OUT_DIR/scales_core.rtg" --output "$OUT_DIR/scales_core.rtb" core/src/lib.rt
"$RATTLE_BIN" interface --crate-name scales_cli --interface "$OUT_DIR/scales_core.rti" --codegen-interface "$OUT_DIR/scales_core.rtc" --codegen-output "$OUT_DIR/scales_cli.rtc" --output "$OUT_DIR/scales_cli.rti" core/src/main.rt
"$RATTLE_BIN" bodies --crate-name scales_cli --interface "$OUT_DIR/scales_core.rti" --codegen-interface "$OUT_DIR/scales_core.rtc" --export-output "$OUT_DIR/scales_cli.rtg" --output "$OUT_DIR/scales_cli.rtb" core/src/main.rt

echo "[2/6] Purging stale caches and proving scales_core contracts, theorem, and typing..."
rm -rf -- "$OUT_DIR/scales_core.contracts.cache" "$OUT_DIR/scales_core.theorem.cache" "$OUT_DIR/scales_core.typing.cache"
"$RATTLE_BIN" contracts --crate-name scales_core --untracked --output "$OUT_DIR/scales_core.contracts" core/src/lib.rt
"$RATTLE_BIN" theorem --crate-name scales_core --contracts "$OUT_DIR/scales_core.contracts" --output "$OUT_DIR/scales_core.theorem" core/src/lib.rt
"$RATTLE_BIN" typing --crate-name scales_core --contracts "$OUT_DIR/scales_core.contracts" "$OUT_DIR/scales_core.theorem" --output "$OUT_DIR/scales_core.typing"

echo "[3/6] Purging stale caches and proving scales_cli contracts and theorem..."
rm -rf -- "$OUT_DIR/scales_cli.contracts.cache" "$OUT_DIR/scales_cli.theorem.cache"
"$RATTLE_BIN" contracts --crate-name scales_cli --interface "$OUT_DIR/scales_core.rti" --contracts "$OUT_DIR/scales_core.contracts" --untracked --output "$OUT_DIR/scales_cli.contracts" core/src/main.rt
"$RATTLE_BIN" theorem --crate-name scales_cli --interface "$OUT_DIR/scales_core.rti" --contracts "$OUT_DIR/scales_cli.contracts" --output "$OUT_DIR/scales_cli.theorem" core/src/main.rt

echo "[4/6] Purging verdict cache and producing whole-program verdict..."
rm -rf -- "$OUT_DIR/scales_core.cache"
"$RATTLE_BIN" verdict --crate-name scales_cli --bodies "$OUT_DIR/scales_core.rtb" --bodies "$OUT_DIR/scales_cli.rtb" "$OUT_DIR/scales_core.typing" "$OUT_DIR/scales_cli.theorem" --output "$OUT_DIR/scales_core"

echo "[5/6] Verifying zero verdict axioms (no non-empty .verdict.axioms file)..."
if [ -s "$OUT_DIR/scales_core.verdict.axioms" ]; then
  echo "bootstrap.sh: ERROR: non-empty .verdict.axioms detected!" >&2
  cat "$OUT_DIR/scales_core.verdict.axioms" >&2
  exit 1
fi

echo "[6/6] Self-hosting check on real showcase workspace..."
(cd examples/scales_showcase/trace_cli && SCALES_CORE_BIN="../../../$OUT_DIR/scales_core" python3 -m runner.cli check)
echo "bootstrap.sh: OK (0 axioms, self-hosted)."
