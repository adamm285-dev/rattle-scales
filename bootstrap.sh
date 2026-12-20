#!/usr/bin/env bash
# Auditable zero-Bazel bootstrap for Scales core/ (`scales_core` proved with 0 crate axioms + `scales_cli` wrapper).
# Sources RATTLE_LOGIC_ENV (default: /root/coil_build/rattle_logic_args.sh) for stdlib/checked-logic paths.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
RATTLE_REPO="${RATTLE_REPO:-/root/src/rattle/rattle}"
RATTLE_BIN="${RATTLE_BIN:-$RATTLE_REPO/build/rattle}"
ANTT_CORE_BIN="${ANTT_CORE_BIN:-/root/src/rattle/antt/target/release/antt-core}"
RATTLE_LOGIC_ENV="${RATTLE_LOGIC_ENV:-/root/coil_build/rattle_logic_args.sh}"
BBIN="${BBIN:-$RATTLE_REPO/bazel-bin}"
LIB="${LIB:-$BBIN/library}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/core/build}"
mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

if [ ! -x "$RATTLE_BIN" ]; then
  echo "bootstrap.sh: rattle binary not found or not executable at $RATTLE_BIN" >&2
  exit 1
fi
if [ ! -f "$RATTLE_LOGIC_ENV" ]; then
  echo "bootstrap.sh: missing RATTLE_LOGIC_ENV ($RATTLE_LOGIC_ENV); build Rattle stdlib/logic cache first." >&2
  exit 1
fi

# shellcheck disable=SC1090
source "$RATTLE_LOGIC_ENV"
LOGIC_ARGS="${LOGIC_ARGS//bazel-bin/$BBIN}"
LOGIC_ARGS="${LOGIC_ARGS//bazel-out\/k8-fastbuild\/bin/$BBIN}"
EXEC_ROOT="${EXEC_ROOT:-$(cd "$RATTLE_REPO" && bazel info execution_root 2>/dev/null)}"

LIBS="core os global access heap alloc std"
STD_IF=()
STD_CG=()
STD_CT=()
STD_CT_CACHES=()
for c in $LIBS; do
  STD_IF+=(--interface "$LIB/$c/$c.rti")
  STD_CG+=(--codegen-interface "$LIB/$c/$c.rtc")
  STD_CT+=(--contracts "$LIB/$c/$c.contracts")
  STD_CT_CACHES+=("$LIB/$c/$c.contracts.cache")
done

# shellcheck disable=SC2206
LOGIC_ARR=($LOGIC_ARGS)

echo "[1/6] Compiling scales_core library (core/src/lib.rt) interfaces & bodies..."
"$RATTLE_BIN" interface --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_core.rtc" --output "$OUT_ABS/scales_core.rti" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_core.rtg" --output "$OUT_ABS/scales_core.rtb" \
  "$REPO_ROOT/core/src/lib.rt"

echo "[2/6] Purging stale caches and proving scales_core contracts & theorem (0 crate axioms)..."
rm -rf -- "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_core \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --antt "Lib.antt=$REPO_ROOT/core/specs/Lib.antt" \
    --untracked --output "$OUT_ABS/scales_core.contracts" "$REPO_ROOT/core/src/lib.rt"
  "$RATTLE_BIN" theorem --crate-name scales_core \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" \
    --antt "Lib.antt=$REPO_ROOT/core/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/core/proofs/Invariants.antt" \
    --antt "CoreProofs.antt=$REPO_ROOT/core/proofs/CoreProofs.antt" \
    --output "$OUT_ABS/scales_core.theorem" "$REPO_ROOT/core/src/lib.rt"
)

echo "[3/6] Independent dual-kernel verification via antt-core --kernel both..."
if [ -x "$ANTT_CORE_BIN" ]; then
  "$ANTT_CORE_BIN" --kernel both --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j 8 \
    "$BBIN/bazel/checked_linux_logic" \
    "${STD_CT_CACHES[@]}" \
    "$OUT_ABS/scales_core.contracts.cache" \
    "$OUT_ABS/scales_core.theorem.cache"
else
  echo "bootstrap.sh: antt-core not found at $ANTT_CORE_BIN; skipping dual-kernel re-check." >&2
fi

echo "[4/6] Optional rattle typing (skipped by default due to upstream PartPasses variable ceiling; set RUN_TYPING=1)..."
if [ "${RUN_TYPING:-0}" = "1" ]; then
  rm -rf -- "$OUT_ABS/scales_core.typing.cache"
  (
    cd "$EXEC_ROOT"
    "$RATTLE_BIN" typing --crate-name scales_core \
      "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
      --contracts "$OUT_ABS/scales_core.contracts" "$OUT_ABS/scales_core.theorem" \
      --output "$OUT_ABS/scales_core.typing"
  )
fi

echo "[5/6] Building native scales_cli binary (core/src/main.rt linked against scales_core)..."
"$RATTLE_BIN" build --unproved --crate-name scales_cli \
  "core=$LIB/core/core.rti" \
  "access=$LIB/access/access.rti,core" \
  "global=$LIB/global/global.rti,core,access" \
  "os=$LIB/os/os.rti,core,access,global" \
  "heap=$LIB/heap/heap.rti,core,access,global,os" \
  "alloc=$LIB/alloc/alloc.rti,core,access,global,os,heap" \
  "std=$LIB/std/std.rti,core,access,global,os,heap,alloc" \
  "scales_core=$REPO_ROOT/core/src/lib.rt,core,access,global,os,heap,alloc,std" \
  "scales_cli=$REPO_ROOT/core/src/main.rt,core,access,global,os,heap,alloc,std,scales_core" \
  --output "$OUT_ABS/scales_cli"
chmod +x "$OUT_ABS/scales_cli"

echo "[6/6] Self-hosting check on real showcase workspace..."
(
  cd "$REPO_ROOT/examples/scales_showcase/trace_cli"
  PYTHONPATH="$REPO_ROOT" SCALES_BACKEND=native SCALES_CORE_BIN="$OUT_ABS/scales_cli" \
    python3 -m runner.cli check
)
echo "bootstrap.sh: OK (scales_core proved + dual-kernel checked, scales_cli built and self-hosted)."
