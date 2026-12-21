#!/usr/bin/env bash
# Auditable zero-Bazel bootstrap for Scales core/ (`scales_core` + `scales_manifest` +
# `scales_audit` + `scales_cli` proved end-to-end via `rattle verdict -O3 --whole-program`
# and re-checked by `antt-core --kernel both --hashes` with 0 crate axioms and 0 C FFI).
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
THREADS="${SCALES_THREADS:-8}"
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

# Rewrite only relative bazel-bin/ and bazel-out/k8-fastbuild/bin/ tokens without globbing or double-prefixing
read -r -a RAW_LOGIC_ARR <<< "$LOGIC_ARGS"
LOGIC_ARR=()
LIN_ARR=()
for tok in "${RAW_LOGIC_ARR[@]}"; do
  if [[ "$tok" == bazel-bin/* ]]; then
    resolved="$BBIN/${tok#bazel-bin/}"
  elif [[ "$tok" == bazel-out/k8-fastbuild/bin/* ]]; then
    resolved="$BBIN/${tok#bazel-out/k8-fastbuild/bin/}"
  else
    resolved="$tok"
  fi
  LOGIC_ARR+=("$resolved")
  if [[ "$resolved" == "$BBIN/bazel/checked_logic" ]]; then
    LIN_ARR+=("$BBIN/bazel/checked_linux_logic")
  elif [[ "$resolved" == "$BBIN/bazel/logic.hashes" ]]; then
    LIN_ARR+=("$BBIN/bazel/linux_logic.hashes")
  else
    LIN_ARR+=("$resolved")
  fi
done
LIN_ARR+=(--logic "RattleLinuxHost=logic/linux/host/src")

if [ -z "${EXEC_ROOT:-}" ]; then
  if command -v bazel >/dev/null 2>&1; then
    EXEC_ROOT="$(cd "$RATTLE_REPO" && bazel info execution_root)"
  else
    EXEC_ROOT="$RATTLE_REPO"
  fi
fi

LIBS="core os global access heap alloc std"
STD_IF=()
STD_CG=()
STD_CT=()
STD_CT_CACHES=()
STD_CT_TH_CACHES=()
for c in $LIBS; do
  STD_IF+=(--interface "$LIB/$c/$c.rti")
  STD_CG+=(--codegen-interface "$LIB/$c/$c.rtc")
  STD_CT+=(--contracts "$LIB/$c/$c.contracts")
  STD_CT_CACHES+=("$LIB/$c/$c.contracts.cache")
  STD_CT_TH_CACHES+=("$LIB/$c/$c.contracts.cache" "$LIB/$c/$c.theorem.cache")
done

VLIBS="core access global os heap alloc std"
STD_TY=()
STD_BD=()
for c in $VLIBS; do
  STD_TY+=("$LIB/$c/$c.theorem")
  STD_BD+=(--bodies "$LIB/$c/$c.rtb")
done

echo "[1/7] Proving scales_core (core/src/lib.rt, 0 axioms)..."
"$RATTLE_BIN" interface --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_core.rtc" --output "$OUT_ABS/scales_core.rti" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_core.rtg" --output "$OUT_ABS/scales_core.rtb" \
  "$REPO_ROOT/core/src/lib.rt"
rm -rf -- "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_core \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --antt "Lib.antt=$REPO_ROOT/core/specs/Lib.antt" \
    --untracked --output "$OUT_ABS/scales_core.contracts" "$REPO_ROOT/core/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_core \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" \
    --antt "Lib.antt=$REPO_ROOT/core/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/core/proofs/Invariants.antt" \
    --antt "CoreProofs.antt=$REPO_ROOT/core/proofs/CoreProofs.antt" \
    --output "$OUT_ABS/scales_core.theorem" "$REPO_ROOT/core/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_core \
    "${LOGIC_ARR[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" "$OUT_ABS/scales_core.theorem" \
    --output "$OUT_ABS/scales_core.typing"
)

echo "[2/7] Proving scales_manifest (crates/manifest/src/lib.rt, 0 axioms)..."
"$RATTLE_BIN" interface --crate-name scales_manifest \
  "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
  "${STD_CG[@]}" --codegen-interface "$OUT_ABS/scales_core.rtc" \
  --codegen-output "$OUT_ABS/scales_manifest.rtc" --output "$OUT_ABS/scales_manifest.rti" \
  "$REPO_ROOT/crates/manifest/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_manifest \
  "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
  "${STD_CG[@]}" --codegen-interface "$OUT_ABS/scales_core.rtc" \
  --export-output "$OUT_ABS/scales_manifest.rtg" --output "$OUT_ABS/scales_manifest.rtb" \
  "$REPO_ROOT/crates/manifest/src/lib.rt"
rm -rf -- "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" \
    --untracked --output "$OUT_ABS/scales_manifest.contracts" "$REPO_ROOT/crates/manifest/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" \
    --contracts "$OUT_ABS/scales_manifest.contracts" \
    --antt "Lib.antt=$REPO_ROOT/crates/manifest/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/crates/manifest/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_manifest.theorem" "$REPO_ROOT/crates/manifest/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" \
    --contracts "$OUT_ABS/scales_manifest.contracts" "$OUT_ABS/scales_manifest.theorem" \
    --output "$OUT_ABS/scales_manifest.typing"
)

echo "[3/7] Proving scales_audit (crates/audit/src/lib.rt, 0 axioms)..."
"$RATTLE_BIN" interface --crate-name scales_audit \
  "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_manifest.rti" \
  "${STD_CG[@]}" --codegen-interface "$OUT_ABS/scales_core.rtc" --codegen-interface "$OUT_ABS/scales_manifest.rtc" \
  --codegen-output "$OUT_ABS/scales_audit.rtc" --output "$OUT_ABS/scales_audit.rti" \
  "$REPO_ROOT/crates/audit/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_audit \
  "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_manifest.rti" \
  "${STD_CG[@]}" --codegen-interface "$OUT_ABS/scales_core.rtc" --codegen-interface "$OUT_ABS/scales_manifest.rtc" \
  --export-output "$OUT_ABS/scales_audit.rtg" --output "$OUT_ABS/scales_audit.rtb" \
  "$REPO_ROOT/crates/audit/src/lib.rt"
rm -rf -- "$OUT_ABS/scales_audit.contracts.cache" "$OUT_ABS/scales_audit.theorem.cache" "$OUT_ABS/scales_audit.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_audit \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_manifest.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" \
    --untracked --output "$OUT_ABS/scales_audit.contracts" "$REPO_ROOT/crates/audit/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_audit \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_manifest.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" \
    --contracts "$OUT_ABS/scales_audit.contracts" \
    --antt "Lib.antt=$REPO_ROOT/crates/audit/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/crates/audit/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_audit.theorem" "$REPO_ROOT/crates/audit/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_audit \
    "${LOGIC_ARR[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" \
    --contracts "$OUT_ABS/scales_audit.contracts" "$OUT_ABS/scales_audit.theorem" \
    --output "$OUT_ABS/scales_audit.typing"
)

echo "[4/7] Proving scales_cli (core/src/main.rt, 0 axioms)..."
CLI_DEP_IF=(--interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_manifest.rti" --interface "$OUT_ABS/scales_audit.rti")
CLI_DEP_CG=(--codegen-interface "$OUT_ABS/scales_core.rtc" --codegen-interface "$OUT_ABS/scales_manifest.rtc" --codegen-interface "$OUT_ABS/scales_audit.rtc")
CLI_DEP_CT=(--contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" --contracts "$OUT_ABS/scales_audit.contracts")
CLI_DEP_BD=(--bodies "$OUT_ABS/scales_core.rtb" --bodies "$OUT_ABS/scales_manifest.rtb" --bodies "$OUT_ABS/scales_audit.rtb")
CLI_DEP_TY=("$OUT_ABS/scales_core.typing" "$OUT_ABS/scales_manifest.typing" "$OUT_ABS/scales_audit.typing")

"$RATTLE_BIN" interface --crate-name scales_cli \
  "${STD_IF[@]}" "${CLI_DEP_IF[@]}" "${STD_CG[@]}" "${CLI_DEP_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_cli.rtc" --output "$OUT_ABS/scales_cli.rti" \
  "$REPO_ROOT/core/src/main.rt"
"$RATTLE_BIN" bodies --crate-name scales_cli \
  "${STD_IF[@]}" "${CLI_DEP_IF[@]}" "${STD_CG[@]}" "${CLI_DEP_CG[@]}" \
  --export-output "$OUT_ABS/scales_cli.rtg" --output "$OUT_ABS/scales_cli.rtb" \
  "$REPO_ROOT/core/src/main.rt"
rm -rf -- "$OUT_ABS/scales_cli.contracts.cache" "$OUT_ABS/scales_cli.theorem.cache" "$OUT_ABS/scales_cli.cache" "$OUT_ABS/scales_cli" "$OUT_ABS/scales_cli.axioms" "$OUT_ABS/scales_cli.verdict.axioms"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_cli \
    "${LIN_ARR[@]}" "${STD_IF[@]}" "${CLI_DEP_IF[@]}" "${STD_CT[@]}" "${CLI_DEP_CT[@]}" \
    --untracked --output "$OUT_ABS/scales_cli.contracts" "$REPO_ROOT/core/src/main.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_cli \
    "${LIN_ARR[@]}" "${STD_IF[@]}" "${CLI_DEP_IF[@]}" "${STD_CT[@]}" "${CLI_DEP_CT[@]}" \
    --contracts "$OUT_ABS/scales_cli.contracts" \
    --antt "Lib.antt=$REPO_ROOT/core/cli_proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/core/cli_proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_cli.theorem" "$REPO_ROOT/core/src/main.rt"
)

echo "[5/7] Compiling end-to-end verified scales_cli ELF64 via rattle verdict -O3 --whole-program (0 axioms)..."
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" verdict -O3 --whole-program --crate-name scales_cli \
    "${LIN_ARR[@]}" "${STD_BD[@]}" "${CLI_DEP_BD[@]}" --bodies "$OUT_ABS/scales_cli.rtb" \
    "${STD_TY[@]}" "${CLI_DEP_TY[@]}" "$OUT_ABS/scales_cli.theorem" \
    --output "$OUT_ABS/scales_cli"
)
chmod +x "$OUT_ABS/scales_cli"
if [ -f "$OUT_ABS/scales_cli.axioms" ] || [ -f "$OUT_ABS/scales_cli.verdict.axioms" ]; then
  echo "bootstrap.sh: ERROR unexpected axioms emitted for scales_cli:" >&2
  cat "$OUT_ABS/scales_cli.axioms" "$OUT_ABS/scales_cli.verdict.axioms" 2>/dev/null >&2 || true
  exit 1
fi

echo "[6/7] Independent kernel verification via antt-core (--kernel both crates + --kernel new full verdict Program.oantt)..."
DUAL_STATUS="dual-kernel checked + verdict Program.oantt verified"
if [ -x "$ANTT_CORE_BIN" ]; then
  "$ANTT_CORE_BIN" --kernel both --hashes --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j "$THREADS" \
    "$BBIN/bazel/checked_linux_logic" \
    "${STD_CT_CACHES[@]}" \
    "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache" \
    "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache" \
    "$OUT_ABS/scales_audit.contracts.cache" "$OUT_ABS/scales_audit.theorem.cache" "$OUT_ABS/scales_audit.typing.cache" \
    "$OUT_ABS/scales_cli.contracts.cache" "$OUT_ABS/scales_cli.theorem.cache"
  "$ANTT_CORE_BIN" --kernel new --hashes --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j "$THREADS" \
    "$BBIN/bazel/checked_linux_logic" \
    "${STD_CT_TH_CACHES[@]}" \
    "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache" \
    "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache" \
    "$OUT_ABS/scales_audit.contracts.cache" "$OUT_ABS/scales_audit.theorem.cache" "$OUT_ABS/scales_audit.typing.cache" \
    "$OUT_ABS/scales_cli.contracts.cache" "$OUT_ABS/scales_cli.theorem.cache" \
    "$OUT_ABS/scales_cli.cache"
elif [ "${SKIP_ANTT_CORE:-0}" = "1" ]; then
  echo "bootstrap.sh: SKIP_ANTT_CORE=1 set; skipping dual-kernel re-check." >&2
  DUAL_STATUS="dual-kernel SKIPPED"
else
  echo "bootstrap.sh: antt-core not found or not executable at $ANTT_CORE_BIN (set SKIP_ANTT_CORE=1 to explicitly skip)." >&2
  exit 1
fi

echo "[7/7] Self-hosting check on real showcase workspace..."
(
  cd "$REPO_ROOT/examples/scales_showcase/trace_cli"
  PYTHONPATH="$REPO_ROOT" SCALES_BACKEND=native SCALES_CORE_BIN="$OUT_ABS/scales_cli" \
    python3 -m runner.cli check
)
echo "bootstrap.sh: OK (scales_core + scales_manifest + scales_audit + scales_cli end-to-end verdict -O3 proved, 0 axioms, $DUAL_STATUS)."
