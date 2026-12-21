#!/usr/bin/env bash
# Reproducible zero-cache proof verification for Scales core + 3 showcase crates
# against an official anthropics/rattle source checkout.
# Usage:
#   RATTLE_SRC=/path/to/official/rattle ./scripts/verify_all_proofs.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RATTLE_SRC="${RATTLE_SRC:-/root/src/rattle}"
R="${RATTLE_BIN:-$RATTLE_SRC/rattle/build/rattle}"
AC="${ANTT_CORE_BIN:-$RATTLE_SRC/antt/target/release/antt-core}"
B="${RATTLE_BAZEL_BIN:-$RATTLE_SRC/rattle/bazel-bin}"

if [ -n "${WORK_DIR:-}" ]; then
  mkdir -p "$WORK_DIR"
else
  WORK_DIR="$(mktemp -d /tmp/scales_verify_XXXXXX)"
  trap 'rm -rf "$WORK_DIR"' EXIT
fi

for bin in "$R" "$AC"; do
  if [ ! -x "$bin" ]; then
    echo "ERROR: required official binary not found or not executable: $bin" >&2
    exit 1
  fi
done

echo "=== Toolchain Provenance ==="
echo "RATTLE_SRC=$RATTLE_SRC"
git -C "$RATTLE_SRC" rev-parse HEAD 2>/dev/null | sed 's/^/RATTLE_GIT_HEAD=/' || true
sha256sum "$R" "$AC"

# Auto-derive the logic tree from RATTLE_SRC if RATTLE_LOGIC_TREE is not provided.
if [ -n "${RATTLE_LOGIC_TREE:-}" ] && [ -d "$RATTLE_LOGIC_TREE" ]; then
  LOGIC_TREE="$RATTLE_LOGIC_TREE"
else
  LOGIC_TREE="$WORK_DIR/logic_tree"
  mkdir -p "$LOGIC_TREE"
  for d in "$RATTLE_SRC/rattle/logic"/*; do
    [ -d "$d" ] && ln -s "$d" "$LOGIC_TREE/$(basename "$d")"
  done
  CALL_TABLE_DIR=$(find "$RATTLE_SRC/rattle" "${HOME}/.cache/bazel" -maxdepth 6 -type d -name "src" -path "*call_table*" 2>/dev/null | sort | head -n 1 || true)
  if [ -n "$CALL_TABLE_DIR" ] && [ ! -e "$LOGIC_TREE/RattleCallTable" ]; then
    ln -s "$CALL_TABLE_DIR" "$LOGIC_TREE/RattleCallTable"
  fi
fi

for req in "$B/bazel/logic.hashes" "$B/bazel/linux_logic.hashes" "$B/bazel/checked_linux_logic"; do
  if [ ! -e "$req" ]; then
    echo "ERROR: missing required official Rattle logic artifact: $req" >&2
    exit 1
  fi
done

LOGIC_ARGS=(--logic-hashes "$B/bazel/logic.hashes")
while read -r name _rest || [ -n "${name:-}" ]; do
  [ -n "$name" ] && LOGIC_ARGS+=(--logic "$name=$LOGIC_TREE/$name")
done < "$B/bazel/logic.hashes"

LINUX_LOGIC_ARGS=(--logic-hashes "$B/bazel/linux_logic.hashes")
while read -r name _rest || [ -n "${name:-}" ]; do
  [ -n "$name" ] && LINUX_LOGIC_ARGS+=(--logic "$name=$LOGIC_TREE/$name")
done < "$B/bazel/linux_logic.hashes"

STD_CRATES=(core os access heap global alloc std)
STD_IF=()
STD_CT=()
STD_TY_CT=()
STD_TH=()
STD_ANTT_CACHES=()
for c in "${STD_CRATES[@]}"; do
  STD_IF+=(--interface "$B/library/$c/$c.rti" --codegen-interface "$B/library/$c/$c.rtc")
  STD_CT+=(--interface "$B/library/$c/$c.rti" --contracts "$B/library/$c/$c.contracts")
  STD_TY_CT+=(--contracts "$B/library/$c/$c.contracts")
  [ -f "$B/library/$c/$c.theorem" ] && STD_TH+=("$B/library/$c/$c.theorem")
  STD_ANTT_CACHES+=("$B/library/$c/$c.contracts.cache")
done

echo "=== [1/5] vault_ledger ==="
VL="$WORK_DIR/vault_ledger"
mkdir -p "$VL"
"$R" interface --crate-name vault_ledger "$REPO_ROOT/examples/scales_showcase/vault_ledger/src/lib.rt" "${STD_IF[@]}" --output "$VL/vl.rti" --codegen-output "$VL/vl.rtc"
"$R" bodies --crate-name vault_ledger "$REPO_ROOT/examples/scales_showcase/vault_ledger/src/lib.rt" "${STD_IF[@]}" --output "$VL/vl.rtb"
"$R" contracts --crate-name vault_ledger "$REPO_ROOT/examples/scales_showcase/vault_ledger/src/lib.rt" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/examples/scales_showcase/vault_ledger/specs/Lib.antt" --untracked --output "$VL/vl.contracts"
"$R" theorem --crate-name vault_ledger "$REPO_ROOT/examples/scales_showcase/vault_ledger/src/lib.rt" --contracts "$VL/vl.contracts" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/examples/scales_showcase/vault_ledger/proofs/Lib.antt" --antt Invariants.antt="$REPO_ROOT/examples/scales_showcase/vault_ledger/proofs/Invariants.antt" --antt MulDiv.antt="$REPO_ROOT/examples/scales_showcase/vault_ledger/proofs/MulDiv.antt" --output "$VL/vl.theorem"
"$R" typing --crate-name vault_ledger "$VL/vl.theorem" --contracts "$VL/vl.contracts" "${STD_TY_CT[@]}" "${LOGIC_ARGS[@]}" --output "$VL/vl.typing"

echo "=== [2/5] bridge_codec ==="
BC="$WORK_DIR/bridge_codec"
mkdir -p "$BC"
"$R" interface --crate-name bridge_codec "$REPO_ROOT/examples/scales_showcase/bridge_codec/src/lib.rt" "${STD_IF[@]}" --output "$BC/bc.rti" --codegen-output "$BC/bc.rtc"
"$R" bodies --crate-name bridge_codec "$REPO_ROOT/examples/scales_showcase/bridge_codec/src/lib.rt" "${STD_IF[@]}" --output "$BC/bc.rtb"
"$R" contracts --crate-name bridge_codec "$REPO_ROOT/examples/scales_showcase/bridge_codec/src/lib.rt" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/examples/scales_showcase/bridge_codec/specs/Lib.antt" --untracked --output "$BC/bc.contracts"
"$R" theorem --crate-name bridge_codec "$REPO_ROOT/examples/scales_showcase/bridge_codec/src/lib.rt" --contracts "$BC/bc.contracts" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/examples/scales_showcase/bridge_codec/proofs/Lib.antt" --antt Invariants.antt="$REPO_ROOT/examples/scales_showcase/bridge_codec/proofs/Invariants.antt" --antt Replay.antt="$REPO_ROOT/examples/scales_showcase/bridge_codec/proofs/Replay.antt" --output "$BC/bc.theorem"
"$R" typing --crate-name bridge_codec "$BC/bc.theorem" --contracts "$BC/bc.contracts" "${STD_TY_CT[@]}" "${LOGIC_ARGS[@]}" --output "$BC/bc.typing"

echo "=== [3/5] trace_cli (proved native ELF) ==="
TC="$WORK_DIR/trace_cli"
mkdir -p "$TC"
"$R" contracts --crate-name trace_cli "$REPO_ROOT/examples/scales_showcase/trace_cli/src/main.rt" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --interface "$VL/vl.rti" --contracts "$VL/vl.contracts" --interface "$BC/bc.rti" --contracts "$BC/bc.contracts" --untracked --output "$TC/tc.contracts"
"$R" theorem --crate-name trace_cli "$REPO_ROOT/examples/scales_showcase/trace_cli/src/main.rt" --contracts "$TC/tc.contracts" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --interface "$VL/vl.rti" --contracts "$VL/vl.contracts" --interface "$BC/bc.rti" --contracts "$BC/bc.contracts" --antt Lib.antt="$REPO_ROOT/examples/scales_showcase/trace_cli/proofs/Lib.antt" --output "$TC/tc.theorem"
"$R" verdict --crate-name trace_cli "${LINUX_LOGIC_ARGS[@]}" "${STD_TH[@]}" "$VL/vl.typing" "$BC/bc.typing" "$TC/tc.theorem" --output "$TC/trace_cli"
if [ -s "$TC/trace_cli.verdict.axioms" ]; then
  echo "ERROR: trace_cli.verdict.axioms is non-empty!" >&2
  exit 1
fi
"$TC/trace_cli"

echo "=== [4/5] scales_core (contracts + theorem + typing) ==="
SC="$WORK_DIR/scales_core"
mkdir -p "$SC"
"$R" interface --crate-name scales_core "$REPO_ROOT/core/src/lib.rt" "${STD_IF[@]}" --output "$SC/sc.rti" --codegen-output "$SC/sc.rtc"
"$R" bodies --crate-name scales_core "$REPO_ROOT/core/src/lib.rt" "${STD_IF[@]}" --output "$SC/sc.rtb"
"$R" contracts --crate-name scales_core "$REPO_ROOT/core/src/lib.rt" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/core/specs/Lib.antt" --untracked --output "$SC/sc.contracts"
"$R" theorem --crate-name scales_core "$REPO_ROOT/core/src/lib.rt" --contracts "$SC/sc.contracts" "${LOGIC_ARGS[@]}" "${STD_CT[@]}" --antt Lib.antt="$REPO_ROOT/core/proofs/Lib.antt" --antt Invariants.antt="$REPO_ROOT/core/proofs/Invariants.antt" --antt CoreProofs.antt="$REPO_ROOT/core/proofs/CoreProofs.antt" --output "$SC/sc.theorem"
"$R" typing --crate-name scales_core "$SC/sc.theorem" --contracts "$SC/sc.contracts" "${STD_TY_CT[@]}" "${LOGIC_ARGS[@]}" --output "$SC/sc.typing"

echo "=== [5/5] Dual-kernel antt-core --kernel both (zero crate axioms) ==="
JOBS="$(nproc 2>/dev/null || echo 4)"
"$AC" --kernel both --allow-native-ext char,nat,string --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j "$JOBS" \
  "$B/bazel/checked_linux_logic" \
  "${STD_ANTT_CACHES[@]}" \
  "$VL/vl.contracts.cache" "$VL/vl.theorem.cache" \
  "$BC/bc.contracts.cache" "$BC/bc.theorem.cache" \
  "$TC/tc.contracts.cache" "$TC/tc.theorem.cache" \
  "$SC/sc.contracts.cache" "$SC/sc.theorem.cache"

echo "=== Output Artifact SHA-256 ==="
sha256sum "$VL/vl.typing" "$BC/bc.typing" "$TC/trace_cli" "$SC/sc.typing"
echo "ALL 4 CRATES VERIFIED GREEN (0 CRATE AXIOMS)"
