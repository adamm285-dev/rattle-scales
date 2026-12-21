#!/usr/bin/env bash
# Zero-Bazel verified build script for scales-native (standalone Linux native runner).
#
# Architecture (minimal TCB in upstream Rattle):
#   - scales_core (core/src/lib.rt), scales_sha256 (crates/sha256/src/lib.rt),
#     scales_manifest (crates/manifest/src/lib.rt), scales_audit (crates/audit/src/lib.rt),
#     and scales_fs (crates/fs_ops/src/lib.rt) are 100% pure zero-FFI, 0-axiom proved libraries.
#   - scales_native (native/src/main.rt) is proved via rattle contracts + theorem + typing
#     and compiled via `rattle verdict -O3 --whole-program --image ... --axiom scales_native::scales_spawn_wait`.
#   - ONLY native/c/spawn_shim.c (scales_spawn_wait: sealed-memfd + inline SHA-256 + env scrub +
#     fork + fexecve + waitpid) is taken as a single explicit foreign axiom because upstream Rattle's
#     Refusals.antt intentionally omits fork/execve/wait4.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RATTLE_REPO="${RATTLE_REPO:-/root/src/rattle/rattle}"
RATTLE_BIN="${RATTLE_BIN:-$RATTLE_REPO/build/rattle}"
ANTT_CORE_BIN="${ANTT_CORE_BIN:-/root/src/rattle/antt/target/release/antt-core}"
RATTLE_LOGIC_ENV="${RATTLE_LOGIC_ENV:-/root/coil_build/rattle_logic_args.sh}"
BBIN="${BBIN:-$RATTLE_REPO/bazel-bin}"
LIB="${LIB:-$BBIN/library}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/native/build}"
THREADS="${SCALES_THREADS:-8}"
mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

if [ ! -x "$RATTLE_BIN" ]; then
  echo "build_native.sh: rattle binary not found at $RATTLE_BIN" >&2
  exit 1
fi
if ! command -v cc >/dev/null 2>&1; then
  echo "build_native.sh: C compiler (cc) not found in PATH" >&2
  exit 1
fi
if [ ! -f "$RATTLE_LOGIC_ENV" ]; then
  echo "build_native.sh: missing RATTLE_LOGIC_ENV ($RATTLE_LOGIC_ENV)" >&2
  exit 1
fi

# shellcheck disable=SC1090
source "$RATTLE_LOGIC_ENV"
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

STD_LINK_ORDER="core access global os heap alloc std"
STD_TY=()
STD_BD=()
STD_RTG=()
STD_RTO=()
for c in $STD_LINK_ORDER; do
  STD_TY+=("$LIB/$c/$c.theorem")
  STD_BD+=(--bodies "$LIB/$c/$c.rtb")
  STD_RTG+=("$LIB/$c/$c.rtg")
  STD_RTO+=("$LIB/$c/$c.rto")
done

echo "[1/8] Proving & compiling zero-FFI scales_core (0 axioms)..."
"$RATTLE_BIN" interface --crate-name scales_core "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_core.rtc" --output "$OUT_ABS/scales_core.rti" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_core "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_core.rtg" --output "$OUT_ABS/scales_core.rtb" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" object --crate-name scales_core --output "$OUT_ABS/scales_core.rto" \
  "$OUT_ABS/scales_core.rtb" "${STD_RTG[@]}"
rm -rf -- "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_core "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --antt "Lib.antt=$REPO_ROOT/core/specs/Lib.antt" --untracked \
    --output "$OUT_ABS/scales_core.contracts" "$REPO_ROOT/core/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_core "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" \
    --antt "Lib.antt=$REPO_ROOT/core/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/core/proofs/Invariants.antt" \
    --antt "CoreProofs.antt=$REPO_ROOT/core/proofs/CoreProofs.antt" \
    --output "$OUT_ABS/scales_core.theorem" "$REPO_ROOT/core/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_core "${LOGIC_ARR[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_core.contracts" "$OUT_ABS/scales_core.theorem" \
    --output "$OUT_ABS/scales_core.typing"
)

echo "[2/8] Proving & compiling zero-FFI scales_sha256 (0 axioms)..."
"$RATTLE_BIN" interface --crate-name scales_sha256 "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_sha256.rtc" --output "$OUT_ABS/scales_sha256.rti" \
  "$REPO_ROOT/crates/sha256/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_sha256 "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_sha256.rtg" --output "$OUT_ABS/scales_sha256.rtb" \
  "$REPO_ROOT/crates/sha256/src/lib.rt"
"$RATTLE_BIN" object --crate-name scales_sha256 --output "$OUT_ABS/scales_sha256.rto" \
  "$OUT_ABS/scales_sha256.rtb" "${STD_RTG[@]}"
rm -rf -- "$OUT_ABS/scales_sha256.contracts.cache" "$OUT_ABS/scales_sha256.theorem.cache" "$OUT_ABS/scales_sha256.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_sha256 "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --untracked --output "$OUT_ABS/scales_sha256.contracts" "$REPO_ROOT/crates/sha256/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_sha256 "${LOGIC_ARR[@]}" "${STD_IF[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_sha256.contracts" \
    --antt "Lib.antt=$REPO_ROOT/crates/sha256/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/crates/sha256/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_sha256.theorem" "$REPO_ROOT/crates/sha256/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_sha256 "${LOGIC_ARR[@]}" "${STD_CT[@]}" \
    --contracts "$OUT_ABS/scales_sha256.contracts" "$OUT_ABS/scales_sha256.theorem" \
    --output "$OUT_ABS/scales_sha256.typing"
)

echo "[3/8] Proving & compiling zero-FFI scales_manifest (0 axioms)..."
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
"$RATTLE_BIN" object --crate-name scales_manifest --output "$OUT_ABS/scales_manifest.rto" \
  "$OUT_ABS/scales_manifest.rtb" "${STD_RTG[@]}" "$OUT_ABS/scales_core.rtg"
rm -rf -- "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" \
    --untracked --output "$OUT_ABS/scales_manifest.contracts" "$REPO_ROOT/crates/manifest/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_IF[@]}" --interface "$OUT_ABS/scales_core.rti" \
    "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" \
    --antt "Lib.antt=$REPO_ROOT/crates/manifest/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/crates/manifest/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_manifest.theorem" "$REPO_ROOT/crates/manifest/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_manifest \
    "${LOGIC_ARR[@]}" "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" \
    --contracts "$OUT_ABS/scales_manifest.contracts" "$OUT_ABS/scales_manifest.theorem" \
    --output "$OUT_ABS/scales_manifest.typing"
)

echo "[4/8] Proving & compiling zero-FFI scales_audit (0 axioms)..."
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
"$RATTLE_BIN" object --crate-name scales_audit --output "$OUT_ABS/scales_audit.rto" \
  "$OUT_ABS/scales_audit.rtb" "${STD_RTG[@]}" "$OUT_ABS/scales_core.rtg" "$OUT_ABS/scales_manifest.rtg"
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
    "${LOGIC_ARR[@]}" "${STD_CT[@]}" --contracts "$OUT_ABS/scales_core.contracts" \
    --contracts "$OUT_ABS/scales_manifest.contracts" --contracts "$OUT_ABS/scales_audit.contracts" \
    "$OUT_ABS/scales_audit.theorem" --output "$OUT_ABS/scales_audit.typing"
)

echo "[5/8] Proving & compiling zero-FFI scales_fs (0 axioms)..."
FS_IF=(--interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_sha256.rti" --interface "$OUT_ABS/scales_manifest.rti")
FS_CG=(--codegen-interface "$OUT_ABS/scales_core.rtc" --codegen-interface "$OUT_ABS/scales_sha256.rtc" --codegen-interface "$OUT_ABS/scales_manifest.rtc")
FS_CT=(--contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_sha256.contracts" --contracts "$OUT_ABS/scales_manifest.contracts")
"$RATTLE_BIN" interface --crate-name scales_fs "${STD_IF[@]}" "${FS_IF[@]}" "${STD_CG[@]}" "${FS_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_fs.rtc" --output "$OUT_ABS/scales_fs.rti" \
  "$REPO_ROOT/crates/fs_ops/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_fs "${STD_IF[@]}" "${FS_IF[@]}" "${STD_CG[@]}" "${FS_CG[@]}" \
  --export-output "$OUT_ABS/scales_fs.rtg" --output "$OUT_ABS/scales_fs.rtb" \
  "$REPO_ROOT/crates/fs_ops/src/lib.rt"
"$RATTLE_BIN" object --crate-name scales_fs --output "$OUT_ABS/scales_fs.rto" \
  "$OUT_ABS/scales_fs.rtb" "${STD_RTG[@]}" "$OUT_ABS/scales_core.rtg" "$OUT_ABS/scales_sha256.rtg" "$OUT_ABS/scales_manifest.rtg"
rm -rf -- "$OUT_ABS/scales_fs.contracts.cache" "$OUT_ABS/scales_fs.theorem.cache" "$OUT_ABS/scales_fs.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_fs "${LIN_ARR[@]}" "${STD_IF[@]}" "${FS_IF[@]}" "${STD_CT[@]}" "${FS_CT[@]}" \
    --untracked --output "$OUT_ABS/scales_fs.contracts" "$REPO_ROOT/crates/fs_ops/src/lib.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_fs "${LIN_ARR[@]}" "${STD_IF[@]}" "${FS_IF[@]}" "${STD_CT[@]}" "${FS_CT[@]}" \
    --contracts "$OUT_ABS/scales_fs.contracts" \
    --antt "Lib.antt=$REPO_ROOT/crates/fs_ops/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/crates/fs_ops/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_fs.theorem" "$REPO_ROOT/crates/fs_ops/src/lib.rt"
  "$RATTLE_BIN" typing --crate-name scales_fs "${LIN_ARR[@]}" "${STD_CT[@]}" "${FS_CT[@]}" \
    --contracts "$OUT_ABS/scales_fs.contracts" "$OUT_ABS/scales_fs.theorem" \
    --output "$OUT_ABS/scales_fs.typing"
)

echo "[6/8] Proving & compiling scales_native (ONLY scales_spawn_wait C axiom)..."
NAT_IF=(--interface "$OUT_ABS/scales_core.rti" --interface "$OUT_ABS/scales_sha256.rti" --interface "$OUT_ABS/scales_manifest.rti" --interface "$OUT_ABS/scales_audit.rti" --interface "$OUT_ABS/scales_fs.rti")
NAT_CG=(--codegen-interface "$OUT_ABS/scales_core.rtc" --codegen-interface "$OUT_ABS/scales_sha256.rtc" --codegen-interface "$OUT_ABS/scales_manifest.rtc" --codegen-interface "$OUT_ABS/scales_audit.rtc" --codegen-interface "$OUT_ABS/scales_fs.rtc")
NAT_CT=(--contracts "$OUT_ABS/scales_core.contracts" --contracts "$OUT_ABS/scales_sha256.contracts" --contracts "$OUT_ABS/scales_manifest.contracts" --contracts "$OUT_ABS/scales_audit.contracts" --contracts "$OUT_ABS/scales_fs.contracts")
NAT_BD=(--bodies "$OUT_ABS/scales_core.rtb" --bodies "$OUT_ABS/scales_sha256.rtb" --bodies "$OUT_ABS/scales_manifest.rtb" --bodies "$OUT_ABS/scales_audit.rtb" --bodies "$OUT_ABS/scales_fs.rtb")
NAT_TY=("$OUT_ABS/scales_core.typing" "$OUT_ABS/scales_sha256.typing" "$OUT_ABS/scales_manifest.typing" "$OUT_ABS/scales_audit.typing" "$OUT_ABS/scales_fs.typing")

"$RATTLE_BIN" interface --crate-name scales_native "${STD_IF[@]}" "${NAT_IF[@]}" "${STD_CG[@]}" "${NAT_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_native.rtc" --output "$OUT_ABS/scales_native.rti" \
  "$REPO_ROOT/native/src/main.rt"
"$RATTLE_BIN" bodies --crate-name scales_native "${STD_IF[@]}" "${NAT_IF[@]}" "${STD_CG[@]}" "${NAT_CG[@]}" \
  --export-output "$OUT_ABS/scales_native.rtg" --output "$OUT_ABS/scales_native.rtb" \
  "$REPO_ROOT/native/src/main.rt"
"$RATTLE_BIN" object --crate-name scales_native --output "$OUT_ABS/scales_native.rto" \
  "$OUT_ABS/scales_native.rtb" "${STD_RTG[@]}" \
  "$OUT_ABS/scales_core.rtg" "$OUT_ABS/scales_sha256.rtg" "$OUT_ABS/scales_manifest.rtg" "$OUT_ABS/scales_audit.rtg" "$OUT_ABS/scales_fs.rtg"
rm -rf -- "$OUT_ABS/scales_native.contracts.cache" "$OUT_ABS/scales_native.theorem.cache" "$OUT_ABS/scales_native.typing.cache"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" contracts --crate-name scales_native "${LIN_ARR[@]}" "${STD_IF[@]}" "${NAT_IF[@]}" "${STD_CT[@]}" "${NAT_CT[@]}" \
    --antt "Lib.antt=$REPO_ROOT/native/specs/Lib.antt" --untracked \
    --output "$OUT_ABS/scales_native.contracts" "$REPO_ROOT/native/src/main.rt"
  "$RATTLE_BIN" theorem --threads "$THREADS" --crate-name scales_native "${LIN_ARR[@]}" "${STD_IF[@]}" "${NAT_IF[@]}" "${STD_CT[@]}" "${NAT_CT[@]}" \
    --contracts "$OUT_ABS/scales_native.contracts" \
    --antt "Lib.antt=$REPO_ROOT/native/proofs/Lib.antt" \
    --antt "Invariants.antt=$REPO_ROOT/native/proofs/Invariants.antt" \
    --output "$OUT_ABS/scales_native.theorem" "$REPO_ROOT/native/src/main.rt"
)

echo "[7/8] Building C FFI image (imports.o + audited spawn_shim.c) & compiling verdict -O3 --whole-program..."
ALL_RTO=(
  "${STD_RTO[@]}"
  "$OUT_ABS/scales_core.rto"
  "$OUT_ABS/scales_sha256.rto"
  "$OUT_ABS/scales_manifest.rto"
  "$OUT_ABS/scales_audit.rto"
  "$OUT_ABS/scales_fs.rto"
  "$OUT_ABS/scales_native.rto"
)
"$RATTLE_BIN" imports --crate-name scales_native --output "$OUT_ABS/imports.o" "${ALL_RTO[@]}"
cc -std=c11 -O2 -fPIE -static-pie -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  "$OUT_ABS/imports.o" "$REPO_ROOT/native/c/spawn_shim.c" \
  -o "$OUT_ABS/scales_native_image"

rm -rf -- "$OUT_ABS/scales-native" "$OUT_ABS/scales-native.cache" "$OUT_ABS/scales-native.axioms" "$OUT_ABS/scales-native.verdict.axioms"
(
  cd "$EXEC_ROOT"
  "$RATTLE_BIN" verdict -O3 --whole-program --crate-name scales_native \
    --image "$OUT_ABS/scales_native_image" \
    --axiom "scales_native::scales_spawn_wait" \
    "${LIN_ARR[@]}" "${STD_BD[@]}" "${NAT_BD[@]}" --bodies "$OUT_ABS/scales_native.rtb" \
    "${STD_TY[@]}" "${NAT_TY[@]}" "$OUT_ABS/scales_native.theorem" \
    --output "$OUT_ABS/scales-native"
)
chmod +x "$OUT_ABS/scales-native"
if ! "$OUT_ABS/scales-native" audit-elf "$OUT_ABS/scales-native" >/dev/null; then
  echo "build_native.sh: ERROR scales-native failed static-pie ELF64 self-audit" >&2
  "$OUT_ABS/scales-native" audit-elf "$OUT_ABS/scales-native" >&2 || true
  exit 1
fi
if [ -f "$OUT_ABS/scales-native.verdict.axioms" ]; then
  echo "build_native.sh: ERROR unexpected scales-native.verdict.axioms artifact present" >&2
  cat "$OUT_ABS/scales-native.verdict.axioms" >&2
  exit 1
fi
if [ ! -f "$OUT_ABS/scales-native.axioms" ]; then
  echo "build_native.sh: ERROR expected scales-native.axioms was not emitted by rattle verdict" >&2
  exit 1
fi
AXIOM_COUNT=$(grep -cE '^[[:space:]]*axiom[[:space:]]' "$OUT_ABS/scales-native.axioms" || true)
EXPECTED_AXIOM_LINE='axiom scales_native::scales_spawn_wait, of the symbol `scales_spawn_wait`'
if [ "$AXIOM_COUNT" != "1" ] || ! grep -qxF "$EXPECTED_AXIOM_LINE" "$OUT_ABS/scales-native.axioms"; then
  echo "build_native.sh: ERROR unexpected axioms in scales-native.axioms (count=$AXIOM_COUNT):" >&2
  cat "$OUT_ABS/scales-native.axioms" >&2
  exit 1
fi

echo "[8/8] Independent kernel verification via antt-core (--kernel both crates + --kernel new full verdict Program.oantt)..."
DUAL_STATUS="dual-kernel checked + verdict Program.oantt verified"
if [ -x "$ANTT_CORE_BIN" ]; then
  "$ANTT_CORE_BIN" --kernel both --hashes --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j "$THREADS" \
    "$BBIN/bazel/checked_linux_logic" \
    "${STD_CT_CACHES[@]}" \
    "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache" \
    "$OUT_ABS/scales_sha256.contracts.cache" "$OUT_ABS/scales_sha256.theorem.cache" "$OUT_ABS/scales_sha256.typing.cache" \
    "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache" \
    "$OUT_ABS/scales_audit.contracts.cache" "$OUT_ABS/scales_audit.theorem.cache" "$OUT_ABS/scales_audit.typing.cache" \
    "$OUT_ABS/scales_fs.contracts.cache" "$OUT_ABS/scales_fs.theorem.cache" "$OUT_ABS/scales_fs.typing.cache" \
    "$OUT_ABS/scales_native.contracts.cache" "$OUT_ABS/scales_native.theorem.cache"
  "$ANTT_CORE_BIN" --kernel new --hashes --allow-native-ext char,nat,string \
    --allow-axioms Prim.Axiom.ac,Prim.Axiom.lem -j "$THREADS" \
    "$BBIN/bazel/checked_linux_logic" \
    "${STD_CT_TH_CACHES[@]}" \
    "$OUT_ABS/scales_core.contracts.cache" "$OUT_ABS/scales_core.theorem.cache" "$OUT_ABS/scales_core.typing.cache" \
    "$OUT_ABS/scales_sha256.contracts.cache" "$OUT_ABS/scales_sha256.theorem.cache" "$OUT_ABS/scales_sha256.typing.cache" \
    "$OUT_ABS/scales_manifest.contracts.cache" "$OUT_ABS/scales_manifest.theorem.cache" "$OUT_ABS/scales_manifest.typing.cache" \
    "$OUT_ABS/scales_audit.contracts.cache" "$OUT_ABS/scales_audit.theorem.cache" "$OUT_ABS/scales_audit.typing.cache" \
    "$OUT_ABS/scales_fs.contracts.cache" "$OUT_ABS/scales_fs.theorem.cache" "$OUT_ABS/scales_fs.typing.cache" \
    "$OUT_ABS/scales_native.contracts.cache" "$OUT_ABS/scales_native.theorem.cache" \
    "$OUT_ABS/scales-native.cache"
elif [ "${SKIP_ANTT_CORE:-0}" = "1" ]; then
  echo "build_native.sh: SKIP_ANTT_CORE=1 set; skipping dual-kernel re-check." >&2
  DUAL_STATUS="dual-kernel SKIPPED"
else
  echo "build_native.sh: antt-core not found at $ANTT_CORE_BIN (set SKIP_ANTT_CORE=1 to skip)." >&2
  exit 1
fi

echo "build_native.sh: OK -> $OUT_ABS/scales-native (rattle verdict -O3 --whole-program, static-pie clean, $DUAL_STATUS, 1 C axiom: scales_spawn_wait)"
