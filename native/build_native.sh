#!/usr/bin/env bash
# Zero-Bazel build script for scales-native (standalone Linux native runner).
#
# Architecture:
#   - scales_core (core/src/lib.rt) and scales_sha256 (crates/sha256/src/lib.rt)
#     remain 100% pure #[total], zero-FFI, 0-axiom proved libraries.
#   - native/src/fs_ops.rt uses pure Rattle std::fs + std::os::linux::prlimit64 +
#     scales_core + scales_sha256 with zero C FFI.
#   - ONLY native/c/spawn_shim.c (zero direct malloc, <24 KiB stack, hardened flags)
#     handles sealed-memfd load + inline SHA-256 pinning + LD_*/MALLOC_* env scrubbing +
#     fork + SIGPIPE/SIGCHLD/sigmask reset + optional RLIMIT_AS + fexecve + waitpid.
#
# Links via Rattle's official C-FFI image flow:
#   rattle imports -> cc imports.o spawn_shim.c -o image -> rattle link --unproved --image
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RATTLE_REPO="${RATTLE_REPO:-/root/src/rattle/rattle}"
RATTLE_BIN="${RATTLE_BIN:-$RATTLE_REPO/build/rattle}"
BBIN="${BBIN:-$RATTLE_REPO/bazel-bin}"
LIB="${LIB:-$BBIN/library}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/native/build}"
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

# Exact stdlib dependency order for object/link steps
STD_LINK_ORDER="core access global os heap alloc std"
STD_IF=()
STD_CG=()
STD_RTG=()
STD_RTO=()
for c in $STD_LINK_ORDER; do
  STD_IF+=(--interface "$LIB/$c/$c.rti")
  STD_CG+=(--codegen-interface "$LIB/$c/$c.rtc")
  STD_RTG+=("$LIB/$c/$c.rtg")
  STD_RTO+=("$LIB/$c/$c.rto")
done

echo "[1/5] Compiling zero-FFI scales_core object..."
"$RATTLE_BIN" interface --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_core.rtc" --output "$OUT_ABS/scales_core.rti" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_core \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_core.rtg" --output "$OUT_ABS/scales_core.rtb" \
  "$REPO_ROOT/core/src/lib.rt"
"$RATTLE_BIN" object --crate-name scales_core \
  --output "$OUT_ABS/scales_core.rto" \
  "$OUT_ABS/scales_core.rtb" "${STD_RTG[@]}"

echo "[2/5] Compiling zero-FFI scales_sha256 object..."
"$RATTLE_BIN" interface --crate-name scales_sha256 \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --codegen-output "$OUT_ABS/scales_sha256.rtc" --output "$OUT_ABS/scales_sha256.rti" \
  "$REPO_ROOT/crates/sha256/src/lib.rt"
"$RATTLE_BIN" bodies --crate-name scales_sha256 \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --export-output "$OUT_ABS/scales_sha256.rtg" --output "$OUT_ABS/scales_sha256.rtb" \
  "$REPO_ROOT/crates/sha256/src/lib.rt"
"$RATTLE_BIN" object --crate-name scales_sha256 \
  --output "$OUT_ABS/scales_sha256.rto" \
  "$OUT_ABS/scales_sha256.rtb" "${STD_RTG[@]}"

echo "[3/5] Compiling scales_native object..."
"$RATTLE_BIN" interface --crate-name scales_native \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --interface "$OUT_ABS/scales_core.rti" --codegen-interface "$OUT_ABS/scales_core.rtc" \
  --interface "$OUT_ABS/scales_sha256.rti" --codegen-interface "$OUT_ABS/scales_sha256.rtc" \
  --codegen-output "$OUT_ABS/scales_native.rtc" --output "$OUT_ABS/scales_native.rti" \
  "$REPO_ROOT/native/src/main.rt"
"$RATTLE_BIN" bodies --crate-name scales_native \
  "${STD_IF[@]}" "${STD_CG[@]}" \
  --interface "$OUT_ABS/scales_core.rti" --codegen-interface "$OUT_ABS/scales_core.rtc" \
  --interface "$OUT_ABS/scales_sha256.rti" --codegen-interface "$OUT_ABS/scales_sha256.rtc" \
  --export-output "$OUT_ABS/scales_native.rtg" --output "$OUT_ABS/scales_native.rtb" \
  "$REPO_ROOT/native/src/main.rt"
"$RATTLE_BIN" object --crate-name scales_native \
  --output "$OUT_ABS/scales_native.rto" \
  "$OUT_ABS/scales_native.rtb" "${STD_RTG[@]}" \
  "$OUT_ABS/scales_core.rtg" "$OUT_ABS/scales_sha256.rtg"

ALL_RTO=(
  "${STD_RTO[@]}"
  "$OUT_ABS/scales_core.rto"
  "$OUT_ABS/scales_sha256.rto"
  "$OUT_ABS/scales_native.rto"
)

echo "[4/5] Building C FFI image (imports.o + audited spawn_shim.c)..."
"$RATTLE_BIN" imports --crate-name scales_native \
  --output "$OUT_ABS/imports.o" "${ALL_RTO[@]}"
cc -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  "$OUT_ABS/imports.o" "$REPO_ROOT/native/c/spawn_shim.c" \
  -o "$OUT_ABS/scales_native_image"

echo "[5/5] Linking standalone Linux scales-native binary..."
"$RATTLE_BIN" link --unproved --crate-name scales_native \
  --image "$OUT_ABS/scales_native_image" \
  --output "$OUT_ABS/scales-native" \
  "${ALL_RTO[@]}"
chmod +x "$OUT_ABS/scales-native"

echo "build_native.sh: OK -> $OUT_ABS/scales-native"
