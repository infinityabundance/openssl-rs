#!/bin/sh
# Subject, harness, toolchain and court identity for the effective-address batch.
set -eu
ROOT=/work
OUT=$ROOT/evidence/frc3/dso/effective-address/logs
LIB=$ROOT/court/frc4/eadrbuild/lib
CAND=$ROOT/court/frc4/eadrbuild/candidate
HARNESS=$ROOT/court/frc4/mrt/mrt_sign

{
  echo "== source"
  git -C "$ROOT" rev-parse HEAD
  git -C "$ROOT" rev-parse 'HEAD^{tree}'
  git -C "$ROOT" status --porcelain=v1 -- src
  echo "== subject (stripped DSO actually loaded)"
  sha256sum "$LIB/libcrypto.so.3"
  readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: /build-id /p'
  echo "== subject companions (same build-id)"
  sha256sum "$CAND/libcrypto.so.3.unstripped" "$CAND/libcrypto.so.3.debug"
  echo "== harness (unchanged from MACHINE-RELATIONAL-TIMING.md)"
  sha256sum "$HARNESS"
  readelf -d "$HARNESS" | grep NEEDED
  echo "== toolchain"
  rustc --version
  cargo --version
  cc --version | sed -n 1p
  ld --version | sed -n 1p
  valgrind --version
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
  echo "== court"
  echo "cgroup memory.max $(cat /sys/fs/cgroup/memory.max)"
  echo "cgroup memory.peak $(cat /sys/fs/cgroup/memory.peak)"
  echo "cgroup memory.events $(tr '\n' ' ' </sys/fs/cgroup/memory.events)"
} > "$OUT/build.identity" 2>&1
cat "$OUT/build.identity"

{
  echo "== classes, validated against this subject (sign+verify outside the region)"
  for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
              "weight 0" "weight 1" "weight 2" \
              "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
              "digest 0" "digest 1" "digest 2" "digest 3" \
              "calib 0" "calib 1" \
              "negctl 0" "negctl 1"; do
    set -- $spec
    LD_LIBRARY_PATH=$LIB "$HARNESS" describe "$1" "$2"
  done
} > "$OUT/classes.txt" 2>&1
grep -c '^mrt.exp=' "$OUT/classes.txt"
echo IDENTITY_OK
