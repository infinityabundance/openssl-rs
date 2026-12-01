#!/bin/sh
# Subject/harness/toolchain identity for the 2ec587d7 relational re-run.
#
# The harness binary and the class population are the same as
# machine-relational/; only the subject DSO is rebound (642d3e74 -> 2ec587d7).
# The DSO is checked by digest AND build-id before and after, and every class
# is re-validated against this subject with sign+verify outside the region.
set -eu

ROOT=/work
OUT=$ROOT/evidence/frc3/dso/machine-relational-2ec587d7
LIB=$ROOT/court/frc4/eadrbuild/lib
CAND=$ROOT/court/frc4/eadrbuild/candidate
BIN=$ROOT/court/frc4/mrt/mrt_sign

EXPECTED_LIB=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
EXPECTED_BID=9ec9249d7f40ba2a7e6491cc8489e16964759aa0
EXPECTED_UNSTRIPPED=4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6
EXPECTED_BIN=a8ba4e3014679fbf69916cdcbe65c0115663297e6e9be4e7c165b005eedbfd40

mkdir -p "$OUT/logs" "$OUT/callgrind"

got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
[ "$got" = "$EXPECTED_LIB" ] || { echo "LIB DIGEST MISMATCH: $got" >&2; exit 4; }
bid=$(readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: //p')
[ "$bid" = "$EXPECTED_BID" ] || { echo "LIB BUILD-ID MISMATCH: $bid" >&2; exit 4; }
gotu=$(sha256sum "$CAND/libcrypto.so.3.unstripped" | cut -d' ' -f1)
[ "$gotu" = "$EXPECTED_UNSTRIPPED" ] || { echo "UNSTRIPPED MISMATCH: $gotu" >&2; exit 4; }
gotb=$(sha256sum "$BIN" | cut -d' ' -f1)
[ "$gotb" = "$EXPECTED_BIN" ] || { echo "HARNESS MISMATCH: $gotb" >&2; exit 4; }

{
  echo "== subject (stripped DSO actually loaded)"
  sha256sum "$LIB/libcrypto.so.3"
  echo "build-id $bid"
  echo "== subject companions (same build-id)"
  sha256sum "$CAND/libcrypto.so.3.unstripped" "$CAND/libcrypto.so.3.debug"
  echo "== source mapping"
  echo "DSO built from: 628cd343b268db973525960d7f3482522f0b3ec8 (tree 6381bbd8a0ae846031918a4dbf44f0261e42cc81, one comment-only src/bn/bignum.rs working-tree change)"
  echo "staging HEAD at run time: $(git -C "$ROOT" rev-parse HEAD)"
  echo "src working-tree status:"
  git -C "$ROOT" status --porcelain=v1 -- src
  echo "== harness (unchanged from MACHINE-RELATIONAL-TIMING.md)"
  sha256sum "$BIN"
  readelf -d "$BIN" | grep NEEDED
  echo "== toolchain"
  cc --version | sed -n 1p
  valgrind --version
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
  echo "== court"
  echo "cgroup memory.max $(cat /sys/fs/cgroup/memory.max)"
  echo "cgroup memory.peak $(cat /sys/fs/cgroup/memory.peak)"
  echo "cgroup memory.events $(tr '\n' ' ' </sys/fs/cgroup/memory.events)"
} | tee "$OUT/logs/build.identity"

{
  for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
              "weight 0" "weight 1" "weight 2" \
              "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
              "digest 0" "digest 1" "digest 2" "digest 3" \
              "calib 0" "calib 1" \
              "negctl 0" "negctl 1"; do
    set -- $spec
    LD_LIBRARY_PATH="$LIB" "$BIN" describe "$1" "$2"
  done
} | tee "$OUT/logs/classes.txt"

for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
            "weight 0" "weight 1" "weight 2" \
            "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
            "digest 0" "digest 1" "digest 2" "digest 3" \
            "calib 0" "calib 1" \
            "negctl 0" "negctl 1"; do
  set -- $spec
  LD_LIBRARY_PATH="$LIB" "$BIN" selfcheck "$1" "$2" >/dev/null
done
echo "SELFCHECK_ALL_OK"

got2=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
[ "$got2" = "$EXPECTED_LIB" ] || { echo "SUBJECT CHANGED DURING IDENTITY: $got2" >&2; exit 4; }
echo "SUBJECT_UNCHANGED $got2"
echo IDENTITY_OK
