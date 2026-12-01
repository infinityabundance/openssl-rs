#!/bin/sh
# Build the unpaired and paired-v2 KEYCLASS harnesses ONCE against candidate
# 2ec587d7. Both link libcrypto by SONAME only; the DSO loaded is selected at
# run time with LD_LIBRARY_PATH. Run inside the court, cwd /work.
#
# This script is a path/identity adaptation of
# evidence/frc3/dso/keyclass-outlier/scripts/build.sh. The harness sources are
# the retained ones and are not modified.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/dso/keyclass-2ec587d7
LIB=$ROOT/court/frc4/u1d6b0/lib
INC=$ROOT/artifacts/phase2/install/include
DUDECT=$ROOT/courts/phase18/timing/third_party/dudect

EXPECTED_LIB=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
EXPECTED_BID=9ec9249d7f40ba2a7e6491cc8489e16964759aa0

mkdir -p "$OUT/build" "$OUT/logs"

check_subject() {
    got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
    bid=$(readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: //p')
    [ "$got" = "$EXPECTED_LIB" ] || { echo "LIB DIGEST MISMATCH: $got" >&2; exit 4; }
    [ "$bid" = "$EXPECTED_BID" ] || { echo "LIB BUILD-ID MISMATCH: $bid" >&2; exit 4; }
}

check_subject

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"
LDFLAGS="-L$LIB -l:libcrypto.so.3 -ldl -lpthread -lm"

{
  echo "== subject"
  sha256sum "$LIB/libcrypto.so.3"
  echo "build-id $EXPECTED_BID"
  echo "== headers"
  ls "$INC/openssl/ec.h" "$INC/openssl/ecdsa.h" "$DUDECT/dudect.h"
  echo "== toolchain"
  cc --version | sed -n 1p
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
} | tee "$OUT/logs/build.identity"

cc $CFLAGS -I "$INC" -I "$DUDECT" \
   -o "$OUT/build/keyclass_dudect" \
   "$ROOT/evidence/frc3/dso/keyclass/harness/keyclass_dudect.c" $LDFLAGS

cc $CFLAGS -I "$INC" \
   -o "$OUT/build/keyclass_paired_v2" \
   "$ROOT/evidence/frc3/dso/keyclass-outlier/harness/keyclass_paired_v2.c" $LDFLAGS

{
  echo "== binaries"
  ls -l "$OUT/build/keyclass_dudect" "$OUT/build/keyclass_paired_v2"
  sha256sum "$OUT/build/keyclass_dudect" "$OUT/build/keyclass_paired_v2"
  echo "== NEEDED"
  readelf -d "$OUT/build/keyclass_dudect" | grep NEEDED
  readelf -d "$OUT/build/keyclass_paired_v2" | grep NEEDED
} | tee "$OUT/logs/build.binaries"

check_subject
echo "SUBJECT_UNCHANGED $EXPECTED_LIB"
echo BUILD_OK
