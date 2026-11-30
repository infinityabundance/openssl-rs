#!/bin/sh
# Build the machine-relational timing harness ONCE against the retained
# deployment DSO, and validate every class population with sign+verify.
# Run inside the court, cwd /work, timing-tools image.
set -eu

ROOT=/work
OUT=$ROOT/evidence/frc3/dso/machine-relational
BUILD=$ROOT/court/frc4/mrt
LIB=$ROOT/court/frc4/canddf59/lib
INC=$ROOT/artifacts/phase2/install/include

EXPECTED_LIB=642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52
EXPECTED_BID=d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35

mkdir -p "$BUILD" "$OUT/logs" "$OUT/callgrind"

got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
bid=$(readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: //p')
[ "$got" = "$EXPECTED_LIB" ] || { echo "LIB DIGEST MISMATCH: $got" >&2; exit 4; }
[ "$bid" = "$EXPECTED_BID" ] || { echo "LIB BUILD-ID MISMATCH: $bid" >&2; exit 4; }

{
  echo "== subject (deployment DSO, stripped)"
  sha256sum "$LIB/libcrypto.so.3"
  echo "build-id $bid"
  echo "== unstripped companion (symbols only; same build-id)"
  sha256sum "$ROOT/court/frc4/canddf59/candidate/libcrypto.so.3.unstripped"
  readelf -n "$ROOT/court/frc4/canddf59/candidate/libcrypto.so.3.unstripped" | sed -n 's/.*Build ID: /build-id /p'
  echo "== headers"
  ls "$INC/openssl/ec.h" "$INC/openssl/ecdsa.h" "$INC/openssl/bn.h"
  echo "== toolchain"
  cc --version | sed -n 1p
  valgrind --version
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
} | tee "$OUT/logs/build.identity"

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"
cc $CFLAGS -I "$INC" \
   -o "$BUILD/mrt_sign" \
   "$OUT/harness/mrt_sign.c" \
   -L"$LIB" -l:libcrypto.so.3 -ldl -lpthread -lm

{
  echo "== binary"
  ls -l "$BUILD/mrt_sign"
  sha256sum "$BUILD/mrt_sign"
  echo "== NEEDED"
  readelf -d "$BUILD/mrt_sign" | grep NEEDED
} | tee "$OUT/logs/build.binary"

# Validate every class population outside any timing region.
{
  for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
              "weight 0" "weight 1" "weight 2" \
              "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
              "digest 0" "digest 1" "digest 2" "digest 3" \
              "calib 0" "calib 1" \
              "negctl 0" "negctl 1"; do
    set -- $spec
    LD_LIBRARY_PATH="$LIB" "$BUILD/mrt_sign" describe "$1" "$2"
  done
} | tee "$OUT/logs/classes.txt"

# Selfcheck exit status for every class (sign+verify succeeded).
for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
            "weight 0" "weight 1" "weight 2" \
            "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
            "digest 0" "digest 1" "digest 2" "digest 3" \
            "calib 0" "calib 1" \
            "negctl 0" "negctl 1"; do
  set -- $spec
  LD_LIBRARY_PATH="$LIB" "$BUILD/mrt_sign" selfcheck "$1" "$2" >/dev/null
done
echo "SELFCHECK_ALL_OK"

got2=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
[ "$got2" = "$EXPECTED_LIB" ] || { echo "SUBJECT CHANGED DURING BUILD: $got2" >&2; exit 4; }
echo "SUBJECT_UNCHANGED $got2"
echo BUILD_OK
