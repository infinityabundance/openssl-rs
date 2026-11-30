#!/bin/sh
# Build the unpaired and paired KEYCLASS harnesses ONCE against the current
# candidate. Both binaries link libcrypto by SONAME only; the DSO actually
# loaded is selected at run time with LD_LIBRARY_PATH, so the same binary is
# used for the current candidate and for the mech01fix bridge. Run inside the
# court, cwd /work.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/dso/keyclass-outlier
LIB=$ROOT/court/frc4/keyclass-outlier/lib
INC=$ROOT/artifacts/phase2/install/include
DUDECT=$ROOT/courts/phase18/timing/third_party/dudect

EXPECTED_LIB=d54ae8826aecade371cba8341124da8809192ac72bf7d110f80f6667f178268e
EXPECTED_BID=141d7fd666e993a041c4474a3b2ace157a9092ad

mkdir -p "$OUT/build" "$OUT/logs"

got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
bid=$(readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: //p')
[ "$got" = "$EXPECTED_LIB" ] || { echo "LIB DIGEST MISMATCH: $got" >&2; exit 4; }
[ "$bid" = "$EXPECTED_BID" ] || { echo "LIB BUILD-ID MISMATCH: $bid" >&2; exit 4; }

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"
LDFLAGS="-L$LIB -l:libcrypto.so.3 -ldl -lpthread -lm"

{
  echo "== subject"
  sha256sum "$LIB/libcrypto.so.3"
  echo "build-id $bid"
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
   -o "$OUT/build/keyclass_paired" \
   "$OUT/harness/keyclass_paired.c" $LDFLAGS

cc $CFLAGS -I "$INC" \
   -o "$OUT/build/keyclass_paired_v2" \
   "$OUT/harness/keyclass_paired_v2.c" $LDFLAGS

{
  echo "== binaries"
  ls -l "$OUT/build/keyclass_dudect" "$OUT/build/keyclass_paired" "$OUT/build/keyclass_paired_v2"
  sha256sum "$OUT/build/keyclass_dudect" "$OUT/build/keyclass_paired" "$OUT/build/keyclass_paired_v2"
  echo "== NEEDED"
  readelf -d "$OUT/build/keyclass_dudect" | grep NEEDED
  readelf -d "$OUT/build/keyclass_paired_v2" | grep NEEDED
} | tee "$OUT/logs/build.binaries"

# Subject unchanged during the build.
got2=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
[ "$got2" = "$EXPECTED_LIB" ] || { echo "SUBJECT CHANGED DURING BUILD: $got2" >&2; exit 4; }
echo "SUBJECT_UNCHANGED $got2"
echo BUILD_OK
