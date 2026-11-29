#!/bin/sh
# Build the FRC-3 deployment-subject KEY-CLASS dudect harness against the
# retained stripped DSO.  Runs inside the court (timing-tools image); cwd /work.
# The subject file is only read: its digest is checked before and after build.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/dso/keyclass
SUBJ=$ROOT/evidence/frc3/dso/lib/libcrypto.so.3
INC=$ROOT/artifacts/phase2/install/include
DUDECT=$ROOT/courts/phase18/timing/third_party/dudect
EXPECTED=606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
BUILD_ID=a01fb20392f806b7bfbf99931d03db9b919bb428

mkdir -p "$OUT/build" "$OUT/raw" "$OUT/logs"

got=$(sha256sum "$SUBJ" | cut -d' ' -f1)
bid=$(readelf -n "$SUBJ" | sed -n 's/.*Build ID: //p')
if [ "$got" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH: $got != $EXPECTED" >&2
    exit 4
fi
if [ "$bid" != "$BUILD_ID" ]; then
    echo "SUBJECT BUILD-ID MISMATCH: $bid != $BUILD_ID" >&2
    exit 4
fi

{
  echo "== subject"
  sha256sum "$SUBJ"
  echo "build-id $bid"
  echo "== headers"
  ls "$INC/openssl/ec.h" "$INC/openssl/ecdsa.h"
  ls "$DUDECT/dudect.h"
  echo "== toolchain"
  cc --version | sed -n 1p
  echo "== host"
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
} | tee "$OUT/logs/build.identity"

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"
LDFLAGS="-L$ROOT/evidence/frc3/dso/lib -l:libcrypto.so.3 -ldl -lpthread -lm"

cc $CFLAGS -I "$INC" -I "$DUDECT" \
   -o "$OUT/build/keyclass_dudect" \
   "$OUT/harness/keyclass_dudect.c" $LDFLAGS

{
  echo "== binary"
  ls -l "$OUT/build/keyclass_dudect"
  sha256sum "$OUT/build/keyclass_dudect"
  echo "== NEEDED"
  readelf -d "$OUT/build/keyclass_dudect" | grep NEEDED
} | tee "$OUT/logs/build.binary"

# Digest after build must equal the digest before it.
got2=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got2" != "$EXPECTED" ]; then
    echo "SUBJECT CHANGED DURING BUILD: $got2" >&2
    exit 4
fi
echo "SUBJECT_UNCHANGED $got2"
echo BUILD_OK
