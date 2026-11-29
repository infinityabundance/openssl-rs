#!/bin/sh
# Build the FRC-4 deployment-subject harnesses against the retained stripped DSO.
# Runs inside the court (tools image); cwd is /work.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/dso
CAND=$ROOT/court/frc4/canonical-candidate
DSO=$CAND/libcrypto.so.3-606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
INC=$ROOT/artifacts/phase2/install/include
DUDECT=$ROOT/courts/phase18/timing/third_party/dudect

mkdir -p "$OUT/build" "$OUT/lib" "$OUT/raw" "$OUT/logs"

# Copy the retained stripped DSO to the link-time name, so the evidence tree
# carries the subject itself (a symlink into the gitignored court/ tree would
# not survive a fresh clone).  The retained file is never modified.
cp "$DSO" "$OUT/lib/libcrypto.so.3"

{
  echo "== subject"
  sha256sum "$DSO"
  readelf -n "$DSO" | sed -n 's/.*Build ID: //p'
  echo "== packaged subject copy"
  ls -l "$OUT/lib/libcrypto.so.3"
  sha256sum "$OUT/lib/libcrypto.so.3"
  echo "== headers"
  ls "$INC/openssl/ecdsa.h"
  echo "== toolchain"
  cc --version | sed -n 1p
  valgrind --version
} | tee "$OUT/logs/build.identity"

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"
LDFLAGS="-L$OUT/lib -l:libcrypto.so.3 -ldl -lpthread -lm"

cc $CFLAGS -I "$INC" -o "$OUT/build/ctgrind_dso" \
   "$OUT/harness/ctgrind_dso.c" $LDFLAGS
cc $CFLAGS -I "$INC" -I "$DUDECT" -o "$OUT/build/dudect_dso" \
   "$OUT/harness/dudect_dso.c" $LDFLAGS
cc $CFLAGS -I "$INC" -o "$OUT/build/select" \
   "$OUT/harness/select.c" $LDFLAGS

{
  echo "== binaries"
  ls -l "$OUT/build/ctgrind_dso" "$OUT/build/dudect_dso" "$OUT/build/select"
  sha256sum "$OUT/build/ctgrind_dso" "$OUT/build/dudect_dso" "$OUT/build/select"
  echo "== dynamic NEEDED"
  readelf -d "$OUT/build/ctgrind_dso" | grep NEEDED
} | tee "$OUT/logs/build.binaries"

echo BUILD_OK
