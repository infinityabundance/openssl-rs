#!/bin/sh
# Build the FRC-4 deployment-subject harnesses against the retained stripped DSO.
# Runs inside the court (tools image); cwd is /work.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/dso
# The canonical subject is the committed stripped DSO at the link-time name.
# (The historical 606b63c3 subject is retained at lib/retained/.)
DSO=$ROOT/evidence/frc3/dso/lib/libcrypto.so.3
INC=$ROOT/artifacts/phase2/install/include
DUDECT=$ROOT/courts/phase18/timing/third_party/dudect

mkdir -p "$OUT/build" "$OUT/lib" "$OUT/raw" "$OUT/logs"

# The evidence tree carries the subject itself at the link-time name (a symlink
# into the gitignored court/ tree would not survive a fresh clone).  When the
# source already is that committed file, leave it untouched; the subject is
# never modified.
[ "$DSO" = "$OUT/lib/libcrypto.so.3" ] || cp "$DSO" "$OUT/lib/libcrypto.so.3"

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
