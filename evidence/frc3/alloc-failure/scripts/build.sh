#!/bin/sh
# Build the FRC-3 allocation-failure differential harness inside the court.
# cwd is /work.  Each harness binary is compiled against the subject's own
# headers and linked against the subject's own libcrypto.so.3 by soname; the
# run-time DSO is selected with LD_LIBRARY_PATH, and the driver verifies the
# loaded path and its sha256 before trusting a row.
set -eu

ROOT=$(pwd)
OUT=$ROOT/evidence/frc3/alloc-failure
A_PREFIX=$ROOT/forensics/authorities/prefix/openssl-3.6.4-production
B_LIB=$ROOT/evidence/frc3/dso/lib/retained
C_LIB=$ROOT/court/frc4/fix/lib
RUST_INC=$ROOT/artifacts/phase2/install/include

mkdir -p "$OUT/build" "$OUT/raw" "$OUT/valgrind"

CFLAGS="-O2 -g -fno-strict-aliasing -Wall -Wextra -Wno-deprecated-declarations"

{
  echo "== subject digests"
  sha256sum "$A_PREFIX/lib/libcrypto.so.3" "$B_LIB/libcrypto.so.3" "$C_LIB/libcrypto.so.3"
  echo "== build ids"
  for f in "$A_PREFIX/lib/libcrypto.so.3" "$B_LIB/libcrypto.so.3" "$C_LIB/libcrypto.so.3"; do
    printf '%s ' "$f"; readelf -n "$f" | sed -n 's/.*Build ID: //p'
  done
  echo "== toolchain"
  cc --version | sed -n 1p
  valgrind --version
} | tee "$OUT/build/build.identity"

cc $CFLAGS -I "$A_PREFIX/include" -o "$OUT/build/alloc_failure.A" \
   "$OUT/harness/alloc_failure.c" \
   -L "$A_PREFIX/lib" -l:libcrypto.so.3 -ldl -lpthread -lm

cc $CFLAGS -I "$RUST_INC" -o "$OUT/build/alloc_failure.B" \
   "$OUT/harness/alloc_failure.c" \
   -L "$B_LIB" -l:libcrypto.so.3 -ldl -lpthread -lm

cc $CFLAGS -I "$RUST_INC" -o "$OUT/build/alloc_failure.C" \
   "$OUT/harness/alloc_failure.c" \
   -L "$C_LIB" -l:libcrypto.so.3 -ldl -lpthread -lm

cc $CFLAGS -fPIC -shared -o "$OUT/build/alloc_preload.so" \
   "$OUT/harness/alloc_preload.c" -ldl

# Minimal create/free-N-keys probe used to show the B/C key-setup leak is
# per-call (see the report, section 6).
cc -O1 -g -fno-strict-aliasing -Wno-deprecated-declarations -I "$A_PREFIX/include" \
   -o "$OUT/build/leak_probe.A" "$OUT/harness/leak_probe.c" \
   -L "$A_PREFIX/lib" -l:libcrypto.so.3
cc -O1 -g -fno-strict-aliasing -Wno-deprecated-declarations -I "$RUST_INC" \
   -o "$OUT/build/leak_probe.C" "$OUT/harness/leak_probe.c" \
   -L "$C_LIB" -l:libcrypto.so.3

{
  echo "== harness binaries"
  sha256sum "$OUT/build/alloc_failure.A" "$OUT/build/alloc_failure.B" \
           "$OUT/build/alloc_failure.C" "$OUT/build/alloc_preload.so" \
           "$OUT/build/leak_probe.A" "$OUT/build/leak_probe.C"
  echo "== dynamic NEEDED"
  readelf -d "$OUT/build/alloc_failure.B" | grep NEEDED
} | tee "$OUT/build/build.binaries"

echo BUILD_OK
