#!/bin/sh
# Release 0.0.63 runtime witnesses, bound to the released DSO pair.
# Run inside the court: sh evidence/release-0.0.63/runtime-witnesses/run-witnesses.sh
set -u
DIR=/work/artifacts/phase2/install/lib
MOD=/work/artifacts/phase2/install/lib/ossl-modules
SRC=/work/forensics/rt-split
OUT=/work/evidence/release-0.0.63/runtime-witnesses
BIN=/tmp/rt-split-witness-bin
mkdir -p "$BIN" "$OUT"

echo "libcrypto sha256 $(sha256sum "$DIR/libcrypto.so.3" | cut -d' ' -f1)"
echo "libssl    sha256 $(sha256sum "$DIR/libssl.so.3" | cut -d' ' -f1)"

gcc -O0 -g -o "$BIN/runtime" "$SRC/runtime-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/runtime" > "$OUT/error-queue-runtime-witness.txt" 2>&1
echo "runtime-witness exit=$?"

gcc -O0 -g -o "$BIN/obj" "$SRC/obj-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/obj" > "$OUT/obj-witness.txt" 2>&1
echo "obj-witness exit=$?"

gcc -O0 -g -o "$BIN/rng" "$SRC/rng-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/rng" > "$OUT/rng-witness.txt" 2>&1
echo "rng-witness exit=$?"

gcc -O0 -g -o "$BIN/init-thread" "$SRC/init-thread-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/init-thread" > "$OUT/init-thread-witness.txt" 2>&1
echo "init-thread-witness exit=$?"

gcc -O0 -g -o "$BIN/provider" "$SRC/provider-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" OPENSSL_MODULES="$MOD" "$BIN/provider" > "$OUT/provider-witness.txt" 2>&1
echo "provider-witness exit=$?"

gcc -O0 -g -o "$BIN/allocator" "$SRC/allocator-witness.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/allocator" default > "$OUT/allocator-witness-default.txt" 2>&1
echo "allocator-witness default exit=$?"
LD_LIBRARY_PATH="$DIR" "$BIN/allocator" install > "$OUT/allocator-witness-install.txt" 2>&1
echo "allocator-witness install exit=$?"

gcc -O0 -g -o "$BIN/interposition" "$SRC/interposition-probe.c" -ldl || exit 1
gcc -O0 -shared -fPIC -o "$BIN/crypto-shim.so" "$SRC/crypto-interposer.c" -ldl || exit 1
LD_LIBRARY_PATH="$DIR" "$BIN/interposition" control > "$OUT/interposition-probe-control.txt" 2>&1
echo "interposition-probe control exit=$?"
LD_PRELOAD="$BIN/crypto-shim.so" LD_LIBRARY_PATH="$DIR" "$BIN/interposition" shim > "$OUT/interposition-probe-shim.txt" 2>&1
echo "interposition-probe shim exit=$?"
