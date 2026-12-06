#!/bin/sh
#
# run_bridge_ownership_probe.sh — witness the allocator-triple ownership hazard
# end to end against a fresh candidate built from the current working tree.
#
# Runs INSIDE the court container (it compiles, links and executes), because the
# distribution DSOs cannot be built or run on the host. Writes only under $OUT.
#
# What it does:
#   1. links the crate archive into the libcrypto.so.3 / libssl.so.3 pair with the
#      same whole-archive + version-script procedure the release build uses;
#   2. builds the free-only interposer and the partial-resolution probe;
#   3. runs the probe (a) with no interposer and (b) with the free-only
#      interposer, which is the partial-resolution condition.
#
# A non-zero/abort run in (b) is the defect: a block allocated by the tagging
# hook and released by a different table. With the all-or-nothing triple the
# free-only interposer forces the whole triple local, so libssl allocates and
# frees with one table and the run is clean.
#
# usage: sh run_bridge_ownership_probe.sh
set -u

ROOT=${ROOT:-/work}
OUT=${OUT:-/tmp/bridge-owner}
SHELLDIR=$OUT/shell
PREFIX=$OUT/prefix
SRC=$ROOT/evidence/safe-compatible/tools
ARCHIVE=$ROOT/target/release/libopenssl_rs.a

mkdir -p "$SHELLDIR" "$PREFIX/lib" "$PREFIX/include"

if [ ! -f "$ARCHIVE" ]; then
    echo "no archive at $ARCHIVE (build the release lib first)" >&2
    exit 3
fi

echo "=== generate shell + version scripts ==="
python3 "$ROOT/forensics/tools/phase2_shell.py" --emit-shell "$SHELLDIR"
python3 "$ROOT/forensics/tools/phase2_shell.py" --emit-version-scripts "$SHELLDIR"

cp -a "$ROOT/artifacts/phase2/include/." "$PREFIX/include/"

echo "=== shell objects + DSO pair ==="
cd "$SHELLDIR" || exit 4
rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o libcrypto.shell.o libcrypto.shell.rs || exit 5
cc -shared -o "$PREFIX/lib/libcrypto.so.3" \
    -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$SHELLDIR/libcrypto.shell.o" \
    -Wl,--version-script="$SHELLDIR/libcrypto.ld" \
    -Wl,-soname,libcrypto.so.3 -Wl,--as-needed \
    -lpthread -ldl -lm -lrt -lutil || exit 6
ln -sf libcrypto.so.3 "$PREFIX/lib/libcrypto.so"

rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
    --crate-name libssl_shell -o libssl.shell.o libssl.shell.rs || exit 7
cc -shared -o "$PREFIX/lib/libssl.so.3" \
    -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$SHELLDIR/libssl.shell.o" \
    -Wl,--version-script="$SHELLDIR/libssl.ld" \
    -Wl,-soname,libssl.so.3 -Wl,--allow-multiple-definition \
    -Wl,--no-as-needed -L"$PREFIX/lib" -lcrypto -Wl,--as-needed \
    -lpthread -ldl -lm -lrt -lutil || exit 8
ln -sf libssl.so.3 "$PREFIX/lib/libssl.so"

echo "=== build interposer + probe ==="
cc -shared -fPIC -o "$OUT/libbridge_free_only.so" "$SRC/bridge_free_only_shim.c" -ldl || exit 9
cc -O0 -g -o "$OUT/probe" "$SRC/bridge_partial_resolution_probe.c" \
    -I"$PREFIX/include" -L"$PREFIX/lib" \
    -Wl,-rpath,"$PREFIX/lib" -Wl,-rpath-link,"$PREFIX/lib" \
    -lssl -lcrypto || exit 10

echo "=== probe: no interposer (full triple) ==="
LD_LIBRARY_PATH="$PREFIX/lib" "$OUT/probe"
echo "exit=$?"

echo "=== probe: free-only interposer (partial triple -> must resolve to none) ==="
LD_PRELOAD="$OUT/libbridge_free_only.so" LD_LIBRARY_PATH="$PREFIX/lib" "$OUT/probe"
echo "exit=$?"

echo "=== negative control: arena block freed by libc (must abort) ==="
LD_LIBRARY_PATH="$PREFIX/lib" "$OUT/probe" --canary
echo "canary_exit=$? (non-zero = instrument fired)"

echo "=== DSO identity (sha256) ==="
sha256sum "$PREFIX/lib/libcrypto.so.3" "$PREFIX/lib/libssl.so.3"
