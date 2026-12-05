#!/bin/sh
#
# run_bridge_probes.sh — measure the cross-DSO bridge's assumptions.
#
# Runs INSIDE the court container (docker/openssl-rs-court.sh exec), because it
# compiles and executes. Writes only under /tmp/bridge.
#
# Two measurements:
#   1. layout  — the byte offset of the default context's `comp_methods` field
#                (index 21 answers the field's address), per prefix. This tests
#                whether the crate's `#[repr(C)] OsslLibCtx` is byte-identical
#                to libcrypto's `ossl_lib_ctx_st`.
#   2. alloc   — a forwarding CRYPTO_malloc interposer (LD_PRELOAD) around one
#                allocation, to see whether `foreign_symbol` admits it and
#                whether the candidate's per-call dlsym recurses.
#
# usage: sh run_bridge_probes.sh
set -eu

CAND=${CAND:-/work/artifacts/install-2ec587d7-adc238f3}
AUTH=${AUTH:-/work/forensics/authorities/prefix/openssl-3.6.4-production}
SRC=${SRC:-/work/evidence/safe-compatible/tools}
OUT=${OUT:-/tmp/bridge}

mkdir -p "$OUT"

build_layout() {
    cc -O0 -g -o "$OUT/layout-$1" "$SRC/bridge_layout_probe.c" \
        -I"$2/include" -L"$2/lib" \
        -Wl,-rpath,"$2/lib" -Wl,-rpath-link,"$2/lib" -lcrypto
}
build_alloc() {
    cc -O0 -g -o "$OUT/alloc-$1" "$SRC/bridge_alloc_probe.c" \
        -I"$2/include" -L"$2/lib" \
        -Wl,-rpath,"$2/lib" -Wl,-rpath-link,"$2/lib" -lcrypto
}

build_layout candidate "$CAND"
build_layout authority "$AUTH"
build_alloc candidate "$CAND"
build_alloc authority "$AUTH"
cc -O0 -g -shared -fPIC -o "$OUT/libbridge_shim.so" \
    "$SRC/bridge_interpose_shim.c" -ldl

echo "=== layout candidate ==="
LD_LIBRARY_PATH="$CAND/lib" "$OUT/layout-candidate"
echo "=== layout authority ==="
LD_LIBRARY_PATH="$AUTH/lib" "$OUT/layout-authority"
echo "=== alloc candidate, no shim ==="
LD_LIBRARY_PATH="$CAND/lib" "$OUT/alloc-candidate"
echo "=== alloc authority, no shim ==="
LD_LIBRARY_PATH="$AUTH/lib" "$OUT/alloc-authority"
echo "=== alloc candidate, WITH forwarding shim ==="
LD_PRELOAD="$OUT/libbridge_shim.so" LD_LIBRARY_PATH="$CAND/lib" "$OUT/alloc-candidate"
echo "cand_exit=$?"
echo "=== alloc authority, WITH forwarding shim ==="
LD_PRELOAD="$OUT/libbridge_shim.so" LD_LIBRARY_PATH="$AUTH/lib" "$OUT/alloc-authority"
echo "auth_exit=$?"
