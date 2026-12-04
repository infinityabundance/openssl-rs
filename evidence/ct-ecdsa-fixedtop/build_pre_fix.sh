#!/bin/sh
# Build a release-form libcrypto.so.3 from HEAD (the pre-fix tree: the fix is
# uncommitted), into the court's scratch area, so the timing delta compares the
# same bench against the same authority in one session.
set -eu
cd /work
OUT=/work/court/tmp/ct-ecdsa-fixedtop
SRC="$OUT/pre-src"
TGT="$OUT/pre-target"

rm -rf "$SRC"
mkdir -p "$SRC"
git -C /work archive HEAD | tar -x -C "$SRC"
cd "$SRC"
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$TGT" CARGO_INCREMENTAL=0 \
    /usr/local/cargo/bin/cargo build --release --lib --offline 2>&1 | tail -n 3

rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/pre-shell.o" \
    /work/artifacts/phase2/shell/libcrypto.shell.rs
cc -shared -o "$OUT/pre-libcrypto.so.3" \
    -Wl,--whole-archive "$TGT/release/libopenssl_rs.a" -Wl,--no-whole-archive \
    "$OUT/pre-shell.o" \
    -Wl,--version-script=/work/artifacts/phase2/libcrypto.ld \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil
sha256sum "$OUT/pre-libcrypto.so.3"
echo PREFIX_DSO_OK
