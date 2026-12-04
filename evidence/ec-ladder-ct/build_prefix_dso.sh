#!/bin/sh
# Build a DSO from the committed (pre-fix) tree at HEAD, without touching the
# working tree, so the timing delta can be measured against the same authority
# in the same session.
set -eu
SRC=/tmp/pre-fix-src
TGT=/tmp/pre-fix-target
rm -rf "$SRC"
mkdir -p "$SRC"
git -C /work archive HEAD | tar -x -C "$SRC"
cd "$SRC"
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$TGT" CARGO_INCREMENTAL=0 \
    /usr/local/cargo/bin/cargo build --release --lib --offline 2>&1 | tail -n 3

rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o /tmp/pre-shell.o \
    /work/artifacts/phase2/shell/libcrypto.shell.rs
cc -shared -o /tmp/pre-libcrypto.so.3 \
    -Wl,--whole-archive "$TGT/release/libopenssl_rs.a" -Wl,--no-whole-archive \
    /tmp/pre-shell.o \
    -Wl,--version-script=/work/artifacts/phase2/libcrypto.ld \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil
sha256sum /tmp/pre-libcrypto.so.3
echo PREFIX_DSO_OK
