#!/bin/sh
# Link the candidate libssl.so.3 from the same archive build_candidate.sh used,
# so the release gate can take the pair. Mirrors evidence/frc4's relink script.
set -eu
cd /work

OUT=/work/court/tmp/pfp11
ARCHIVE=/work/target/release/libopenssl_rs.a
SHELL=/work/artifacts/phase2/shell/libssl.shell.rs
LD=/work/artifacts/phase2/libssl.ld

echo "archive_sha256=$(sha256sum "$ARCHIVE" | awk '{print $1}')"
mkdir -p "$OUT/shell"
rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libssl_shell -o "$OUT/shell/libssl.shell.o" "$SHELL"
ln -sf libcrypto.so.3 "$OUT/distribution/libcrypto.so"
cc -shared -o "$OUT/distribution/libssl.so.3" \
    -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$OUT/shell/libssl.shell.o" \
    -Wl,--version-script="$LD" \
    -Wl,-soname,libssl.so.3 \
    -Wl,--allow-multiple-definition \
    -Wl,--no-as-needed -L"$OUT/distribution" -lcrypto -Wl,--as-needed \
    -lpthread -ldl -lm -lrt -lutil
echo "libssl_sha256=$(sha256sum "$OUT/distribution/libssl.so.3" | awk '{print $1}')"
echo "libcrypto_sha256=$(sha256sum "$OUT/distribution/libcrypto.so.3" | awk '{print $1}')"
echo RELINK_OK
