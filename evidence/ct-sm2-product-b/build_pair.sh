#!/bin/bash
set -eu
cd /work
. /work/forensics/tools/require_court.sh
export PATH=/usr/local/cargo/bin:$PATH
SRC=$1; OUT=$2
CRYPTO_SHELL=/work/artifacts/phase2/shell/libcrypto.shell.rs
SSL_SHELL=/work/artifacts/phase2/shell/libssl.shell.rs
CRYPTO_VS=/work/artifacts/phase2/libcrypto.ld
SSL_VS=/work/artifacts/phase2/libssl.ld
mkdir -p "$OUT/distribution"
rm -rf "$OUT/target"
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$OUT/target" cargo build --release --lib --offline --manifest-path "$SRC/Cargo.toml"
rustc --edition 2021 --emit=obj --crate-type lib -O --crate-name libcrypto_shell -o "$OUT/libcrypto.shell.o" "$CRYPTO_SHELL"
cc -shared -o "$OUT/distribution/libcrypto.so.3" -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" -Wl,--no-whole-archive "$OUT/libcrypto.shell.o" -Wl,--version-script="$CRYPTO_VS" -Wl,-soname,libcrypto.so.3 -lpthread -ldl -lm -lrt -lutil
rustc --edition 2021 --emit=obj --crate-type lib -O --crate-name libssl_shell -o "$OUT/libssl.shell.o" "$SSL_SHELL"
cc -shared -o "$OUT/distribution/libssl.so.3" -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" -Wl,--no-whole-archive "$OUT/libssl.shell.o" -Wl,--version-script="$SSL_VS" -Wl,-soname,libssl.so.3 -Wl,--allow-multiple-definition -Wl,--no-as-needed -L"$OUT/distribution" -l:libcrypto.so.3 -Wl,--as-needed -lpthread -ldl -lm -lrt -lutil
sha256sum "$OUT/distribution/libcrypto.so.3" "$OUT/distribution/libssl.so.3"
printf "peak %s\n" "$(cat /sys/fs/cgroup/memory.peak)"
