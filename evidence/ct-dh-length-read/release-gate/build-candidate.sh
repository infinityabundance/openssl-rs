#!/bin/sh
# Build the candidate libcrypto/libssl pair for the CT-DH-EXTERNAL release gate.
# Runs inside the court tools image (cargo, cc, valgrind). Writes only under
# /work/court/tmp/ct-dh-external. Mirrors the established whole-archive +
# version-script link in forensics/ct-rsa-crt/build_tail_candidate.sh.
set -eu
cd /work
PATH=/usr/local/cargo/bin:$PATH
export PATH

OUT=/work/court/tmp/ct-dh-external/candidate
SHELL_RS=/work/artifacts/phase2/shell/libcrypto.shell.rs
VERSION_SCRIPT=/work/artifacts/phase2/libcrypto.ld
SSL_SHELL=/work/court/curl-hybrid/gen/libssl.shell.o
SSL_SCRIPT=/work/court/curl-hybrid/gen/libssl.ld
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

for f in "$SHELL_RS" "$VERSION_SCRIPT" "$SSL_SHELL" "$SSL_SCRIPT"; do
    [ -f "$f" ] || { echo "FATAL: missing $f" >&2; exit 1; }
done

rm -rf "$OUT"
mkdir -p "$OUT/distribution" "$OUT/shell"

fingerprint() { find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; }
fingerprint >"$OUT/src.sha256"
SRC_FP="$(sha256sum "$OUT/src.sha256" | awk '{print $1}')"

echo "=== cargo build --release --lib --offline (JOBS=$JOBS) ==="
CARGO_BUILD_JOBS="$JOBS" CARGO_TARGET_DIR="$OUT/target" \
    cargo build --release --lib --offline

rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/shell/libcrypto.shell.o" "$SHELL_RS"

cc -shared -o "$OUT/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/shell/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil

cp "$SSL_SHELL" "$OUT/shell/libssl.shell.o"
cc -shared -o "$OUT/distribution/libssl.so.3" \
    -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/shell/libssl.shell.o" \
    -Wl,--version-script="$SSL_SCRIPT" \
    -Wl,-soname,libssl.so.3 \
    -Wl,--allow-multiple-definition \
    -Wl,--no-as-needed -L"$OUT/distribution" -l:libcrypto.so.3 -Wl,--as-needed \
    -lpthread -ldl -lm -lrt -lutil

fingerprint >"$OUT/src.after.sha256"
cmp -s "$OUT/src.sha256" "$OUT/src.after.sha256" || {
    echo "FATAL: src fingerprint changed during the build" >&2
    exit 90
}

DSO="$OUT/distribution/libcrypto.so.3"
{
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'source_tree_fingerprint %s\n' "$SRC_FP"
    printf 'tracked_dirty_lines %s\n' "$(git -C /work status --porcelain -- src Cargo.toml Cargo.lock build.rs | wc -l)"
    printf 'dh_key_rs_sha256 %s\n' "$(sha256sum src/dh/key.rs | awk '{print $1}')"
    printf 'archive_sha256 %s\n' "$(sha256sum "$OUT/target/release/libopenssl_rs.a" | awk '{print $1}')"
    printf 'dso_sha256 %s\n' "$(sha256sum "$DSO" | awk '{print $1}')"
    printf 'dso_size %s\n' "$(stat -c %s "$DSO")"
    printf 'libssl_sha256 %s\n' "$(sha256sum "$OUT/distribution/libssl.so.3" | awk '{print $1}')"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
} | tee "$OUT/build-inputs.txt"
echo "build: done"
