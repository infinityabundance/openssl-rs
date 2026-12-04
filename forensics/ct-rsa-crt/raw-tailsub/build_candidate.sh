#!/bin/sh
# build_candidate.sh — release build of the RSA CRT tail-congruency candidate
# (fixed-width modular subtraction at the public modulus width).
#
# Adaptation of ../build_tail_candidate.sh with its own output tree and identity
# file so the F-CT-RSA-CRT-TAIL and admission evidence is not overwritten.
#
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctrsa \
#     sh docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#       sh forensics/ct-rsa-crt/raw-tailsub/build_candidate.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-rsa-crt/raw-tailsub
OUT=/work/court/tmp/ctrsa-tailsub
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
mkdir -p "$OUT/candidate/distribution" "$OUT/candidate/shell"

SOURCE_COMMIT="$(git -C /work rev-parse HEAD)"
fingerprint() { find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; }
fingerprint >"$OUT/candidate/src.sha256"
SRC_FP="$(sha256sum "$OUT/candidate/src.sha256" | awk '{print $1}')"
git -C /work diff -- src Cargo.toml Cargo.lock build.rs >"$OUT/candidate/src.diff"
git -C /work status --porcelain -- src Cargo.toml Cargo.lock build.rs \
    >"$OUT/candidate/tracked.dirty" || true

echo "=== cargo build --release --lib --offline (JOBS=$JOBS) ==="
CARGO_BUILD_JOBS="$JOBS" CARGO_TARGET_DIR="$OUT/candidate/target" \
    cargo build --release --lib --offline

echo "=== link distribution DSOs ==="
rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/candidate/shell/libcrypto.shell.o" "$SHELL_RS"
cc -shared -o "$OUT/candidate/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/candidate/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/candidate/shell/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil

cp "$SSL_SHELL" "$OUT/candidate/shell/libssl.shell.o"
cc -shared -o "$OUT/candidate/distribution/libssl.so.3" \
    -Wl,--whole-archive "$OUT/candidate/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/candidate/shell/libssl.shell.o" \
    -Wl,--version-script="$SSL_SCRIPT" \
    -Wl,-soname,libssl.so.3 \
    -Wl,--allow-multiple-definition \
    -Wl,--no-as-needed -L"$OUT/candidate/distribution" -l:libcrypto.so.3 -Wl,--as-needed \
    -lpthread -ldl -lm -lrt -lutil

fingerprint >"$OUT/candidate/src.after.sha256"
cmp -s "$OUT/candidate/src.sha256" "$OUT/candidate/src.after.sha256" || {
    echo "FATAL: src fingerprint changed during the build" >&2
    exit 90
}

DSO="$OUT/candidate/distribution/libcrypto.so.3"
{
    printf 'source_commit %s\n' "$SOURCE_COMMIT"
    printf 'source_tree_fingerprint %s\n' "$SRC_FP"
    printf 'source_files %s\n' "$(wc -l <"$OUT/candidate/src.sha256")"
    printf 'src_diff_sha256 %s\n' "$(sha256sum "$OUT/candidate/src.diff" | awk '{print $1}')"
    printf 'tracked_dirty_lines %s\n' "$(wc -l <"$OUT/candidate/tracked.dirty")"
    printf 'limbs_rs_sha256 %s\n' "$(sha256sum src/bn/limbs.rs | awk '{print $1}')"
    printf 'bignum_rs_sha256 %s\n' "$(sha256sum src/bn/bignum.rs | awk '{print $1}')"
    printf 'rsa_ossl_rs_sha256 %s\n' "$(sha256sum src/rsa/ossl.rs | awk '{print $1}')"
    printf 'mont_rs_sha256 %s\n' "$(sha256sum src/bn/mont.rs | awk '{print $1}')"
    printf 'rsa_fixture_sha256 %s\n' "$(sha256sum courts/phase18/timing/fixtures/rsa2048.der | awk '{print $1}')"
    printf 'rustc %s\n' "$(rustc --version)"
    printf 'cargo %s\n' "$(cargo --version)"
    printf 'cc %s\n' "$(cc --version | head -n 1)"
    printf 'profile release (overflow-checks=true, panic=unwind; Cargo.toml [profile.release])\n'
    printf 'flags cargo build --release --lib --offline; CARGO_BUILD_JOBS=%s\n' "$JOBS"
    printf 'archive_sha256 %s\n' "$(sha256sum "$OUT/candidate/target/release/libopenssl_rs.a" | awk '{print $1}')"
    printf 'dso_sha256 %s\n' "$(sha256sum "$DSO" | awk '{print $1}')"
    printf 'dso_size %s\n' "$(stat -c %s "$DSO")"
    printf 'build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
    printf 'libssl_sha256 %s\n' "$(sha256sum "$OUT/candidate/distribution/libssl.so.3" | awk '{print $1}')"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-unknown}"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak_after_build %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'rlmit_data_kib %s\n' "$(ulimit -d)"
} | tee "$EV/build-inputs.txt"

echo "build: done"
