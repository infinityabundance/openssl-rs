#!/bin/sh
# build_candidate.sh — one release build of the current candidate for the
# artefact-level RSA CRT ctgrind run (forensics/ct-rsa-crt/RECEIPT.md).
#
# Copied from forensics/ct-current-digest/build_candidate.sh (same shell +
# version script, same profile) so this campaign does not overwrite the
# current-digest builds or its evidence. Writes under court/tmp/ctrsa and
# forensics/ct-rsa-crt/raw only.
#
#   OPENSSL_RS_COURT_IMAGE=openssl-rs-court:1 \
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctrsa \
#   OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
#   OPENSSL_RS_COURT_DATA=6291456 \
#     bash docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#       sh forensics/ct-rsa-crt/build_candidate.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-rsa-crt
OUT=/work/court/tmp/ctrsa
# The vendored cargo-index is a declared input family (F1); install it so an
# otherwise empty cargo cache resolves the locked `loom` dev-dependency offline.
CARGO_HOME_DIR=${CARGO_HOME:-/usr/local/cargo}
if [ -d /work/forensics/repro/crates-index/registry/index ]; then
    if [ -z "$(find "$CARGO_HOME_DIR/registry/index" -type f 2>/dev/null | head -1)" ]; then
        mkdir -p "$CARGO_HOME_DIR"
        cp -a /work/forensics/repro/crates-index/registry "$CARGO_HOME_DIR/"
    fi
fi
SHELL_RS=/work/artifacts/phase2/shell/libcrypto.shell.rs
VERSION_SCRIPT=/work/artifacts/phase2/libcrypto.ld
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

for f in "$SHELL_RS" "$VERSION_SCRIPT"; do
    [ -f "$f" ] || { echo "FATAL: missing $f" >&2; exit 1; }
done

mkdir -p "$OUT/candidate/distribution" "$OUT/candidate/shell" "$EV/raw"

SOURCE_COMMIT="$(git -C /work rev-parse HEAD)"
fingerprint() { find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; }
fingerprint >"$OUT/candidate/src.sha256"
SRC_FP="$(sha256sum "$OUT/candidate/src.sha256" | awk '{print $1}')"
git -C /work diff -- src Cargo.toml Cargo.lock build.rs >"$OUT/candidate/src.diff"
git -C /work status --porcelain -- src Cargo.toml Cargo.lock build.rs \
    >"$OUT/candidate/tracked.dirty" || true

echo "=== cargo build --release --lib --offline (JOBS=$JOBS) ==="
rm -rf "$OUT/candidate/target"
CARGO_BUILD_JOBS="$JOBS" CARGO_TARGET_DIR="$OUT/candidate/target" \
    cargo build --release --lib --offline

echo "=== link distribution DSO ==="
rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/candidate/shell/libcrypto.shell.o" "$SHELL_RS"
cc -shared -o "$OUT/candidate/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/candidate/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/candidate/shell/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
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
    printf 'arith_rs_sha256 %s\n' "$(sha256sum src/bn/arith.rs | awk '{print $1}')"
    printf 'dh_key_rs_sha256 %s\n' "$(sha256sum src/dh/key.rs | awk '{print $1}')"
    printf 'rsa_ossl_rs_sha256 %s\n' "$(sha256sum src/rsa/ossl.rs | awk '{print $1}')"
    printf 'rsa_fixture_sha256 %s\n' "$(sha256sum courts/phase18/timing/fixtures/rsa2048.der | awk '{print $1}')"
    printf 'constant_time_sha256 %s\n' "$(sha256sum src/runtime/constant_time.rs | awk '{print $1}')"
    printf 'cargo_lock_sha256 %s\n' "$(sha256sum Cargo.lock | awk '{print $1}')"
    printf 'rustc %s\n' "$(rustc --version)"
    printf 'cargo %s\n' "$(cargo --version)"
    printf 'cc %s\n' "$(cc --version | head -n 1)"
    printf 'target_triple %s\n' "$(rustc -vV | sed -n 's/^host: //p')"
    printf 'profile release (overflow-checks=true, panic=unwind; Cargo.toml [profile.release])\n'
    printf 'flags cargo build --release --lib --offline; CARGO_BUILD_JOBS=%s\n' "$JOBS"
    printf 'archive_sha256 %s\n' "$(sha256sum "$OUT/candidate/target/release/libopenssl_rs.a" | awk '{print $1}')"
    printf 'dso_sha256 %s\n' "$(sha256sum "$DSO" | awk '{print $1}')"
    printf 'dso_size %s\n' "$(stat -c %s "$DSO")"
    printf 'build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-${PHASE24_IMAGE:-unknown}}"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak_after_build %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'rlmit_data_kib %s\n' "$(ulimit -d)"
} | tee "$EV/raw/build-inputs.txt"

echo "build: done"
