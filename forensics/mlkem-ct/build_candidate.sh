#!/bin/sh
# build_candidate.sh — PQ-MLKEM-LEAKAGE: build the release DSO for the ML-KEM
# decapsulation path at the current HEAD, once, in a fresh target dir.
#
# This is a bounded reproduction build. It mirrors the PFP-31 repair build
# (evidence/performance-frontier/campaigns/PFP-31/build_repair.sh) but records
# only the candidate; the canary is built by build_canary.sh from a scratch
# git-archive copy, never from the shipped tree.
#
#   OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
#   OPENSSL_RS_COURT_DATA=6291456 CARGO_BUILD_JOBS=4 \
#     sh docker/openssl-rs-court.sh exec sh forensics/mlkem-ct/build_candidate.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh

EV=/work/forensics/mlkem-ct
OUT=/work/court/tmp/pqmlkem/candidate
SHELL_RS=/work/artifacts/phase2/shell/libcrypto.shell.rs
VERSION_SCRIPT=/work/artifacts/phase2/libcrypto.ld
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

for f in "$SHELL_RS" "$VERSION_SCRIPT"; do
    [ -f "$f" ] || { echo "FATAL: missing $f" >&2; exit 1; }
done

mkdir -p "$OUT/distribution" "$OUT/shell" "$EV/raw"

SOURCE_COMMIT="$(git -C /work rev-parse HEAD)"
fingerprint() { find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; }
fingerprint >"$OUT/src.sha256"
SRC_FP="$(sha256sum "$OUT/src.sha256" | awk '{print $1}')"
git -C /work diff -- src Cargo.toml Cargo.lock build.rs >"$OUT/src.diff"

echo "=== cargo build --release --lib --offline (JOBS=$JOBS) ==="
rm -rf "$OUT/target"
CARGO_BUILD_JOBS="$JOBS" CARGO_TARGET_DIR="$OUT/target" \
    cargo build --release --lib --offline

echo "=== link distribution DSO ==="
rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/shell/libcrypto.shell.o" "$SHELL_RS"
cc -shared -o "$OUT/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/shell/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil

fingerprint >"$OUT/src.after.sha256"
cmp -s "$OUT/src.sha256" "$OUT/src.after.sha256" || {
    echo "FATAL: src fingerprint changed during the build" >&2
    exit 90
}

DSO="$OUT/distribution/libcrypto.so.3"
{
    printf 'source_commit %s\n' "$SOURCE_COMMIT"
    printf 'source_tree_fingerprint %s\n' "$SRC_FP"
    printf 'source_files %s\n' "$(wc -l <"$OUT/src.sha256")"
    printf 'src_diff_sha256 %s\n' "$(sha256sum "$OUT/src.diff" | awk '{print $1}')"
    printf 'constant_time_sha256 %s\n' "$(sha256sum src/runtime/constant_time.rs | awk '{print $1}')"
    printf 'ml_kem_key_sha256 %s\n' "$(sha256sum src/ml_kem/key.rs | awk '{print $1}')"
    printf 'cargo_lock_sha256 %s\n' "$(sha256sum Cargo.lock | awk '{print $1}')"
    printf 'rustc %s\n' "$(rustc --version)"
    printf 'cargo %s\n' "$(cargo --version)"
    printf 'cc %s\n' "$(cc --version | head -n 1)"
    printf 'target_triple %s\n' "$(rustc -vV | sed -n 's/^host: //p')"
    printf 'profile release (overflow-checks=true, panic=unwind; Cargo.toml [profile.release])\n'
    printf 'flags cargo build --release --lib --offline; CARGO_BUILD_JOBS=%s\n' "$JOBS"
    printf 'archive_sha256 %s\n' "$(sha256sum "$OUT/target/release/libopenssl_rs.a" | awk '{print $1}')"
    printf 'dso_sha256 %s\n' "$(sha256sum "$DSO" | awk '{print $1}')"
    printf 'dso_size %s\n' "$(stat -c %s "$DSO")"
    printf 'build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
} | tee "$EV/raw/build-inputs.txt"

echo "build: done"
