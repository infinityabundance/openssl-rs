#!/bin/sh
# build_test.sh — build the in-crate ctgrind test binary in the conversion court
# (the tools image has no cargo index, and the test binary is not valgrind-run
# here). The binary is copied to court/tmp/ctcd/instrument so the tools court can
# run it under valgrind; both images share the same base and glibc.
#
#   OPENSSL_RS_COURT_NAME=openssl-rs-court OPENSSL_RS_COURT_DATA=6291456 \
#     bash docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#       sh forensics/ct-current-digest/build_test.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-current-digest
OUT=/work/court/tmp/ctcd
T="$OUT/test-target"
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

mkdir -p "$EV/raw" "$OUT/instrument"
rm -rf "$T"
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="$JOBS" \
    CARGO_TARGET_DIR="$T" cargo test --lib --offline --no-run 2>&1 | tail -n 3
BIN=$(find "$T/debug/deps" -maxdepth 1 -type f -perm -u+x -name 'openssl_rs-*' | head -n 1)
[ -n "$BIN" ] || { echo "FATAL: test binary not found" >&2; exit 1; }
cp "$BIN" "$OUT/instrument/openssl_rs-test"
{
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'test_binary %s\n' "$(sha256sum "$OUT/instrument/openssl_rs-test" | awk '{print $1}')"
    printf 'test_binary_path_in_court %s\n' "$OUT/instrument/openssl_rs-test"
    printf 'test_profile debug, CARGO_PROFILE_TEST_DEBUG=0, CARGO_INCREMENTAL=0\n'
    printf 'binding SOURCE (test binary, not the release DSO)\n'
    printf 'rustc %s\n' "$(rustc --version)"
    printf 'cargo %s\n' "$(cargo --version)"
} | tee "$EV/raw/test-identity.txt"
rm -rf "$T"
echo "test build: done"
