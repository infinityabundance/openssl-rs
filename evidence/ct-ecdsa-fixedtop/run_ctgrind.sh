#!/bin/sh
# CT-ECDSA-FIXEDTOP ctgrind driver. Builds the debug test binary once and runs
# the two P-384 ECDSA signing cases under memcheck.
#
#   sh docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#     sh evidence/ct-ecdsa-fixedtop/run_ctgrind.sh <before|after>
set -eu
cd /work
PHASE=${1:?before|after}
OUT=/work/court/tmp/ct-ecdsa-fixedtop
T="$OUT/target"
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4
mkdir -p "$OUT/$PHASE"

# The tools image lacks the crate's offline registry; the court container
# builds the binary into this shared target and this driver only runs it.
if [ "${SKIP_BUILD:-0}" != 1 ]; then
    CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="$JOBS" \
        CARGO_TARGET_DIR="$T" cargo test --lib --offline --no-run 2>&1 | tail -n 3
fi

BIN=$(find "$T/debug/deps" -maxdepth 1 -type f -perm -u+x -name 'openssl_rs-*' \
    -printf '%T@ %p\n' | sort -nr | head -n 1 | cut -d' ' -f2-)
[ -n "$BIN" ] || { echo "FATAL: test binary not found" >&2; exit 1; }

run_case() { # tag testname
    tag=$1
    test=$2
    log="$OUT/$PHASE/$tag.log"
    rc=0
    valgrind --tool=memcheck --error-exitcode=99 --leak-check=no \
        --num-callers=24 --log-file="$log" \
        "$BIN" --exact "$test" --nocapture --test-threads=1 \
        >"$OUT/$PHASE/$tag.out" 2>&1 || rc=$?
    errs=$(sed -n 's/^==[0-9]*== ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$log" | head -n1)
    ctxs=$(sed -n 's/^==[0-9]*== ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$log" | head -n1)
    printf '%s errors=%s contexts=%s valgrind_exit=%s\n' \
        "$tag" "${errs:-0}" "${ctxs:-0}" "$rc"
}

run_case supplied_nonce ec::ecdsa_ossl::tests::ctgrind_p384_sign_ex_taints_key_and_nonce_inverse
run_case complete_sign ec::ecdsa_ossl::tests::ctgrind_p384_sign_taints_key_and_derived_nonce

sha256sum "$BIN" >"$OUT/$PHASE/binary.sha256"
git -C /work rev-parse HEAD >"$OUT/$PHASE/source_commit.txt"
echo CTGRIND_DONE
