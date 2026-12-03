#!/bin/sh
# run_ctgrind.sh — current-digest ctgrind re-run for the three kernels whose
# recorded evidence is at an older artefact (docs/CT-AUDIT-SCOPE.md,
# docs/KERNEL-VERIFICATION.md §3).
#
# Harnesses reused unchanged:
#   * DSO-level BN:      courts/phase18/timing/ct_bn.c
#   * source-bound tests: bn::arith::tests::ctgrind_secret_exponent_window,
#                         bn::arith::tests::ctgrind_secret_exponent_policy_width,
#                         rsa::ossl::tests::ctgrind_rsa_crt_secret_exponents
#                         (the PFP-5 / PFP-7 / PFP-8 gates)
#   * memory-borne canary: evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c
#                         on the existing canary-B DSO (build_canary.sh, memory mode)
#
# Nothing here is a new instrument. The DSO is built once by build_candidate.sh;
# this script only runs it. The in-crate tests build a debug test binary from the
# same commit and are therefore SOURCE-BOUND; the DSO runs are ARTEFACT-BOUND.
#
#   OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctcd \
#   OPENSSL_RS_COURT_MEM=8g OPENSSL_RS_COURT_MEMSWAP=8g \
#   OPENSSL_RS_COURT_DATA=6291456 \
#     bash docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#       sh forensics/ct-current-digest/run_ctgrind.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-current-digest
OUT=/work/court/tmp/ctcd
DIST="$OUT/candidate/distribution"
DSO="$DIST/libcrypto.so.3"
CANARY=/work/court/tmp/pqmlkem/canary-b/distribution/libcrypto.so.3
EXPECT_CANARY=1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

sha() { sha256sum "$1" | awk '{print $1}'; }
fail() { printf 'CT-CURRENT-DIGEST STOP: %s\n' "$*" >&2; exit 1; }
errors()   { sed -n 's/^==[0-9]*== ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1"; }
contexts() { sed -n 's/^==[0-9]*== ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$1"; }
carrier_ctx() {
    # Contexts whose reported frame is one of the ladder carriers.
    grep -c 'at 0x[0-9A-F]*: openssl_rs::bn::arith::\(run_mont_ladder\|select_window_digit\)\|mont_mul_ladder_into\|mont_mul_sos_into' "$1" || true
}

[ -f "$DSO" ] || fail "candidate DSO missing: $DSO (run build_candidate.sh first)"
DSO_SHA="$(sha "$DSO")"
[ -f "$CANARY" ] || fail "canary-B DSO missing: $CANARY"
[ "$(sha "$CANARY")" = "$EXPECT_CANARY" ] || fail "canary-B digest $(sha "$CANARY")"

mkdir -p "$EV/raw" "$OUT/instrument"
rm -f "$EV"/raw/dso-* "$EV"/raw/canary-* "$EV"/raw/dso-summary.tsv \
      "$EV"/raw/test-summary.tsv "$EV"/raw/canary-summary.tsv
# Keep test-identity.txt built by build_test.sh; test-*.log/stdout are recreated.
rm -f "$EV"/raw/test-window_* "$EV"/raw/test-policy_* "$EV"/raw/test-rsa_*

# ---------------------------------------------------------------------------
echo "=== A. DSO-level BN harness (courts/phase18/timing/ct_bn.c) ==="
cc -D_GNU_SOURCE -O1 -g -Iartifacts/phase2/install/include \
    courts/phase18/timing/ct_bn.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$OUT/instrument/ct_bn"
{
    printf 'harness_source courts/phase18/timing/ct_bn.c %s\n' "$(sha courts/phase18/timing/ct_bn.c)"
    printf 'harness_binary %s\n' "$(sha "$OUT/instrument/ct_bn")"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'ldd_libcrypto %s\n' "$(LD_LIBRARY_PATH="$DIST" ldd "$OUT/instrument/ct_bn" | awk '/libcrypto.so.3/ {print $3}')"
} | tee "$EV/raw/dso-harness-identity.txt"

printf 'case\terrors\tcontexts\tcarrier_contexts\tvalgrind_exit\n' >"$EV/raw/dso-summary.tsv"
for mode in modexp modexp_len cmpcmp cmpnaive; do
    rc=0
    LD_LIBRARY_PATH="$DIST" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 \
        --log-file="$EV/raw/dso-$mode.log" \
        "$OUT/instrument/ct_bn" "$mode" \
        >"$EV/raw/dso-$mode.stdout" 2>&1 || rc=$?
    grep -q '^ctgrind\..*\.returned=1' "$EV/raw/dso-$mode.stdout" \
        || fail "dso/$mode did not succeed"
    n=$(errors "$EV/raw/dso-$mode.log"); n=${n:-0}
    c=$(contexts "$EV/raw/dso-$mode.log"); c=${c:-0}
    cc_=$(carrier_ctx "$EV/raw/dso-$mode.log")
    printf '%s\t%s\t%s\t%s\t%s\n' "$mode" "$n" "$c" "$cc_" "$rc" \
        | tee -a "$EV/raw/dso-summary.tsv"
done
# modexp / inverse must be silent; cmpcmp is the neg control (silent);
# cmpnaive is the positive control (must fire); modexp_len must fire at the copy.
# modexp is expected silent; a nonzero result is a FINDING, recorded and carried
# to the receipt rather than aborting the remaining evidence.
if [ "$(awk '$1=="modexp"{print $2}' "$EV/raw/dso-summary.tsv")" != 0 ]; then
    echo "FINDING: DSO modexp reported errors (see raw/dso-modexp.log)"
fi
[ "$(awk '$1=="cmpcmp"{print $2}' "$EV/raw/dso-summary.tsv")" = 0 ] \
    || fail "DSO negative control reported errors"
[ "$(awk '$1=="cmpnaive"{print $2}' "$EV/raw/dso-summary.tsv")" -gt 0 ] \
    || fail "DSO positive control did not fire"
[ "$(awk '$1=="modexp_len"{print $2}' "$EV/raw/dso-summary.tsv")" -gt 0 ] \
    || fail "DSO length-taint control did not fire (harness layout may have changed)"

# ---------------------------------------------------------------------------
echo "=== B. source-bound in-crate gates (PFP-5 / PFP-7 / PFP-8) ==="
BIN="$OUT/instrument/openssl_rs-test"
[ -x "$BIN" ] || fail "prebuilt test binary missing: run build_test.sh in the conversion court"
{
    printf 'test_binary %s\n' "$(sha "$BIN")"
    printf 'test_profile debug, CARGO_PROFILE_TEST_DEBUG=0, CARGO_INCREMENTAL=0\n'
    printf 'binding SOURCE (test binary, not the release DSO)\n'
} | tee "$EV/raw/test-identity.txt"

printf 'case\ttest\terrors\tcontexts\tcarrier_contexts\tvalgrind_exit\n' >"$EV/raw/test-summary.tsv"
run_case() { # tag test env
    tag=$1; test=$2; envs=$3
    rc=0
    # shellcheck disable=SC2086
    env $envs valgrind --tool=memcheck --error-exitcode=99 --leak-check=no \
        --num-callers=24 --log-file="$EV/raw/test-$tag.log" \
        "$BIN" --exact "$test" --nocapture --test-threads=1 \
        >"$EV/raw/test-$tag.stdout" 2>&1 || rc=$?
    grep -q '^test result: ok\.' "$EV/raw/test-$tag.stdout" \
        || fail "test/$tag did not pass: $(tail -n 3 "$EV/raw/test-$tag.stdout" | tr '\n' ' ')"
    n=$(errors "$EV/raw/test-$tag.log"); n=${n:-0}
    c=$(contexts "$EV/raw/test-$tag.log"); c=${c:-0}
    cc_=$(carrier_ctx "$EV/raw/test-$tag.log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$test" "$n" "$c" "$cc_" "$rc" \
        | tee -a "$EV/raw/test-summary.tsv"
}

run_case window_taint     bn::arith::tests::ctgrind_secret_exponent_window ""
run_case window_control   bn::arith::tests::ctgrind_secret_exponent_window "CTGRIND_CONTROL=1"
run_case policy_taint     bn::arith::tests::ctgrind_secret_exponent_policy_width ""
run_case policy_control   bn::arith::tests::ctgrind_secret_exponent_policy_width "CTGRIND_POLICY_CONTROL=1"
run_case rsa_exp_taint    rsa::ossl::tests::ctgrind_rsa_crt_secret_exponents ""
run_case rsa_exp_control  rsa::ossl::tests::ctgrind_rsa_crt_secret_exponents "CTGRIND_CONTROL=1"

# window/policy taint results are recorded; nonzero is a FINDING, not an abort.
for tag in window_taint policy_taint; do
    if [ "$(awk -v t="$tag" '$1==t{print $3}' "$EV/raw/test-summary.tsv")" != 0 ]; then
        echo "FINDING: $tag reported errors (see raw/test-$tag.log)"
    fi
done
[ "$(awk '$1=="window_control"{print $3}' "$EV/raw/test-summary.tsv")" -gt 0 ] \
    || fail "window negative control did not fire"
[ "$(awk '$1=="policy_control"{print $3}' "$EV/raw/test-summary.tsv")" -gt 0 ] \
    || fail "policy negative control did not fire"

# ---------------------------------------------------------------------------
echo "=== C. memory-borne canary (PFP-31 harness, canary-B DSO) ==="
cc -O1 -g -Wall -Wextra -Wno-unused-parameter \
    -o "$OUT/instrument/pfp31_mlkem" \
    evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c -ldl
{
    printf 'harness_source evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c %s\n' \
        "$(sha evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c)"
    printf 'harness_binary %s\n' "$(sha "$OUT/instrument/pfp31_mlkem")"
    printf 'canary_dso %s\n' "$(sha "$CANARY")"
} | tee "$EV/raw/canary-identity.txt"

canary_run() { # tag mode
    tag=$1; mode=$2
    rc=0
    valgrind --tool=memcheck --error-exitcode=99 --leak-check=no \
        --num-callers=24 --log-file="$EV/raw/canary-$tag.log" \
        "$OUT/instrument/pfp31_mlkem" --lib "$CANARY" --mode "$mode" --param 512 \
        >"$EV/raw/canary-$tag.stdout" 2>&1 || rc=$?
    rp=$(sed -n 's/^LOADED realpath=\([^ ]*\) .*/\1/p' "$EV/raw/canary-$tag.stdout")
    [ "$rp" = "$(realpath "$CANARY")" ] || fail "canary/$tag: mapped ${rp:-nothing}"
    grep -q '^FOREIGN libcrypto=0' "$EV/raw/canary-$tag.stdout" \
        || fail "canary/$tag: foreign libcrypto mapping"
    n=$(errors "$EV/raw/canary-$tag.log"); n=${n:-0}
    c=$(contexts "$EV/raw/canary-$tag.log"); c=${c:-0}
    dc=$(grep -c 'at 0x[0-9A-F]*: openssl_rs::ml_kem::key::decap ' "$EV/raw/canary-$tag.log" || true)
    printf '%s\t%s\t%s\t%s\t%s\n' "$tag" "$n" "$c" "${dc:-0}" "$rc" \
        | tee -a "$EV/raw/canary-summary.tsv"
}
printf 'case\terrors\tcontexts\tdecap_contexts\tvalgrind_exit\n' >"$EV/raw/canary-summary.tsv"
canary_run control control
canary_run taint   taint
grep -q '^TAINT name=kem-seed bytes=64' "$EV/raw/canary-taint.stdout" \
    || fail "canary/taint: nothing tainted"
CANARY_DECAP=$(awk '$1=="taint"{print $4}' "$EV/raw/canary-summary.tsv")
[ "${CANARY_DECAP:-0}" -ge 1 ] \
    || fail "canary did not fire: 0 decap contexts on a memory-borne branch"

# ---------------------------------------------------------------------------
{ for f in "$EV/raw"/test-*.log "$EV/raw"/dso-*.log; do
      echo "--- $(basename "$f")"
      grep -E 'Conditional jump|Use of uninitialised|depends on uninitialised|Uninitialised value was created' "$f" \
          | sed -n 's/.*at 0x[0-9A-F]*: \(.*\)$/\1/p' | sed 's/ (in .*)//' \
          | sort | uniq -c | sort -rn | head -12 || true
  done; } >"$EV/raw/origins.txt"

{
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'canary_dso %s\n' "$(sha "$CANARY")"
    printf 'valgrind %s\n' "$(valgrind --version)"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-unknown}"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'court_mem_events %s\n' "$(tr '\n' ' ' </sys/fs/cgroup/memory.events 2>/dev/null || echo n/a)"
} | tee "$EV/raw/run-meta.txt"

rm -rf "$OUT/test-target"
echo "ctgrind: done"
