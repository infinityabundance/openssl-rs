#!/bin/sh
# run_tailsub.sh — F-CT-RSA-CRT-TAILSUB: the tail congruency at a fixed width.
#
# Runs in the tools image (valgrind). Candidate = the DSO pair built by
# build_candidate.sh from the current tree. Before = the admission candidate
# 67371d71 (the receipt's §15 candidate), preserved under raw-tailsub/before.
#
#   OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctrsa-tools \
#     sh docker/openssl-rs-court.sh exec sh forensics/ct-rsa-crt/raw-tailsub/run_tailsub.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-rsa-crt/raw-tailsub
RAW="$EV"
OUT=/work/court/tmp/ctrsa-tailsub
DIST="$OUT/candidate/distribution"
DSO="$DIST/libcrypto.so.3"
SSL="$DIST/libssl.so.3"
BEFORE="$RAW/before"
BEFORE_DSO="$BEFORE/libcrypto.so.3"
EXPECT_BEFORE=67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57
CANARY=/work/court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3
EXPECT_CANARY=9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
AUTH_INC=/work/forensics/authorities/prefix/openssl-3.6.4-production/include
INC=/work/artifacts/phase2/install/include
DER=/work/courts/phase18/timing/fixtures/rsa2048.der
EXPECT_DIGEST=e6333307e55a0325

mkdir -p "$RAW/instrument"

sha() { sha256sum "$1" | awk '{print $1}'; }
fail() { printf 'CT-RSA-TAILSUB STOP: %s\n' "$*" >&2; exit 1; }
errors()   { sed -n 's/^==[0-9]*== ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1"; }
contexts() { sed -n 's/^==[0-9]*== ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$1"; }
top_frames() {
    awk '
      /^==[0-9]+== (Conditional jump|Use of uninitialised|Invalid read|Invalid write|Syscall param|Jump to)/ { want = 1; next }
      want && /^==[0-9]+==    at 0x/ { print; want = 0 }
    ' "$1"
}
carrier_of() {
    top_frames "$1" | grep -cE 'run_mont_ladder|select_window_digit|mont_mul_ladder_into|mont_mul_sos_into|mont_mul' || true
}
symbol_of() { sed -n 's/.*at 0x[0-9A-F]*: \(.*\)$/\1/p' | sed 's/ (in .*)//'; }
digest_of()  { sed -n 's/^ctrsa\.out=//p' "$1" | tail -n1; }

[ -f "$DSO" ] || fail "candidate DSO missing: run build_candidate.sh first"
[ -f "$SSL" ] || fail "candidate libssl missing"
[ -f "$BEFORE_DSO" ] || fail "before DSO missing: $BEFORE_DSO"
[ "$(sha "$BEFORE_DSO")" = "$EXPECT_BEFORE" ] || fail "before DSO digest $(sha "$BEFORE_DSO")"
[ -f "$CANARY" ] || fail "canary DSO missing: $CANARY"
[ "$(sha "$CANARY")" = "$EXPECT_CANARY" ] || fail "canary digest $(sha "$CANARY")"
DSO_SHA="$(sha "$DSO")"
SSL_SHA="$(sha "$SSL")"

# ---------------------------------------------------------------------------
echo "=== compile drivers (one binary; before/after chosen by LD_LIBRARY_PATH) ==="
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -I"$INC" \
    courts/phase18/timing/ct_rsa.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$RAW/instrument/ct_rsa"
{
    printf 'rsa_harness_source courts/phase18/timing/ct_rsa.c %s\n' "$(sha courts/phase18/timing/ct_rsa.c)"
    printf 'rsa_harness_binary %s\n' "$(sha "$RAW/instrument/ct_rsa")"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'candidate_libssl %s\n' "$SSL_SHA"
    printf 'before_dso %s\n' "$(sha "$BEFORE_DSO")"
    printf 'canary_dso %s\n' "$(sha "$CANARY")"
    printf 'rsa_fixture %s\n' "$(sha "$DER")"
} | tee "$RAW/harness-identity.txt"

run_rsa() { # tag target_dir mode
    tag=$1; target=$2; mode=$3; rc=0
    LD_LIBRARY_PATH="$target" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 --track-origins=yes \
        --log-file="$RAW/ct-$tag.log" \
        "$RAW/instrument/ct_rsa" "$mode" "$DER" \
        >"$RAW/ct-$tag.stdout" 2>&1 || rc=$?
    grep -q "^ctrsa\.${mode}\.returned=1" "$RAW/ct-$tag.stdout" \
        || fail "ct/$tag did not succeed"
    n=$(errors "$RAW/ct-$tag.log"); n=${n:-0}
    c=$(contexts "$RAW/ct-$tag.log"); c=${c:-0}
    cc_=$(carrier_of "$RAW/ct-$tag.log")
    d=$(digest_of "$RAW/ct-$tag.stdout")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$mode" "$n" "$c" "$cc_" "$d" "$rc" \
        | tee -a "$RAW/ct-summary.tsv"
    { printf -- '--- %s (%s)\n' "$tag" "$mode"
      top_frames "$RAW/ct-$tag.log" | symbol_of | sort | uniq -c | sort -rn
    } >>"$RAW/classes.txt"
}

printf 'case\tmode\terrors\tcontexts\tcarrier_contexts\tdigest\tvalgrind_exit\n' >"$RAW/ct-summary.tsv"
: >"$RAW/classes.txt"

echo "=== A. before DSO $(sha "$BEFORE_DSO") ==="
run_rsa before_crt        "$BEFORE" crt
run_rsa before_crt_exp    "$BEFORE" crt_exp
run_rsa before_crt_dec    "$BEFORE" crt_dec

echo "=== B. after DSO $DSO_SHA ==="
run_rsa after_crt         "$DIST" crt
run_rsa after_crt_exp     "$DIST" crt_exp
run_rsa after_crt_dec     "$DIST" crt_dec

# Controls: the taint instrument's own negative/positive pair.
run_rsa after_crt_ctl     "$DIST" crt_ctl
run_rsa after_crt_dec_ctl "$DIST" crt_dec_ctl

# The digest is a function of the key and message only: every mode and both
# candidates must agree, and with the §15 candidate's recorded value.
for tag in before_crt before_crt_exp before_crt_dec after_crt after_crt_exp after_crt_dec; do
    [ "$(awk -v t="$tag" '$1==t{print $6}' "$RAW/ct-summary.tsv")" = "$EXPECT_DIGEST" ] \
        || fail "$tag digest differs from $EXPECT_DIGEST"
done
printf 'all_modes_digest=%s\n' "$EXPECT_DIGEST" | tee "$RAW/output-digests.txt"

# ---------------------------------------------------------------------------
echo "=== C. compatibility: crt_admission_diff (one DSO per process) ==="
cc -O2 -g -Wall -Wextra -Wno-deprecated-declarations -I "$AUTH_INC" \
    forensics/ct-rsa-crt/raw-admission/crt_admission_diff.c -ldl \
    -o "$RAW/instrument/crt_admission_diff"
"$RAW/instrument/crt_admission_diff" "$AUTH" "$DER" >"$RAW/diff-authority.txt"
"$RAW/instrument/crt_admission_diff" "$DSO"  "$DER" >"$RAW/diff-candidate.txt"
if diff -u "$RAW/diff-authority.txt" "$RAW/diff-candidate.txt" >"$RAW/diff-candidate.patch"; then
    echo "COMPAT: IDENTICAL to authority"
else
    echo "COMPAT: divergences follow"
    cat "$RAW/diff-candidate.patch"
fi

# ---------------------------------------------------------------------------
echo "=== D. ct-release gate on the candidate pair ==="
python3 forensics/tools/ct_release_gate.py \
    --libcrypto "$DSO" --libcrypto-sha256 "$DSO_SHA" \
    --libssl "$SSL" --libssl-sha256 "$SSL_SHA" \
    --canary-dso "$CANARY" --canary-sha256 "$(sha "$CANARY")" \
    --include "$INC" --rsa-key "$DER" \
    --workdir "$OUT/gate" \
    --json "$RAW/gate-report.json" >"$RAW/gate-final.txt" 2>&1 \
    || { cat "$RAW/gate-final.txt"; fail "ct-release gate did not pass"; }
tail -n 20 "$RAW/gate-final.txt"

# ---------------------------------------------------------------------------
{
    printf 'batch F-CT-RSA-CRT-TAILSUB (fixed-width tail congruency)\n'
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'candidate_libssl %s\n' "$SSL_SHA"
    printf 'candidate_build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
    printf 'before_dso %s\n' "$(sha "$BEFORE_DSO")"
    printf 'canary_dso %s\n' "$(sha "$CANARY")"
    printf 'authority libcrypto %s\n' "$(sha "$AUTH")"
    printf 'harness %s\n' "$(sha "$RAW/instrument/ct_rsa")"
    printf 'valgrind %s\n' "$(valgrind --version)"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-unknown}"
    printf 'host_MemAvailable_kib %s\n' "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'court_mem_events %s\n' "$(tr '\n' ' ' </sys/fs/cgroup/memory.events 2>/dev/null || echo n/a)"
} | tee "$RAW/IDENTITY.txt"

echo "ct-rsa-tailsub: done"
