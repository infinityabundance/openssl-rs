#!/bin/sh
# run_tail.sh — F-CT-RSA-CRT-TAIL: the tail verification on the fixed schedule.
#
# Runs in the tools image (valgrind). Candidate = the DSO pair built by
# build_tail_candidate.sh from the current tree. Before = the post-recombination
# DSO 75d1740c (the receipt's §10 candidate), used for the timing and
# per-class deltas.
#
#   OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctrsa-tools \
#     sh docker/openssl-rs-court.sh exec sh forensics/ct-rsa-crt/run_tail.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-rsa-crt
RAW="$EV/raw-tail"
OUT=/work/court/tmp/ctrsa-tail
DIST="$OUT/candidate/distribution"
DSO="$DIST/libcrypto.so.3"
SSL="$DIST/libssl.so.3"
BEFORE=/work/court/tmp/ctrsa/candidate/distribution
BEFORE_DSO="$BEFORE/libcrypto.so.3"
EXPECT_BEFORE=75d1740cbc34a52fa1c5d13576f2d02cd2be7504732eb5f6beb1db0be081ecd8
CANARY=/work/court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3
EXPECT_CANARY=9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
AUTH_INC=/work/forensics/authorities/prefix/openssl-3.6.4-production/include
INC=/work/artifacts/phase2/install/include
DER=/work/courts/phase18/timing/fixtures/rsa2048.der
FIX=/work/evidence/performance-frontier/campaigns/PFP-1/performance/fixtures

mkdir -p "$RAW" "$OUT/instrument"

sha() { sha256sum "$1" | awk '{print $1}'; }
fail() { printf 'CT-RSA-TAIL STOP: %s\n' "$*" >&2; exit 1; }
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

[ -f "$DSO" ] || fail "candidate DSO missing: run build_tail_candidate.sh first"
[ -f "$SSL" ] || fail "candidate libssl missing"
[ -f "$BEFORE_DSO" ] || fail "before DSO missing: $BEFORE_DSO"
[ "$(sha "$BEFORE_DSO")" = "$EXPECT_BEFORE" ] || fail "before DSO digest $(sha "$BEFORE_DSO")"
[ "$(sha "$CANARY")" = "$EXPECT_CANARY" ] || fail "canary digest $(sha "$CANARY")"
DSO_SHA="$(sha "$DSO")"
SSL_SHA="$(sha "$SSL")"

# ---------------------------------------------------------------------------
echo "=== compile drivers (candidate link; before DSO via LD_LIBRARY_PATH) ==="
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -I"$INC" \
    courts/phase18/timing/ct_rsa.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$OUT/instrument/ct_rsa"
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -I"$INC" \
    courts/phase18/timing/ct_bn.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$OUT/instrument/ct_bn"
{
    printf 'rsa_harness_source courts/phase18/timing/ct_rsa.c %s\n' "$(sha courts/phase18/timing/ct_rsa.c)"
    printf 'rsa_harness_binary %s\n' "$(sha "$OUT/instrument/ct_rsa")"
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
        "$OUT/instrument/ct_rsa" "$mode" "$DER" \
        >"$RAW/ct-$tag.stdout" 2>&1 || rc=$?
    grep -q "^ctrsa\.${mode}\.returned=1" "$RAW/ct-$tag.stdout" \
        || fail "ct/$tag did not succeed"
    n=$(errors "$RAW/ct-$tag.log"); n=${n:-0}
    c=$(contexts "$RAW/ct-$tag.log"); c=${c:-0}
    cc_=$(carrier_of "$RAW/ct-$tag.log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$mode" "$n" "$c" "$cc_" "$rc" \
        | tee -a "$RAW/ct-summary.tsv"
    { printf -- '--- %s (%s)\n' "$tag" "$mode"
      top_frames "$RAW/ct-$tag.log" | symbol_of | sort | uniq -c | sort -rn
    } >>"$RAW/classes.txt"
}

printf 'case\tmode\terrors\tcontexts\tcarrier_contexts\tvalgrind_exit\n' >"$RAW/ct-summary.tsv"
: >"$RAW/classes.txt"

echo "=== A. candidate DSO $DSO_SHA ==="
run_rsa after_crt        "$DIST" crt
run_rsa after_crt_exp    "$DIST" crt_exp
run_rsa after_crt_primes "$DIST" crt_primes
run_rsa after_crt_ctl    "$DIST" crt_ctl
run_rsa after_crt_dec    "$DIST" crt_dec
run_rsa after_crt_dec_ctl "$DIST" crt_dec_ctl
run_rsa after_noncrt     "$DIST" noncrt

# ---------------------------------------------------------------------------
echo "=== B. instrument controls ==="
ctl() { tag=$1; mode=$2; rc=0
    LD_LIBRARY_PATH="$DIST" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 --log-file="$RAW/ctl-$tag.log" \
        "$OUT/instrument/ct_bn" "$mode" >"$RAW/ctl-$tag.stdout" 2>&1 || rc=$?
    n=$(errors "$RAW/ctl-$tag.log"); n=${n:-0}
    c=$(contexts "$RAW/ctl-$tag.log"); c=${c:-0}
    printf '%s\t%s\t%s\t%s\n' "$tag" "$mode" "$n" "$c" | tee -a "$RAW/ctl-summary.tsv"
}
printf 'case\tmode\terrors\tcontexts\n' >"$RAW/ctl-summary.tsv"
ctl neg cmpcmp
ctl pos cmpnaive
[ "$(awk '$1=="neg"{print $3}' "$RAW/ctl-summary.tsv")" = 0 ] || fail "negative control fired"
[ "$(awk '$1=="pos"{print $3}' "$RAW/ctl-summary.tsv")" -gt 0 ] || fail "positive control did not fire"

# ---------------------------------------------------------------------------
echo "=== C. callgrind: total Ir, before vs after ==="
for pair in "before:$BEFORE" "after:$DIST"; do
    tag=${pair%%:*}; target=${pair#*:}
    LD_LIBRARY_PATH="$target" valgrind --tool=callgrind \
        --callgrind-out-file="$OUT/callgrind-tail-$tag.out" \
        --log-file="$RAW/callgrind-$tag.log" \
        "$OUT/instrument/ct_rsa" crt_ctl "$DER" >"$RAW/callgrind-$tag.stdout" 2>&1 || true
    callgrind_annotate "$OUT/callgrind-tail-$tag.out" 2>/dev/null \
        | grep -E 'PROGRAM TOTALS' >"$RAW/callgrind-$tag.txt" || true
done

# ---------------------------------------------------------------------------
echo "=== D. correctness: 161-line authority differential + RSA round trip ==="
cc -O2 -g -Wall -Wextra -Wno-deprecated-declarations -I "$AUTH_INC" \
    courts/performance-frontier/pfp5/pfp5_diff.c -ldl -o "$OUT/instrument/pfp5_diff"
COMMON="--rsa-der $DER --dh-ffdhe2048 $FIX/ffdhe2048.hex --dh-modp2048 $FIX/modp2048.hex"
"$OUT/instrument/pfp5_diff" --lib "$AUTH" $COMMON >"$RAW/diff-authority.txt"
"$OUT/instrument/pfp5_diff" --lib "$DSO"  $COMMON >"$RAW/diff-candidate.txt"
if diff -u "$RAW/diff-authority.txt" "$RAW/diff-candidate.txt" >"$RAW/diff-candidate.patch"; then
    echo "ABI: $(wc -l <"$RAW/diff-candidate.txt") lines IDENTICAL to authority"
else
    echo "ABI: MISMATCH"; head -40 "$RAW/diff-candidate.patch"
fi
grep '^RSA ' "$RAW/diff-authority.txt" >"$RAW/rsa-authority.txt"
grep '^RSA ' "$RAW/diff-candidate.txt" >"$RAW/rsa-candidate.txt"
diff -u "$RAW/rsa-authority.txt" "$RAW/rsa-candidate.txt" \
    && echo "RSA lines: $(wc -l <"$RAW/rsa-candidate.txt") IDENTICAL to authority"

hash_of() { sed -n 's/^ctrsa\.out=//p' "$1" | tail -n1; }
{
    printf 'crt_after=%s\ncrt_after_ctl=%s\ncrt_dec_after=%s\ncrt_dec_after_ctl=%s\n' \
        "$(hash_of "$RAW/ct-after_crt.stdout")" \
        "$(hash_of "$RAW/ct-after_crt_ctl.stdout")" \
        "$(hash_of "$RAW/ct-after_crt_dec.stdout")" \
        "$(hash_of "$RAW/ct-after_crt_dec_ctl.stdout")"
} >"$RAW/output-digests.txt"

# ---------------------------------------------------------------------------
echo "=== E. wall-clock: bench_api rsa2048, before vs after ==="
cc -O2 -g -I "$AUTH_INC" courts/phase18/timing/bench_api.c -ldl -o "$OUT/instrument/bench_api"
BCOMMON="--rsa-der $DER --dh-ffdhe2048 $FIX/ffdhe2048.hex --dh-ffdhe3072 $FIX/ffdhe3072.hex --dh-modp2048 $FIX/modp2048.hex"
"$OUT/instrument/bench_api" --lib "$BEFORE_DSO" $BCOMMON >"$RAW/bench-before.txt"
"$OUT/instrument/bench_api" --lib "$DSO" $BCOMMON >"$RAW/bench-after.txt"
grep -E '^CHECK rsa2048|^RESULT rsa2048' "$RAW/bench-before.txt" >"$RAW/bench-rsa-before.txt"
grep -E '^CHECK rsa2048|^RESULT rsa2048' "$RAW/bench-after.txt" >"$RAW/bench-rsa-after.txt"

# ---------------------------------------------------------------------------
echo "=== F. ct-release gate on the candidate pair ==="
python3 forensics/tools/ct_release_gate.py \
    --libcrypto "$DSO" --libcrypto-sha256 "$DSO_SHA" \
    --libssl "$SSL" --libssl-sha256 "$SSL_SHA" \
    --canary-dso "$CANARY" --canary-sha256 "$(sha "$CANARY")" \
    --include "$INC" --rsa-key "$DER" \
    --workdir "$OUT/gate" \
    --json "$RAW/gate-report.json" || fail "ct-release gate did not pass"

{
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'candidate_libssl %s\n' "$SSL_SHA"
    printf 'candidate_build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
    printf 'before_dso %s\n' "$(sha "$BEFORE_DSO")"
    printf 'canary_dso %s\n' "$(sha "$CANARY")"
    printf 'valgrind %s\n' "$(valgrind --version)"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-unknown}"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'court_mem_events %s\n' "$(tr '\n' ' ' </sys/fs/cgroup/memory.events 2>/dev/null || echo n/a)"
} | tee "$RAW/run-meta.txt"

echo "ct-rsa-tail: done"
