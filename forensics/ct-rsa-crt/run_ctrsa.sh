#!/bin/sh
# run_ctrsa.sh — artefact-level ctgrind for the RSA private operation.
#
# Reuses the established instruments, nothing new:
#   * DSO-bound RSA driver:  courts/phase18/timing/ct_rsa.c (sibling of ct_bn.c,
#                            same mirror and mark_secret discipline)
#   * instrument controls:   courts/phase18/timing/ct_bn.c (cmpcmp / cmpnaive)
#   * authority differential: courts/performance-frontier/pfp5/pfp5_diff.c
#
# Candidate is built once by build_candidate.sh.  The pre-fix DSO 708eea8c is
# the current-digest receipt's "before" artefact, kept in court/tmp/ctcd-before;
# running the same driver against it (RSA source is byte-identical between the
# two commits) is what shows whether the shared window selector is on the RSA
# path rather than only on the BN path.
#
#   OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
#   OPENSSL_RS_COURT_NAME=openssl-rs-ctrsa-tools \
#   OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
#     bash docker/openssl-rs-court.sh exec sh forensics/ct-rsa-crt/run_ctrsa.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh
PATH=/usr/local/cargo/bin:$PATH
export PATH

EV=/work/forensics/ct-rsa-crt
RAW="$EV/raw"
OUT=/work/court/tmp/ctrsa
DIST="$OUT/candidate/distribution"
DSO="$DIST/libcrypto.so.3"
BEFORE=/work/court/tmp/ctcd-before
BEFORE_DSO="$BEFORE/libcrypto.so.3"
EXPECT_BEFORE=708eea8c300d826b5797617f88dbd3004e03ab928b4b4b053527d13aa807aa3c
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
AUTH_INC=/work/forensics/authorities/prefix/openssl-3.6.4-production/include
DER=/work/courts/phase18/timing/fixtures/rsa2048.der
FIX=/work/evidence/performance-frontier/campaigns/PFP-1/performance/fixtures

mkdir -p "$RAW" "$OUT/instrument"

sha() { sha256sum "$1" | awk '{print $1}'; }
fail() { printf 'CT-RSA-CRT STOP: %s\n' "$*" >&2; exit 1; }
errors()   { sed -n 's/^==[0-9]*== ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1"; }
contexts() { sed -n 's/^==[0-9]*== ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$1"; }

# First frame of each memcheck error block (the origin stack that
# --track-origins adds is skipped by only taking the frame after the message).
top_frames() {
    awk '
      /^==[0-9]+== (Conditional jump|Use of uninitialised|Invalid read|Invalid write|Syscall param|Jump to)/ { want = 1; next }
      want && /^==[0-9]+==    at 0x/ { print; want = 0 }
    ' "$1"
}
carrier_of() { # log -> count of carrier top frames
    top_frames "$1" | grep -cE 'run_mont_ladder|select_window_digit|mont_mul_ladder_into|mont_mul_sos_into|mont_mul' || true
}

[ -f "$DSO" ] || fail "candidate DSO missing: run build_candidate.sh first"
DSO_SHA="$(sha "$DSO")"
[ -f "$BEFORE_DSO" ] || fail "pre-fix DSO missing: $BEFORE_DSO"
[ "$(sha "$BEFORE_DSO")" = "$EXPECT_BEFORE" ] || fail "pre-fix DSO digest $(sha "$BEFORE_DSO")"

# ---------------------------------------------------------------------------
echo "=== compile drivers (linked to the candidate; before DSO via LD_LIBRARY_PATH) ==="
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -Iartifacts/phase2/install/include \
    courts/phase18/timing/ct_rsa.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$OUT/instrument/ct_rsa"
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -Iartifacts/phase2/install/include \
    courts/phase18/timing/ct_bn.c \
    -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl \
    -o "$OUT/instrument/ct_bn"
{
    printf 'rsa_harness_source courts/phase18/timing/ct_rsa.c %s\n' "$(sha courts/phase18/timing/ct_rsa.c)"
    printf 'rsa_harness_binary %s\n' "$(sha "$OUT/instrument/ct_rsa")"
    printf 'bn_harness_source courts/phase18/timing/ct_bn.c %s\n' "$(sha courts/phase18/timing/ct_bn.c)"
    printf 'bn_harness_binary %s\n' "$(sha "$OUT/instrument/ct_bn")"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'pre_fix_dso %s\n' "$(sha "$BEFORE_DSO")"
    printf 'rsa_fixture %s\n' "$(sha "$DER")"
    printf 'ldd_candidate %s\n' "$(LD_LIBRARY_PATH="$DIST" ldd "$OUT/instrument/ct_rsa" | awk '/libcrypto.so.3/ {print $3}')"
    printf 'ldd_before %s\n' "$(LD_LIBRARY_PATH="$BEFORE" ldd "$OUT/instrument/ct_rsa" | awk '/libcrypto.so.3/ {print $3}')"
} | tee "$RAW/harness-identity.txt"

run_rsa() { # tag target_dir mode
    tag=$1; target=$2; mode=$3
    rc=0
    LD_LIBRARY_PATH="$target" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 --track-origins=yes \
        --log-file="$RAW/ct-$tag.log" \
        "$OUT/instrument/ct_rsa" "$mode" "$DER" \
        >"$RAW/ct-$tag.stdout" 2>&1 || rc=$?
    grep -q "^ctrsa\.${mode}\.returned=1" "$RAW/ct-$tag.stdout" \
        || fail "ct/$tag did not succeed"
    grep -q '^ctrsa\.out=' "$RAW/ct-$tag.stdout" \
        || fail "ct/$tag produced no output digest"
    n=$(errors "$RAW/ct-$tag.log"); n=${n:-0}
    c=$(contexts "$RAW/ct-$tag.log"); c=${c:-0}
    cc_=$(carrier_of "$RAW/ct-$tag.log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$mode" "$n" "$c" "$cc_" "$rc" \
        | tee -a "$RAW/ct-summary.tsv"
}

printf 'case\tmode\terrors\tcontexts\tcarrier_contexts\tvalgrind_exit\n' >"$RAW/ct-summary.tsv"
echo "=== A. candidate DSO $DSO_SHA ==="
run_rsa after_crt        "$DIST" crt
run_rsa after_crt_exp    "$DIST" crt_exp
run_rsa after_crt_primes "$DIST" crt_primes
run_rsa after_crt_ctl    "$DIST" crt_ctl
run_rsa after_noncrt     "$DIST" noncrt
run_rsa after_noncrt_ctl "$DIST" noncrt_ctl

echo "=== B. pre-fix DSO $EXPECT_BEFORE (same RSA source; selector unbarriered) ==="
run_rsa before_crt     "$BEFORE" crt
run_rsa before_crt_exp "$BEFORE" crt_exp

# ---------------------------------------------------------------------------
echo "=== C. instrument controls (ct_bn.c, candidate DSO) ==="
ctl() { # tag mode
    tag=$1; mode=$2; rc=0
    LD_LIBRARY_PATH="$DIST" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 \
        --log-file="$RAW/ctl-$tag.log" \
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
echo "=== D. callgrind: is the ladder executed by the RSA CRT operation? ==="
valgrind --tool=callgrind --callgrind-out-file="$OUT/callgrind-crt.out" \
    --log-file="$RAW/callgrind-crt.log" \
    "$OUT/instrument/ct_rsa" crt_ctl "$DER" >"$RAW/callgrind-crt.stdout" 2>&1 || true
callgrind_annotate "$OUT/callgrind-crt.out" 2>/dev/null \
    | grep -E 'run_mont_ladder|select_window_digit|mont_mul|mod_exp_core' \
    >"$RAW/callgrind-ladder.txt" || true
if grep -q 'run_mont_ladder' "$RAW/callgrind-ladder.txt"; then
    echo "callgrind: run_mont_ladder present in the RSA CRT profile"
else
    echo "callgrind: run_mont_ladder NOT in the annotate output (see raw/callgrind-ladder.txt)"
fi

# ---------------------------------------------------------------------------
echo "=== E. correctness: RSA CRT output vs the authority (C ABI) ==="
cc -O2 -g -Wall -Wextra -Wno-deprecated-declarations -I "$AUTH_INC" \
    courts/performance-frontier/pfp5/pfp5_diff.c -ldl -o "$OUT/instrument/pfp5_diff"
COMMON="--rsa-der $DER --dh-ffdhe2048 $FIX/ffdhe2048.hex --dh-modp2048 $FIX/modp2048.hex"
"$OUT/instrument/pfp5_diff" --lib "$AUTH" $COMMON >"$RAW/diff-authority.txt"
"$OUT/instrument/pfp5_diff" --lib "$DSO"  $COMMON >"$RAW/diff-candidate.txt"
if diff -u "$RAW/diff-authority.txt" "$RAW/diff-candidate.txt" >"$RAW/diff-candidate.patch"; then
    echo "ABI: $(wc -l <"$RAW/diff-candidate.txt") lines IDENTICAL to authority"
else
    echo "ABI: MISMATCH"
    head -40 "$RAW/diff-candidate.patch"
fi
grep '^RSA ' "$RAW/diff-authority.txt" >"$RAW/rsa-authority.txt"
grep '^RSA ' "$RAW/diff-candidate.txt" >"$RAW/rsa-candidate.txt"
if diff -u "$RAW/rsa-authority.txt" "$RAW/rsa-candidate.txt" >"$RAW/rsa-diff.patch"; then
    echo "RSA lines: $(wc -l <"$RAW/rsa-candidate.txt") IDENTICAL to authority"
else
    echo "RSA lines: MISMATCH"
fi

# Tainted and control signatures must agree (taint is metadata, not arithmetic).
hash_of() { sed -n 's/^ctrsa\.out=//p' "$1" | tail -n1; }
crt_h=$(hash_of "$RAW/ct-after_crt.stdout")
crtc_h=$(hash_of "$RAW/ct-after_crt_ctl.stdout")
nc_h=$(hash_of "$RAW/ct-after_noncrt.stdout")
printf 'crt=%s\ncrt_ctl=%s\nnoncrt=%s\n' "$crt_h" "$crtc_h" "$nc_h" >"$RAW/output-digests.txt"
[ "$crt_h" = "$crtc_h" ] || fail "tainted CRT output differs from its control"
[ "$crt_h" = "$nc_h" ] || echo "NOTE: CRT and non-CRT digests differ (recorded)"
echo "RSA CRT tainted==control: $([ "$crt_h" = "$crtc_h" ] && echo yes || echo no)"

# ---------------------------------------------------------------------------
{ for f in "$RAW"/ct-*.log; do
      echo "--- $(basename "$f")"
      top_frames "$f" | sed -n 's/.*at 0x[0-9A-F]*: \(.*\)$/\1/p' \
          | sed 's/ (in .*)//' | sort | uniq -c | sort -rn | head -15 || true
  done; } >"$RAW/origins.txt"

{
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'candidate_dso %s\n' "$DSO_SHA"
    printf 'candidate_build_id %s\n' "$(readelf -n "$DSO" | sed -n 's/^ *Build ID: //p')"
    printf 'pre_fix_dso %s\n' "$(sha "$BEFORE_DSO")"
    printf 'valgrind %s\n' "$(valgrind --version)"
    printf 'court_image %s\n' "${OPENSSL_RS_COURT_IMAGE:-${PHASE24_IMAGE:-unknown}}"
    printf 'court_mem_max %s\n' "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a)"
    printf 'court_mem_peak %s\n' "$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a)"
    printf 'court_mem_events %s\n' "$(tr '\n' ' ' </sys/fs/cgroup/memory.events 2>/dev/null || echo n/a)"
} | tee "$RAW/run-meta.txt"

echo "ct-rsa: done"
