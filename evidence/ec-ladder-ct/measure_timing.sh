#!/bin/sh
# Paired timing for the EC ladder add substitution: candidate (after the fix)
# vs the pinned 3.6.4 authority, same harness and machine as PFP-11's
# run_timing.sh. Five independent replications per curve, order rotated.
set -eu

B=/work/court/tmp/pfp11/bench_pfp11
CAND=/work/court/tmp/pfp11/distribution/libcrypto.so.3
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
OUT=/work/evidence/ec-ladder-ct/timing
mkdir -p "$OUT"

for curve in p384 p521; do
    rep=1
    while [ "$rep" -le 5 ]; do
        if [ $((rep % 2)) -eq 1 ]; then order="cand auth"; else order="auth cand"; fi
        for tag in $order; do
            case "$tag" in
                cand) dso=$CAND ;;
                auth) dso=$AUTH ;;
            esac
            taskset -c 1 "$B" --lib "$dso" --op ecdsa-sign --curve "$curve" \
                --iters 20 --runs 5 >"$OUT/$curve-$tag-r$rep.out"
        done
        rep=$((rep + 1))
    done
done

{
    echo "cand_dso_sha256=$(sha256sum "$CAND" | awk '{print $1}')"
    echo "authority_dso_sha256=$(sha256sum "$AUTH" | awk '{print $1}')"
    echo "harness_source_sha256=$(sha256sum /work/evidence/performance-frontier/campaigns/PFP-11/bench_pfp11.c | awk '{print $1}')"
    echo "source_commit=$(git -C /work rev-parse HEAD)"
    echo "cpu=$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)"
} >"$OUT/meta.env"
cat "$OUT/meta.env"
echo TIMING_OK
