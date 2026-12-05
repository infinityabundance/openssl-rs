#!/bin/sh
# Paired ECDSA sign timing for the CT-ECDSA-INV delta: pre-fix (HEAD) vs
# post-fix candidate vs the pinned authority, order rotated, five replications
# per curve, taskset -c 1.
set -eu
cd /work
B=/work/court/tmp/ct-ecdsa-inv/bench_pfp11
PRE=/work/court/tmp/ct-ecdsa-inv/pre-libcrypto.so.3
POST=/work/court/tmp/ct-ecdsa-inv/post-libcrypto.so.3
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
OUT=/work/court/tmp/ct-ecdsa-inv/timing
mkdir -p "$OUT"

for curve in p384 p521; do
    rep=1
    while [ "$rep" -le 5 ]; do
        case $((rep % 3)) in
            1) order="pre post auth" ;;
            2) order="post auth pre" ;;
            0) order="auth pre post" ;;
        esac
        for t in $order; do
            case "$t" in
                pre) dso=$PRE ;;
                post) dso=$POST ;;
                auth) dso=$AUTH ;;
            esac
            taskset -c 1 "$B" --lib "$dso" --op ecdsa-sign --curve "$curve" \
                --iters 20 --runs 5 >"$OUT/$curve-$t-r$rep.out"
        done
        rep=$((rep + 1))
    done
done
sha256sum "$PRE" "$POST" "$AUTH" >"$OUT/dso.sha256"
echo TIMING_OK
