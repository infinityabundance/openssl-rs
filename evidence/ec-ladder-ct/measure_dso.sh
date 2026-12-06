#!/bin/sh
# measure_dso.sh <dso> <tag> <outdir>: five paired replications against the
# pinned authority for P-384/P-521 ECDSA sign, order rotated.
set -eu
DSO=$1
TAG=$2
OUT=$3
B=/work/court/tmp/pfp11/bench_pfp11
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
mkdir -p "$OUT"

for curve in p384 p521; do
    rep=1
    while [ "$rep" -le 5 ]; do
        if [ $((rep % 2)) -eq 1 ]; then order="$TAG auth"; else order="auth $TAG"; fi
        for t in $order; do
            case "$t" in
                auth) dso=$AUTH ;;
                *) dso=$DSO ;;
            esac
            taskset -c 1 "$B" --lib "$dso" --op ecdsa-sign --curve "$curve" \
                --iters 20 --runs 5 >"$OUT/$curve-$t-r$rep.out"
        done
        rep=$((rep + 1))
    done
done
echo MEASURE_OK
