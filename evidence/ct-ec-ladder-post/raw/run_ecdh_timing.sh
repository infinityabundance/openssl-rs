#!/bin/sh
# Paired ECDH / ECDSA-sign timing for CT-EC-LADDER-POST, one process per arm
# per operation per repetition, order rotated, bound to one CPU. Mirrors
# PFP-11's run_timing.sh but keeps its output under this receipt's directory.
set -eu
cd /work

EV=/work/evidence/performance-frontier/campaigns/PFP-11
OUT=/work/court/tmp/pfp11
TDIR=/work/evidence/ct-ec-ladder-post/raw/timing
CAND=$OUT/distribution/libcrypto.so.3
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3
REPS=15
B=$OUT/bench_pfp11

mkdir -p "$TDIR"
rm -f "$TDIR"/*.out "$TDIR"/*.err

run_one() { # tag dso rep
    tag=$1; dso=$2; rep=$3
    for spec in \
        "ecdh-p384|--op ecdh --curve p384 --iters 20" \
        "ecdh-p521|--op ecdh --curve p521 --iters 10" \
        "ecdsa-sign-p384|--op ecdsa-sign --curve p384 --iters 20" \
        "ecdsa-sign-p521|--op ecdsa-sign --curve p521 --iters 10"
    do
        name=${spec%%|*}
        args=${spec#*|}
        # shellcheck disable=SC2086
        taskset -c 1 "$B" --lib "$dso" $args --runs 5 \
            >"$TDIR/$tag-$name-r$(printf %02d "$rep").out" \
            2>"$TDIR/$tag-$name-r$(printf %02d "$rep").err"
    done
}

rep=1
while [ "$rep" -le "$REPS" ]; do
    if [ $((rep % 2)) -eq 1 ]; then order="cand auth"; else order="auth cand"; fi
    for tag in $order; do
        case "$tag" in
            cand) dso=$CAND ;;
            auth) dso=$AUTH ;;
        esac
        run_one "$tag" "$dso" "$rep"
    done
    rep=$((rep + 1))
done

{
    echo "cand_dso_sha256=$(sha256sum "$CAND" | awk '{print $1}')"
    echo "authority_dso_sha256=$(sha256sum "$AUTH" | awk '{print $1}')"
    echo "harness_source_sha256=$(sha256sum "$EV/bench_pfp11.c" | awk '{print $1}')"
    echo "harness_binary_sha256=$(sha256sum "$B" | awk '{print $1}')"
    echo "reps=$REPS taskset=-c1"
} >"$TDIR/run-meta.env"
cat "$TDIR/run-meta.env"

python3 "$EV/analyse_timing.py" --dir "$TDIR" \
    --out /work/evidence/ct-ec-ladder-post/raw/timing.json
echo TIMING_OK
