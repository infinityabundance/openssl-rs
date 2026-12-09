#!/bin/sh
# Compile the bounded DH timing smoke twice (pinned authority and candidate)
# and run each arm three times. Latency smoke only, not a constant-time result.
set -eu
cd /work

OUT=/work/court/tmp/ct-dh-external
SRC=/work/evidence/ct-dh-length-read/release-gate/timing-dh.c
CAND="$OUT/candidate/distribution"
AUTH=/work/artifacts/phase2/install/lib
INC=/work/artifacts/phase2/install/include

cc -O2 -Wno-deprecated-declarations -I"$INC" "$SRC" \
    -L"$CAND" -Wl,-rpath,"$CAND" -l:libcrypto.so.3 -o "$OUT/timing-cand"
cc -O2 -Wno-deprecated-declarations -I"$INC" "$SRC" \
    -L"$AUTH" -Wl,-rpath,"$AUTH" -l:libcrypto.so.3 -o "$OUT/timing-auth"

for arm in auth cand; do
    echo "== $arm"
    for r in 1 2 3; do
        taskset -c 1 "$OUT/timing-$arm" 1000 5
    done
done
