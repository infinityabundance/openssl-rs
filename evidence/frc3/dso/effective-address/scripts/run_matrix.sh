#!/bin/sh
# The full class matrix from MACHINE-RELATIONAL-TIMING.md §4, one process at a
# time.  Same harness binary (sha256 a8ba4e30...), same secret classes, same
# fixed-nonce bench region with K = 5.
set -eu
D=$(dirname "$0")
run="$D/run_trace.sh"
: > "$D/../logs/run_index.txt"
for spec in "limbs 0" "limbs 1" "limbs 2" "limbs 3" \
            "weight 0" "weight 1" "weight 2" \
            "nonce 0" "nonce 1" "nonce 2" "nonce 3" "nonce 4" \
            "digest 0" "digest 1" "digest 2" "digest 3" \
            "calib 0" "calib 1" \
            "negctl 0" "negctl 1"; do
    set -- $spec
    t0=$(date +%s)
    sh "$run" "$1" "$2"
    t1=$(date +%s)
    z=$(zcat "$D/../trace/$1_$2.region.gz" | grep '^Z')
    echo "$1 $2 secs=$((t1 - t0)) $z" >> "$D/../logs/run_index.txt"
    echo "$1 $2 secs=$((t1 - t0)) $z"
done
echo MATRIX_DONE
