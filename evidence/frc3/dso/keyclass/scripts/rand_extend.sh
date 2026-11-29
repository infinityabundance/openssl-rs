#!/bin/sh
# Extend the random-nonce runs for the two experiments where a weak signal was
# seen or is the relevant control: len and negctl.  Runs 6..10, N=30000,
# cores 16,18,20,22,24.  Appends to the primary matrix; does not delete.
set -u

cd /work
OUT=evidence/frc3/dso/keyclass
SUBJ=evidence/frc3/dso/lib/libcrypto.so.3
BIN=$OUT/build/keyclass_dudect
EXPECTED=606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
N=${N:-30000}

export LD_LIBRARY_PATH=/work/evidence/frc3/dso/lib

got=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH BEFORE RAND EXTEND: $got" >&2
    exit 4
fi

run_one() {
    exp=$1; mode=$2; n=$3; run=$4; core=$5
    csv="$OUT/raw/${exp}_${mode}_run${run}_cpu${core}.csv"
    log="$OUT/logs/${exp}_${mode}_run${run}_cpu${core}.log"
    start=$(date +%s%N)
    taskset -c "$core" "$BIN" "$exp" "$mode" "$n" "$csv" >"$log" 2>&1
    rc=$?
    end=$(date +%s%N)
    rows=$(wc -l < "$csv" 2>/dev/null || echo 0)
    printf '%s %s run=%s cpu=%s n=%s rc=%s wall_ms=%s rows=%s\n' \
        "$exp" "$mode" "$run" "$core" "$n" "$rc" $(( (end - start) / 1000000 )) "$rows" \
        | tee -a "$OUT/logs/run_index.txt"
}

run=6
for core in 16 18 20 22 24; do
    for exp in len negctl; do
        run_one "$exp" rand "$N" "$run" "$core"
    done
    run=$((run + 1))
done

got2=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got2" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH AFTER RAND EXTEND: $got2" >&2
    exit 4
fi
echo "SUBJECT_UNCHANGED $got2"
echo KEYCLASS_RAND_EXTEND_DONE
