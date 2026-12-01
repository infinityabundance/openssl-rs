#!/bin/sh
# Confirmation runs appended to the primary key-class matrix.
#   fixed: experiments {len,limb2,objctl,negctl,wt}, runs 6..20, one run per
#          distinct core (cores 2..16), N=30000.
#   rand : the same experiments, runs 4..5 on cores 12 and 14, N=30000.
# Does not delete the primary matrix.  One heavy command at a time.
set -u

cd /work
OUT=evidence/frc3/dso/keyclass
SUBJ=evidence/frc3/dso/lib/libcrypto.so.3
BIN=$OUT/build/keyclass_dudect
EXPECTED=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
NFIX=${NFIX:-30000}
NRAND=${NRAND:-30000}

export LD_LIBRARY_PATH=/work/evidence/frc3/dso/lib

got=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH BEFORE CONFIRM: $got" >&2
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
for core in 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
    for exp in len limb2 objctl negctl wt; do
        run_one "$exp" fixed "$NFIX" "$run" "$core"
    done
    run=$((run + 1))
done

run=4
for core in 12 14; do
    for exp in len wt negctl objctl limb2; do
        run_one "$exp" rand "$NRAND" "$run" "$core"
    done
    run=$((run + 1))
done

got2=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got2" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH AFTER CONFIRM: $got2" >&2
    exit 4
fi
echo "SUBJECT_UNCHANGED $got2"
echo KEYCLASS_CONFIRM_DONE
