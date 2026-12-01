#!/bin/sh
# Run the KEY-CLASS dudect matrix on the retained stripped DSO.
# One heavy command at a time; each run is a separate process pinned to a
# distinct core.  Nothing is rebuilt here; the harness binary is from
# build_keyclass.sh.
#
#   fixed mode : 5 experiments x 5 runs on 5 distinct cores
#   rand mode  : 5 experiments x 3 runs on 3 distinct cores
#   calibration: {cmpcmp,cmpnaive} x 3 runs (same binary)
#
# N is the reported-batch size; dudect runs one warm-up batch of the same size
# first.  Raw CSVs are the reported batch only (N rows each).
set -u

cd /work
OUT=evidence/frc3/dso/keyclass
SUBJ=evidence/frc3/dso/lib/libcrypto.so.3
BIN=$OUT/build/keyclass_dudect
EXPECTED=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
N=${N:-60000}
NCAL=${NCAL:-30000}
CORES_FIXED=${CORES_FIXED:-"2 3 4 5 6"}
CORES_RAND=${CORES_RAND:-"2 6 10"}

export LD_LIBRARY_PATH=/work/evidence/frc3/dso/lib
mkdir -p "$OUT/raw" "$OUT/logs"

got=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH BEFORE RUN: $got" >&2
    exit 4
fi

# Remove earlier matrices so every retained CSV belongs to this binary/N.
rm -f "$OUT"/raw/*.csv "$OUT"/logs/*_run*_cpu*.log

# nth LIST IDX FALLBACK
nth() {
    list=$1; idx=$2; fallback=$3; i=1
    for c in $list; do
        if [ "$i" = "$idx" ]; then echo "$c"; return 0; fi
        i=$((i + 1))
    done
    echo "$fallback"
}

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

: > "$OUT/logs/run_index.txt"

for exp in len wt negctl objctl limb2; do
    for run in 1 2 3 4 5; do
        core=$(nth "$CORES_FIXED" "$run" 2)
        run_one "$exp" fixed "$N" "$run" "$core"
    done
    for run in 1 2 3; do
        core=$(nth "$CORES_RAND" "$run" 2)
        run_one "$exp" rand "$N" "$run" "$core"
    done
done

for mode in cmpcmp cmpnaive; do
    for run in 1 2 3; do
        core=$(nth "$CORES_RAND" "$run" 2)
        run_one negctl "$mode" "$NCAL" "$run" "$core"
    done
done

got2=$(sha256sum "$SUBJ" | cut -d' ' -f1)
if [ "$got2" != "$EXPECTED" ]; then
    echo "SUBJECT DIGEST MISMATCH AFTER RUN: $got2" >&2
    exit 4
fi
echo "SUBJECT_UNCHANGED $got2"
echo KEYCLASS_RUN_DONE
