#!/bin/sh
# Unpaired reproduction: the exact campaign-1 configuration, repeated.
#
# Usage: run_unpaired.sh TAG DSO_LIB_DIR EXPECTED_SHA OUT_DIR
#   TAG            prefix for the run index / logs (current|bridge)
#   DSO_LIB_DIR    directory holding the libcrypto.so.3 to load
#   EXPECTED_SHA   sha256 the subject must have before and after the set
#   OUT_DIR        e.g. evidence/frc3/dso/keyclass-outlier/current
#
# 5 campaigns x 20 runs of limb2 and of negctl at N=60000; 20 limb2 runs
# pinned to cpu 12 (the outlier core); 20 cmpcmp and 3 cmpnaive calibrations.
# One process at a time, each pinned with taskset. Every raw CSV is retained
# (gzip). Runs are never concurrent.
set -u
cd /work

TAG=${1:?tag}
LIB=${2:?dso lib dir}
EXPECT=${3:?expected sha}
OUT=${4:?out dir}
BIN=/work/evidence/frc3/dso/keyclass-outlier/build/keyclass_dudect
N=${N:-60000}
NCAL=${NCAL:-30000}
NEG_RUNS=${NEG_RUNS:-5}   # campaigns
FOCUS=${FOCUS:-20}        # cpu-12 runs

mkdir -p "$OUT/raw" "$OUT/logs"
IDX="$OUT/logs/run_index_$TAG.txt"
: > "$IDX"

check_subject() {
    got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
    bid=$(readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: //p')
    if [ "$got" != "$EXPECT" ]; then
        echo "SUBJECT DIGEST MISMATCH $got != $EXPECT" >&2
        exit 4
    fi
    printf 'subject tag=%s sha256=%s build-id=%s\n' "$TAG" "$got" "$bid" | tee -a "$IDX"
}

# run_one EXP MODE N RUN CORE ; validates and records. Returns 0 unless the run
# is structurally rejected (bad rc, failed validation, in-region failure).
run_one() {
    exp=$1; mode=$2; n=$3; run=$4; core=$5
    base="${exp}_${mode}_run${run}_cpu${core}"
    csv="$OUT/raw/$base.csv"
    log="$OUT/logs/$base.log"
    start=$(date +%s%N)
    LD_LIBRARY_PATH="$LIB" taskset -c "$core" "$BIN" "$exp" "$mode" "$n" "$csv" >"$log" 2>&1
    rc=$?
    end=$(date +%s%N)
    rows=$(wc -l < "$csv" 2>/dev/null || echo 0)
    note=ok
    case "$mode" in
        fixed|rand)
            grep -q 'keyclass.validate.run class0=1 class1=1' "$log" || note=bad_validate
            grep -q 'failures=0' "$log" || note=in_region_failure
            ;;
    esac
    if [ "$rc" != 0 ] && [ "$rc" != 1 ]; then note=bad_rc; fi
    printf '%s %s run=%s cpu=%s n=%s rc=%s wall_ms=%s rows=%s %s\n' \
        "$exp" "$mode" "$run" "$core" "$n" "$rc" $(( (end - start) / 1000000 )) "$rows" "$note" \
        | tee -a "$IDX"
    gzip -f "$csv" 2>/dev/null || true
    [ "$note" = ok ]
}

check_subject

# 5 campaigns x 20 cores of limb2 and negctl at the campaign-1 N.
c=1
while [ "$c" -le "$NEG_RUNS" ]; do
    i=1
    core=2
    while [ "$core" -le 21 ]; do
        run_one limb2 fixed "$N" $(( (c - 1) * 100 + i )) "$core"
        i=$((i + 1)); core=$((core + 1))
    done
    i=1
    core=2
    while [ "$core" -le 21 ]; do
        run_one negctl fixed "$N" $(( (c - 1) * 100 + i )) "$core"
        i=$((i + 1)); core=$((core + 1))
    done
    c=$((c + 1))
done

# Same-core focus: the outage core was cpu 12 (run 11).
i=1
while [ "$i" -le "$FOCUS" ]; do
    run_one limb2 fixed "$N" $(( 900 + i )) 12
    i=$((i + 1))
done

# Calibration canaries.
i=1; core=2
while [ "$core" -le 21 ]; do
    run_one negctl cmpcmp "$N" "$i" "$core"
    i=$((i + 1)); core=$((core + 1))
done
i=1
for core in 2 6 10; do
    run_one negctl cmpnaive "$NCAL" "$i" "$core"
    i=$((i + 1))
done

check_subject
echo "UNPAIRED_${TAG}_DONE"
