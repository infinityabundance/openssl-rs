#!/bin/sh
# Paired ABBA (v2) KEYCLASS runs against one subject.
#
# Usage: run_paired_all.sh TAG LIB_DIR EXPECTED_SHA OUT_DIR
# Env: TRIALS (50000), LIMB2_RUNS (20), NEG_RUNS (20), OBJ_RUNS (20),
#      FOCUS_RUNS (20), FOCUS_NEG (20).
# One process at a time, pinned. Every raw CSV retained (gzip).
#
# Path/identity adaptation of
# evidence/frc3/dso/keyclass-outlier/scripts/run_paired.sh.
set -u
cd /work

TAG=${1:?tag}
LIB=${2:?dso lib dir}
EXPECT=${3:?expected sha}
OUT=${4:?out dir}
BIN=/work/evidence/frc3/dso/keyclass-2ec587d7/build/keyclass_paired_v2
TRIALS=${TRIALS:-50000}
LIMB2_RUNS=${LIMB2_RUNS:-20}
NEG_RUNS=${NEG_RUNS:-20}
OBJ_RUNS=${OBJ_RUNS:-20}
FOCUS_RUNS=${FOCUS_RUNS:-20}
FOCUS_NEG=${FOCUS_NEG:-20}

mkdir -p "$OUT/paired/raw" "$OUT/paired/logs"
IDX="$OUT/paired/logs/run_index_$TAG.txt"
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

run_one() {
    exp=$1; run=$2; core=$3
    base="${exp}_paired_run${run}_cpu${core}"
    csv="$OUT/paired/raw/$base.csv"
    log="$OUT/paired/logs/$base.log"
    start=$(date +%s%N)
    LD_LIBRARY_PATH="$LIB" taskset -c "$core" "$BIN" "$exp" "$TRIALS" "$csv" >"$log" 2>&1
    rc=$?
    end=$(date +%s%N)
    rows=$(wc -l < "$csv" 2>/dev/null || echo 0)
    note=ok
    grep -q 'keyclass.validate.run class0=1 class1=1' "$log" || note=bad_validate
    grep -q 'failures=0' "$log" || note=in_region_failure
    [ "$rc" = 0 ] || note=bad_rc
    printf '%s paired run=%s cpu=%s trials=%s rc=%s wall_ms=%s rows=%s %s\n' \
        "$exp" "$run" "$core" "$TRIALS" "$rc" $(( (end - start) / 1000000 )) "$rows" "$note" \
        | tee -a "$IDX"
    gzip -f "$csv" 2>/dev/null || true
    [ "$note" = ok ]
}

sets() {
    exp=$1; count=$2
    i=1; core=2
    while [ "$i" -le "$count" ]; do
        run_one "$exp" "$i" "$core"
        i=$((i + 1)); core=$((core + 1))
    done
}

check_subject
sets limb2 "$LIMB2_RUNS"
sets negctl "$NEG_RUNS"
sets objctl "$OBJ_RUNS"

i=1
while [ "$i" -le "$FOCUS_RUNS" ]; do
    run_one limb2 $(( 900 + i )) 12
    i=$((i + 1))
done
i=1
while [ "$i" -le "$FOCUS_NEG" ]; do
    run_one negctl $(( 950 + i )) 12
    i=$((i + 1))
done

check_subject
echo "PAIRED_${TAG}_DONE"
