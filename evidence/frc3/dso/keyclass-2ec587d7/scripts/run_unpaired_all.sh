#!/bin/sh
# Unpaired KEYCLASS populations against one subject.
#
# Usage: run_unpaired_all.sh TAG LIB_DIR EXPECTED_SHA OUT_DIR
# Runs limb2, len, wt, negctl, objctl (5 campaigns x 20 cores = 100 runs each),
# 20 limb2 runs on cpu 12 (outlier-core focus), 20 cmpcmp and 3 cmpnaive
# calibration runs. One process at a time. Every raw CSV retained (gzip).
#
# Adapted from evidence/frc3/dso/keyclass-outlier/scripts/run_unpaired.sh; the
# harness binary and the subject are the only changes.
set -u
cd /work

TAG=${1:?tag}
LIB=${2:?dso lib dir}
EXPECT=${3:?expected sha}
OUT=${4:?out dir}
BIN=/work/evidence/frc3/dso/keyclass-2ec587d7/build/keyclass_dudect
N=${N:-60000}
NCAL=${NCAL:-30000}
CAMPAIGNS=${CAMPAIGNS:-5}
FOCUS=${FOCUS:-20}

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
        fixed)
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

# Every population, five campaigns of twenty cores, identical N.
for exp in limb2 len wt negctl objctl; do
    c=1
    while [ "$c" -le "$CAMPAIGNS" ]; do
        i=1
        core=2
        while [ "$core" -le 21 ]; do
            run_one "$exp" fixed "$N" $(( (c - 1) * 100 + i )) "$core"
            i=$((i + 1)); core=$((core + 1))
        done
        c=$((c + 1))
    done
done

# Same-core focus: cpu 12, the campaign-1 outlier core.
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
