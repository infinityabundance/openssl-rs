#!/bin/sh
# Callgrind instruction-count comparison on candidate 2ec587d7.
#
# Usage: run_callgrind.sh TAG UNSTRIPPED_DSO_DIR OUT_DIR [K]
# DSO_DIR must hold the UNSTRIPPED companion (same build-id; symbols only).
#
# Adaptation of evidence/frc3/dso/keyclass-outlier/scripts/run_callgrind.sh.
set -u
cd /work

TAG=${1:?tag}
LIB=${2:?dso dir}
OUT=${3:?out dir}
K=${4:-200}
EXPS=${EXPS:-"limb2 negctl"}
BIN=/work/evidence/frc3/dso/keyclass-2ec587d7/build/keyclass_dudect
mkdir -p "$OUT"

run() {
    exp=$1; cls=$2; k=$3
    d="$OUT/${exp}_c${cls}_k${k}"
    LD_LIBRARY_PATH="$LIB" valgrind --tool=callgrind --instr-atstart=no \
        --callgrind-out-file="$d.data" \
        "$BIN" bench "$exp" fixed "$cls" "$k" >"$d.bench.log" 2>&1
    rc=$?
    DATA="$d.data.1"
    [ -f "$DATA" ] || DATA="$d.data"
    callgrind_annotate --threshold=100 "$DATA" >"$d.annotate.txt" 2>/dev/null
    chmod 644 "$d".data* "$d".annotate.txt 2>/dev/null || true
    printf '%s class=%s k=%s rc=%s\n' "$exp" "$cls" "$k" "$rc" | tee -a "$OUT/index_$TAG.txt"
    grep -E 'PROGRAM TOTALS' "$d.annotate.txt" | sed "s/^/$exp c$cls k$k: /" | tee -a "$OUT/index_$TAG.txt"
}

{
  echo "subject tag=$TAG"
  sha256sum "$LIB/libcrypto.so.3"
  readelf -n "$LIB/libcrypto.so.3" | sed -n 's/.*Build ID: /build-id /p'
} | tee "$OUT/identity_$TAG.txt"

for exp in $EXPS; do
    for cls in 0 1; do
        run "$exp" "$cls" "$K"
    done
done
for exp in $EXPS; do
    for cls in 0 1; do
        run "$exp" "$cls" 5
    done
done

echo CALLGRIND_${TAG}_DONE
