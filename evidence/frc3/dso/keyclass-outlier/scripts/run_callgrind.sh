#!/bin/sh
# Callgrind instruction-count comparison for the current candidate.
#
# Runs exactly K fixed-nonce signs per class in an instrumented region
# (the harness's bench mode), for limb2 (the length contrast) and negctl (the
# same-key control). Ir counts are deterministic and immune to the wall-clock
# noise of §2.1/§2.2.
#
# Usage: run_callgrind.sh TAG DSO_DIR OUT_DIR [K]
#   DSO_DIR should hold the UNSTRIPPED companion (same build-id; symbols only).
set -u
cd /work

TAG=${1:?tag}
LIB=${2:?dso dir}
OUT=${3:?out dir}
K=${4:-200}
BIN=/work/evidence/frc3/dso/keyclass-outlier/build/keyclass_dudect
mkdir -p "$OUT"

run() {
    exp=$1; cls=$2; k=$3
    d="$OUT/${exp}_c${cls}_k${k}"
    LD_LIBRARY_PATH="$LIB" valgrind --tool=callgrind --instr-atstart=no \
        --callgrind-out-file="$d.data" \
        "$BIN" bench "$exp" fixed "$cls" "$k" >"$d.bench.log" 2>&1
    rc=$?
    # CALLGRIND_DUMP_STATS writes part 1; the program-termination dump is the
    # empty part 2 in "$d.data".  Annotate the part that holds the region.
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

for exp in limb2 negctl; do
    for cls in 0 1; do
        run "$exp" "$cls" "$K"
    done
done

# Historical K=5 for direct comparability with KEYCLASS.md §8.
for exp in limb2 negctl; do
    for cls in 0 1; do
        run "$exp" "$cls" 5
    done
done

echo CALLGRIND_${TAG}_DONE
