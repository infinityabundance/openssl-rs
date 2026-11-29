#!/bin/sh
# dudect on the retained stripped DSO.  Raw (class, cycles) pairs are retained.
# One run at a time.
set -u

cd /work
OUT=evidence/frc3/dso
export LD_LIBRARY_PATH="$PWD/$OUT/lib"
N=${N:-200000}

rm -f "$OUT"/raw/dudect_*.csv "$OUT"/raw/dudect_*.log

for mode in ecdsa cmpcmp cmpnaive; do
  echo "== dudect $mode n=$N"
  "$OUT/build/dudect_dso" "$mode" "$N" "$OUT/raw/dudect_${mode}.csv" \
      >"$OUT/raw/dudect_${mode}.log" 2>&1
  rc=$?
  echo "   rc=$rc"
  cat "$OUT/raw/dudect_${mode}.log"
done

echo DUDECT_DONE
