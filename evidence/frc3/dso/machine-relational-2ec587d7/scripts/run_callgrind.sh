#!/bin/sh
# Per-instruction callgrind profiles for the 2ec587d7 relational re-run.
#
# The run matrix, the harness binary (sha256 a8ba4e30...) and the class
# population are identical to machine-relational/run_callgrind.sh; only the
# subject DSO differs (642d3e74 -> 2ec587d7).  One run per (experiment, class),
# plus a determinism repeat, one process at a time.
#
# Usage: run_callgrind.sh [K]   (K defaults to 5)
set -eu

ROOT=/work
OUT=$ROOT/evidence/frc3/dso/machine-relational-2ec587d7
DATA=$OUT/callgrind
LIB=$ROOT/court/frc4/eadrbuild/lib
BIN=$ROOT/court/frc4/mrt/mrt_sign
K=${1:-5}

EXPECTED_LIB=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
EXPECTED_BID=9ec9249d7f40ba2a7e6491cc8489e16964759aa0

mkdir -p "$DATA" "$OUT/logs"

check_subject() {
    got=$(sha256sum "$LIB/libcrypto.so.3" | cut -d' ' -f1)
    [ "$got" = "$EXPECTED_LIB" ] || { echo "SUBJECT DIGEST CHANGED: $got" >&2; exit 4; }
}

check_subject
{
  echo "== subject"
  sha256sum "$LIB/libcrypto.so.3"
  echo "build-id $EXPECTED_BID"
  echo "== harness"
  sha256sum "$BIN"
  echo "== valgrind"
  valgrind --version
  echo "== K"
  echo "$K"
} | tee "$OUT/logs/run.identity"

INDEX=$OUT/logs/run_index.txt
: >"$INDEX"

run_one() {
    exp=$1; cls=$2; tag=$3
    out="$DATA/${tag}.data"
    rm -f "$out" "$out".*
    LD_LIBRARY_PATH="$LIB" valgrind --tool=callgrind \
        --instr-atstart=no --dump-instr=yes --collect-jumps=yes \
        --callgrind-out-file="$out" \
        "$BIN" bench "$exp" "$cls" "$K" \
        >"$DATA/${tag}.log" 2>&1
    rc=$?
    part="$out.1"
    [ -f "$part" ] || part="$out"
    callgrind_annotate --threshold=100 "$part" >"$DATA/${tag}.annotate.txt" 2>/dev/null || true
    total=$(grep -E '^summary:' "$part" | head -1 | awk '{print $2}')
    [ -n "$total" ] || total=$(sed -n 's/^summary: *//p' "$part" | head -1)
    chmod 644 "$out" "$out".* "$DATA/${tag}.log" "$DATA/${tag}.annotate.txt" 2>/dev/null || true
    printf '%s exp=%s class=%s k=%s rc=%s\n' "$tag" "$exp" "$cls" "$K" "$rc" | tee -a "$INDEX"
}

for cls in 0 1 2 3; do run_one limbs "$cls" "limbs_c$cls"; done
for cls in 0 1 2; do run_one weight "$cls" "weight_c$cls"; done
for cls in 0 1 2 3 4; do run_one nonce "$cls" "nonce_c$cls"; done
for cls in 0 1 2 3; do run_one digest "$cls" "digest_c$cls"; done
run_one negctl 0 "negctl_c0"
run_one negctl 1 "negctl_c1"
run_one calib 0 "calib_c0"
run_one calib 1 "calib_c1"
run_one limbs 3 "limbs_c3_repeatA"
run_one limbs 3 "limbs_c3_repeatB"

check_subject
echo "SUBJECT_UNCHANGED"
echo CALLGRIND_DONE
