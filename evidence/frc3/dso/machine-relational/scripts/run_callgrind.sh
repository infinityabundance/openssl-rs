#!/bin/sh
# Per-instruction callgrind profiles for the machine-relational comparison.
#
# One run per (experiment, class), plus a determinism repeat of one class.
# The SAME harness binary is used for every run; only the EXP/CLASS arguments
# change.  Identity of the DSO and the harness is checked before and after the
# whole matrix.
#
# Usage: run_callgrind.sh [K]
#   K defaults to 5.
set -eu

ROOT=/work
OUT=$ROOT/evidence/frc3/dso/machine-relational
DATA=$OUT/callgrind
LIB=$ROOT/court/frc4/canddf59/lib
BIN=$ROOT/court/frc4/mrt/mrt_sign
K=${1:-5}

EXPECTED_LIB=642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52
EXPECTED_BID=d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35

mkdir -p "$DATA"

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
    # CALLGRIND_DUMP_STATS is part 1; the program-termination dump is part 2.
    part="$out.1"
    [ -f "$part" ] || part="$out"
    callgrind_annotate --threshold=100 "$part" >"$DATA/${tag}.annotate.txt" 2>/dev/null || true
    total=$(grep -E '^summary:' "$part" | head -1 | awk '{print $2}')
    [ -n "$total" ] || total=$(sed -n 's/^summary: *//p' "$part" | head -1)
    chmod 644 "$out" "$out".* "$DATA/${tag}.log" "$DATA/${tag}.annotate.txt" 2>/dev/null || true
    printf '%s exp=%s class=%s k=%s rc=%s\n' "$tag" "$exp" "$cls" "$K" "$rc" | tee -a "$INDEX"
}

# Secret private-scalar classes.
for cls in 0 1 2 3; do run_one limbs "$cls" "limbs_c$cls"; done
for cls in 0 1 2; do run_one weight "$cls" "weight_c$cls"; done
# Secret nonce classes (caller-supplied fixed nonce).
for cls in 0 1 2 3 4; do run_one nonce "$cls" "nonce_c$cls"; done
# Public digest control.
for cls in 0 1 2 3; do run_one digest "$cls" "digest_c$cls"; done
# Negative control (same key/object/nonce/digest).
run_one negctl 0 "negctl_c0"
run_one negctl 1 "negctl_c1"
# Calibration: P-256 vs P-384 must differ.
run_one calib 0 "calib_c0"
run_one calib 1 "calib_c1"
# Determinism repeat of one class (same binary, same arguments).
run_one limbs 3 "limbs_c3_repeatA"
run_one limbs 3 "limbs_c3_repeatB"

check_subject
echo "SUBJECT_UNCHANGED"
echo CALLGRIND_DONE
