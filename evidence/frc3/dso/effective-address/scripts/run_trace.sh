#!/bin/sh
# Trace the bench region of one class under Lackey and stream-filter it.
# Usage: run_trace.sh EXP CLASS   (K is fixed at 5: the region must match
# MACHINE-RELATIONAL-TIMING.md exactly)
#
# One process at a time; the full Lackey log is piped straight into the
# filter, never written to disk (it is ~650 MB per run at K=5).
set -eu

ROOT=/work
OUT=$ROOT/evidence/frc3/dso/effective-address
LIB=$ROOT/court/frc4/eadrbuild/lib
HARNESS=$ROOT/court/frc4/mrt/mrt_sign
EXP=${1:?exp}
CLS=${2:?class}

# From the subject DSO: ECDSA_do_sign_ex 0x16e3c0, ECDSA_SIG_free 0x16e0b0,
# executable segment [0x161000, 0x6766b9).
SIGN=16e3c0
FREE=16e0b0
TLO=161000
THI=6766b9

LD_LIBRARY_PATH=$LIB valgrind -v --trace-redir=yes --tool=lackey \
    --trace-mem=yes --log-fd=1 \
    "$HARNESS" bench "$EXP" "$CLS" 5 2>/dev/null \
  | perl "$OUT/scripts/lackey_region.pl" "$SIGN" "$FREE" "$TLO" "$THI" \
  | gzip -n -9 > "$OUT/trace/${EXP}_${CLS}.region.gz"
