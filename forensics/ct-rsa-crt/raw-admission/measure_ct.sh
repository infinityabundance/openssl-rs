#!/bin/sh
# measure_ct.sh <candidate_dist_dir> <tag>
# Ad-hoc ctgrind re-measurement for crt / crt_exp / crt_dec / crt_primes.
set -eu
cd /work
DIST=$1
TAG=$2
OUT=/work/court/tmpuser/measure-$TAG
INC=/work/artifacts/phase2/install/include
DER=/work/courts/phase18/timing/fixtures/rsa2048.der
mkdir -p "$OUT"
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations -I"$INC" \
   courts/phase18/timing/ct_rsa.c \
   -L"$DIST" -Wl,-rpath,"$DIST" -l:libcrypto.so.3 -ldl -o "$OUT/ct_rsa"
errors()   { sed -n 's/^==[0-9]*== ERROR SUMMARY: \([0-9]*\) errors.*/\1/p' "$1"; }
contexts() { sed -n 's/^==[0-9]*== ERROR SUMMARY: [0-9]* errors from \([0-9]*\) contexts.*/\1/p' "$1"; }
top_frames() {
    awk '
      /^==[0-9]+== (Conditional jump|Use of uninitialised|Invalid read|Invalid write|Syscall param|Jump to)/ { want = 1; next }
      want && /^==[0-9]+==    at 0x/ { print; want = 0 }
    ' "$1"
}
carrier_of() {
    top_frames "$1" | grep -cE 'run_mont_ladder|select_window_digit|mont_mul_ladder_into|mont_mul_sos_into|mont_mul' || true
}
symbol_of() { sed -n 's/.*at 0x[0-9A-F]*: \(.*\)$/\1/p' | sed 's/ (in .*)//'; }

printf 'case\tmode\terrors\tcontexts\tcarrier\tvalgrind_exit\n' >"$OUT/summary.tsv"
: >"$OUT/classes.txt"
run() { mode=$1; rc=0
    LD_LIBRARY_PATH="$DIST" valgrind --tool=memcheck --error-exitcode=99 \
        --leak-check=no --num-callers=24 --track-origins=yes \
        --log-file="$OUT/ct-$mode.log" \
        "$OUT/ct_rsa" "$mode" "$DER" >"$OUT/ct-$mode.stdout" 2>&1 || rc=$?
    n=$(errors "$OUT/ct-$mode.log"); n=${n:-0}
    c=$(contexts "$OUT/ct-$mode.log"); c=${c:-0}
    cc_=$(carrier_of "$OUT/ct-$mode.log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$mode" "$n" "$c" "$cc_" "$rc" | tee -a "$OUT/summary.tsv"
    { printf -- '--- %s\n' "$mode"
      top_frames "$OUT/ct-$mode.log" | symbol_of | sort | uniq -c | sort -rn
    } >>"$OUT/classes.txt"
}
for m in crt crt_exp crt_dec crt_primes crt_ctl crt_dec_ctl; do run "$m"; done
echo "=== classes ==="
cat "$OUT/classes.txt"
