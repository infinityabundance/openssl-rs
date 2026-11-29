#!/bin/sh
# ctgrind populations on the retained stripped DSO.  One valgrind at a time.
set -u

cd /work
OUT=evidence/frc3/dso
VG="valgrind --error-limit=no --track-origins=yes --num-callers=40 --xml=yes --leak-check=no --show-leak-kinds=none"
export LD_LIBRARY_PATH="$PWD/$OUT/lib"

: >"$OUT/raw/cases.txt"

run() {
  name=$1
  shift
  echo "== $name : $*" | tee -a "$OUT/raw/cases.txt"
  $VG --xml-file="$OUT/raw/$name.xml" "$OUT/build/ctgrind_dso" "$@" \
      >"$OUT/raw/$name.out" 2>"$OUT/raw/$name.err"
  rc=$?
  echo "rc=$rc" >>"$OUT/raw/$name.err"
  echo "   rc=$rc" >&2
}

# P1: complete signing, tainted private scalar (sign counted, construction
# suppressed; taint still enters through BN_bin2bn/EC_KEY_set_private_key).
for k in 0 1 2; do
  for d in 32 48; do
    run "sign_k${k}_d${d}" sign "$k" "$d"
  done
done

# P1b: one complete case with the key-construction reports counted too.
run sign_full_k1_d32 sign_full 1 32

# P2: caller-supplied nonce inverse, tainted; private scalar defined.
for k in 0 1 2; do
  for d in 32 48; do
    run "ex_k${k}_d${d}" ex "$k" "$d"
  done
done

# P2b: caller-supplied nonce inverse AND private scalar tainted.
for k in 0 1 2; do
  for d in 32 48; do
    run "exd_k${k}_d${d}" exd "$k" "$d"
  done
done

# P3: message digest tainted; key defined.
for k in 0 1 2; do
  for d in 32 48; do
    run "digest_k${k}_d${d}" digest "$k" "$d"
  done
done

# Qualification probe and controls.
run probe probe
run cmpcmp cmpcmp
run cmpnaive cmpnaive

echo DONE
