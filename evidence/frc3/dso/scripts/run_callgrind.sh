#!/bin/sh
# Callgrind selection check on the retained stripped DSO.
# P-256 is the subject of the claim; P-384 is the negative control (the typed
# P-256 kernels must not be selected).
set -eu

cd /work
OUT=evidence/frc3/dso
export LD_LIBRARY_PATH="$PWD/$OUT/lib"
VG="valgrind --tool=callgrind --instr-atstart=no"

run() {
  label=$1
  shift
  rm -f "$OUT/raw/callgrind.select.$label.out"*
  $VG --callgrind-out-file="$OUT/raw/callgrind.select.$label.out" \
      "$OUT/build/select" "$@" \
      >"$OUT/raw/select.$label.stdout" 2>"$OUT/raw/select.$label.stderr"
  # CALLGRIND_DUMP_STATS writes the collected part to <out>.1.
  if [ -f "$OUT/raw/callgrind.select.$label.out.1" ]; then
    mv "$OUT/raw/callgrind.select.$label.out.1" \
       "$OUT/raw/callgrind.select.$label.data"
  fi
  rm -f "$OUT/raw/callgrind.select.$label.out"
  callgrind_annotate --inclusive=yes --threshold=99.9 \
      "$OUT/raw/callgrind.select.$label.data" \
      >"$OUT/logs/callgrind.select.$label.annotate.txt" 2>&1
  echo "== $label typed symbols =="
  grep -E "fn=.*(draw_typed_nonce|typed_base_mul_x|import_scalar|into_setup|fixed_base::table_mul|fixed_base::rcb_add|P256Scalar[^ ]*invert|p256_ladder_run)" \
      "$OUT/raw/callgrind.select.$label.data" | sort -u || true
  echo "== $label sign entries =="
  grep -E "fn=.*(ecdsa_sign_setup|ossl_ecdsa_simple_sign_sig|ossl_ecdsa_sign)" \
      "$OUT/raw/callgrind.select.$label.data" | sort -u || true
}

run p256 quiet
run p384 p384

echo "== p256 top inclusive =="
grep -E "draw_typed_nonce|typed_base_mul_x|import_scalar|into_setup|table_mul|rcb_add|P256Scalar.*invert|p256_ladder_run" \
    "$OUT/logs/callgrind.select.p256.annotate.txt" | head -30 || true
echo "== p384 typed (must be empty) =="
grep -E "draw_typed_nonce|typed_base_mul_x|import_scalar|into_setup|fixed_base::table_mul|P256Scalar.*invert|p256_ladder_run" \
    "$OUT/logs/callgrind.select.p384.annotate.txt" | head -30 || true

echo CALLGRIND_DONE
