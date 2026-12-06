#!/usr/bin/env sh
# Build the ASN1_ITEM court once against the frozen candidate's headers and run
# it against the candidate and the pinned authority (LD_LIBRARY_PATH picks which
# DSO answers). Run inside the court:
#
#   bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
#     CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
#     sh /work/evidence/frc5/tools/run_asn1_item_court.sh
set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../../.." && pwd)
CAND="$repo/artifacts/install-2ec587d7-adc238f3"
AUTH="$repo/forensics/authorities/prefix/openssl-3.6.4-production"
BIN=$(mktemp /tmp/asn1court.XXXXXX)
OUT_C=$(mktemp /tmp/asn1court.c.XXXXXX)
OUT_A=$(mktemp /tmp/asn1court.a.XXXXXX)
trap 'rm -f "$BIN" "$OUT_C" "$OUT_A"' EXIT

cc -O0 -g -Wall -Wextra -I"$CAND/include" \
   "$here/asn1_item_court.c" -L"$CAND/lib" -lcrypto -o "$BIN"

# The deciding case: a caller-built ASN1_ITEM through every template dispatch.
echo "== valid caller-built ASN1_ITEM =="
LD_LIBRARY_PATH="$CAND/lib" "$BIN" valid >"$OUT_C" 2>&1
rc_c=$?
LD_LIBRARY_PATH="$AUTH/lib" "$BIN" valid >"$OUT_A" 2>&1
rc_a=$?
echo "-- candidate (exit=$rc_c) --"; cat "$OUT_C"
echo "-- authority (exit=$rc_a) --"; cat "$OUT_A"
if diff -u "$OUT_A" "$OUT_C" >/dev/null; then
    echo "valid: candidate == authority"
else
    echo "valid: DIFFERENCES"
    diff -u "$OUT_A" "$OUT_C" || true
fi

# The ABI-invalid control: required EXTERN hooks left NULL.
for m in extern_i2d extern_d2i; do
    echo "== $m =="
    LD_LIBRARY_PATH="$CAND/lib" "$BIN" "$m"; rc_c=$?
    printf 'candidate exit=%d\n' "$rc_c"
    LD_LIBRARY_PATH="$AUTH/lib" "$BIN" "$m"; rc_a=$?
    printf 'authority exit=%d\n' "$rc_a"
done
