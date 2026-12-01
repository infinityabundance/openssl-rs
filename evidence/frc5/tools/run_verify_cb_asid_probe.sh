#!/usr/bin/env sh
# Build the verify_cb/asid probe once against the frozen candidate's headers and
# run it against the candidate and the pinned authority (LD_LIBRARY_PATH picks
# which DSO answers). Run inside the court:
#
#   bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
#     sh /work/evidence/frc5/tools/run_verify_cb_asid_probe.sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/../../.." && pwd)
CAND="$repo/artifacts/install-2ec587d7-adc238f3"
AUTH="$repo/forensics/authorities/prefix/openssl-3.6.4-production"
CERT="$here/fixtures/probe-cert.pem"
BIN="$(mktemp /tmp/vcb.XXXXXX)"
trap 'rm -f "$BIN"' EXIT

cc -O0 -g -Wall -Wextra -I"$CAND/include" \
   "$here/verify_cb_asid_probe.c" -L"$CAND/lib" -lcrypto -o "$BIN"

echo "== candidate prefix: $CAND =="
LD_LIBRARY_PATH="$CAND/lib" "$BIN" "$CERT"

echo "== authority prefix: $AUTH =="
LD_LIBRARY_PATH="$AUTH/lib" "$BIN" "$CERT"
