#!/bin/sh
# Bounded-experiment runner for ct_release_gate.py inside openssl-rs-court-58-tools.
# Takes: <output-log> [extra gate args...]
set -u
cd /work || exit 70
OUT="$1"; shift
timeout 3600 python3 forensics/tools/ct_release_gate.py \
  --libcrypto artifacts/phase2/libcrypto.so.3 \
  --libcrypto-sha256 147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4 \
  --libssl artifacts/phase2/libssl.so.3 \
  --libssl-sha256 0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1 \
  --canary-dso court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3 \
  --canary-sha256 9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86 \
  --source-commit a86024f45fd2f58d1836528b32848b61a162e0d6 \
  "$@" > "$OUT" 2>&1
rc=$?
echo "GATE_EXIT=$rc"
exit "$rc"
