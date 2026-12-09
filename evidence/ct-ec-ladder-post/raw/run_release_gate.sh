#!/bin/sh
# ct_release_gate.py against the CT-EC-LADDER-POST candidate pair.
set -eu
cd /work
python3 forensics/tools/ct_release_gate.py \
    --libcrypto /work/court/tmp/pfp11/distribution/libcrypto.so.3 \
    --libcrypto-sha256 7c1de559bee697215852bcae85b9fd216008fbddf31c4b652b14ec8aa1987792 \
    --libssl /work/court/tmp/pfp11/distribution/libssl.so.3 \
    --libssl-sha256 c281443077ab66a3383c61bd5b54d9b87b964243aa788d4cf35ab52bc79762a1 \
    --canary-dso /work/court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3 \
    --canary-sha256 9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86 \
    --json /work/evidence/ct-ec-ladder-post/raw/gate-report.json \
    --retain-root /work/evidence/ct-ec-ladder-post/raw/gate-runs \
    --workdir /work/court/tmp/pfp11/gate-work
