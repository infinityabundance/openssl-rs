#!/bin/sh
# Run the ct release gate against the CT-DH-EXTERNAL candidate pair.
# First pass (no witnesses for the new digest) records a retained run that
# ct_witness_record.py turns into WITNESSES entries; later passes validate.
set -eu
cd /work

OUT=/work/court/tmp/ct-dh-external
CANARY=/work/court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3
DSO="$OUT/candidate/distribution/libcrypto.so.3"
SSL="$OUT/candidate/distribution/libssl.so.3"

get() { sed -n "s/^$1 //p" "$OUT/candidate/build-inputs.txt" | head -n1; }
DSO_SHA=$(get dso_sha256)
SSL_SHA=$(get libssl_sha256)
SRC_COMMIT=$(get source_commit)
SRC_FP=$(get source_tree_fingerprint)

TAG="${1:-first}"
shift || true
RETAIN="--retain-root $OUT/gate-runs"
if [ "$TAG" = "final" ]; then
    RETAIN="--retain-root $OUT/gate-runs"
fi

python3 forensics/tools/ct_release_gate.py \
    --libcrypto "$DSO" --libcrypto-sha256 "$DSO_SHA" \
    --libssl "$SSL" --libssl-sha256 "$SSL_SHA" \
    --canary-dso "$CANARY" \
    --canary-sha256 "$(sha256sum "$CANARY" | awk '{print $1}')" \
    --include /work/artifacts/phase2/install/include \
    --rsa-key /work/courts/phase18/timing/fixtures/rsa2048.der \
    --workdir "$OUT/gate-work-$TAG" \
    --json "$OUT/gate-$TAG.json" \
    --source-commit "$SRC_COMMIT" \
    --src-fingerprint "$SRC_FP" \
    $RETAIN "$@"
