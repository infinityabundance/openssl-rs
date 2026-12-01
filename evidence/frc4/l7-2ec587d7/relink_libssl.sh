#!/bin/sh
# Relink libssl.so.3 for the frozen FRC-4 candidate d6b0c395 / digest 2ec587d7.
#
# The canonical freeze (forensics/tools/frc_canonical_build.sh) links only
# libcrypto.so.3, because the frozen candidate artefact IS the stripped libcrypto
# DSO. The curl court needs the distribution's second library as well, so this
# links it from exactly the same frozen inputs:
#
#   archive      court/frc4/u1d6b0-target/release/libopenssl_rs.a (eea3c464...)
#   scaffold     court/frc4/u1d6b0/shell/libssl.shell.rs
#   version map  artifacts/phase2/libssl.ld (tracked)
#
# This is a DERIVED artefact, not part of the frozen candidate. The libcrypto that
# OpenSSH and curl load at runtime remains the byte-identical 2ec587d7 DSO; this
# script only adds the libssl the TLS consumer links.
set -eu

ROOT=/work
CAND=$ROOT/court/frc4/u1d6b0
ARCHIVE=$ROOT/court/frc4/u1d6b0-target/release/libopenssl_rs.a
SHELL=$CAND/shell
OUT=$CAND/install/lib
LD=$ROOT/artifacts/phase2/libssl.ld

ARCHIVE_SHA=eea3c464ddb1ae543c7433ded81e1241f01d515de7f0a0910afd4843a4143d70
CAND_DIGEST=2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb

echo "== verify frozen libcrypto and archive =="
echo "$CAND_DIGEST  $OUT/libcrypto.so.3" | sha256sum -c -
echo "$ARCHIVE_SHA  $ARCHIVE" | sha256sum -c -

echo "== scaffold object =="
cd "$SHELL"
rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
  --remap-path-prefix="$SHELL"=/build/src \
  --crate-name libssl_shell -o libssl.shell.o libssl.shell.rs

echo "== link libssl.so.3 (whole-archive, version map local:*) =="
cc -shared -o "$CAND/candidate/libssl.so.3" \
  -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$SHELL/libssl.shell.o" \
  -Wl,--version-script="$LD" \
  -Wl,-soname,libssl.so.3 \
  -Wl,--allow-multiple-definition \
  -Wl,--no-as-needed -L"$OUT" -lcrypto -Wl,--as-needed \
  -lpthread -ldl -lm -lrt -lutil

cp "$CAND/candidate/libssl.so.3" "$OUT/libssl.so.3"
ln -sf libssl.so.3 "$OUT/libssl.so"

echo "== identity =="
sha256sum "$OUT/libssl.so.3"
readelf -n "$OUT/libssl.so.3" | sed -n 's/.*Build ID: //p'
echo "== DT_NEEDED =="
readelf -d "$OUT/libssl.so.3" | grep NEEDED
echo "== exported SSL_ count =="
nm -D --defined-only "$OUT/libssl.so.3" | awk '{print $3}' | grep -c '^SSL_' || true
echo "== undefined EVP_ count =="
nm -D --undefined-only "$OUT/libssl.so.3" | awk '{print $2}' | grep -c '^EVP_' || true
echo RELINK_OK
