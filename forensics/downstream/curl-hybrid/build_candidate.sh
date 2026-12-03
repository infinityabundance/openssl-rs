#!/bin/sh
#
# DS-CURL-HYBRID: build the candidate libssl/libcrypto at HEAD into an UNTRACKED
# scratch prefix (court/curl-hybrid/install), reusing the Phase-2 shell machinery
# but writing nothing under artifacts/phase2/.
#
# Runs inside the court, from /work:
#   sh docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 \
#       sh /work/court/curl-hybrid/build_candidate.sh
#
set -eu

OUTBASE=${OUTBASE:-/work/court/curl-hybrid}
GEN=$OUTBASE/gen
INSTALL=$OUTBASE/install
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production
CRATE=/work/target/release/libopenssl_rs.a

cd /work

echo "=== [1/4] cargo build --release (HEAD $(git rev-parse HEAD)) ==="
cargo build --release

echo "=== [2/4] implemented surface + shell sources into $GEN ==="
mkdir -p "$GEN"
python3 forensics/tools/implemented_surface.py --out "$GEN/implemented-surface.json"
# phase2_shell hardcodes forensics/atlas/implemented-surface.json; redirect the
# module constant so the FRESH surface is used and no tracked file is rewritten.
python3 - "$GEN" <<'PY'
import sys, pathlib
gen = pathlib.Path(sys.argv[1])
sys.path.insert(0, '/work/forensics/tools')
import phase2_shell as p
p.IMPLEMENTED_SURFACE = gen / 'implemented-surface.json'
p.emit_shell_only(gen / 'shell', p.PRODUCTION_AUTHORITY)
p.emit_version_scripts_only(gen, p.PRODUCTION_AUTHORITY)
print('shell+version-scripts ->', gen)
PY

echo "=== [3/4] link the DSO pair against the crate archive ==="
for lib in libcrypto libssl; do
  if [ "$lib" = libssl ]; then
    rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
      --crate-name "${lib}_shell" -o "$GEN/$lib.shell.o" "$GEN/shell/$lib.shell.rs"
    inputs="-Wl,--whole-archive $CRATE -Wl,--no-whole-archive $GEN/$lib.shell.o"
    ldflags="-Wl,--allow-multiple-definition"
    depflags="-Wl,--no-as-needed -L$GEN -lcrypto -Wl,--as-needed"
  else
    rustc --edition 2021 --emit=obj --crate-type lib -O \
      --crate-name "${lib}_shell" -o "$GEN/$lib.shell.o" "$GEN/shell/$lib.shell.rs"
    inputs="-Wl,--whole-archive $CRATE -Wl,--no-whole-archive $GEN/$lib.shell.o"
    ldflags=""
    depflags="-Wl,--as-needed"
  fi
  cc -shared -o "$GEN/$lib.so.3" $inputs \
    -Wl,--version-script="$GEN/$lib.ld" \
    -Wl,-soname,"$lib.so.3" \
    $ldflags $depflags \
    -lpthread -ldl -lm -lrt -lutil
  # development symlink so the next link (-lcrypto) resolves.
  ln -sf "$lib.so.3" "$GEN/$lib.so"
  echo "  $lib.so.3 $(stat -c %s "$GEN/$lib.so.3") bytes"
done

echo "=== [4/4] install prefix (headers from the authority) ==="
rm -rf "$INSTALL"
mkdir -p "$INSTALL/lib" "$INSTALL/include"
cp "$GEN/libcrypto.so.3" "$GEN/libssl.so.3" "$INSTALL/lib/"
ln -sf libcrypto.so.3 "$INSTALL/lib/libcrypto.so"
ln -sf libssl.so.3 "$INSTALL/lib/libssl.so"
cp -a "$AUTH/include/." "$INSTALL/include/"
echo "install: $INSTALL"
sha256sum "$INSTALL/lib/libcrypto.so.3" "$INSTALL/lib/libssl.so.3"
