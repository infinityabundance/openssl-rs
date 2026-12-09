#!/bin/sh
# build_canary.sh NAME {register|memory} — PQ-MLKEM-LEAKAGE negative controls.
#
# Builds a canary DSO from a **scratch** copy of HEAD (`git archive` piped into
# a scratch directory), never from the shipped tree. The canary replaces the
# constant-time select in src/ml_kem/key.rs with:
#
#   register : `if mask != 0 { sink_kr } else { sink_failure }`
#              -- the comparison result is a register branch (PFP-31 canary).
#   memory   : store `mask` into a `static mut`, reload it with a volatile
#              read, and branch on the reloaded value. This is the class the
#              PFP-31 register-only taint model cannot see.
#
#   git -C /work archive HEAD | tar -x -C "$OUT/src"   (inside the script)
#   sh docker/openssl-rs-court.sh exec sh \
#     forensics/mlkem-ct/build_canary.sh a register
set -eu

NAME="${1:?usage: build_canary.sh NAME register-or-memory}"
MODE="${2:?usage: build_canary.sh NAME register-or-memory}"
case "$MODE" in register|memory) ;; *) echo "bad mode: $MODE" >&2; exit 2 ;; esac

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh

EV=/work/forensics/mlkem-ct
OUT=/work/court/tmp/pqmlkem/canary-$NAME
SHELL_RS=/work/artifacts/phase2/shell/libcrypto.shell.rs
VERSION_SCRIPT=/work/artifacts/phase2/libcrypto.ld
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

rm -rf "$OUT"
mkdir -p "$OUT/src" "$OUT/distribution" "$OUT/shell"
git -C /work archive HEAD | tar -x -C "$OUT/src"

python3 - "$OUT/src/src/ml_kem/key.rs" "$MODE" <<'PY'
import sys
path, mode = sys.argv[1], sys.argv[2]
text = open(path).read()
old = """        for i in 0..ML_KEM_SHARED_SECRET_BYTES {
            *secret.add(i) = constant_time_select_8(mask, kr[i], failure_key[i]);
        }
"""
if mode == "register":
    new = """        // CANARY (PQ-MLKEM-LEAKAGE negative control): branch on the
        // register-borne comparison result instead of the constant-time select.
        if mask != 0 {
            canary_take_kr(secret, kr.as_ptr());
        } else {
            canary_take_failure_key(secret, failure_key.as_ptr());
        }
"""
else:
    new = """        // CANARY (PQ-MLKEM-LEAKAGE negative control): launder the mask
        // through memory, reload it volatile, then branch on the reloaded value.
        CANARY_MASK = mask;
        let canary_m = ptr::read_volatile(&raw const CANARY_MASK);
        if canary_m != 0 {
            canary_take_kr(secret, kr.as_ptr());
        } else {
            canary_take_failure_key(secret, failure_key.as_ptr());
        }
"""
if text.count(old) != 1:
    raise SystemExit("canary: select block not found exactly once (%d)" % text.count(old))
text = text.replace(old, new)
extra = """
// ---- PQ-MLKEM-LEAKAGE canary sinks (negative control; not shipped) ----
"""
if mode == "memory":
    extra += "static mut CANARY_MASK: u8 = 0;\n"
extra += """
#[inline(never)]
unsafe fn canary_take_kr(out: *mut u8, src: *const u8) {
    // SAFETY: canary only; both buffers are live for ML_KEM_SHARED_SECRET_BYTES.
    unsafe { ptr::copy_nonoverlapping(src, out, ML_KEM_SHARED_SECRET_BYTES) }
}

#[inline(never)]
unsafe fn canary_take_failure_key(out: *mut u8, src: *const u8) {
    // SAFETY: canary only; both buffers are live for ML_KEM_SHARED_SECRET_BYTES.
    unsafe { ptr::copy_nonoverlapping(src, out, ML_KEM_SHARED_SECRET_BYTES) }
}
"""
open(path, "w").write(text + extra)
PY

cp "$OUT/src/src/ml_kem/key.rs" "$EV/raw/canary-$NAME-key.rs"
git -C "$OUT/src" diff --no-index /dev/null /dev/null >/dev/null 2>&1 || true

echo "=== canary-$NAME: cargo build --release --lib --offline (JOBS=$JOBS) ==="
CARGO_BUILD_JOBS="$JOBS" CARGO_TARGET_DIR="$OUT/target" \
    cargo build --release --lib --offline --manifest-path "$OUT/src/Cargo.toml"

rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/shell/libcrypto.shell.o" "$SHELL_RS"
cc -shared -o "$OUT/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/shell/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil

DSO="$OUT/distribution/libcrypto.so.3"
{
    printf 'canary %s mode %s\n' "$NAME" "$MODE"
    printf 'source_commit %s\n' "$(git -C /work rev-parse HEAD)"
    printf 'dso_sha256 %s\n' "$(sha256sum "$DSO" | awk '{print $1}')"
    printf 'dso_size %s\n' "$(stat -c %s "$DSO")"
    printf 'key_rs_sha256 %s\n' "$(sha256sum "$OUT/src/src/ml_kem/key.rs" | awk '{print $1}')"
} | tee "$EV/raw/canary-$NAME-build.txt"
echo "canary-$NAME: done"
