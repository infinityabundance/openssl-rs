#!/bin/sh
# mlkem-leakage-canary.sh — negative control for the ML-KEM implicit-rejection
# select at src/ml_kem/key.rs:633-638.
#
# Builds a deliberately branchful variant from a *copy* of HEAD (never from
# /work/src): `mask` is tested with `if mask != 0` and the two arms are distinct
# opaque copies, which LLVM cannot if-convert.  The audit must then refuse the
# decapsulation carrier with `secret-derived-conditional-jump` at a *new* site.
#
#   OPENSSL_RS_COURT_MEM=4g CARGO_BUILD_JOBS=4 bash docker/openssl-rs-court.sh \
#     exec sh evidence/build-window-2026-12-02/mlkem-leakage-canary.sh
set -eu

cd /work
# shellcheck source=/dev/null
. /work/forensics/tools/require_court.sh

EV=/work/evidence/build-window-2026-12-02
VARIANT="${CANARY_VARIANT:-mask}"
OUT="/work/court/frc4/bw-mlkem-canary-$VARIANT"
SRC="$OUT/src"
SHELL_RS=/work/court/frc4/bw-mlkem/shell/libcrypto.shell.rs
VERSION_SCRIPT=/work/court/frc4/bw-mlkem/shell/libcrypto.ld
JOBS="${CARGO_BUILD_JOBS:-4}"
[ "$JOBS" -le 4 ] || JOBS=4

fingerprint() { find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; }
fingerprint >"$OUT/src.before-canary.sha256" 2>/dev/null || { mkdir -p "$OUT"; fingerprint >"$OUT/src.before-canary.sha256"; }

for f in "$SHELL_RS" "$VERSION_SCRIPT"; do
    [ -f "$f" ] || { echo "FATAL: missing $f" >&2; exit 1; }
done

rm -rf "$SRC"
mkdir -p "$SRC"
git -C /work archive HEAD -- \
    Cargo.toml Cargo.lock build.rs rust-toolchain.toml README.md \
    docs src courts/phase8 \
    forensics/authorities/AUTHORITIES.json \
    forensics/multitrack/default-authority.json \
    forensics/multitrack/abi-facades.json \
    | tar -x -C "$SRC"

python3 - "$SRC" "$VARIANT" <<'PY'
import io
import sys

root, variant = sys.argv[1], sys.argv[2]
path = f"{root}/src/ml_kem/key.rs"
text = io.open(path, encoding="utf-8").read()

if variant == "mask":
    old = """        let mask = constant_time_eq_int_8(
            0,
            CRYPTO_memcmp(ctext.cast(), tmp_ctext.cast(), (*vinfo).ctext_bytes),
        );
        for i in 0..ML_KEM_SHARED_SECRET_BYTES {
            *secret.add(i) = constant_time_select_8(mask, kr[i], failure_key[i]);
        }
"""
    new = """        let mask = constant_time_eq_int_8(
            0,
            CRYPTO_memcmp(ctext.cast(), tmp_ctext.cast(), (*vinfo).ctext_bytes),
        );
        // CANARY (ML-KEM leakage negative control, variant=mask): a branch on
        // the comparison result *after* the value barrier, instead of the
        // constant-time select. Two distinct `#[inline(never)]` sinks keep the
        // optimiser from if-converting it into a data select. Test-only.
        if mask != 0 {
            canary_take_kr(secret, kr.as_ptr());
        } else {
            canary_take_failure_key(secret, failure_key.as_ptr());
        }
"""
else:
    old = """        let mask = constant_time_eq_int_8(
            0,
            CRYPTO_memcmp(ctext.cast(), tmp_ctext.cast(), (*vinfo).ctext_bytes),
        );
        for i in 0..ML_KEM_SHARED_SECRET_BYTES {
            *secret.add(i) = constant_time_select_8(mask, kr[i], failure_key[i]);
        }
"""
    new = """        let cmp = CRYPTO_memcmp(ctext.cast(), tmp_ctext.cast(), (*vinfo).ctext_bytes);
        // CANARY (ML-KEM leakage negative control, variant=accum): a branch on
        // the comparison accumulator itself, before any value barrier. This is
        // the register-borne form the PFP-31 instrument was validated against.
        // Test-only.
        if cmp != 0 {
            canary_take_failure_key(secret, failure_key.as_ptr());
        } else {
            canary_take_kr(secret, kr.as_ptr());
        }
"""

sinks = """// CANARY (ML-KEM leakage negative control): model the two arms as distinct
// opaque copies. They produce identical bytes; only the control transfer differs.
#[inline(never)]
unsafe fn canary_take_kr(out: *mut u8, src: *const u8) {
    // SAFETY: canary-only; both buffers are ML_KEM_SHARED_SECRET_BYTES long.
    unsafe {
        for i in 0..ML_KEM_SHARED_SECRET_BYTES {
            *out.add(i) = *src.add(i);
        }
    }
}

#[inline(never)]
unsafe fn canary_take_failure_key(out: *mut u8, src: *const u8) {
    // SAFETY: canary-only; both buffers are ML_KEM_SHARED_SECRET_BYTES long.
    unsafe {
        for i in (0..ML_KEM_SHARED_SECRET_BYTES).rev() {
            *out.add(i) = *src.add(i);
        }
    }
}

/// `decap(secret, ctext, tmp_ctext, tmp, mdctx, key)` — `ml_kem.c:1837-1890`, Algorithm 18.
"""

if text.count(old) != 1:
    sys.stderr.write(f"FATAL: canary site not found exactly once (variant={variant})\n")
    sys.exit(1)
anchor = ("/// `decap(secret, ctext, tmp_ctext, tmp, mdctx, key)` — "
          "`ml_kem.c:1837-1890`, Algorithm 18.\n")
if text.count(anchor) != 1:
    sys.stderr.write("FATAL: canary sink anchor not found exactly once\n")
    sys.exit(1)
text = text.replace(old, new)
text = text.replace(anchor, sinks, 1)
io.open(path, "w", encoding="utf-8").write(text)
PY

grep -q 'CANARY (ML-KEM leakage negative control)' "$SRC/src/ml_kem/key.rs" || {
    echo "FATAL: canary not applied" >&2; exit 1; }
diff -u /work/src/ml_kem/key.rs "$SRC/src/ml_kem/key.rs" \
    >"$OUT/canary-difference.diff" || true

mkdir -p "$OUT/target" "$OUT/distribution" "$OUT/home"
echo "=== canary: cargo build --release --lib offline, debug=2 (JOBS=$JOBS) ==="
(
    cd "$SRC"
    env -i PATH="$PATH" HOME="$OUT/home" CARGO_HOME="${CARGO_HOME:-/usr/local/cargo}" \
        RUSTUP_HOME=/usr/local/rustup CARGO_TARGET_DIR="$OUT/target" \
        CARGO_BUILD_JOBS="$JOBS" CARGO_PROFILE_RELEASE_DEBUG=2 \
        RUSTFLAGS="--remap-path-prefix=$SRC=/build/src --remap-path-prefix=$OUT/target=/build/target" \
        LC_ALL=C.UTF-8 LANG=C.UTF-8 SOURCE_DATE_EPOCH=1609459200 \
        cargo build --release --lib --offline
)

rustc --edition 2021 --emit=obj --crate-type lib -O \
    --crate-name libcrypto_shell -o "$OUT/distribution/libcrypto.shell.o" \
    "$SHELL_RS"
cc -shared -o "$OUT/distribution/libcrypto.so.3" \
    -Wl,--whole-archive "$OUT/target/release/libopenssl_rs.a" \
    -Wl,--no-whole-archive "$OUT/distribution/libcrypto.shell.o" \
    -Wl,--version-script="$VERSION_SCRIPT" \
    -Wl,-soname,libcrypto.so.3 \
    -lpthread -ldl -lm -lrt -lutil

fingerprint >"$OUT/src.after-canary.sha256"
cmp -s "$OUT/src.before-canary.sha256" "$OUT/src.after-canary.sha256" || {
    echo "FATAL: working src fingerprint changed during the canary build" >&2
    exit 90
}
echo "working tree: src fingerprint identical (never edited)"

p="$OUT/distribution/libcrypto.so.3"
{
    printf 'canary_dso_sha256 %s\n' "$(sha256sum "$p" | awk '{print $1}')"
    printf 'canary_dso_size %s\n' "$(stat -c %s "$p")"
    printf 'canary_build_id %s\n' "$(readelf -n "$p" | sed -n 's/^ *Build ID: //p')"
    printf 'canary_edit %s\n' "src/ml_kem/key.rs:633-638 select -> branch on mask (test-only)"
    printf 'canary_src %s\n' "$SRC"
} | tee "$EV/mlkem-leakage-canary-digest.txt"
echo "canary: done"
