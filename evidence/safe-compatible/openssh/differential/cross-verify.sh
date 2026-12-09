#!/bin/sh
#
# openssl-rs — cross-implementation cryptographic witness.
#
# Runs inside the court container. Builds one small EVP probe twice (candidate
# libcrypto, pinned OpenSSL authority) and:
#
#   1. compares the SPKI DER of public keys derived from the same fixed private
#      scalar/exponent, per group (P-256, P-384, P-521, DH group14 = modp_2048);
#   2. compares ECDH / finite-field-DH shared secrets across every combination
#      of (private-key arm) x (peer-public-key arm);
#   3. cross-verifies ECDSA SSH signatures: candidate ssh-keygen signs and
#      authority ssh-keygen verifies, and the reverse, for P-256/384/521;
#   4. compares each arm's ssh-keygen PKCS8/SPKI encoding of the same public key;
#   5. runs negative controls (mismatched signer key; different peer key) to show
#      the comparisons above are sensitive.
#
# It records PASS/FAIL per cell and prints a summary. It never writes to src/.
#
#   bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
#     sh /work/evidence/safe-compatible/openssh/differential/cross-verify.sh
#
set -u

CAND_PREFIX=${CAND_PREFIX:-/work/artifacts/install-2ec587d7-adc238f3}
AUTH_PREFIX=${AUTH_PREFIX:-/work/forensics/authorities/prefix/openssl-3.6.4-production}
CAND_SRC=${CAND_SRC:-/court/openssh/openssh-10.5p1}
AUTH_SRC=${AUTH_SRC:-/court/openssh-authority/openssh-10.5p1}
SRCDIR=${SRCDIR:-/work/evidence/safe-compatible/openssh/differential}
OUT=${OUT:-/court/openssh-differential}

CAND_KG=$CAND_SRC/ssh-keygen
AUTH_KG=$AUTH_SRC/ssh-keygen

pass=0
fail=0
ok()  { pass=$((pass+1)); printf '  [PASS] %s\n' "$*"; }
bad() { fail=$((fail+1)); printf '  [FAIL] %s\n' "$*"; }

rm -rf "$OUT"
mkdir -p "$OUT/ecdsa" "$OUT/kex" "$OUT/spki"

# Fixed private values. Deterministic, embedded so both arms and any reader use
# exactly the same inputs. P-521 values keep the top byte 0x01/0x00 so the scalar
# is below the curve order; P-256/P-384 values start 0x7f so they are below n.
P256_A=7fe1a875a1bad62c151365d48c8e78c8d7cdafd0006307ff3e7208cbd6163e48
P256_B=7faf179045bbfd13cef0032ddf8e8c540628c6d0251e9b368782fad2456445c7
P384_A=7f61d7e219af8cfd4d3304d4b56f9dc8ac16188410d2b580222e7d6df354b87f0d51a980133cd613f9e92d482941c183
P384_B=7f87aba92171315915d6f667938b618c8e45eef035237cfc6c12d9c0a9e0f59d36431a19fa306f36c3c2f913afd5cc7a
P521_A=01005e0f06188f02161a8eb95eb7fd07164c93dbee03284a7de395855ef8067e32d1ad7f711c7fbab60120bc1c55f5aa08b7370cb278e4bb5a0f3f671e823009a6da
P521_B=0100c338b68b9750ff965d7cec76911e07c76a2687b84ebf3145b880b9afb13b36013ae7c3cd89b4e8fa7e577b1e8803da5bcd4e3c01d8528ff46ef2093d2d89fd9d
DH_A=7f20a73ce9d80e25e776ef96592828c7f11cea65560f5b1131b83cfd4eadaa53
DH_B=7f3484d4ff6be105ca935480528eef0cb1733a0ed379f325d8e59ec845fa8fad

scalars_for() {
    case "$1" in
        P-256)  SA=$P256_A; SB=$P256_B ;;
        P-384)  SA=$P384_A; SB=$P384_B ;;
        P-521)  SA=$P521_A; SB=$P521_B ;;
        modp_2048) SA=$DH_A; SB=$DH_B ;;
        *) echo "unknown group $1" >&2; exit 2 ;;
    esac
}

# ---------------------------------------------------------------------------
echo "=== 0. probe builds ==="
gcc -O2 -Wall -Wextra -o "$OUT/kexprobe-cand" "$SRCDIR/kexprobe.c" \
    -I"$CAND_PREFIX/include" -L"$CAND_PREFIX/lib" \
    -Wl,-rpath,"$CAND_PREFIX/lib" -lcrypto || exit 1
gcc -O2 -Wall -Wextra -o "$OUT/kexprobe-auth" "$SRCDIR/kexprobe.c" \
    -I"$AUTH_PREFIX/include" -L"$AUTH_PREFIX/lib" \
    -Wl,-rpath,"$AUTH_PREFIX/lib" -lcrypto || exit 1
echo "-- kexprobe-cand: $("$OUT/kexprobe-cand" version)"
echo "-- kexprobe-auth: $("$OUT/kexprobe-auth" version)"
echo "-- ldd kexprobe-cand"; ldd "$OUT/kexprobe-cand" | grep libcrypto
echo "-- ldd kexprobe-auth"; ldd "$OUT/kexprobe-auth" | grep libcrypto
echo "-- ssh-keygen identity"
for kg in "$CAND_KG" "$AUTH_KG"; do
    echo "   $kg"
    ldd "$kg" | grep libcrypto
done

# ---------------------------------------------------------------------------
echo ""
echo "=== 1. public-key encoding from a fixed private value (SPKI DER) ==="
for G in P-256 P-384 P-521 modp_2048; do
    scalars_for "$G"
    tag=$(printf '%s' "$G" | tr -d '-')
    cA=$("$OUT/kexprobe-cand" pub "$G" "$SA" "$OUT/spki/pubA-$tag-cand.der") || bad "cand pub $G A"
    aA=$("$OUT/kexprobe-auth" pub "$G" "$SA" "$OUT/spki/pubA-$tag-auth.der") || bad "auth pub $G A"
    cB=$("$OUT/kexprobe-cand" pub "$G" "$SB" "$OUT/spki/pubB-$tag-cand.der") || bad "cand pub $G B"
    aB=$("$OUT/kexprobe-auth" pub "$G" "$SB" "$OUT/spki/pubB-$tag-auth.der") || bad "auth pub $G B"
    if [ "$cA" = "$aA" ] && cmp -s "$OUT/spki/pubA-$tag-cand.der" "$OUT/spki/pubA-$tag-auth.der"; then
        ok "$G pub(A) byte-identical across arms: ${#cA} hex chars (SPKI DER)"
    else
        bad "$G pub(A) differs across arms"
    fi
    if [ "$cB" = "$aB" ] && cmp -s "$OUT/spki/pubB-$tag-cand.der" "$OUT/spki/pubB-$tag-auth.der"; then
        ok "$G pub(B) byte-identical across arms: ${#cB} hex chars (SPKI DER)"
    else
        bad "$G pub(B) differs across arms"
    fi
    printf '    %s pub(A) sha256: %s\n' "$G" "$(sha256sum "$OUT/spki/pubA-$tag-cand.der" | cut -d' ' -f1)"
    printf '    %s pub(B) sha256: %s\n' "$G" "$(sha256sum "$OUT/spki/pubB-$tag-cand.der" | cut -d' ' -f1)"
done

# ---------------------------------------------------------------------------
echo ""
echo "=== 2. shared secret across arms (ECDH P-256/384/521, DH group14) ==="
for G in P-256 P-384 P-521 modp_2048; do
    scalars_for "$G"
    tag=$(printf '%s' "$G" | tr -d '-')
    paC="$OUT/spki/pubA-$tag-cand.der"
    paA="$OUT/spki/pubA-$tag-auth.der"
    pbC="$OUT/spki/pubB-$tag-cand.der"
    pbA="$OUT/spki/pubB-$tag-auth.der"

    # (private arm) x (peer-public arm)
    s1=$("$OUT/kexprobe-cand" derive "$G" "$SA" "$pbC")
    s2=$("$OUT/kexprobe-cand" derive "$G" "$SA" "$pbA")
    s3=$("$OUT/kexprobe-auth" derive "$G" "$SA" "$pbC")
    s4=$("$OUT/kexprobe-auth" derive "$G" "$SA" "$pbA")
    t1=$("$OUT/kexprobe-cand" derive "$G" "$SB" "$paC")
    t2=$("$OUT/kexprobe-cand" derive "$G" "$SB" "$paA")
    t3=$("$OUT/kexprobe-auth" derive "$G" "$SB" "$paC")
    t4=$("$OUT/kexprobe-auth" derive "$G" "$SB" "$paA")

    if [ -n "$s1" ] && [ "$s1" = "$s2" ] && [ "$s1" = "$s3" ] && [ "$s1" = "$s4" ] \
       && [ "$s1" = "$t1" ] && [ "$s1" = "$t2" ] && [ "$s1" = "$t3" ] && [ "$s1" = "$t4" ]; then
        ok "$G shared secret identical in all 8 arm combinations (${#s1} hex chars)"
    else
        bad "$G shared secret differs across arm combinations"
        printf '      cand(x)cand=%s\n      cand(x)auth=%s\n      auth(x)cand=%s\n      auth(x)auth=%s\n' "$s1" "$s2" "$s3" "$s4"
        printf '      cand(y)cand=%s\n      cand(y)auth=%s\n      auth(y)cand=%s\n      auth(y)auth=%s\n' "$t1" "$t2" "$t3" "$t4"
    fi
    printf '    %s shared secret: %s\n' "$G" "$s1"
done

# ---------------------------------------------------------------------------
echo ""
echo "=== 3. ECDSA signatures cross-verified between arms ==="
MSG="$OUT/ecdsa/msg"
printf 'openssl-rs cross-implementation ECDSA witness\n' > "$MSG"
for B in 256 384 521; do
    "$CAND_KG" -q -N '' -t ecdsa -b "$B" -f "$OUT/ecdsa/cand-p$B" || bad "generate cand P-$B"
    "$AUTH_KG" -q -N '' -t ecdsa -b "$B" -f "$OUT/ecdsa/auth-p$B" || bad "generate auth P-$B"
    for signer in cand auth; do
        if [ "$signer" = cand ]; then kg=$CAND_KG; vg=$AUTH_KG; else kg=$AUTH_KG; vg=$CAND_KG; fi
        key="$OUT/ecdsa/$signer-p$B"
        sig="$OUT/ecdsa/sig-$signer-p$B.sig"
        rm -f "$sig" "$MSG.sig"
        printf 'witness %s\n' "$(cat "$key.pub")" > "$OUT/ecdsa/allowed-$signer-p$B"
        if "$kg" -Y sign -q -f "$key" -n file "$MSG" >/dev/null 2>"$OUT/ecdsa/sign-$signer-p$B.err" \
           && cp "$MSG.sig" "$sig" \
           && timeout 10 "$vg" -Y verify -f "$OUT/ecdsa/allowed-$signer-p$B" -n file \
                -I witness -s "$sig" < "$MSG" >/dev/null 2>"$OUT/ecdsa/verify-$signer-p$B.err"; then
            ok "P-$B: $signer-signed ECDSA verifies under the other arm"
        else
            bad "P-$B: $signer-signed ECDSA rejected by the other arm: $(cat "$OUT/ecdsa/sign-$signer-p$B.err" "$OUT/ecdsa/verify-$signer-p$B.err" 2>/dev/null | tr '\n' ' ')"
        fi
        printf '    P-%s %s key fingerprint: %s\n' "$B" "$signer" "$("$kg" -lf "$key.pub" | cut -d' ' -f1-2)"
    done

    # Negative control: a signature must NOT verify under the *other* key.
    if timeout 10 "$AUTH_KG" -Y verify -f "$OUT/ecdsa/allowed-auth-p$B" -n file \
         -I witness -s "$OUT/ecdsa/sig-cand-p$B.sig" < "$MSG" >/dev/null 2>&1; then
        bad "negative control P-$B: cand signature verified under an unrelated authority key"
    else
        ok "negative control P-$B: cand signature rejected under an unrelated key"
    fi

    # Each arm's PKCS8/SPKI encoding of the SAME public key.
    for who in cand auth; do
        pub="$OUT/ecdsa/$who-p$B.pub"
        for enc in cand auth; do
            if [ "$enc" = cand ]; then keg=$CAND_KG; else keg=$AUTH_KG; fi
            if ! "$keg" -e -m PKCS8 -f "$pub" > "$OUT/spki/$who-p$B-$enc.pem" 2>/dev/null; then
                bad "P-$B: $enc encoding of $who key failed"
                continue
            fi
            sed '1d;$d' "$OUT/spki/$who-p$B-$enc.pem" | base64 -d > "$OUT/spki/$who-p$B-$enc.der" \
                || bad "P-$B: $enc base64 decode of $who key failed"
        done
        if cmp -s "$OUT/spki/$who-p$B-cand.der" "$OUT/spki/$who-p$B-auth.der"; then
            ok "P-$B: SPKI DER of $who-generated pubkey identical under both arms' encoders ($(wc -c < "$OUT/spki/$who-p$B-cand.der") bytes)"
        else
            bad "P-$B: SPKI DER of $who-generated pubkey differs between encoders"
        fi
        printf '    P-%s %s SPKI sha256: %s\n' "$B" "$who" "$(sha256sum "$OUT/spki/$who-p$B-cand.der" | cut -d' ' -f1)"
    done
done

# ---------------------------------------------------------------------------
echo ""
echo "=== 4. negative control: different peer key must give a different secret ==="
scalars_for P-256
# Comparing B's public key as a peer for A against a *different* scalar C.
C=7f11111111111111111111111111111111111111111111111111111111111111
"$OUT/kexprobe-cand" pub P-256 "$C" "$OUT/spki/pubC-P256-cand.der" >/dev/null
sAB=$("$OUT/kexprobe-cand" derive P-256 "$P256_A" "$OUT/spki/pubB-P256-cand.der")
sAC=$("$OUT/kexprobe-cand" derive P-256 "$P256_A" "$OUT/spki/pubC-P256-cand.der")
if [ -n "$sAB" ] && [ -n "$sAC" ] && [ "$sAB" != "$sAC" ]; then
    ok "negative control: peer B vs peer C produce different shared secrets"
else
    bad "negative control: distinct peers produced the same shared secret"
fi

echo ""
echo "=== SUMMARY: $pass pass, $fail fail ==="
exit 0
