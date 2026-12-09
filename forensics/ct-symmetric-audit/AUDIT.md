# Constant-time symmetric-primitive source audit

Source audit (not a timing measurement), `staging` @ `ad62e369b`.
Scope: secret-dependent **table indices**, secret-dependent **branches**, and
secret-dependent **loop bounds** in the symmetric primitives and the few
asymmetric padding/KDF paths that index a table.

Method: `grep -n` for the defining shapes (`SBOX[`, `Te0[`, `last4[`,
`rem_4bit[`, `[x as usize]`, `[byte as usize]`) over `src/`, then a source read
of every hit to decide whether the index is secret-derived or public (round
number, table position, mode selector). One section per primitive.

The instruments are named honestly in §11: **memcheck/ctgrind tracks data
values, not addresses**, so a secret-indexed lookup's *access pattern* is
invisible; a source argument or a branchless implementation is the real answer,
and dudect-style statistics would be a separate (here `NOT_RUN`) measurement.

---

## 1. AES-128 / AES-192 / AES-256 (block cipher) — constant-time-by-construction

**Implementation chosen.** The product path is the **fixslice bitsliced**
circuit (`src/aes/portable.rs:1303-1305`, `encrypt_block` →
`encrypt_block_fixslice`; `:1308-1310` decrypt → `decrypt_block_fixslice`).
It is bitsliced via `fix_bitslice`/`fix_inv_bitslice` (`:941`, `:960`), a
Boyar–Peralta S-box network (`bp_sub_bytes` `:340`, `bp_inv_sub_bytes` `:480`)
and fixed XOR/rotate layer functions (`fix_shift_rows_1` `:981`,
`fix_mix_columns_0` `:1019`, `fix_add_key` `:1079`). Both the block and the
key schedule are table-free: the scalar S-box is *computed*
(`gf8_inv` `:99-107`, six fixed `gf8_mul`/`gf8_square` iterations; `sbox_byte`
`:144-146`), and `expand_encrypt_key` (`:1318`) calls that scalar `sub_word`,
never a table. All key sizes take the same circuit; `rounds` is a public
value (`10/12/14`) and every loop is `while r < rounds` (`:1102-1117`).

Hardware: on x86_64 with `has_aes()` the block is AES-NI
(`src/aes.rs:147` expand, `:357-371`/`:426-440` encrypt/decrypt via `aesenc`),
and CTR with `blocks >= 8 && has_vaes() && has_avx2() && has_aes()` takes the
VAES arm (`src/aes.rs:522-538`, `:571`). AES-NI/AESENC is also table-free.
The fallback when the feature is absent is exactly the fixslice circuit above.

**Secret-indexed access:** none on the product path. There is **no** `Te0`/
`Td0`/`SBOX[]` in `src/`. Every mode (ECB/CBC/CTR/GCM/CCM/XTS/wrap) reaches
the state only through `AES_encrypt`/`AES_decrypt` or
`aes_ctr32_encrypt_blocks` (`src/aes.rs:491-503`, `:522`); `src/modes/*` add
no state-indexed table (checked: `modes/mod.rs`, `gcm.rs`, `ccm.rs`, `xts.rs`,
`wrap.rs` contain no secret-indexed constant table).

**Verdict: constant-time-by-construction** (source-level; no timing claim).
Evidence that decides it: `src/aes/portable.rs:1303-1305` (fixslice as the
portable block), `:99-146` (computed S-box), `src/aes.rs:246-256,388-398`
(dispatch to NI else portable).

**Test-only table AES (must not be read as the product path).**
`src/aes/reference.rs:1-7,49-58,132-146` is a table AES indexed by the state
byte (`AES_SBOX[*b as usize]`), and `src/aes/research.rs` uses the same table
for benchmarks. Both modules are declared **`#[cfg(test)]`**
(`src/aes.rs:39-45`), and the only production-adjacent use of
`digest::tables::{AES_SBOX, AES_INV_SBOX}` is inside `#[cfg(test)]` test
modules (`src/aes/portable.rs:1408-1423,1489-1496`). The differential courts
use this reference; it is **test-only and must not be mistaken for the shipped
path**.

**Header-line note.** `forensics/authorities/src/openssl-3.6.4/crypto/aes/`
`aes_core.c:706` defines `Te0[256]` and `:3196` indexes it by a state byte:
that is the **pinned upstream C authority** kept as the differential corpus,
not compiled into this crate. It is a reference, not the default path; it is
not a STOP finding for the product.

---

## 2. GHASH (GCM) — constant-time-by-construction

**Implementation chosen.** `gf_mul` dispatches on `has_pclmul()` to the
`pclmulqdq` arm, else to `gf_mul_portable` (`src/modes/gcm.rs:153-160`). The
portable arm is a fixed 128-iteration carry-less multiply with **arithmetic
masks**, not a table: `z ^= v & 0u128.wrapping_sub(bit)` and
`v ^= R & 0u128.wrapping_sub(lsb)` (`:174-188`). There is **no `last4` /
`rem_4bit` Shoup table**. The group/serial GHASH paths (`:469`, `:481`,
`:881`) feed this multiply; the PCLMUL arm (`:510`, and `gf_mul_clmul` from
`:214`) is also table-free.

**Secret-indexed access:** none. Loop bound is the fixed 128; the outer block
loop is over public message length. Tag comparison is `CRYPTO_memcmp`
(`:1200-1203`), not a branch.

**Test-only branchy control.** `negative_control_branchy_mul`
(`src/modes/gcm.rs:194-212`) is a deliberate `cfg(test)` canary for the
disassembly instrument, never compiled outside tests.

**Verdict: constant-time-by-construction.** Decisive lines:
`src/modes/gcm.rs:174-188` (masked portable), `:153-160` (PCLMUL dispatch).

---

## 3. Poly1305 — constant-time-by-construction

**Implementation chosen.** u64 limbs with `u128` intermediates
(`src/mac/poly1305.rs:194-251`). The final reduction is masked, not branched:
`constant_time_carry` (`:148`) and `mask = 0u64.wrapping_sub(g2 >> 2)` in
`poly1305_emit` (`:280-285`). `POLY1305_ASM` is defined in the profile but the
perlasm implementation is **declined**; the transcribed `#ifndef
POLY1305_ASM` scalar body is what runs (`:10-13`, `:317`, `:355`, `:408`).
`Poly1305_Init`/`_Update` (`:325`, `:364`) call the scalar functions directly.

**Secret-indexed access:** none; no 5-bit/26-bit limb table exists. Loop
bounds are over the public message length; there is no branch on a secret
limb value.

**Verdict: constant-time-by-construction.** Decisive lines:
`src/mac/poly1305.rs:194-251` (mask-based multiply/reduce), `:280-285`
(mask-based final select).

---

## 4. ChaCha20 — constant-time-by-construction

**Implementation chosen.** Pure ARX: `rotl` is `rotate_left`
(`src/chacha.rs:101-103`), `quarterround` is add/xor/rotate with fixed indices
(`:112-121`), and `chacha20_core` runs a fixed 20-iteration loop (`:129-139`).
`ChaCha20_ctr32` (`:175`) has **no `target_feature` or asm arm** — it is the
scalar transcription on every target. There is no table and no
data-dependent index.

**Secret-indexed access:** none. Loop bounds: 20 rounds (fixed) and the outer
message/partial-block loop (public length).

**Verdict: constant-time-by-construction.** Decisive lines:
`src/chacha.rs:101-121` (rotate/quarterround).

---

## 5. Salsa20 (scrypt BlockMix) — constant-time-by-construction

**Implementation chosen.** `salsa208_word_specification`
(`src/provider/kdf.rs:7576-7622`) is a straight-line ARX core: fixed
add/xor/rotate (`scrypt_r`), an 8→0 loop with `i -= 2`, and fixed word
indices. The scrypt BlockMix calls it at `:7637`.

**Secret-indexed access:** none; no table, no secret-indexed index, no
secret-dependent branch.

**Verdict: constant-time-by-construction.** Decisive lines:
`src/provider/kdf.rs:7576-7622`.

---

## 6. SHA-1 — constant-time-by-construction

**Implementation chosen.** Scalar transcription (`src/digest/sha1.rs:97-140`)
using the public round-constant array `K` (`:67-71`, indexed by the public
`i / 20`) and the public function-selector array `ROUND` (`:92-96`, indexed by
`i / 20`). There is no SHA-NI arm in this file.

**Secret-indexed access:** none. `K[i/20]` and `ROUND[i/20]` are indexed by
the public round number. Loop bounds are the public block/round counters.

**Verdict: constant-time-by-construction.** Decisive lines:
`src/digest/sha1.rs:67-96` (public tables), `:97-140` (round loop).

---

## 7. SHA-2 (SHA-224/256/384/512 and truncations) — constant-time-by-construction

**Implementation chosen.** Portable `OPENSSL_SMALL_FOOTPRINT` transcription
(`src/digest/sha2.rs:309-325` sha256, `:392-416` sha512), dispatched to
SHA-NI + SSE4.1 when `has_sha()` (`:220-308`, `K256` loaded at `:247-248`).
PCLMUL is not relevant here; SHA-NI is table-free.

**Secret-indexed access:** none. The only arrays are the public round
constants `K256`/`K512` (`src/digest/tables.rs:116,127`), indexed by the
public round counter. The portable message schedule indexes `x[(i+1)&15]` /
`x[i&15]` by public loop indices (`src/digest/sha2.rs:413-416`). The source
comment states the same and is true of the code (`:210-211`).

**Verdict: constant-time-by-construction.** Decisive lines:
`src/digest/tables.rs:116,127`, `src/digest/sha2.rs:247-248,413-416`.

---

## 8. SHA-3 / SHAKE / Keccak — constant-time-by-construction

**Implementation chosen.** The `KECCAK_REF`-equivalent reference arm
(`src/digest/sha3.rs:19-26`), `keccakf1600` (`:138-180`). Rounds index the
public constants `RHOTATES[y][x]` (`:99`) and `IOTAS` (`:109`) by public loop
variables `x`,`y`,`iota`.

**Secret-indexed access:** none. Rotation counts are public constants; there is
no array indexed by a state byte or by secret data. Loop bounds are fixed
(24 iotas, 5×5 state).

**Verdict: constant-time-by-construction.** Decisive lines:
`src/digest/sha3.rs:99,109,138-180`.

---

## 9. HMAC and HKDF — no secret-indexed access

**HMAC** (`src/mac/hmac.rs:135-269`) contains no table lookup. Branches are on
API parameters (`key.is_null()`, `len < 0`, `j > HMAC_MAX_MD_CBLOCK_SIZE`,
`EVP_MD_xof`) — public key/metadata lengths and mode selectors — and on
whether a key was supplied, never on a secret byte. There is no
secret-dependent loop bound (the inner/outer digest lengths are the digest's
public block size).

**HKDF** (`src/provider/kdf.rs:4755-4890`, extract/expand/derive) is HMAC
composition; it passes the caller's public `nh`/`nk`/`nn`/`secretlen` and has
no table.

**Verdict: constant-time-by-construction** for the HMAC core; HKDF is a
composition of it. **Caveat (scope):** HMAC's key length is a public API
argument, so the `len` branches are not secret-dependent; if a caller treats
its input length as secret, that is the caller's declaration problem, not an
in-algorithm table index.

---

## 10. RSA/DSA/EC padding and KDF paths — no secret-indexed table

Audited only where a table could be indexed by a secret byte, as instructed.

- **RSA PKCS#1 v1.5 type-2 check** (`src/rsa/mod.rs:1843-1981`) is
  mask-based throughout: `constant_time_is_zero_u32`, `constant_time_select_*`,
  a fixed `while i < num` scan with no branch on a padding byte, and an
  `O(N log N)` masked move. No table.
- **OAEP / PSS** (`src/rsa/mod.rs:1454+`, `src/rsa/pss.rs:414+`) are MGF1 +
  masked copies; no secret-indexed table.
- **DSA/EC padding and KDF** paths contain ASN.1 **template** tables
  (`dsa/asn1.rs:164,225,264`) and function tables, indexed by public
  selectors, not by secret bytes.

**Verdict: constant-time-by-construction / no secret-indexed access** for the
audited property. (This batch did *not* re-audit RSA/EC arithmetic; those are
tracked by the existing `CT-*` BigNum items.)

---

## 11. What the existing instruments cannot see

- **memcheck / ctgrind** tracks *definedness of values*. A secret byte used as
  an **array index** produces a loaded value; memcheck does not report the
  address use, and the cache-timing leak is in the **address stream**, which
  it never models. So a secret-indexed AES S-box or `last4` GHASH nibble is
  **invisible** to a ctgrind context count. A secret-dependent **conditional
  branch**, by contrast, *is* visible (the condition is undefined), which is
  why the BIGNUM findings in this campaign were branch/storage-geometry
  findings.
- **A source-level branchless/bitsliced implementation** (what AES, GHASH,
  Poly1305 here use) is the real answer: the access pattern is data-independent
  by construction.
- **Cachegrind differential across two keys** would show a cache-set pattern
  difference but is noisy, depends on the host cache model and is **not a
  proof**.
- **dudect-style statistical timing** is the appropriate *measurement* if an
  empirical claim is wanted; it is **`NOT_RUN`** in this batch. This document
  is a source classification, not a constant-time result.

---

## 12. Out of scope, recorded so it is not mistaken for audited

`src/cipher_tables.rs` contains genuinely table-based legacy ciphers
(`DES_SPTRANS` `:13`, `DES_SKB` `:112`, `RC2_KEY_TABLE` `:273`, `BF_S` `:301`,
`CAST_S` `:433`, `SEED_SS` `:749`). These are **not** in the requested
primitive set (AES, GHASH, Poly1305, ChaCha/Salsa, SHA-1/2/3, HMAC, HKDF,
RSA/DSA/EC padding/KDF) and were not classified here. They are authority-
compatible table designs; a future batch should decide whether that is an
accepted compatibility residual or a fix target. This audit does not claim
they are constant-time.

---

## Summary

| Primitive | Implementation | Secret-indexed access | Verdict |
|---|---|---|---|
| AES (128/192/256) | fixslice bitslice / AES-NI | none | constant-time-by-construction |
| GHASH | masked portable / PCLMUL | none | constant-time-by-construction |
| Poly1305 | u64 limbs, masked reduce | none | constant-time-by-construction |
| ChaCha20 | scalar ARX | none | constant-time-by-construction |
| Salsa20 (scrypt) | scalar ARX | none | constant-time-by-construction |
| SHA-1 | scalar, public K/ROUND | none | constant-time-by-construction |
| SHA-2 | portable / SHA-NI, public K | none | constant-time-by-construction |
| SHA-3 | Keccak ref, public θ/ρ/ι consts | none | constant-time-by-construction |
| HMAC | HMAC construction | none | constant-time-by-construction |
| HKDF | HMAC composition | none | constant-time-by-construction |
| RSA/DSA/EC padding/KDF | masked / MGF1 / templates | none | no secret-indexed table |

No genuine table-based AES or GHASH exists on the default path. The table AES
in `forensics/authorities/` is the pinned upstream C corpus; the table AES in
`src/aes/reference.rs` is `#[cfg(test)]`. **No fix is required for the audited
primitives**, and no STOP finding is raised for the product path.
