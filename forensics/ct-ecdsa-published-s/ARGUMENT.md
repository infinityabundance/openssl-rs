# CT-ECDSA-PUBLISHED-S — the published-`s` boundary

**Claim.** The final normalising store of the ECDSA signature component `s`,
the `BN_is_zero` test on it, and the length observation on the DER encoding of
the signature are **not** secret leaks: they are functions of a value the caller
publishes. The scope is the published encoding only — see *Non-claims*.

Source identity: `53c17d129`. Authority: `crypto/ec/ecdsa_ossl.c:375`
(normalising product) and `crypto/asn1_dsa.c:66-97` (integer encoding).

## Where `s` becomes the published value

- `src/ec/ecdsa_ossl.rs:1358-1364` — the comment states it, and the call is
  `BN_mod_mul_montgomery(s, s, ckinv, (*group).mont_data, ctx)` at **`:1360`**:
  *"This is the authority's one normalising store on the chain: `s` becomes the
  published signature component here."* The destination is `(*ret).s`.
- `src/ec/ecdsa_ossl.rs:1371` — `if BN_is_zero(s) != 0` tests the same value; a
  zero is rejected/retried, which is a public event.
- Export: `i2d_ECDSA_SIG` at `src/ec/ecdsa_ossl.rs:241` (generic
  `ossl_ecdsa_sign`) and `:395` (deterministic), which reach
  `encode_der_dsa_sig` → `encode_der_integer` (`src/ec/asn1.rs:258-263`).
- The encoding length observation: `src/ec/asn1.rs:220`
  `let cont_len = bit_len(&n.d) / 8 + 1`, written by `BN_bn2binpad` at `:241`.

## Argument

1. `s` is the second component of the signature the caller receives. The
   recipient holds `s` exactly, so any function of `s` — its top limb, its
   normalised length, its DER content length `bit_len(s)/8+1` — reveals nothing
   the recipient does not already hold.
2. The normalising store observes only the **result**. `BN_mod_mul_montgomery`
   copies both operands (`parts_fallible` → `try_clone_slice`,
   `src/bn/bignum.rs:401`), pads them to the public modulus width (`pad_to`,
   `src/bn/mont.rs:1381-1386`), and normalises the result (`store`,
   `src/bn/mont.rs:1408` → `limbs::normalise`, `src/bn/bignum.rs:757`). The only
   value-dependent length read is the result's, and the result is `s`.
3. The DER encoding reads `bit_len(s)` (`src/ec/asn1.rs:220`), a coarsening of
   the same published value.

## Does the same site also observe a secret? — No

At the final store (`:1360`) the two operands are `s` and `ckinv`; neither is
the private key or the raw nonce.

- `s` was stored at the fixed order width by the preceding
  `store_consttime_fixed` (`:1353`).
- On the internally drawn path, `ckinv` is `k⁻¹` produced by
  `ossl_ec_group_do_inverse_ord_fixed_top` (`:813`, the CT-ECDSA-INV fix) at the
  order's **public** limb count.
- Therefore the operand-width dispatch (`src/bn/mont.rs:1380`) and `pad_to`
  read public geometry; the value-dependent observation is the output `s`.
- The private key `d` is **not** an operand of this multiply — it was consumed
  in the `r·d` product at `:1319`. The nonce `k` is **not** an operand — only
  `k⁻¹` is.
- The earlier private-scalar width predicate at `:1307` is a *different* site,
  constant-false on the valid domain (the authority's `ERR_R_BN_LIB` input
  class); it is not part of the published-`s` boundary.
- For the caller-supplied `(in_kinv, in_r)` arm (`:1128`) the operand width is
  the caller's own input representation, not a crate-derived secret.

## DER-export caveat and scope

A DER length is benign only when the encoded object is public. Here the object
is the **signature**, transmitted in the clear, so `cont_len` reveals nothing
beyond the exact `r`/`s` bytes the recipient already has. This argument does
**not** transfer to a DER/PEM export of a secret (an encrypted private key, a
wrapping key, or any `OPENSSL_clear_free`-classified object); there a length is
a secret-dependent observation and must be treated as one.

## Non-claims

- Does **not** cover `r`/`s` leakages during computation: the `r·d` product
  (`:1319`), the fixed add (`:1334`), nonce generation, or inverse formation
  (`:813`). Those belong to CT-ECDSA-INV and the other `CT-ECDSA-*` items.
- Does **not** assert constant-time behaviour from source inspection; the
  ctgrind context count for the final store is unchanged because this is the
  authority's own normalising product.
- No code change is proposed, so the "re-run ctgrind / PFP-11 / timing" trigger
  in the ledger does not fire.
- Does **not** claim the recipient can recover the nonce from `s`; only that
  the length/top-limb and encoded length are functions of the published value.

## Evidence

This file. Source at `53c17d129`; ledger item `CT-ECDSA-PUBLISHED-S`.
