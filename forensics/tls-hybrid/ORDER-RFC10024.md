# RFC 10024 hybrid component order — settlement receipt

- **Ledger item:** `TLS-HYBRID-INTEROP`, increment 1 (ordering only).
- **Authority:** RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms
  for TLS 1.3* (Standards Track, August 2026).
- **URL:** <https://www.rfc-editor.org/rfc/rfc10024.txt> (primary; retrieved successfully).
- **Retrieval date:** 2026-12-03.
- **Codepoints cross-checked:** RFC 10024 §7 / IANA TLS Supported Groups —
  `SecP256r1MLKEM768` 4587 (0x11EB), `X25519MLKEM768` 4588 (0x11EC),
  `SecP384r1MLKEM1024` 4589 (0x11ED).

## Normative order

### Client `key_exchange` — §4.1

- **X25519MLKEM768 (0x11EC): ML-KEM first.** "the client's key_exchange value is the
  concatenation of the client's ML-KEM-768 encapsulation key and the client's X25519 ephemeral
  share." Size 1216 = 1184 + 32.
- **SecP256r1MLKEM768 (0x11EB): ECDHE first.** "the concatenation of the secp256r1 ephemeral
  share and ML-KEM-768 encapsulation key." Size 1249 = 65 + 1184.
- **SecP384r1MLKEM1024 (0x11ED): ECDHE first.** "the concatenation of the secp384r1 ephemeral
  share and the ML-KEM-1024 encapsulation key." Size 1665 = 97 + 1568.

§4.1 notes the reversal explicitly for the X25519 group: "Specifically, the order of shares in
the concatenation has been reversed. This is due to historical reasons."

### Server `key_exchange` — §4.2

Same per-group order. X25519: ML-KEM ciphertext then X25519 (1120 = 1088 + 32). SecP256r1:
secp256r1 share then ciphertext (1153 = 65 + 1088). SecP384r1: secp384r1 share then ciphertext
(1665 = 97 + 1568).

### Shared secret — §4.3

- **X25519MLKEM768: ML-KEM first.** "the shared secret is the concatenation of the ML-KEM shared
  secret and the X25519 shared secret." 64 = 32 + 32.
- **SecP256r1MLKEM768: ECDHE first.** "the concatenation of the ECDHE and ML-KEM shared secrets."
  64 = 32 + 32.
- **SecP384r1MLKEM1024: ECDHE first.** Same sentence; 80 = 48 ECDHE + 32 ML-KEM.

### Are the two orders the same?

Yes, per group they are the same, and the difference between groups is deliberate and stated:
"the ML-KEM shared secret is placed first in X25519MLKEM768, while the ECDHE shared secret is
placed first in SecP256r1MLKEM768 and SecP384r1MLKEM1024" (§5, FIPS-compliance rationale). There
is no group whose `key_exchange` order differs from its shared-secret order.

## Reconcile with the implementation

The order is defined by the provider slot table, not by the TLS layer: the TLS helpers call
`EVP_PKEY_get1_encoded_public_key` / `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` and never
hand-concatenate (`src/ssl/tls13_enc.rs`: `tls13_generate_key_share`,
`tls13_hybrid_peer_key`, `tls13_server_encapsulate`, `tls13_client_decapsulate`). The slot
table is therefore the single place order is encoded.

| Group | Provider `HYBRID_VTABLE.ml_kem_slot` (`src/provider/mlx_kmgmt.rs:173-209`) | RFC order | Crate `TLS13_GROUPS.ml_kem_first` (`src/ssl/t1_lib.rs:1008-1031`) |
|---|---|---|---|
| X25519MLKEM768 0x11EC | 0 (ML-KEM at offset 0) | ML-KEM first | `true` |
| SecP256r1MLKEM768 0x11EB | 1 (ML-KEM after the 65-byte point) | ECDHE first | `false` |
| SecP384r1MLKEM1024 0x11ED | 1 (ML-KEM after the 97-byte point) | ECDHE first | `false` |

`mlx_kem_encapsulate` writes the ML-KEM ciphertext at `ml_kem_slot * pubkey_bytes` and the ECDHE
share at `(1 - ml_kem_slot) * ctext_bytes`, and likewise the shared secret
(`src/provider/mlx_kem.rs`, encapsulate/decapsulate offset arithmetic), so the provider's wire
layout follows the slots exactly. Lengths all agree with §4.1–§4.3 (1216/1249/1665,
1120/1153/1665, 64/64/80).

**Decision: the implementation matches RFC 10024. No change to any order, length or codepoint.**

## Pin (tests that fail if the components are swapped)

`src/ssl/tls13_enc.rs`, module `tls13_hybrid_order`:

- `rfc10024_geometry_and_order_match_the_normative_text` — table lengths and per-group order
  against RFC-literal constants.
- `rfc10024_x25519mlkem768_places_ml_kem_first`
- `rfc10024_secp256r1mlkem768_places_ecdh_first`
- `rfc10024_secp384r1mlkem1024_places_ecdh_first`

Each order test avoids the provider round-trip that passed while potentially wrong: it generates a
**standalone** ML-KEM keypair (`ossl_ml_kem_genkey`) and a **standalone** classical keypair,
assembles the client share in the RFC layout, runs responder encapsulation, then decapsulates the
server share's ML-KEM ciphertext taken from the §4.2 position with that standalone key and
compares it to the §4.3 position of the combined secret. Equality pins the client-share,
server-share and shared-secret positions together. The reversed buffer is the negative control.
No normative test vector is present in RFC 10024 (it specifies the construction, not vectors), so
none is recorded.

**Negative control observed:** with the X25519 `ml_kem_slot` temporarily flipped 0 → 1,
`rfc10024_x25519mlkem768_places_ml_kem_first` FAILED ("the RFC 10024 layout must import"); the
file was restored immediately.

## FAST gate (court `openssl-rs-court`, 4 GiB cap)

- `cargo fmt --all -- --check`: pass.
- `cargo clippy --all-targets -- -D warnings`: pass.
- `cargo test --lib -- --test-threads=4`: **2706 passed, 0 failed, 56 ignored** (floor 2702 + the
  four new tests; no newly ignored tests).
- The four `rfc10024_*` tests: 4 passed.

## Residual blocker

The ordering question is settled. `TLS-HYBRID-INTEROP` stays **OPEN** only for the external
interoperability court — a cross-implementation TLS 1.3 handshake (independent of this crate's
own provider) for all three groups — and for the still-missing downgrade/resumption tests. No
external interop result is claimed here.
