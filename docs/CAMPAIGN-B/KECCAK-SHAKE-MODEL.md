# Keccak-f[1600] / SHA-3 / SHAKE independent reference model

**Scope:** Campaign B — cryptography-axis assurance: the Keccak sponge that
ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) rely on.
**Nature:** build-free, standard-library Python only. No `cargo`/`rustc`, no
`src/` change, no commit. This is a **spec-model and known-answer** check of an
independent implementation, not a runtime differential against the crate.

Evidence:

| item | path |
|---|---|
| reference model | `forensics/reference/keccak_ref.py` |
| tests | `forensics/reference/test_keccak_ref.py` |
| run log | `forensics/reference/keccak-ref.log` |
| command | `python3 -m unittest forensics.reference.test_keccak_ref -v` |
| result | `Ran 15 tests ... OK` (exit 0; 1 best-effort vector verified, none failed) |
| verifier stage | `reference-keccak-shake` in `forensics/campaign-verify.py` |

## 1. What this establishes

1. **The permutation is re-derived from the specification.** The 24 round
   constants `RC[24]` come from the FIPS 202 LFSR `rc(t)` over
   `GF(2)[x]/(x^8 + x^6 + x^5 + x^4 + 1)` at the bit positions `2**j - 1`
   (Algorithm 5/6), and the rho offsets from the Keccak lane tour
   `(x,y) → (y, 2x+3y mod 5)` with offset `(t+1)(t+2)/2 mod 64`. Both derivations
   are imported from the already-audited
   `forensics/reference/primitive_constants_ref.py` (`sha3_rc`,
   `sha3_rot_offsets`); no `RC` value is typed as an opaque literal. The tests
   re-derive them independently and spot-check `RC[0]=0x…0001`,
   `RC[1]=0x…8082`, `RC[23]=0x8000000080008008`, and the FIPS 202 Table 2 rho
   table.
2. **Theta, rho, pi, chi and iota over a 64-bit lane state** are implemented in
   the FIPS 202 `A[x][y]` order and run for 24 rounds.
3. **The sponge is the FIPS 202 construction.** Message bytes are absorbed into
   little-endian lanes; `pad10*1` XORs the domain-separation suffix at the first
   padding byte and `0x80` at the last byte of the final block (they coincide
   when the message ends one byte short of the rate); the output is squeezed in
   rate-sized blocks, permuting between blocks.
4. **Known-answer vectors pass.** The model reproduces the standard vectors:

   | input | output | result |
   |---|---|---|
   | SHA3-256(`""`) | `a7ffc6f8…80f8434a` | PASS |
   | SHA3-256(`"abc"`) | `3a985da7…4311532` | PASS |
   | SHA3-384(`"abc"`) | `ec014982…2376d25` | PASS |
   | SHA3-512(`""`) | `a69f73cc…281dcd26` | PASS |
   | SHAKE128(`""`, 32) | `7f9c2ba4…fa66ef26` | PASS |
   | SHAKE256(`""`, 32) | `46b9dd2b…6ed5762f` | PASS |

   A best-effort extra vector — the Keccak team `ShortMsgKAT_SHA3-256.txt`
   `Len = 0` pair, which is the NIST-style SHA3-256(`""`) KAT — was retrieved and
   verified. When it cannot be fetched the test is marked UNVERIFIED (skipped),
   never fabricated; the standard vectors above are authoritative.
5. **XOF prefix / variable-length behaviour holds.** A shorter SHAKE output is a
   byte prefix of a longer one for both SHAKE128 and SHAKE256, including across
   the rate boundary (e.g. 168 and 169 bytes for SHAKE128), and outputs for the
   length set `{0,1,7,8,31,32,33,64,167,168,169,200}` are mutually prefix
   consistent.
6. **Mutation sensitivity.** Flipping one derived round constant
   (`RC[0] ^= 1`) makes SHA3-256(`""`), SHA3-256(`"abc"`) and SHAKE128(`""`,32)
   disagree with their KATs; restoring it restores the vectors. No assertion is
   vacuous.

## 2. Rust rate and domain-separation values (literal vs computed)

The crate's per-spelling differences are the rate, the pad byte and the output
length. `src/digest/sha3.rs` computes the rate as
`SHA3_BLOCKSIZE(bitlen) = (KECCAK1600_WIDTH - bitlen*2) / 8`; the six
`EVP_MD_SHA3`/`EVP_MD_SHAKE` objects in `src/evp/legacy_sha3.rs` pass the
computed block size and a literal pad byte.

| spelling | Rust rate expression `src/evp/legacy_sha3.rs` | computed value | kind | domain sep. | model |
|---|---|---:|---|---:|---|
| SHA3-256 | `(1600 - 256*2)/8` `SHA3_256_CBLOCK` | 136 | computed | `0x06` literal | 136, `0x06` |
| SHA3-384 | `(1600 - 384*2)/8` `SHA3_384_CBLOCK` | 104 | computed | `0x06` literal | 104, `0x06` |
| SHA3-512 | `(1600 - 512*2)/8` `SHA3_512_CBLOCK` | 72 | computed | `0x06` literal | 72, `0x06` |
| SHAKE128 | `(1600 - 128*2)/8` `SHAKE128_CBLOCK` | 168 | computed | `0x1f` literal | 168, `0x1f` |
| SHAKE256 | `(1600 - 256*2)/8` `SHAKE256_CBLOCK` | 136 | computed | `0x1f` literal | 136, `0x1f` |

**Literal vs computed.** The **rates are computed constant expressions**, not
literal `136`/`104`/… values: `test_rust_rate_is_computed_not_literal` parses
each `_CBLOCK` initialiser, requires the `(KECCAK1600_WIDTH - N*2)/8` shape, and
evaluates it to the model rate. The **domain-separation bytes are literals**
`SHA3_PAD = 0x06` and `SHAKE_PAD = 0x1f`; `test_rust_domain_separation_bytes`
reads those two constants and requires the model's suffix to match. (SHA3-224,
rate 144, is present in the crate but is not modelled here: the post-quantum
parameter sets do not use it.)

## 3. The sponge parameters the model uses

| spelling | rate (B) | capacity (B) | domain sep. | default output |
|---|---:|---:|---:|---:|
| SHA3-256 | 136 | 72 | `0x06` | 32 |
| SHA3-384 | 104 | 104 | `0x06` | 48 |
| SHA3-512 | 72 | 128 | `0x06` | 64 |
| SHAKE128 | 168 | 32 | `0x1f` | variable |
| SHAKE256 | 136 | 72 | `0x1f` | variable |

`rate = (1600 - 2·security_bits)/8` and `capacity = 2·security_bits/8`; the two
sum to 200 bytes (1600 bits). The initial rate/capacity split is the only
per-spelling sponge difference besides the domain suffix and output length.

## 4. What this does **not** establish (non-claims)

- **Not a proof of the Rust SHA-3/SHAKE.** The model is an independent Python
  implementation; a passing KAT shows the *spec model* is correct, not that
  `src/digest/sha3.rs` is. The Rust permutation (`KeccakF1600`), absorb/squeeze
  loop and padding are not exercised here.
- **Not constant-time.** Nothing about secret-dependent branching, memory
  access or timing is measured. A SHAKE output used as a keyed/KMAC stream is
  secret-bearing, and constant-time behaviour is **not** claimed or tested.
- **No Rust↔model differential.** Comparing this model's outputs against the
  crate's `ossl_sha3_*` / `EVP_sha3_*` / `EVP_shake*` requires a built
  candidate. That differential is **NOT_RUN** (build-gated, AGENTS.md §24.4);
  the `reference-keccak-shake` verifier stage is a model self-check only.
- **Not full conformance.** The model covers the five requested spellings and
  the XOF output-length behaviour; it does not enumerate the full FIPS 202
  conformance space, cSHAKE/KMAC, or the `KECCAK-KMAC` pair.

These are distinct from the safety and compatibility axes (AGENTS.md §8, §11):
a green model check is not a safety result and not a cryptographic conformance
certificate.

## 5. How the build window consumes it

When a measured build window is admissible (§6.1, §24.4), this model supplies a
**build-free oracle** for the Rust side:

1. Feed each KAT and a set of randomised messages to the Rust `ossl_sha3_init/
   update/final/squeeze` paths (and the `EVP_sha3_*`/`EVP_shake*` provider
   rows) and compare byte-for-byte with `keccak_ref`'s output; this becomes the
   Rust↔model behavioural differential that is currently `NOT_RUN`.
2. Exercise the squeeze-slicing path (`ossl_sha3_squeeze` called repeatedly)
   against the model's single-shot output, which the XOF prefix property
   already pins for the model.
3. Bind the result to the exact candidate identity and record it as an
   independent check — never as a safety graduation on its own.

Until then the stage is a **model self-check**: it says the independent sponge
is correct on the standard vectors, which is a precondition for trusting it as a
differential oracle, and nothing stronger.
