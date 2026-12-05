# Constant provenance — PQ-dependency hash and cipher primitives

**Campaign:** B (parallel, build-free)
**Subject:** the SHA-2 / SHA-3 / AES constants every PQ family depends on.
**Mode:** spec-model and constant identity only; **no build, no Rust execution,
`src/` unmodified, no commit.**

## What this validates, and what it does not

Wrong constants are invisible to same-source tests: if the crate and its tests
share a corrupt table, every test still passes. This record closes that gap for
the primitives' *tables* by re-deriving each value independently from its
specification and comparing elementwise against the literal embedded in the
crate.

It does **not** validate Rust behaviour, control flow, endianness handling,
constant-time discipline, or full primitive conformance. The few known-answer
tests below exercise the *reference* construction, not the crate.

## Source identity

Bound to the exact files read (SHA-256 of the working tree), commit
`9bd660323769915360fccf552c56c18abdfb228e` (+ working-tree files below):

| path | sha256 | role |
|---|---|---|
| `src/digest/tables.rs` | `b360fd25…8dc5b3` | K256, K512, AES_SBOX, AES_INV_SBOX, AES_RCON |
| `src/digest/sha2.rs` | `b6c9b6e1…9170ae` | SHA-256 H0 (`sha256_init_words`), SHA-512 H0 (`SHA512_Init`) |
| `src/digest/sha3.rs` | `b6812263…621fc` | RHOTATES, IOTAS, `sha3_blocksize` |
| `src/aes.rs`, `src/aes/reference.rs` | `55759782…`, `a29c09ff…` | portable rounds (S-box reads, `xtime`) |
| `forensics/reference/primitive_constants_ref.py` | `c8eefc03…867900` | independent derivation |
| `forensics/reference/test_primitive_constants.py` | `804f5b2f…cf142a` | differential tests |

## Literal vs computed-at-runtime

| table | where | form |
|---|---|---|
| SHA-256 H0 (8) | `sha2::sha256_init_words` | literal array |
| SHA-256 K (64) | `digest::tables::K256` | literal `static` |
| SHA-512 H0 (8) | `SHA512_Init` | literal array |
| SHA-512 K (80) | `digest::tables::K512` | literal `static` |
| SHA-3 RC (24) | `sha3::IOTAS` | literal `const` |
| SHA-3 rho offsets (5×5) | `sha3::RHOTATES` | literal `const` |
| SHA-3 rate/capacity | `sha3::sha3_blocksize` | **computed at runtime** (`const fn (1600 − 2·bitlen)/8`) |
| AES S-box (256) | `digest::tables::AES_SBOX` | literal `static` |
| AES inverse S-box (256) | `digest::tables::AES_INV_SBOX` | literal `static` (`#[cfg(test)]`) |
| AES Rcon (10) | `digest::tables::AES_RCON` | literal `static` (byte in top 8 bits) |
| AES MixColumns | `aes::reference::xtime` | **no table** — `xtime` with reduction `0x1b` |

## The independent derivations

- **SHA-256 / SHA-512 H0:** `H0[i] = floor(frac(sqrt(p_i)) · 2^w)`,
  `w = 32 / 64`, for the first 8 primes. Computed as
  `floor(sqrt(p·2^{2w})) − floor(sqrt(p))·2^w` with `math.isqrt` (exact).
- **SHA-256 / SHA-512 K:** `K[i] = floor(frac(cbrt(p_i)) · 2^w)` for the first
  64 / 80 primes, via an integer cube root (`icbrt(p·2^{3w})`) with a final
  correction — no floating point anywhere.
- **SHA-3 RC:** `rc(t)` from the LFSR over GF(2)[x]/(x⁸+x⁶+x⁵+x⁴+1)
  (`R←R·x; if bit 8 set, R ^= 0x171; rc = bit 0`; `rc(t mod 255 = 0) = 1`), then
  `RC[ir] = Σ_{j=0..6} rc(7·ir+j) · 2^{2^j − 1}`.
- **SHA-3 rho offsets:** Keccak lane tour `(x,y)=(1,0)`, `(x,y)=(y, 2x+3y mod 5)`,
  offset `(t+1)(t+2)/2 mod 64` at step `t`; returned as `rot[y][x]` to match the
  authority's `A[y][x]` indexing.
- **AES S-box:** `S[a] = affine(gf_inv(a))`; inverse in GF(2⁸) mod `0x11B`
  (via `a^254`), affine
  `b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63`.
- **AES inverse S-box:** the inverse permutation of `S`.
- **AES Rcon:** `01, 02, …, 36` by `rcon[i] = xtime(rcon[i-1])`, `xtime(a) = (a≪1) ^ 0x1b (if a&0x80)`.
  The crate stores each byte in the top 8 bits of a `u32`, so the comparison
  shifts the derived byte by 24.

## Results

| check | result |
|---|---|
| SHA-256 H0[8] | **MATCH** |
| SHA-256 K[64] | **MATCH** |
| SHA-512 H0[8] | **MATCH** |
| SHA-512 K[80] | **MATCH** |
| SHA-3 RC[24] | **MATCH** |
| SHA-3 rho offsets[5×5] | **MATCH** |
| AES S-box[256] | **MATCH** |
| AES inverse S-box[256] | **MATCH** |
| AES Rcon[10] | **MATCH** |
| SHA-3 rate/capacity | **N/A: computed at runtime** (`sha3_blocksize`) |
| AES MixColumns | **N/A: not tabulated** (`xtime`, reduction `0x1b`) |

Known-answer tests over the *derived* construction (universally standard
vectors): SHA-256("abc"), SHA-256(""), SHA-512("abc") — all **pass**.

Mutation controls: for each of the 9 derived tables, one independently generated
entry was flipped and the comparison routine detected it at the correct index;
identical tables were reported equal. **9/9 fired.**

## Non-claims

- Not a proof of Rust correctness: no Rust code was compiled, linked, or run;
  the crate's tables could match while its *use* of them is wrong.
- Not a constant-time result: no timing or leakage testing was performed.
- Not full primitive conformance: no Wycheproof/ACVP replay, no Multi-block
  Message-Digest vectors, no full SHA-3 sponge KATs.
- The SHA-2 KATs validate the derivation pipeline (H0/K → compression → digest);
  they do not validate the crate.
- Rate/capacity and MixColumns are recorded as N/A rather than compared, so their
  correctness is not asserted here.
- No runtime-derived value was treated as a match; a computed table is N/A.

## How the build window consumes this

The suite is `python3 -m unittest forensics.reference.test_primitive_constants`
(11 tests, stdlib only, no build). It is intended to run as a
`reference-primitive-constants` campaign-verify stage alongside the existing
`reference-mlkem/mldsa/slhdsa` stages. That stage is **not wired in this batch**:
`forensics/campaign-verify.py` derives evidence, and editing it is build-relevant
under AGENTS.md §22, so it would invalidate the current frozen candidate. The
wiring is a deferred, separate change; until then the suite runs standalone and
its log is `forensics/reference/primitive-constants.log`.

Receipt: `forensics/reference/primitive-constants.log` — `Ran 11 tests … OK`,
exit 0.
