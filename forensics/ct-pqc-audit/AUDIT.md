# PQC constant-time control-flow source audit

Source audit (no measurement) of the post-quantum primitives, on the standing
assumption recorded by this campaign: every prior CT finding lives in BIGNUM
storage geometry, while PQC fails differently — rejection/loop-count timing,
implicit flows, and secret-indexed access that memcheck cannot see. The release
gate currently exercises ML-KEM **decapsulation only**, not the sampling paths.

Authority: pinned OpenSSL 3.6.4 (`crypto/ml_kem/ml_kem.c`,
`crypto/ml_dsa/ml_dsa_sample.c`, `crypto/ml_dsa/ml_dsa_key_compress.c`,
`crypto/slh_dsa/*`). Parity below is taken from the in-tree transcription notes,
which cite the authority's exact line numbers; no authority binary was executed
(that is a differential/SEAL instrument, out of scope here).

Verdict vocabulary:

- **CT-by-construction** — no secret-dependent control flow or secret-indexed
  access on the audited path.
- **Inherently variable-time (standard)** — the standard's algorithm itself
  makes the work/iteration count depend on secret data; leakage is a known,
  normative property.
- **Divergent from the authority** — behaviour differs from 3.6.4 and is a
  finding.

No divergent finding was identified. Details and the two gate blind spots are
below.

---

## 1. ML-KEM (`src/ml_kem/arith.rs`, `src/ml_kem/key.rs`)

### 1.1 Key generation — `CT-by-construction`
`gencbd_vector` / `gencbd_vector_ntt` are **counted** loops (`while n > 0`,
`n = rank`) with a fixed number of SHAKE blocks per scalar; the CBD sampler
consumes fixed input, so no rejection and no secret-dependent iteration.
Evidence: `src/ml_kem/arith.rs:1132-1166` (CBD) and `:1173-1191` (NTT variant).
Authority: same counted loop (`ml_kem.c:1449-1491`), noted in-tree.

### 1.2 Encapsulation — `CT-by-construction`
ML-KEM encapsulation (FIPS 203 Alg. 16) is `encrypt_cpa`, `hash_g`, `kdf` with
fixed-length inputs: there is no rejection sampling or secret-indexed sampling
on this path. The only data reductions use the CT compress path
(`constant_time_lt_u32`-driven, `src/ml_kem/arith.rs:702-718`); the `== 0`
tests in the arithmetic are digest-operation success checks (public
failure), not secret predicates.

### 1.3 Decapsulation — `CT-by-construction`
The malformed-ciphertext path does **not** early-return on a distinct branch.
After `decrypt_cpa` → `hash_g` → re-`encrypt_cpa`, validity is a constant-time
mask and the shared secret is a branchless select:

- `src/ml_kem/key.rs:633-640`: `constant_time_eq_int_8(0, CRYPTO_memcmp(ctext, tmp_ctext, len))`
  then `constant_time_select_8(mask, kr[i], failure_key[i])` per byte.
- Implicit-rejection secret is `J(z || c)` computed unconditionally:
  `src/ml_kem/arith.rs:255-275`.
- The early `return` at `src/ml_kem/key.rs:626-631` fires only on a **digest
  operation failure**, not on a ciphertext mismatch, so a malformed ciphertext
  and a valid one follow the same control flow and timing shape.

Authority: identical (`CRYPTO_memcmp` + select, `J(z||c)`), and already
discharged as `SRC-MLKEM-IMPLICIT` (`66df67e98`).

### 1.4 Sampling — `CT-by-construction` w.r.t. secrets
`sample_scalar` (FIPS 203 Alg. 7 SampleNTT) is a rejection sampler, but its
only caller is matrix expansion from the **public** seed `rho`
(`src/ml_kem/arith.rs:280-...`, sole call at `:988`). Its iteration count
depends on public `rho`, not on the secret. `SamplePolyCBD` has no rejection
(§1.1). Hence no secret-dependent rejection count exists in ML-KEM.

| operation | verdict | evidence | authority 3.6.4 |
|---|---|---|---|
| KeyGen (CBD) | CT-by-construction | `arith.rs:1132-1191` | same counted loop |
| Encaps | CT-by-construction | `arith.rs:702-718`; no sampler | same |
| Decaps compare/select | CT-by-construction | `key.rs:633-640`; `arith.rs:255-275` | same |
| `sample_scalar` (SampleNTT) | CT w.r.t. secrets (public `rho`) | `arith.rs:280-...`; caller `:988` | same |

---

## 2. ML-DSA (`src/ml_dsa/`)

### 2.1 Key-generation sampling — `CT-by-construction` w.r.t. secrets
`rej_ntt_poly` (FIPS 204 Alg. 30) and `rej_bounded_poly` (Alg. 31) are
rejection samplers, but both are seeded from the **public** `rho`:
`src/ml_dsa/sample.rs:98-130` (`rej_ntt_poly`, caller `:220`) and
`:139-190` (`rej_bounded_poly`, callers `:272`, `:291`). Iteration count is a
function of public data only.

### 2.2 Signing mask sampling — `CT-by-construction`
`ExpandMask` (FIPS 204 Alg. 34) is bit-unpacking, not rejection sampling, and
has no table indexed by a secret coefficient:
`src/ml_dsa/sample.rs:322-347` (`ossl_ml_dsa_poly_expand_mask`). The secret
`rho''` is consumed by a fixed-length decode.

### 2.3 Signing rejection loop — `Inherently variable-time (standard)`
The signing loop is a true rejection loop; the number of attempts is
data-dependent:

- loop: `src/ml_dsa/sign.rs:501`; `continue` on the two predicates at
  `:571-577` (`z_max`/`r0_max`) and `:587-590` (`ct0_max`/`h_ones`).
- The predicate itself is **constant-time**: `constant_time_ge_u32` /
  `constant_time_lt_u32` OR-ed together and passed through
  `core::hint::black_box` before the `!= 0` test (`sign.rs:570-590`).
- The max/abs helpers that feed the predicate are branchless:
  `maximum` via `constant_time_select` (`src/ml_dsa/mod.rs:198-200`),
  `abs_signed` (`:178-184`), `abs_mod_prime` (`:188-192`); wrappers at
  `poly.rs:618,630,642`.

So the only leak is **that an attempt was rejected / how many attempts**, which
is FIPS 204's own rejection sampling and is exactly what the authority does
(`ml_dsa_sample.c`; in-tree comment `sign.rs:567`). Standard status: inherent;
not a divergence. It is nonetheless a real implicit-flow/timing channel that
no branch-taint gate item currently covers for signing.

### 2.4 Hint computation and `make_hint` / `use_hint`
- `make_hint` (`src/ml_dsa/key_compress.rs:93-99`) compares
  `high_bits(r_plus_z) != high_bits(r_plus_z + ct0)` with `!=`. That is a
  branch on secret-derived values, **but the result is the hint bit, which is
  published in the signature**; the timing reveals no information beyond the
  already-public output. Authority: same (`ml_dsa_key_compress.c:133-141`).
- `use_hint` (`key_compress.rs:105-130`) branches on `hint` (public signature
  field) and on `r0`'s sign / `r1 == 43` / `r1 == 0`. The in-tree note records
  these as transcribed rather than masked, and the authority's own comment
  says it is not constant time (`ml_dsa_key_compress.c:146`). Input is public
  verification data. Not a secret leak; matches authority.

### 2.5 SampleInBall — variable-time over public input
`ossl_ml_dsa_poly_sample_in_ball` (`src/ml_dsa/sample.rs:350-...`) is a
Fisher-Yates shuffle explicitly documented as **not** constant time, citing
the authority (`ml_dsa_sample.c:316`). Its input `c_tilde` is the commitment
hash carried in the signature (public); the shuffle indexes by bytes of
`c_tilde`, not by a secret coefficient. Variable-time but public-input;
matches authority.

| operation | verdict | evidence | authority 3.6.4 |
|---|---|---|---|
| KeyGen `rej_*` | CT w.r.t. secrets (public `rho`) | `sample.rs:98-190`; callers `:220,272,291` | same |
| Signing `ExpandMask` | CT-by-construction | `sample.rs:322-347` | same |
| Signing rejection loop | Inherently variable-time (standard) | `sign.rs:501,571-590` | same |
| Predicate helpers | CT-by-construction | `mod.rs:178-200`; `poly.rs:618-642` | same |
| `make_hint` | branch present; output is public hint bit | `key_compress.rs:93-99` | same |
| `use_hint` | branch on public `hint`/`r` | `key_compress.rs:105-130` | same (non-CT noted) |
| `SampleInBall` | variable-time over public `c_tilde` | `sample.rs:350-...` | same |

---

## 3. SLH-DSA (`src/slh_dsa/`)

### 3.1 Per-signature randomisation — `CT-by-construction`
`opt_rand` is chosen by a **public API parameter**: when the caller passes
`NULL`, `slh_sign_internal` substitutes the public `pk_seed` (deterministic
signing is the same code path with randomiser = public seed);
`src/slh_dsa/dsa.rs:163-166`. `PRF_MSG(SK.prf, opt_rand, M)`
(`hash.rs:257-288`) is a fixed-length SHAKE/XOF call whose output `r` is
itself placed in the signature (`dsa.rs:169-176`). No secret-dependent branch
on the randomisation path; the only `if` is on pointer nullness (public call
shape). Authority: same (`slh_sign_internal` sets `opt_rand = pk_seed` on
`NULL`, noted at `dsa.rs:12-14`).

| operation | verdict | evidence | authority 3.6.4 |
|---|---|---|---|
| Signing randomiser + `PRF_MSG` | CT-by-construction | `dsa.rs:163-176`; `hash.rs:257-288` | same (`opt_rand=pk_seed` on NULL) |

---

## 4. What the existing instruments cannot see here

- **memcheck / ctgrind** taint secret bytes and flag a *branch condition* that
  depends on them (so ML-DSA's `continue` on `black_box(predicate)` would be
  reported as a tainted branch). But it (a) does not model **implicit flows**
  after the branch — the iteration count and the work skipped are control
  effects, not tainted data; (b) does not model **cache-line/index latency**:
  a secret-indexed load is a memory address, not a conditional, so it is
  invisible; (c) is dynamic, so it only sees paths actually executed.
- **Rejection iteration count** is a trace-length timing signal. Dynamic
  taint can flag the branch, but it cannot quantify the leak or show it is
  standard-inherent; that needs a statistical timing instrument (dudect) or a
  cache simulator.
- **Gate coverage**: the release gate's ML-KEM entry exercises
  **decapsulation only**. It does not run key generation, encapsulation,
  SampleNTT, or any ML-DSA/SLH-DSA path, so the sampling and signing loops
  audited here are outside the gate's current reach.
- **Source-level CT intent is not compiled-form CT.** `black_box` and the
  `constant_time_*` masks were verified as *source* idioms here; no optimised
  DSO was disassembled for these paths (the pattern `CT-RSA-CRT-DSO` /
  `SRC-BN-SELECT-CT` show why that matters). No constant-time claim is made
  from source inspection alone.

---

## 5. Findings summary

- **No non-constant-time rejection comparison and no secret-indexed sample**
  were found on the audited paths.
- **No divergence from the pinned authority** was found.
- Leakages that are **inherent to the standards** (not findings):
  1. ML-DSA signing attempt count (`sign.rs:501-590`) — FIPS 204 rejection
     sampling.
  2. ML-DSA `SampleInBall` variable-time shuffle (`sample.rs:350-...`) — but
     over public `c_tilde`.
  3. ML-DSA `use_hint` branches — over public signature data.
  4. ML-KEM `sample_scalar` / ML-DSA `rej_*` rejection counts — over public
     seeds (`rho`).
- Instruments blind to implicit flow, cache/index patterns, and the signing
  loop count; gate covers ML-KEM decapsulation only (§4). These are recorded
  as coverage gaps, not as code findings, and are not patched in this batch.
