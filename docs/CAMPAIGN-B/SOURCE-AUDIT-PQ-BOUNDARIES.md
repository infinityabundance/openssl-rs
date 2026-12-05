# Source audit — post-quantum security boundaries

Status: **source-level audit only.** No build was run, no test was executed, no
command was invoked, and `src/` was not modified (AGENTS.md §6.1, §24, §25).

This document records **what the Rust source does** at three post-quantum
security boundaries and what a later build window must measure. It does **not**
claim constant-time behaviour.

> **Scope limit, stated plainly.** Reading source can show the *structure* of a
> computation — whether a comparison accumulates over a full length or exits
> early, whether a selection is written as `if/else` or as a mask, whether a
> rejection sampler loops. It **cannot** establish what the optimiser emits.
> Every classification below is therefore phrased as *"source pattern suggests
> X; requires a build-time test to establish"*. Under
> `-C opt-level=3`, LTO or a different target, a source-level branchless
> selection may become a branch and a full-length loop may gain an early exit.
> The crate already records this limitation for its own select helpers
> (`src/runtime/constant_time.rs:30-40`) and binds the machine-code check to
> `rustc 1.98.1` / x86-64.

Classification vocabulary used per finding:

- `BRANCHLESS_LOOKING` — no data-dependent control flow is visible in source.
- `BRANCHFUL` — source contains a conditional whose outcome depends on data.
- `EARLY_EXIT` — source returns/breaks before processing its full input.
- `FULL_LENGTH_COMPARE` — comparison accumulates over the whole length.
- `UNKNOWN_WITHOUT_BUILD` — source is inconclusive; only a build can decide.

Reference identity: the audit read the working tree of
`/home/user/openssl-rs` on 2026-12-02. Because no commit was made and no
`source_commit` was re-measured, the identity is **the working tree as read**,
not a git hash. A build window must re-bind these line numbers to its candidate
before trusting them.

---

## 1. ML-KEM decapsulation / implicit rejection

File: `src/ml_kem/key.rs` (FIPS 203 Algorithm 18). Helpers in
`src/ml_kem/arith.rs`, `src/runtime/mem.rs`, `src/runtime/constant_time.rs`.

### 1.1 Where `m'` is recovered

`decap` calls `decrypt_cpa` at `src/ml_kem/key.rs:612`:

```
612  decrypt_cpa(decrypted.as_mut_ptr(), ctext, tmp, key);
613-617  ptr::copy_nonoverlapping(pkhash, decrypted+32, 64);
```

`decrypt_cpa` (`src/ml_kem/arith.rs:1299-1328`) decodes/decompresses `u`, `v`,
computes `v - s^T u`, compresses to 1 bit and encodes `m'` into `out`:

- `vector_decode_decompress_ntt` `arith.rs:1314`
- `scalar_decode` / `scalar_decompress` `arith.rs:1315-1316`
- `inner_product` / `scalar_inverse_ntt` / `scalar_sub` `arith.rs:1317-1319`
- `scalar_compress(&mut v, 1)` / `scalar_encode_1` `arith.rs:1320-1321`

No conditional on the recovered value appears in `decrypt_cpa`.
**Classification: `BRANCHLESS_LOOKING`** (source); requires a build-time
machine-code check.

`decrypted` is `[u8; 32 + 64]`: the first 32 bytes are the secret `m'`, the
trailing 64 are the **public** public-key hash (`pkhash`). This matters for the
cleanse analysis in §1.5.

### 1.2 Where `c'` is recomputed and compared

Re-encryption: `hash_g` at `key.rs:618-624`, then
`encrypt_cpa(tmp_ctext, decrypted.as_ptr(), r, tmp, mdctx, key)` at
`key.rs:625` (`arith.rs:1227-1292`). `encrypt_cpa`'s only `if`s test XOF
success, not data (`arith.rs:1254`, `1269-1287`).

Comparison: `key.rs:633-636`

```
633  let mask = constant_time_eq_int_8(
634      0,
635      CRYPTO_memcmp(ctext.cast(), tmp_ctext.cast(), (*vinfo).ctext_bytes),
636  );
```

`CRYPTO_memcmp` (`src/runtime/mem.rs:1138-1161`) is **full length**:

```
1154  let mut r: u8 = 0;
1155  for i in 0..len {
1156      r |= a.add(i).read() ^ b.add(i).read();
1157  }
1158  c_int::from(if r == 0 { 0 } else { 1 })
```

Every byte is read before the single normalising test. The length is the whole
parameter-set ciphertext (`vinfo.ctext_bytes`: 768/1088/1568), not a prefix.
The only length-dependent branches are `len == 0 -> 0` (`mem.rs:1144-1146`) and
NULL-pointer rejection (`mem.rs:1147-1149`); neither depends on ciphertext
content.

**Classification: `FULL_LENGTH_COMPARE`** (source); requires a build-time check
that the loop contains no early-exit conditional jump and that `r == 0` lowers
to a `setcc`/`cmov` rather than a branch that aborts the accumulation.

`constant_time_eq_int_8` (`src/runtime/constant_time.rs:246-252`) turns the
`0/1` result into an all-ones/all-zeros byte mask via a `value_barrier_u32`
(`black_box`) and an arithmetic shift.

### 1.3 How `K` is selected between `K'` and `J(z||c)`

`failure_key = J(z || c)` is computed **first**, unconditionally, at
`key.rs:594-601` (`kdf`, `arith.rs:251-276`; 32 bytes via
`EVP_DigestFinalXOF`, `arith.rs:272-276`). It is therefore available on both
accept and reject paths.

Selection: `key.rs:637-639`

```
637  for i in 0..ML_KEM_SHARED_SECRET_BYTES {
638      *secret.add(i) = constant_time_select_8(mask, kr[i], failure_key[i]);
639  }
```

`constant_time_select_8` → `constant_time_select`
(`constant_time.rs:128-138`):

```
128  (value_barrier(mask) & a) | (value_barrier(!mask) & b)
```

This is a **mask/select**, not an `if/else`. There is no `if valid { K' } else
{ J }` anywhere in `decap`. The loop bound is the constant
`ML_KEM_SHARED_SECRET_BYTES` (32), so it does not vary with validity.

**Classification: `BRANCHLESS_LOOKING`** (source). The crate's own note is
explicit that `black_box` is a best-effort barrier, not a guarantee
(`constant_time.rs:30-40`), and it points at
`the_select_family_is_branchless_in_optimised_machine_code` (T14/T15). A build
window must re-run that check for this call site, and ideally diff the decap
machine code with the two branches of `mask`.

### 1.4 Error-return uniformity

Three distinct outcomes exist, but **ciphertext validity is not one of the
branch conditions**:

| path | site | returns |
|---|---|---|
| argument rejection (no priv key, `slen != 32`, NULL ctext, `clen != ctext_bytes`, ctx alloc failure) | `key.rs:1336-1360` | `0`, and on the ctx-failure arm writes 32 RNG bytes to `shared_secret` (`key.rs:1348-1356`) |
| `kdf` (internal XOF) failure | `key.rs:601-611` | `0` after raising `ML_KEM_1866`, cleanses `failure_key` |
| `hash_g` / `encrypt_cpa` (internal XOF) failure | `key.rs:624-631` | `1`, copies `failure_key` into the caller's buffer |
| **valid-length ciphertext, whether `c' == c` or not** | `key.rs:633-643` | **`1`, 32-byte key selected by `mask`** |

The important property holds: a tampered-but-correct-length ciphertext takes the
same `constant_time_eq_int_8` + select path and returns `1` with a 32-byte key.
It **never** returns an error and never reaches an error-raising arm. The two
error arms depend only on XOF/allocation failure, which an attacker controls
neither.

**Classification: no ciphertext-validity-dependent early exit; the
`hash_g(...) == 0 || encrypt_cpa(...) == 0` test at `key.rs:624-625` is a
short-circuit on internal XOF success → `BRANCHFUL` on internal error only, not
on secret data.** Requires a build-time test that decap of `c` vs a
one-bit-tampered `c` produces identical return codes and identical error-queue
state.

### 1.5 Zeroization of `K`, `m'`, `r'` and temporaries

Inside `decap`:

- `decrypted[0..32]` (`m'`) is cleansed on both internal-failure (`key.rs:628`)
  and success (`key.rs:640`). Only 32 of the 96 bytes are cleansed because the
  tail is the **public** `pkhash`; this is a deliberate classification, not a
  short cleanse of a secret.
- `kr` (32-byte shared secret + 32-byte `r'`, 64 bytes) is cleansed fully:
  `key.rs:629` (failure) and `key.rs:641` (success).
- `failure_key` (32 bytes) is cleansed on all three exits: `key.rs:609`,
  `630`, `642`.
- The caller-owned scratch (`cbuf`, `tmp` scalars) is cleansed after each
  parameter-set arm (`key.rs:1373-1374`, `1387-1388`, `1401-1402`).
- `encap` has the mirror-image cleanses (`key.rs:552`, `564`).

**Classification: source shows cleansing on success and internal-failure
paths; requires a build-time instrumented test (hook `OPENSSL_cleanse` /
`CRYPTO_secure_clear_free`) to confirm the ranges are actually zeroed.**

**No defect found in ML-KEM decapsulation.**

---

## 2. ML-DSA signing

File: `src/ml_dsa/sign.rs` (FIPS 204 Algorithm 7). Helpers in
`src/ml_dsa/sample.rs`, `src/ml_dsa/poly.rs`, `src/ml_dsa/key_compress.rs`,
`src/provider/ml_dsa_sig.rs`.

### 2.1 How `rnd` is produced

`sign.rs` itself calls **no RNG**; the provider chooses `rnd` before calling
`ossl_ml_dsa_sign`. Both provider entry points use the same precedence:

`ml_dsa_sign_msg_final` (`src/provider/ml_dsa_sig.rs:523-539`):

1. caller `test_entropy` if `test_entropy_len != 0` → `rnd = test_entropy`
   (`:524-525`);
2. else `deterministic == 1` → `rand_tmp = [0u8; 32]`, i.e. **deterministic
   `rnd = 0`** (`:527-528`);
3. else `RAND_priv_bytes_ex(libctx, rand_tmp, 32, 0)` (`:529-538`).

`ml_dsa_sign` repeats this exactly (`:593-609`). `rnd` is always
`ML_DSA_ENTROPY_LEN = 32` bytes (`src/ml_dsa/mod.rs:71`). The provider passes
`rnd` and `rnd_len` to `ml_dsa_sign_internal` (`:554-555` / `:618-619`).

`ml_dsa_sign_internal` folds it into `rho_prime = H(K || rnd || mu)` at
`sign.rs:474-489` (`shake_xof_3`).

**Classification: `BRANCHFUL` on caller policy (`test-entropy` /
`deterministic` / random), which is expected; `rnd` is not derived from secret
message content and the three modes are the authority's three documented
modes.** Requires a build-time test that each mode is reachable and that
deterministic mode emits byte-identical signatures for fixed key+mu.

### 2.2 The rejection-sampling loop

`sign.rs:500-595`:

```
500  let mut kappa = 0usize;
501  loop {
502      let kappa_used = kappa as u32;
503      kappa = kappa.wrapping_add(l as usize);
...
569      let z_max = vector_max(sig.z.as_slice());
570      let r0_max = vector_max_signed(w1.as_slice());
571      if core::hint::black_box(
572          constant_time_ge_u32(z_max, gamma1 - beta)
573            | constant_time_ge_u32(r0_max, gamma2 - beta),
574      ) != 0 { continue; }
...
584      let ct0_max = vector_max(w1.as_slice());
585      let h_ones = vector_count_ones(sig.hint.as_slice()) as u32;
586      if core::hint::black_box(
587          constant_time_ge_u32(ct0_max, gamma2)
588            | constant_time_lt_u32(omega, h_ones),
589      ) != 0 { continue; }
593      ret = ossl_ml_dsa_sig_encode(&sig, params, out_sig);
594      break;
595  }
```

Two data-dependent `continue`s (`:571-577`, `:586-592`) and a `break` on
success (`:594`). The two threshold comparisons are computed branchlessly and
combined with `|` inside `black_box`, but the **decision to retry is a real
branch on secret-derived values** (`z`, `r0`, `ct0`, hint weight). That is
inherent to FIPS 204 rejection sampling; the authority accepts the leak and the
port records that reasoning at `sign.rs:567-568` and `:579`.

The XOF-failure exits (`shake_xof_2` `:524-536`, `poly_sample_in_ball_ntt`
`:538-548`) `break` with `ret == 0` (error), not `continue`.

`kappa` grows by `l` per iteration with no explicit upper guard in this loop;
the comment at `:498-499` says it must not exceed 2^16 and the probability of
long runs is negligible. There is no `kappa` bound check in the code, so a
build-time test should confirm termination in practice.

**Classification: `BRANCHFUL` / `EARLY_EXIT` — expected and documented for
rejection sampling.** Requires a build-time test that the loop terminates, that
rejections produce no output, and that the accepted signature verifies.

### 2.3 Challenge generation (`SampleInBall`) and its rejection

Call site: `sign.rs:538-548` → `poly_sample_in_ball_ntt`
(`src/ml_dsa/poly.rs:754-769`) → `ossl_ml_dsa_poly_sample_in_ball`
(`src/ml_dsa/sample.rs:360-425`).

The sampler squeezes 136-byte SHAKE256 blocks and performs a rejection loop on
each candidate index (`sample.rs:396-413`):

```
397  for end in (256 - tau)..256 {
398      let index = loop {
399          if offset == block.len() { ... EVP_DigestSqueeze ... }
408          let candidate = block[offset] as usize;
409          offset += 1;
410          if candidate <= end { break candidate; }
411      }
...
417      out_c.coeff[end] = out_c.coeff[index];
418      out_c.coeff[index] = mod_sub(1, 2 * ((signs & 1) as u32));
```

The function's own doc says it is **not constant time**
(`sample.rs:353-355`), and the module note explains that the barrier does not
make it constant time and that the leak is an accepted nibble/position
acceptance (`sample.rs:14-21`). In signing the seed is `c_tilde`, which is
derived from the secret `y` but becomes public as part of the signature on
acceptance; rejected attempts are discarded.

**Classification: `BRANCHFUL` (rejection), on data that is public once the
signature exists.** Requires a build-time test that `tau` coefficients are set,
indices are distinct, and output matches the authority for a fixed `c_tilde`.

### 2.4 Hint generation and consumption

- Generation: `vector_make_hint(&w1, &cs2, &w, gamma2, &mut sig.hint)` at
  `sign.rs:582` → `poly_make_hint` (`poly.rs:319-322`) →
  `ossl_ml_dsa_key_compress_make_hint` (`src/ml_dsa/key_compress.rs:93-97`),
  which is pure arithmetic (`mod_sub`, `reduce_once`, `high_bits`). `high_bits`
  branches only on the public parameter `gamma2` (`key_compress.rs:56-60`).
  **Classification: `BRANCHLESS_LOOKING`** (source).
- Consumption is verify-only: `poly_use_hint` at `sign.rs:772-773` →
  `ossl_ml_dsa_key_compress_use_hint` (`key_compress.rs:105-135`), which is
  `BRANCHFUL` on `hint`/`r0` — but those are public signature/derived values.

### 2.5 Verify-side comparison and early exits

Verify recomputes `c_tilde` and compares with the signature's copy using the
**plain libc `memcmp`** exposed at `sign.rs:76-81`, at `sign.rs:793-796`:

```
793  ret = c_int::from(
794      z_max < gamma1 - beta
795          && memcmp(c_tilde.as_ptr(), sig.c_tilde, c_tilde_len) == 0,
796  );
```

`memcmp` is early-exit by contract. Both operands are public ((recomputed
challenge from the public signature) vs (the signature's `c_tilde`)), so an
early exit does not leak a secret. `z_max < ...` is likewise on public input.

**Classification: `EARLY_EXIT` on public data — not a secret-dependent leak.**
Requires a build-time test only to confirm no secret value reaches this
comparison.

### 2.6 RNG-failure handling and zeroization

**FINDING-1 (LOW, failure-path zeroization).** On RNG failure the provider
returns `0` **without cleansing `rand_tmp`**:

- `ml_dsa_sign_msg_final` `src/provider/ml_dsa_sig.rs:529-537` (`return 0` at
  `:536`)
- `ml_dsa_sign` `src/provider/ml_dsa_sig.rs:599-607` (`return 0` at `:606`)

`rand_tmp` is a stack `[0u8; 32]`, and `RAND_priv_bytes_ex` can return `<= 0`
after a failing DRBG or a custom `RAND_METHOD.bytes` callback has already
written part of the buffer (`src/rand/rand_lib.rs:1150-1193`, `:1222-1252`).
AGENTS.md §5 requires failure-path cleansing; the ML-KEM port does this
explicitly (`src/ml_kem/key.rs:1179-1183`), so the ML-DSA provider is
inconsistent with the project's own established standard. This is not fixed
here (source-audit task). The success path does cleanse (`:561-563`, `:625-628`).

Zeroization that **is** present:

- `rho_prime` (64) and `c_tilde` (max `lambda/4`) cleansed at `sign.rs:601-602`
  on every exit of `ml_dsa_sign_internal`'s body (after `drop(alloc)`).
- The signing scratch blob holding `y`, `s1_ntt`, `s2_ntt`, `t0_ntt`, `cs1`,
  `cs2`, `sig.z`, `w1` and the hint is allocated with `Release::Cleansed`
  (`sign.rs:399-404`) and released with `CRYPTO_clear_free`
  (`sign.rs:160-163`), so `drop(alloc)` at `:600` cleanses it. This includes
  the early `break 'err` exits.
- `ossl_ml_dsa_sign` cleanses its local `mu` at `sign.rs:874`.
- Verify's scratch is `Release::Plain` (`sign.rs:669-677`) — correct, because
  verify works on public data.

**Classification of the RNG failure: `EARLY_EXIT` (a `return` that precedes the
cleanse). Requires a build-time test with a RNG method that writes a canary and
then fails.**

**No secret-dependent branch or plain-secret `memcmp` was found in ML-DSA
signing. The only source-level defect is FINDING-1.**

---

## 3. SLH-DSA address (ADRS) handling

File: `src/slh_dsa/adrs.rs`. Callers in `src/slh_dsa/{dsa,hypertree,xmss,wots,fors}.rs`.

### 3.1 Field offsets and sizes

Uncompressed 32-byte ADRS (`adrs.rs:64-72`):

| field | offset | size |
|---|---|---|
| layer address | 0 | 4 |
| tree address | 4 | 12 (only 64 bits written) |
| type | 16 | 4 |
| keypair address | 20 | 4 |
| chain address / tree height | 24 | 4 |
| hash address / tree index | 28 | 4 |

`SLH_ADRS_SIZE_TYPECLEAR = 32 - (16 + 4) = 12` (`adrs.rs:71`).

Compressed 22-byte ADRS (`adrs.rs:74-84`):

| field | offset | size |
|---|---|---|
| layer | 0 | 1 |
| tree | 1 | 8 |
| type | 9 | 1 |
| keypair | 10 | 4 |
| chain / tree height | 14 | 4 |
| hash / tree index | 18 | 4 |

`SLH_ADRSC_SIZE_TYPECLEAR` is deliberately the **uncompressed** constant (12),
with a comment explaining that deriving it from the compressed offsets would
overrun the blob (`adrs.rs:80-84`).

### 3.2 `set_type_and_clear` — which bytes are cleared

Uncompressed (`adrs.rs:165-175`):

```
168  store_u32_be(adrs.add(16), type_);
169  write_bytes(adrs.add(20), 0, 12);   // clears bytes 20..32
```

It writes the type (16..20) and clears the **type-specific region after the
type**: keypair (20..24), chain/height (24..28), hash/index (28..32). It does
**not** clear layer (0..4) or tree (4..16); those are shared context that FIPS
205 carries across type changes, and callers preserve them deliberately.

Compressed (`adrs.rs:291-301`):

```
294  *adrsc.add(9) = type_ as u8;
295  write_bytes(adrsc.add(10), 0, 12);  // clears bytes 10..22
```

Exactly the 22-byte blob; bytes 22..32 are untouched. Correct and in bounds.

**Classification: `BRANCHLESS_LOOKING` — fixed-extent stores, no data-dependent
control flow.** Requires a build-time test asserting the cleared range and that
nothing outside it changes.

### 3.3 Each setter

Uncompressed:

- `set_layer_address` writes 0..4 (`adrs.rs:136-138`)
- `set_tree_address` writes 8..16 only (`adrs.rs:154-156`)
- `set_keypair_address` writes 20..24 (`adrs.rs:183-186`)
- `copy_keypair_address` copies 20..24 (`adrs.rs:196-205`)
- `set_chain_address` / `set_tree_height` (alias) writes 24..28 (`adrs.rs:215-218`, table `:402`)
- `set_hash_address` / `set_tree_index` (alias) writes 28..32 (`adrs.rs:228-231`, table `:404`)
- `zero` clears all 32 (`adrs.rs:239-242`); `copy` copies all 32 (`adrs.rs:251-254`)

Compressed mirrors at `adrs.rs:265-385`; `set_tree_address` writes the full
8-byte field 1..9 (no high-half gap), and `zero`/`copy` cover 22 bytes
(`adrs.rs:370-372`, `:382-384`).

### 3.4 Can a type change leave stale bytes?

No stale **type-specific** bytes can survive, because every type change in the
call graph routes through `set_type_and_clear`, which zeroes keypair, chain and
hash immediately after writing the new type:

- `wots.rs:203-206`, `260-263`, `327-331`, `490-493`
- `fors.rs:101-107`, `445-448`
- `xmss.rs:67-70`, `104-107`, `163-166`, `227-230`, `237-241`
- `dsa.rs:221-224`, `405-408`

The pattern is consistently `copy`/existing ADRS → `set_type_and_clear` →
`set_keypair_address`/`copy_keypair_address` → other setters. Layer and tree are
intentionally preserved by the `copy`, not stale.

**Classification: `BRANCHLESS_LOOKING`; no stale-type defect.** Requires a
build-time test: fill chain/hash/keypair with `0xFF`, change type, assert those
bytes are zero and layer/tree unchanged.

### 3.5 The one retained precondition: tree-address high half

`set_tree_address` writes `adrs[8..16]` and **assumes `adrs[4..8]` are already
zero** (`adrs.rs:141-156`). `set_type_and_clear` starts at offset 20, so it
does not reset `adrs[4..8]`. This is a **value precondition**, documented at
`adrs.rs:143-145` and `:151-156`, and every caller zeroes the blob first:
`hypertree.rs:63-67` and `:170-174`; `dsa.rs:166` and `:343`.

This is a *retained* (documented, caller-discharged) obligation, not a hidden
one. A build-time test should (a) confirm `adrs[4..8] == 0` after
`set_tree_address` on a zeroed blob, and (b) include a negative control showing
a dirty high half persists, so the precondition is visible rather than assumed.

### 3.6 Index extraction and size

`set_tree_index` is the alias of `set_hash_address` and writes a `u32` big-endian
at `adrs[28..32]` (`adrs.rs:228-231`, `:404`). `set_tree_height` writes a `u32`
BE at `adrs[24..28]` (`adrs.rs:215-218`, `:402`). Callers pass `u32`
`node_id` (`xmss.rs:252-256`, `fors.rs:418-426`). The tree address field is 12
bytes but only 64 bits are written (§3.5); no index operation reads the unwritten
high half because callers zero the blob.

**Classification: `BRANCHLESS_LOOKING`.** Requires a build-time round-trip test
for index `0` and `0xFFFFFFFF`.

**No defect found in SLH-DSA ADRS handling.**

---

## 4. Findings summary

| id | severity | file:line | finding |
|---|---|---|---|
| FINDING-1 | LOW | `src/provider/ml_dsa_sig.rs:529-537`, `:599-607` | On `RAND_priv_bytes_ex <= 0`, both signing entry points `return 0` without cleansing the 32-byte stack buffer `rand_tmp`, which a failing DRBG (or custom `RAND_METHOD.bytes`) may have partially written. Violates AGENTS.md §5 failure-path cleansing; the ML-KEM port cleanses on the same failure (`src/ml_kem/key.rs:1179-1183`). |

No plain early-exit `memcmp` on secret data and no branchful selection on
secret data was found at the three boundaries.

---

## 5. Build-window test targets

These are the tests a build window must run. Each is bound to the source pattern
above. Passing them establishes **behaviour under the measured build**, not a
constant-time proof (AGENTS.md §8, §11).

### ML-KEM decapsulation

1. **Tampered ciphertext returns a key, never an error.** For each parameter set
   (512/768/1024), flip one bit at every byte offset of a valid ciphertext in
   turn; assert `ossl_ml_kem_decap` returns `1` and writes exactly 32 bytes, and
   the error queue is unchanged relative to a valid decapsulation.
2. **Implicit rejection value.** For the same tampered ciphertext, assert the
   output equals `J(z || c)` (SHAKE256-32), deterministic across runs, and
   differs per tampered `c` — re-run the existing reference-model assertion
   against the crate (`docs/CAMPAIGN-B/REFERENCE-MODEL-MLKEM-KEM.md`).
3. **No select-as-branch in machine code.** Disassemble the compiled `decap`
   (release profile) with two inputs differing only in the last ciphertext byte
   and assert no conditional jump depending on `mask`; run dudect / ctgrind on
   the decap path.
4. **`CRYPTO_memcmp` full length.** Build a wrapper over `CRYPTO_memcmp`
   comparing buffers that differ at byte 0 and at the last byte; assert the
   generated code has one loop with no early-exit conditional jump (an
   instruction-count or Valgrind `--tool=callgrind` check).
5. **Select helpers branchless.** Re-run
   `the_select_family_is_branchless_in_optimised_machine_code` (T14/T15) for
   `constant_time_eq_int_8`, `constant_time_select_8`, `constant_time_select`
   at `-C opt-level=3` with `overflow-checks=on`; record the toolchain hash.
6. **Cleanse on both exits.** Instrument `OPENSSL_cleanse` /
   `CRYPTO_secure_clear_free`; assert `decrypted[0..32]`, all 64 bytes of `kr`
   and all 32 bytes of `failure_key` are zeroed after both a success and a
   forced internal-failure decap.
7. **Wrong-length ciphertext.** `clen != ctext_bytes` returns `0` and writes 32
   RNG bytes into `shared_secret` (`key.rs:1336-1360`).
8. **Authority differential.** Shared secret byte-identical to the authority
   for valid and tampered ciphertexts, all parameter sets.

### ML-DSA signing

9. **Three randomness modes.** With a fixed key and `mu`: deterministic mode
   (`rnd = 0`) is byte-identical across runs; random mode differs across runs;
   `test-entropy` override is used verbatim.
10. **RNG failure (would confirm FINDING-1).** Install a `RAND_METHOD` whose
    `bytes` callback writes a 32-byte canary and returns `-1`; assert
    `ml_dsa_sign` / `ml_dsa_sign_msg_final` return `0` **and** that the canary
    is not present on the stack after return. Expected to fail today.
11. **Rejection loop terminates and accepts.** Sign 10k random messages across
    all parameter sets; assert every signature verifies and record max `kappa`
    iterations (no unbounded loop).
12. **Rejected attempt emits nothing.** With instrumentation, force a rejection
    on the first attempt and assert no bytes are written to `out_sig` until
    acceptance.
13. **SampleInBall.** For a fixed `c_tilde`, assert `tau` coefficients are set,
    indices are distinct (inverse shuffle holds), and output is byte-identical
    to the authority.
14. **Hint.** Assert `vector_count_ones(hint) <= omega`; `use_hint` reconstructs
    a verifying signature; a hint with `omega + 1` ones fails verification.
15. **Signature KAT/differential.** Fixed key + fixed `rnd` + fixed `mu` →
    byte-identical signature vs the authority and FIPS 204 vectors.
16. **Cleanse.** Instrument and assert `rho_prime`, `c_tilde` and the whole
    `Release::Cleansed` scratch blob are zeroed after signing, including an
    early `break 'err` path.
17. **Verify `memcmp` is public-only.** Confirm by inspection + witness that the
    `memcmp` at `sign.rs:795` is fed only `c_tilde` (recomputed) and
    `sig.c_tilde`.

### SLH-DSA ADRS

18. **`set_type_and_clear` extent.** For both tables: prefill 32 bytes with
    `0xFF`, call with a type, assert uncompressed `[20..32] == 0` / compressed
    `[10..22] == 0`, type in place, and that layer/tree and (compressed) bytes
    `22..32` are unchanged.
19. **No stale type-specific state.** Set type A with chain/hash/keypair
    populated, switch to type B via `set_type_and_clear`, assert keypair/chain/
    hash are all zero and layer/tree are preserved.
20. **Tree high-half precondition.** `zero` then `set_tree_address(x)`: assert
    `adrs[4..8] == 0` and `adrs[8..16] == BE(x)`. Negative control: dirty the
    high half first and show it persists.
21. **Index round-trip.** `set_tree_index(0)` and `set_tree_index(0xFFFFFFFF)`
    produce the expected BE bytes at `[28..32]`; `set_tree_height` at `[24..28]`.
22. **FIPS 205 KATs** for all 12 parameter sets, including the compressed
    (SHA-2) table, with sign/verify and ADRS-driven hash outputs matching the
    authority.

Total: **22 build-window test targets.**

---

## 6. What this audit does not establish

- It does not establish constant-time behaviour under any compiler, target or
  build profile. Only tests 3–5 and 18–21 begin to address that, and only for
  the measured build.
- It does not establish cryptographic correctness; that is the Wycheproof/ACVP
  and differential-court axis (AGENTS.md §8, §11).
- It does not re-bind line numbers to a git candidate. A build window must
  re-resolve every `file:line` against its frozen `S` (AGENTS.md §22).
- It did not run `cargo`, `rustc`, tests, benchmarks, Python or any shell
  command (AGENTS.md §6.1, §24, §25).
