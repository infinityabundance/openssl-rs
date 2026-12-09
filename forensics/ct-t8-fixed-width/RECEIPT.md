# CT-T8-FIXED-WIDTH — value-dependent limb-length reads on normalised signing secrets

Status: **fixed and measured (2026-12-04).** DSA's `r`, its Fermat nonce inverse
and its blinding factor, and SM2's `r`, are produced/kept at the order's public
limb width, so the three DSA products and SM2 product A read a limb count that
is public geometry instead of a value property. DSA `pad_to` records fall from
14 to 0. The groups that need a representation change are named in §8 and
opened as ledger items.

Identity: `IDENTITY.txt` beside this file. Source `29c2b1fa3` (built at
`4f80950f6`; the gate's `src_fingerprint` equals the committed tree's
`6c78ba69…`), libcrypto `7563c2b0…`, libssl `bbab60cd…`, canary `1d919706…`,
gate identity `0ba99bffaf81fc13`.

## 1. The class

`store_consttime`/`normalise_consttime` and `BarrettCtx::reduce`'s
`normalise_branchless` compute a magnitude's recorded length with masked
arithmetic over its limbs. The length *value* is therefore secret-derived, and a
later `pad_to` uses it as a copy count:

```
fixed_mont_mul:  if a.len() > n || b.len() > n { refuse }
                 pad_to(a, n); pad_to(b, n)
pad_to:          let take = v.len().min(n); out[..take].copy_from_slice(&v[..take])
```

`pad_to`'s `min`, slice range checks and `memmove`/`copy_from_slice` are all
value-dependent reads of that length. `--track-origins=yes` confirmed the
undefined value is the length itself and that its origin is the RNG / masked
trim, not the limb bytes.

## 2. Enumerated reads and call chains (baseline `raw/before/`)

DSA `ossl_dsa_do_sign_int` → `mont_scale_order` →
`mod_mul_montgomery_fixed_width` → `fixed_mont_mul` → `pad_to`/`memmove`, on the
**ordinary** operand of each call:

| call | ordinary operand | producer of the trimmed length |
|---|---|---|
| 1 | `blind` | `BN_priv_rand_ex` → `BN_bin2bn` → `store` → `normalise` |
| 2 | `r` | `BarrettCtx::reduce_wide` → `reduce` → `normalise_branchless` |
| 3 | `blind` | as call 1 |
| 4 | `kinv` | `dsa_mod_inverse_fermat` → `BN_mod_exp_mont` → `store_consttime` → `normalise_consttime` |
| 5 | `blind` **after `BN_mod_inverse(blind,blind,…)`** | inverse's `store_consttime`/`normalise_consttime` |

DSA `dsa_sign_setup` → `BarrettCtx::reduce_wide_impl`: `x.get(base+j)` window
read of the `g^k mod p` residue, whose length comes from the constant-time
mod-exp store (the residual below `CT-DSA-NONCE-REDUCTION`; the division was
already removed, the length read was not).

SM2 `sm2_sig_gen`:

* product A `mont_scale_order(tmp, d_a, r)`: ordinary `r` (from
  `mod_add_reduced_ct` → `store_consttime` → `normalise_consttime`) → `pad_to`;
* product B `barrett_mul_signed(s, tmp)`: `mul_mod_signed` pads `s = (1+dA)⁻¹`
  (`ossl_ec_group_do_inverse_ord` → `BN_mod_inverse` → `store_consttime`) and
  the signed `tmp = k − r·dA` (`BN_sub` → `store`) via `a.get(i)`/`b.get(i)`,
  then trims the result with `normalise_branchless`;
* the first add `mod_add_reduced_ct(x1, x1, zero)` reads `x1`'s normalised
  length in `mod_add_reduced_ct_limbs`'s `get`.

Generic ECDSA `sign_sig_impl`: the signing chain is already fixed-width. P-384
`sign_ex` has **2 contexts / 2 errors**, both the authority's own boundary on the
published `s` (the final normalising `BN_mod_mul_montgomery` and `BN_is_zero`).
The complete-sign run's remaining `pad_to` (18 records) is the EC **field**
ladder `ossl_ec_GFp_mont_field_mul` → `BN_mod_mul_montgomery`, not the signing
equation.

## 3. What was fixed

No arithmetic changed; every fix either stores the same value at the public width
or hands the same value to an existing fixed-width helper.

* **DSA `r`**: `BarrettCtx::reduce_wide_fixed` returns `reduce_fixed`'s `k`-limb
  residue (value unchanged, leading zero limbs only); `dsa_sign_setup` stores it
  with `store_consttime_fixed`, so call 2's ordinary operand has public length.
* **DSA `kinv`**: `dsa_mod_inverse_fermat` calls
  `bn_mod_exp_mont_public_exponent` (the existing `fixed_top` entry; the exponent
  `q−2` is public), so `k^(q−2)` is stored at `q`'s public limb count. The value
  and `BN_num_bits` are unchanged; only the recorded limb count differs.
* **DSA `blind`**: new `stage_fixed_width` uses `zero_extend_storage` +
  `copy_magnitude_fixed_width` to install a public-width copy, applied after the
  draw and again after `BN_mod_inverse` overwrites `blind` in place.
* **SM2 `x1`/`r`**: both adds use `mod_add_reduced_ct_fixed`, so product A's
  ordinary `r` is fixed width.

## 4. Measured deltas (ctgrind, same harness and fixtures)

| class | before | after |
|---|---|---|
| DSA sign (`d`, nonce, blind tainted) | 652 errors / 61 contexts | **589 / 41** |
| DSA `pad_to` records | 14 | **0** |
| SM2 sign (`dA` only) | 612 / 120 | 612 / 120 (the `r` path is untainted here) |
| SM2 sign (`CTGRIND_NONCE=1`) | 104451 / 195 | **104409 / 190** |
| SM2 product-A `pad_to` | 1 | **0** |
| P-384 ECDSA `sign_ex` | 2 / 2 | 2 / 2 (authority boundary) |

The remaining DSA contexts are the staging copy's masked arithmetic, the nonce
draw's `normalise`, the nonce-dividend window read, and unrelated encode/`bit_len`
work. The staging copy still performs its declared-width grow/masked copy on the
tainted length (3 debug-profile contexts); it is a relocation to **one**
fixed-width install per operand, not a claim that the length is never inspected.

## 5. Timing

One instrument, five paired replications, `taskset -c 1`, release DSOs
`b7960760…` (prior recorded candidate) → `7563c2b0…` (this source; same build
recipe). Medians:

| operation | before | after | delta |
|---|---:|---:|---:|
| DSA `DSA_do_sign`, 2000/sample | 327.504 µs | 331.005 µs | **+1.07 %** |
| SM2 provider `DigestSign`, 2000/sample | 721.642 µs | 709.386 µs | **−1.70 %** |
| P-384 ECDSA `ecdsa-sign` (control) | 1124.958 µs | 1150.724 µs | **+2.29 %** |

The P-384 row is a **control that this change does not touch** (no EC file was
edited), and it moved +2.29 %, so that figure is code-layout drift between the
two DSOs, not a cost of the fix. The DSA and SM2 deltas carry the same drift;
their magnitude, not their sign, is the attributable effect. All three are far
below the 10 % revert threshold, so the change is retained.

## 6. Correctness

* DSA pinned-draw signature bytes (`dsa_sign_fixed_draw_matches_the_recorded_reduction`):
  `r = d7543271…ab49`, `s = 8d4bfd9c…2a1f`, identical before and after.
* SM2 Annex A (`the_annex_a_signature_is_byte_identical_for_the_published_nonce`):
  `r = F5A03B06…20B3`, `s = B1B6AA29…C1AA`, identical.
* PFP-11 differential at the candidate DSO (`pfp11/pfp11-diff.json`): **PASS**,
  0 mismatches — P-384/P-521 ECDSA 48 each (+96 cross-verifications each),
  `sign_ex` 48 each with byte-identical DER, `k·G`/`k·P` 16 each, Ed25519 32,
  X25519 36.
* Gates: `cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D
  warnings` clean; `cargo test --lib -- --test-threads=4` **2776 passed / 0
  failed / 56 ignored** (floor 2776).
* `ct_release_gate.py` on the pair: **PASS**, required matrix complete, 0
  carrier, 0 recombination, every context classified, memory-borne canary fired
  (2 decap contexts), `ecdsa-sign` residue 6 as recorded.

## 7. Safety accounting

No new production `unsafe` operation without a `SAFETY:` contract.
`stage_fixed_width` is an `unsafe fn` with a `# Safety` section; it only calls
the audited `zero_extend_storage`/`copy_magnitude_fixed_width` constructors and
installs the result into the owned slot. Mechanisms **eliminated**: five
value-dependent `pad_to` copy counts on DSA signing secrets and one on SM2
product A. **Relocated**: the same length inspection to one masked install per
operand. **Hidden**: 0. `blind` remains a plain `BN_CTX` scratch (not
`BN_FLG_SECURE`), matching the authority's own scratch.

## 8. Residuals requiring a representation change (opened in the ledger)

1. **DSA nonce dividend** — `reduce_wide_impl`'s `x.get(base+j)` still reads the
   trimmed length of `g^k mod p`. Required: the shared constant-time ladder must
   store this call's result at the modulus' public limb count (the `fixed_top`
   mechanism already used for the exponent-width arm). Blocker: that result comes
   from `mod_exp_core_consttime_from_parts_prepared`, shared with RSA/DH public
   outputs whose normalised `BIGNUM` shape is ABI-observable; a per-call flag and
   an authority differential for every ladder caller are needed.
2. **SM2 product B** — needs a constant-pattern modular subtraction that maps
   `k − r·dA` into `[0,n)` (the multiplicand is signed) **and** a fixed-store
   inverse for `(1+dA)⁻¹`. Blocker: no constant-pattern below-`n` subtraction
   exists, and `BN_mod_inverse`'s store is the normalising one shared by every
   caller.
3. **EC field-ladder coordinates** — `ossl_ec_GFp_mont_field_mul` feeds
   normalised `EC_POINT` coordinates to `BN_mod_mul_montgomery` → `pad_to`.
   Required: `EC_POINT` coordinates at the field's public limb width (or
   Mont-encoded/fixed-width). Blocker: reached by every P-384/P-521 operation
   (`k·G`, `k·P`, ECDH, ECDSA) and shared with the public coordinate export, so
   it needs a whole-subsystem differential, not a call-site patch.

## 9. Evidence map

`evidence/ct-t8-fixed-width/raw/before/` (baseline), `raw/after-*` (intermediate
fixes), `raw/final-*` (final), `raw/sm2nonce-*` (nonce tainted), `gate/`
(release-gate report, identity and logs), `pfp11/` (differential record and raw
transcripts). The PFP-11 differential and gate are bound to libcrypto
`7563c2b0…`; the ctgrind runs are bound to the test binary `3c1669b6…`.

## 10. `trim_secret` information-flow analysis (2026-12-06)

Scope: the open obligation that the `trim_secret` paths deserved separate
information-flow analysis, beyond the cleansing-ownership result. Identity:
source HEAD `5288a8857` (`staging`). This is a source- and unit-test-bound
analysis: **no timing instrument (dudect/ctgrind) was run**, so none of the
findings below is a constant-time measurement.

### 10.1 Enumerated secret-trimming / width-reducing helpers

| site | length source | downstream use | verdict |
|---|---|---|---|
| `src/bn/limbs.rs:45 normalise` | value, branchy loop | `Vec::len` | public-width: production callers pass public `mu`/exponent |
| `src/bn/limbs.rs:58 highest_nonzero_len` | secret limbs, masked | returned length | value-dependent: the computation itself |
| `src/bn/limbs.rs:84 normalise_branchless` | `highest_nonzero_len` | `Vec::set_len` | value-dependent `len`; allocation stays at public width |
| `src/bn/limbs.rs:255 normalise_consttime` | secret limbs, scanned at declared public width | `Vec::set_len` | value-dependent `len`, fixed scan cost |
| `src/bn/barrett.rs:493 trim_secret` | `highest_nonzero_len` | `SecretBuf::try_zeroed(keep)` + `copy_from_slice(..keep)` | value-dependent allocation size **and** copy extent |
| `src/bn/bignum.rs:745 store` | branchy trim | stored `BigNum.d.len()` | value-dependent; enumerated by the `implicit_flow` whitelist |
| `src/bn/bignum.rs:795 store_consttime` | fixed scan at public width | recorded length | value-dependent recorded length (T8 §1) |
| `src/bn/bignum.rs:197 new_owned_consttime` | fixed scan at public width | recorded length | value-dependent recorded length (T8 §1) |
| `src/bn/bignum.rs:852/903 store_consttime_fixed[_secret]` | public `width` | fixed-width buffer; copy bounded by `width` | public-width |
| `src/ec/smpl.rs:2949 store_coordinate_owned` (via `declassify_coordinate`) | `normalise_branchless` | exported `BIGNUM.d.len()` | authorised declassification boundary |
| `src/ec/sm2.rs:47 trimmed` | test comparison | comparison only | public-width / not a store |

Count: **11 sites**. Verdicts: `public-width` 3, `value-dependent` 7,
`authorised boundary` 1, `cannot-determine` 0.

The allocation-vs-length distinction matters: `trim_secret` allocates exactly
`keep`, so an allocator observer could distinguish its size classes from the
value. `normalise_branchless`/`normalise_consttime` change only `len`; the
allocation remains the caller's public width, so the allocation-size channel is
absent and the residual is the recorded length (T8).

### 10.2 Disposition of the value-dependent sites

* **`trim_secret` (new)** — length from secret limbs used as an allocation size
  and a copy count. **Not a release channel today.** Its only callers are
  `BarrettCtx::reduce` and the test-only `mul_mod_signed`; `reduce` is reached
  only by the test-only differential oracle `reduce_wide` and by tests. Production
  uses `reduce_fixed_secret`/`reduce_wide_fixed`/`mul_mod_fixed`, which keep the
  residue at the public `k`-limb width. Disposition: **(ii) accepted residue for
  this candidate**, contingent on that reachability; a production caller would
  make it **(i) a real allocation-size/copy-length channel**. It is **not**
  recorded as repaired.
* **`store_consttime` / `new_owned_consttime` / `normalise_consttime`** — the
  recorded-length residual T8, already OPEN at §8 items 1–3; unchanged here.
* **`store_coordinate_owned` / `declassify_coordinate`** — **(iii) authorised
  declassification**: the branch is removed and only the encoded length is
  observable, at the documented coordinate-export boundary.
* **`store` / `normalise`** — classified by
  `src/bn/implicit_flow.sites.whitelist` (`BOUNDARY`/`INERT`); no new channel.

### 10.3 Tripwire extension (test-only)

`src/bn/implicit_flow.rs` gains `length_probe`, a `#[cfg(test)]` thread-local
ledger of value-dependent lengths used as an allocation or copy extent
(`arm`/`disarm`/`record(file, line, shortened)`). `barrett::trim_secret` records
into it. New tests in `src/bn/barrett.rs`:

1. `trim_secret_length_is_value_dependent_and_enumerated` — top-limb-zero vs
   full-width inputs of the **same** public width. Asserts the same helper site
   is recorded in both, `shortened` only for the short input, and that the
   produced lengths differ (1 vs 4) as an explicit, expected divergence.
2. `fixed_reduction_keeps_the_public_width_for_both_shapes` — same declared
   width, residues `3` and `B`; `reduce_wide_fixed` returns exactly `k` limbs in
   both cases, i.e. the path that claims public width honours it.

The ledger is compiled out of every non-test build and offers no public API.

### 10.4 Gates (this batch)

`cargo fmt --all -- --check` 0; `cargo clippy --all-targets -- -D warnings` 0
errors; focused tests 1 + 1 passed; `cargo test --lib -- --test-threads=4`:
**2833 passed, 0 failed, 56 ignored** (floor 2831/0/56, ignored unchanged);
`python3 forensics/tools/docs_consistency.py` exit 0.

### 10.5 Finding

No **release-reachable** value-dependent allocation/copy length was found on the
`trim_secret` path: its only callers are the test-only differential oracle. That
is a reachability result, not a constant-time result — no timing instrument was
run. The existing T8 recorded-length residuals (§8) remain OPEN; this section
adds no new open channel and closes none.
