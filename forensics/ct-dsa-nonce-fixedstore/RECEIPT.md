# CT-DSA-NONCE-FIXEDSTORE — the nonce dividend's fixed store

Status: **FIXED and measured (2026-12-04).** `dsa_sign_setup` now asks the shared
constant-time ladder for a **fixed-top** store of `g^k mod p`, so
`BarrettCtx::reduce_wide_fixed` reads that dividend at the modulus' public limb
count and the last value-dependent window bound on this path is gone. Only
`dsa_sign_setup` selects the new per-call variant; every other ladder caller
keeps the normalised `BIGNUM` shape. Receipt raw material:
`evidence/ct-dsa-nonce-fixedstore/`.

## 1. Identity

| item | value |
|---|---|
| source | `3b75680bb751d6bee038958100b24a632233c046` |
| src fingerprint | `7994bad9fc4278c096028c178f844cbf8f1cf2cf6d495ae69e7592c1312527ef` |
| measured src diff | `cd85ad764d204ef1313ef5f127da5684b4d82b6c2464387f700b81238e795ada` (= the commit's diff) |
| libcrypto (after) | `d7ee046885c5e5cd0bb1beb2c9f917c63172f42e9645f4af79e09da9b0e59f8e` |
| libssl (after) | `31f2c60c6ceeca160d306f85325724a37fb7a3a23b2da133227f02797279b221` |
| canary | `1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86` |
| before libcrypto | `7563c2b0664f6a9de98f82679575ad60deeb0be6e86eb462ec841852c083b679` |
| before / after test binary | `3c1669b6…` / `c5552964…` |
| gate identity | `fafb7789fc4343fd` |

## 2. Why the shared ladder's shape blocked it

`dsa_sign_setup` computes `r = (g^k mod p) mod q`, then reduces the 1024-bit
`g^k mod p` modulo the 224-bit order through `BarrettCtx::reduce_wide_fixed`.
That reduction walks the dividend in `q`-sized windows; the window read is
`x.get(base + j)` (`src/bn/barrett.rs`), whose bound is `x.len()`.

`BN_mod_exp_mont` routes through `bn_mod_exp_mont_impl` →
`mod_exp_core_consttime_from_parts_prepared`, whose result is stored by
`store_consttime`, which **trims to the value's limb length**. The trimmed
length is a value property (the recorded T8 residual), so `x.len()` made that
`get` bound a branch on a secret-derived length. The ladder cannot simply always
store fixed: the same prepared core serves RSA and DH public outputs, whose
normalised `BIGNUM` shape is observable via `BN_num_bits`, and the ledger
required a per-call flag plus an authority differential rather than a global
representation change.

## 3. The per-call variant

`src/bn/mont.rs` adds `pub(crate) unsafe fn bn_mod_exp_mont_fixed_top`, a thin
forwarder to the existing `bn_mod_exp_mont_impl(..., fixed_top = true)` — the
same `fixed_top` arm already used by `bn_mod_exp_mont_public_exponent`. It
stores through `store_consttime_fixed` at `md.len()`: every limb in the public
width is initialised, a shorter magnitude is zero-extended, and the routine
refuses (and cleanses) a wider one. The **value is unchanged**; only leading
zero limbs differ, so `reduce_wide_fixed`'s `get` bound becomes public geometry
and no `get` on the dividend is value-dependent.

`src/dsa/ossl.rs` uses it **only** in `dsa_sign_setup`'s default arm
(`meth.bn_mod_exp == NULL`); a caller-supplied method hook still runs unchanged.
The wrapper is `unsafe fn` with `# Safety` forwarded from `BN_mod_exp_mont`; it
is not exported, and no safe fn can reach it. The impl's doc block was corrected
to name both `fixed_top` callers. Hidden obligations: **0**.

## 4. Measurement (DSA sign; `d`, nonce and blind tainted)

`valgrind --tool=memcheck` on
`dsa::ossl::tests::ctgrind_dsa_sign_taints_key_nonce_and_blind`; the before and
after binaries are the same test profile. `CTGRIND_CONTROL=1` fires the
deliberate branch on a tainted key limb in both runs.

| class | before | after |
|---|---|---|
| ERROR SUMMARY (errors / contexts) | **589 / 41** | **572 / 40** |
| control run (errors / contexts) | 593 / 42 | 576 / 41 |
| `reduce_wide_impl` window read | 1 context / 17 errors | **0** |

The single removed class is `<usize as SliceIndex<[u64]>>::get`, 17 instances in
one context, with the stack

    get → <[u64]>::get → BarrettCtx::reduce_wide_impl
        → reduce_wide_fixed → dsa_sign_setup → DSA_do_sign

i.e. exactly `x.get(base + j)` on the nonce dividend. After the change the log
contains **0** `SliceIndex::get` frames.

No new class appeared: the remaining 17 classes are identical in name and count
before and after — `barrett::fixed_mul` 12, `limbs::normalise` 7,
`copy_magnitude_fixed_width` 3, `limbs::cmp` 2, `limbs::bit_len` 2,
`limbs::add_fallible` 2, `is_zero` closure 2, and one each of
`dsa_sign_setup`, `limbs::mod_inverse_consttime`,
`bignum::zero_extend_storage`, `bignum::padded_bytes`, `BN_ucmp` closure,
`usize::div_ceil`, `FixedWidth::from_stored`, `TryFrom`, `bit_len` rposition
closure and `Vec::set_len` precondition check. These remain recorded residues,
not claimed clean.

## 5. Correctness

* **Byte identity.** `dsa_sign_fixed_draw_matches_the_recorded_reduction`
  (deterministic source, seed `0x5a5a_1f1f_c3c3_0909`) produces the same
  signature before and after, and equal to the recorded pre-change bytes:
  `r = d75432715ae9e0f15f9dfb2c00ecc498bdade11de0cc544a6edfab49`,
  `s = 8d4bfd9c6c70796bcef82afbfa8c4ed0dc40aeeab4ff150d0e932a1f`.
* **RT-DSA authority differential.** `courts/phase8/rt_dsa_probe.c` compiled
  against authority 3.6.4, the HEAD DSO and the post-change DSO: **342/342
  observations identical**; authority-vs-after and before-vs-after diffs are
  empty.
* The Phase-2 ABI courts all pass in the build that produced the measured pair.

## 6. Timing

Paired release DSOs, 2000 signs/sample, five replications, `taskset -c 1`:
median **331.088 → 328.390 µs/sign, −0.8 %** (raw:
`timing/raw.txt`). No regression; well inside the 10 % revert threshold. The
authority is ~67.7 µs/sign, a pre-existing crate/authority gap not attributable
to this change.

## 7. Gates

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; `cargo test --lib -- --test-threads=4`: **2776 passed / 0 failed / 56
ignored** (floor 2776; the diff adds no ignored test).
`forensics/tools/ct_release_gate.py`: **PASS** (exit 0) at gate identity
`fafb7789fc4343fd` on libcrypto `d7ee0468…` / libssl `31f2c60c…` / canary
`1d919706…`; required matrix complete, 0 carrier, 0 recombination, 0
unclassified contexts, memory-borne canary fired.

## 8. Residual

The other 40 valgrind contexts are unchanged by this item and remain the
recorded T8 / arithmetic residue (`barrett::fixed_mul`, limb helpers, the
`div_ceil`/`from_stored`/`TryFrom` coordinate readers, and the published-value
exports). They are not claimed clean here. The fixed-store variant is selected
only by `dsa_sign_setup`; RSA/DH public result shape is untouched, as the
unchanged RT-DSA and ABI courts confirm.
