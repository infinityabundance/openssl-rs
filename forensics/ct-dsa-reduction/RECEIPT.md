# CT-DSA-REDUCTION — DSA signing's mod-q products

Status: **FIXED and measured (2026-12-04).** The five mod-`q` multiplications of
the DSA signing equation now run as fixed-width Montgomery products in a domain
prepared once per signing operation; no `BN_nnmod` remains on the signing path.
The `(g^k mod p) mod q` division in `dsa_sign_setup` is the named residual.

## 1. Identity

| item | value |
|---|---|
| source | `3de1701aad15653aa574982d55fa3629153e02a5` |
| src fingerprint | `65ecf45dc25169320eb84ec3029f1a843e1a572acb8ac078a828c0206842ea0f` |
| `src/dsa/ossl.rs` | `6b59ae7a5ae36120e32ff06e7759347d9553ae0c41fede2227e9b45942722904` |
| libcrypto | `b7960760e2ba67fd0598edddecf05a71987e43c25a3a3f6c5ca9654c0744b4f8` |
| libssl | `c151559f2f598254121b5b987041e50343d572e17fd656f956f26b1ebcf6735a` |
| canary | `1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86` |
| before test binary | `3e4ec650df7bf1d07117a0ac70c238ca1bc7c1a669dabece1a6815a6943c764b` |
| after test binary | `f95ec3bdd167b32d8a6f2b81e180b5c165dafc1ad866abb941d2500fe7cb26bd` |
| gate identity | `871102e9458eedf8` |
| fixture | `courts/phase17/fixtures/dsa-key.pem`, `933dcf406eba7bf911b8eada5021c9b63e41b7072bb1c016597dbf53b022b085` |

The binaries were built from the pre-commit working tree whose `src` fingerprint
is the committed fingerprint above; the gate's own `IDENTITY.txt` (retained as
`gate-IDENTITY.txt`) records that tree. Raw material: `evidence/ct-dsa-reduction/`.

## 2. The five sites

All five signing-side `BN_mod_mul` calls are mod `q`:

| # | expression | authority line (`dsa_ossl.c`) |
|---|---|---|
| 1 | `tmp    := blind · priv_key mod q` | `:158` |
| 2 | `tmp    := tmp · r mod q` | `:159` |
| 3 | `blindm := blind · m mod q` | `:185` |
| 4 | `s := s · k⁻¹ mod q` | `:191` |
| 5 | `s := s · blind⁻¹ mod q` | `:196` |

The verification-path `BN_mod_mul` calls (`u1·u2`, `r·u2`) are on public
signature values and are untouched. The modular exponentiation mod `p` is
untouched.

## 3. Mechanism

`src/dsa/ossl.rs` now prepares one `OrderMont` per signing operation: a fresh
`BN_MONT_CTX` set from the public order `q` (`R² mod q` is the crate's
fixed-pattern `pow2_mod_consttime`). `mont_scale_order` computes

    dst := convert · ordinary mod q
      convert  -> to_montgomery_fixed_width   (also reduces convert mod q)
      ordinary -> mod_mul_montgomery_fixed_width, must already be < q

so the digest `m` (which can exceed `q`) and an unvalidated private key take the
division-free path. Intermediates are stored at the order's public limb width
(`store_consttime_fixed`); only the published `s` is normalised. The blinded add
now uses `mod_add_reduced_ct_fixed`.

Compatibility fallbacks: the original `BN_mod_mul` sequence runs for an order
that is even, zero, negative or below `MIN_DSA_SIGN_QBITS` (not a DSA group), for
a negative private key (`BN_nnmod` reduces `-x` to `q - (x mod q)`), and for a
refused allocation. `OrderMont::prepare` is error-queue-neutral: a failed
preparation removes only the records it added (`ERR_set_mark`/`ERR_pop_to_mark`,
or a direct drain when the queue was empty), so a fallback that still signs
leaves no `BN_GCD_532` the authority would not raise.

## 4. Measurement (DSA sign; `d`, nonce and blind tainted)

`valgrind --tool=memcheck` on `dsa::ossl::tests::ctgrind_dsa_sign_taints_key_nonce_and_blind`;
`CTGRIND_CONTROL=1` fires the deliberate branch on a tainted key limb in both runs.

| class | before | after |
|---|---|---|
| valgrind ERROR SUMMARY (errors / contexts) | 1894 / 133 | **1169 / 122** |
| `BN_nnmod` stack frames | 66 | **0** |
| `limbs::divide_fallible` top-frame contexts | 42 | **31** |
| `limbs::mul_fallible` top-frame contexts | 9 | **0** |
| `rem_fallible` / `divide_fallible` error lines | 95 / 95 | **84 / 84** |

The 31 remaining divide contexts are reached only from `BN_div` (40 stack
occurrences), i.e. `dsa_sign_setup`'s `r = (g^k mod p) mod q`.

### Newly exposed length contexts

The fixed-width conversion reads the *limb length* of a normalised secret
operand in `pad_to`/`memmove`/`fixed_mont_mul`: ~15 contexts (`memmove` 6,
`pad_to` 1, `fixed_mont_mul` 1, `copy_from_slice`/`copy_nonoverlapping` 4,
`index_mut` 2, `min` 1, plus one shifted `BN_is_zero`). This is the recorded T8
class (`store_consttime`'s documentation already names the value-dependent
recorded length), not a new mechanism. They are **offset by the 20 removed
division/multiply contexts** (11 divide + 9 multiply), and by the 66 `BN_nnmod`
frames; the net result is 725 fewer valgrind errors and 11 fewer contexts.
Reported, not hidden; the new class does not consume a secret value in control
position, only its limb count.

## 5. Correctness

* **Pinned-draw byte identity.** `dsa_sign_fixed_draw_matches_the_recorded_reduction`
  arms the deterministic test source and asserts the pre-change signature bytes:
  `r = d75432715ae9e0f15f9dfb2c00ecc498bdade11de0cc544a6edfab49`,
  `s = 8d4bfd9c6c70796bcef82afbfa8c4ed0dc40aeeab4ff150d0e932a1f`.
  The same key and digest through the Montgomery chain reproduce them exactly.
* **Primitive differential.** `mont_scale_order_matches_bn_mod_mul` checks
  `mont_scale_order` against `BN_mod_mul` for `ordinary ∈ {1, q−1}` and
  `convert ∈ {1, q−1, q, 2q−1}` (the unreduced `q`, `2q−1` cases), under both the
  fixed and normalising stores, and checks that an even order is refused without
  an error record.
* **Authority differential.** `RT-DSA` (`courts/phase8/rt_dsa_probe.c`) compiled
  against the authority 3.6.4 and the post-change DSO: **342/342 observations
  identical** (`rt-dsa-diff.txt` empty).

DSA exposes no API for supplying a nonce, so a cross-implementation signature
byte comparison is impossible; the pinned draw is the strongest available value
identity, and the authority court is the property-level compatibility check.

## 6. Timing

One digest, paired release DSOs, 2000 signs/sample, five replications,
`taskset -c 1`: median **324.127 → 326.990 µs/sign, +0.88 %** (raw:
`evidence/ct-dsa-reduction/timing.txt`). Below the 10 % revert threshold.

## 7. Residual obligation

`dsa_sign_setup` computes `r = (g^k mod p) mod q`; the reduction of a 1024-bit
value modulo the 224-bit order is a `BN_div` → `limbs::div_rem_fallible` on the
secret nonce-derived `r`. It is **not** closed here: reducing it division-free
would need a Montgomery radix of the field's width (16 limbs) and a second
domain, not the order domain, and the task's scope excludes the `g^k mod p`
path. Tracked as `CT-DSA-NONCE-REDUCTION`. The 31 remaining divide contexts in
this receipt are exactly that division.

## 8. Gates

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; `cargo test --lib -- --test-threads=4`: **2772 passed / 0 failed / 56
ignored** (floor 2770). `forensics/tools/ct_release_gate.py`: **PASS** (exit 0)
on libcrypto `b7960760…` / libssl `c151559f…` / canary `1d919706…`, canary fired
(2 decap contexts), 0 carrier and 0 recombination contexts.

Unsafe accounting: **eliminated** the five secret-product `BN_nnmod` reductions
and the value-dependent trim after the blinded add; **relocated** the order
modulus and its cleanup into one RAII-owned `MontCtx`; **hidden = 0**. Every new
unsafe operation (`BN_MONT_CTX_new`/`set`/`free`, the two fixed-width Montgomery
helpers, `as_ref`/`as_mut`) is inside `OrderMont::prepare`, `OrderMont::drop` or
`mont_scale_order`, each with a `# Safety` contract; no new safe fn can trigger
an invalid free.
