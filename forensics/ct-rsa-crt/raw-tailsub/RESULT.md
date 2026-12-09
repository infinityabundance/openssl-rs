# raw-tailsub — RSA CRT tail congruency at a fixed width (2026-12-03)

Batch `F-CT-RSA-CRT-TAILSUB`. Replaces the one remaining `BN_sub` in the RSA
private operation (`rsa_ossl_mod_exp`'s tail verify) with a fixed-width modular
subtraction over the public modulus geometry.

## Identity (`IDENTITY.txt`, `build-inputs.txt`, `harness-identity.txt`)

| item | value |
|---|---|
| source commit | `1d162c79153aac43b8f360d0fe3544493c446a56` |
| src tree fingerprint | `ff4760bb…` (901 `.rs`) |
| candidate libcrypto | `a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26` |
| candidate libssl | `7d3c78db0f0a408b49132ab8a133083c7b27615072e2600f26c4a07f516206e1` |
| candidate build-id | `d8b55dbc7445bb168b31161beb178b0a07dd6920` |
| before libcrypto (§15) | `67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57` |
| harness | `ct_rsa.c` `6d91f56e…`, binary `d53765e0…` |
| fixture rsa2048.der | `e21dc604…` |
| valgrind | 3.19.0, court cap 8 GiB, peak 271,990,784 B (measurement) |
| build peak | 5,851,033,600 B at 8 GiB; host MemAvailable 30.9 GB |

## 1. The 8 `BN_sub` contexts (before DSO `67371d…`)

All eight are the single call `BN_sub(vrfy, vrfy, i)` at `src/rsa/ossl.rs`
(the tail congruency), reached by
`rsa_ossl_mod_exp ← rsa_ossl_private_encrypt ← run_crt` (`ct_rsa.c:181`).
Valgrind load base `0x4852000`; VMAs in `BN_sub` (`0x509880`, size `0x38f`):

| abs | VMA | instruction | class |
|---|---|---|---|
| `0x4D5B8E7` | `0x5098E7` | `jb` a-trim loop bound | significant-length scan |
| `0x4D5B8E9` | `0x5098E9` | `cmpq $0,(a,idx,8)` | significant-length scan (top-limb load) |
| `0x4D5B8EE` | `0x5098EE` | `je` a-trim back-edge | significant-length scan (zero test) |
| `0x4D5B913` | `0x509913` | `cmp trimmed-lens; jne` | magnitude compare (length leg) |
| `0x4D5B924` | `0x509924` | `jb` limb-compare bound | magnitude compare |
| `0x4D5B92A` | `0x50992A` | load `b[rax]` | magnitude compare |
| `0x4D5B92E` | `0x50992E` | `cmp a[rax],b[rax]` | magnitude compare |
| `0x4D5B932` | `0x509932` | `je` equal-limb back-edge | magnitude compare |

No **normalise** context: the operands are equal on the measured path, so
`limbs::cmp` answers `Equal` and `BN_sub` stores an empty, defined magnitude;
`sub_fallible`'s `normalise` is never reached. The subtrahend `i` is the public
input, so its trim loop is not a tainted context. `crt`, `crt_exp`, `crt_primes`
and `crt_dec` report the same eight.

## 2. Replacement

- `bn_mod_exp_mont_public_exponent` now stores `vrfy` at the modulus' public
  limb count (`store_consttime_fixed`, `fixed_top = true`), so its length is
  public geometry, not a tainted trim.
- `bignum::zero_extend_storage_mut` exposes that already-grown storage at the
  same public width (no allocation: the consttime store grew the capacity).
- `limbs::mod_sub_fixed_top_in_place` is the in-place core of the audited
  `mod_sub_fixed_top_into`; `into` now stages then delegates, so there is one
  implementation. It computes `(vrfy - i) mod n` branch-free at width `n.len()`.
- The zero test is a branchless OR fold. A public guard (non-empty odd modulus
  with its top bit set, `i` no wider than `n`) keeps the authority's own
  `BN_sub` + reduction for any representation outside that geometry (custom
  method table, unusual modulus).

## 3. ctgrind (same driver/digest `e6333307e55a0325`)

| case | before ctx | after ctx | carrier |
|---|---:|---:|---:|
| `crt` | 11 | **4** | 0 |
| `crt_exp` | 11 | **4** | 0 |
| `crt_dec` | 8 | **1** | 0 |
| `crt_ctl` / `crt_dec_ctl` | – | 0 | 0 |

After classes: `crt` = 3 `BN_bn2binpad` + 1 `rsa_ossl_mod_exp`; `crt_dec` = 1
`rsa_ossl_mod_exp`. The one new context is VMA `0x57539B` (`rsa_ossl_mod_exp`
`test %rcx,%rcx; jne` after the OR fold): the single congruent/fallback
decision. It is the irreducible accept/reject bit, not a residue trim; on a
correct operation it is always "congruent". Errors 136→4 (`crt`) / 133→1
(`crt_dec`).

## 4. Compatibility (`crt_admission_diff.c`)

All lines identical to the authority except the same three **pre-existing**
divergences recorded in §15.3 — `p_small`, `p_short`, `q_small` (candidate
rejects, authority falls back). `valid`, `p_even`, `iqmp_zero`, `iqmp_wide`,
`n_plus2` identical. `valid` digest `e6333307e55a0325`.

## 5. `BN_bn2binpad` 3 in `crt`

Call chain `BN_bn2binpad ← rsa_ossl_private_encrypt` at the signature export
(`BN_bn2binpad(res, to, num)`). In `crt` the operation is RSA_private_encrypt,
whose result is the **public signature**; the conversion is the authorised
output/declassification boundary and is retained. `crt_dec` is 0 because the
secret-plaintext export already uses the fixed-width path.

## 6. Gate

`ct_release_gate.py`: **PASS, exit 0**, carrier 0 in every entry point,
memory-borne canary FIRED. Local gate: fmt clean, clippy `-D warnings` clean,
`cargo test --lib -- --test-threads=4` **2755 passed / 0 failed / 56 ignored**
(floor 2753).

Files here: `before/` (§15 DSO pair), `build_candidate.sh`, `build-inputs.txt`,
`run_tailsub.sh`, `ct-*.log`, `ct-*.stdout`, `ct-summary.tsv`, `classes.txt`,
`harness-identity.txt`, `diff-authority.txt`, `diff-candidate.txt`,
`diff-candidate.patch`, `gate-final.txt`, `gate-report.json`, `IDENTITY.txt`.
