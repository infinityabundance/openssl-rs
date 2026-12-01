# Binary branch audit — review aid, not a proof

- DSO: `evidence/frc3/dso/lib/libcrypto.so.3`
- SHA-256: `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`
- `.text` SHA-256: `6c8276658ec16fd008e48fc92d694a1a138dffba3289130f38873066cb2aebab`
- debug file: `court/frc4/u1d6b0/candidate/libcrypto.so.3.debug`
- build-id: `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` (DSO and debug file, identical)
- objdump: `GNU objdump (GNU Binutils for Debian) 2.40`
- Secret-dependence is NOT established here. A conditional jump is
  listed because the compiler emitted it in the named function; the
  reviewer maps each condition to the Rust source's secret
  classification. BINSEC `-checkct` (T16) can establish control-flow
  and memory-address dependence on a declared secret split; it does
  not model microarchitectural timing.

## Per-function summary

| function | symbol @ offset | bytes | insns | jcc | div/idiv | cmov | setcc | jo/jno | loop | calls | cpuid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith17mont_mul_fallible` @ 0x162131 | 887 | 224 | 18 | 0 | 0 | 10 | 0 | 0 | 3 | 0 |
| Montgomery ladder carrier (ladder multiplies inlined here) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith15run_mont_ladder` @ 0x34f320 | 5423 | 1145 | 95 | 2 | 2 | 20 | 5 | 0 | 68 | 0 |
| Montgomery multiply (allocating wrapper) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith17mont_mul_fallible` @ 0x161fc0 | 2047 | 488 | 37 | 0 | 0 | 10 | 0 | 0 | 23 | 0 |
| Constant-time ladder core | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` @ 0x353f70 (carries `mod_exp_core_consttime_from_parts`) | 1726 | 456 | 38 | 2 | 10 | 15 | 2 | 0 | 10 | 0 |
| Constant-time inversion | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5limbs21mod_inverse_consttime` @ 0x314a80 | 11378 | 2450 | 223 | 0 | 3 | 24 | 0 | 0 | 96 | 0 |
| ECDSA scalar ladder (driver) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2ec4mult25ossl_ec_scalar_mul_ladder` @ 0x3d5230 | 3300 | 818 | 127 | 0 | 7 | 7 | 1 | 0 | 78 | 0 |
| EC ladder step (secret core) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2ec4smpl30ossl_ec_GFp_simple_ladder_step` @ 0x56e3f0 | 1700 | 442 | 61 | 0 | 2 | 0 | 0 | 0 | 45 | 0 |
| RSA CRT arms | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs3rsa4ossl16rsa_ossl_mod_exp` @ 0x183230 | 4600 | 1126 | 156 | 0 | 2 | 8 | 0 | 0 | 123 | 0 |
| P-256 Montgomery reduction | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2ec4p25616mont_reduce_into` @ 0x3d6b40 | 1086 | 296 | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| P-256 x86-64 multiply | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2ec4p25612wide_mul_x86` @ 0x3d69b0 | 396 | 112 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 0 |
| DH key agreement (driver) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2dh3key19ossl_dh_compute_key` @ 0x41d220 | 1187 | 277 | 35 | 0 | 3 | 0 | 1 | 0 | 28 | 0 |
| EC wNAF multiply (verification / public-scalar core) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2ec4mult16ossl_ec_wNAF_mul` @ 0x3d3240 | 7309 | 1518 | 159 | 4 | 34 | 3 | 2 | 0 | 99 | 0 |
| ML-KEM decapsulation (provider driver) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key17ossl_ml_kem_decap` @ 0x211310 | 977 | 203 | 14 | 0 | 1 | 0 | 0 | 0 | 13 | 0 |
| ML-KEM K-PKE decrypt | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith11decrypt_cpa` @ 0x35c3f0 | 2864 | 683 | 37 | 0 | 0 | 6 | 0 | 0 | 10 | 0 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith11encrypt_cpa` @ 0x35cf20 | 8922 | 1844 | 44 | 0 | 6 | 46 | 2 | 0 | 16 | 0 |
| ML-KEM inverse NTT | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith18scalar_inverse_ntt` @ 0x360130 | 1366 | 295 | 12 | 0 | 13 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM inner product | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith13inner_product` @ 0x35f370 | 2209 | 455 | 11 | 0 | 2 | 12 | 1 | 0 | 1 | 0 |
| ML-KEM matrix transpose-multiply-add | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith25matrix_mult_transpose_add` @ 0x360690 | 2439 | 513 | 10 | 0 | 3 | 12 | 0 | 0 | 0 | 0 |
| ML-KEM matrix expansion (public) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith13matrix_expand` @ 0x35fc20 | 584 | 134 | 16 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| ML-KEM vector decode 12-bit | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith16vector_decode_12` @ 0x35ff60 | 136 | 35 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ML-KEM vector encode | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith13vector_encode` @ 0x35fe70 | 237 | 71 | 10 | 0 | 0 | 0 | 0 | 0 | 5 | 0 |
| ML-KEM CBD sampling eta=2 | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith5cbd_2` @ 0x361160 | 413 | 93 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD sampling eta=3 | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith5cbd_3` @ 0x361300 | 1021 | 239 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD vector sampling then NTT | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` @ 0x35fff0 | 312 | 83 | 3 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |
| ML-KEM hash H | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith6hash_h` @ 0x3617c0 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM hash G | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith6hash_g` @ 0x361700 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM public-key hash | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith13hash_h_pubkey` @ 0x35f200 | 358 | 104 | 7 | 0 | 0 | 2 | 0 | 0 | 6 | 0 |
| ML-KEM KDF | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith3kdf` @ 0x361020 | 128 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM PRF | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith3prf` @ 0x3610a0 | 177 | 60 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap` @ 0x213a10 | 1570 | 340 | 15 | 0 | 1 | 1 | 0 | 0 | 9 | 0 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith10scalar_ntt.llvm.11627373241684872680` @ 0x35bfe0 | 1030 | 235 | 10 | 0 | 14 | 0 | 0 | 0 | 3 | 0 |
| Caller-supplied nonce-inverse limb staging (P-256) | `_RNvNtNtNtCs1uDuBDmqPpp_10openssl_rs2ec4p25610fixed_base15stage_magnitude.llvm.4742558309013170001` @ 0x3fac20 | 236 | 69 | 6 | 0 | 0 | 4 | 0 | 0 | 0 | 0 |

## Coverage

- expected targets: 32
- resolved uniquely and disassembled: 32
- of those, audited through a verified inline mapping: 1
  - Constant-time ladder core: intended `mod_exp_core_consttime_from_parts` -> carrier `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared`
- failed: 0

## Inline mappings declared by the inventory

A mapping is admitted only when the audit re-establishes the name derivation (`resolves_to` is `symbol` + `suffix`), the carrier's extent, a direct call from the declared caller, the wrapper's constant argument at that site, and the producer string in this DSO. It does not prove the wrapper was inlined rather than source-edited away; those are the same instructions (see the module docstring).

| target | carrier | state | caller | call site | constant | carrier extent | producer |
|---|---|---|---|---|---|---:|---|
| `mod_exp_core_consttime_from_parts` | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` | **verified, audited** | `BN_mod_exp` | +0x1a3 | `push $0x0` | 1726 B | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **Constant-time ladder core** recorded check: mod_exp_core_consttime_from_parts(ad, pd, md, n) is the one-line forwarder to mod_exp_core_consttime_from_parts_prepared(ad, pd, md, n, None); in the release DSO its only non-test caller BN_mod_exp calls the prepared entry directly with the None tag, so no out-of-line body of the wrapper is emitted

## LLVM-suffixed local copies declared by the inventory

The exact-identifier rule is unchanged. A suffixed copy is admitted only when the whole symbol matches the v0 structural form with exact length prefixes, no alias shares its start address, the producer string is in this DSO, and a declared caller has a direct call to the copy. The call site is the witness that the reviewed path reaches this body; it does not prove source identity beyond those facts (see the module docstring).

| target | observed suffix | extent | caller | direct call sites | producer |
|---|---|---:|---|---|---|
| `arith::scalar_ntt` | `5arith10scalar_ntt.llvm.11627373241684872680` | 1030 B | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` | +0x65 | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |
| `stage_magnitude` | `15stage_magnitude.llvm.4742558309013170001` | 236 B | `_RNvNtNtNtCs1uDuBDmqPpp_10openssl_rs2ec4p25610fixed_base15try_sign_scalar` | +0x3fd | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **ML-KEM forward NTT (used by re-encryption on secret-derived data)** recorded check: src/ml_kem/arith.rs::scalar_ntt has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol of that identifier is the .llvm.<digits> local copy. gencbd_vector_ntt calls that entry directly, and the same single entry is the target of two further direct calls in the file (recorded in MLKEM-REJECTION.md). The loop bounds are fixed by the degree; the value-dependent reductions compile to cmovcc, which the per-function counts report.

- **Caller-supplied nonce-inverse limb staging (P-256)** recorded check: src/ec/p256/fixed_base.rs::stage_magnitude has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol is the .llvm.<digits> local copy at 0x3fac20, called directly from try_sign_scalar at 0x3fb10d. Its four masked limb loads consume the caller-supplied kinv and their effective addresses are a function of the secret's normalised limb count (evidence/frc3/EFFECTIVE-ADDRESS.md; evidence/frc3/NONCE-INVERSE-RISK.md).

## Detached-DWARF inlined extents

A target with no out-of-line symbol is resolved through its `DW_TAG_inlined_subroutine` address ranges in a companion DWARF file whose build-id is equal to the audited DSO's. Every range the compiler attributed is disassembled; the caller's extent is cross-checked against the shipped symbol table. The mapping does not cover a function inlined into more than one caller, a body split across compilation units in a way the DWARF does not name, or any artefact other than this one (see the module docstring).

| target | caller | ranges | bytes | build-id | debug file |
|---|---|---|---:|---|---|
| `arith::mont_mul_sos_into` | `_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith17mont_mul_fallible` | 0x162131..0x162164, 0x1623bd..0x1624b2, 0x162525..0x162774 | 887 | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` | `court/frc4/u1d6b0/candidate/libcrypto.so.3.debug` |

- **Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects)** recorded check: src/bn/arith.rs:1916 mont_mul_sos_into is inlined into mont_mul_fallible (call at arith.rs:2275 through mont_mul_fallible_with); LADDER_SCHEDULE=Cios removes the ladder arm, so no out-of-line body survives. The extent is every DW_TAG_inlined_subroutine range the detached DWARF records for its abstract DIE.

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x213cf0..0x213d1e: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x213ab0` | `je 213bb6 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x213aae: test %eax,%eax` | **public-bound** |
| jcc | `0x213ac9` | `je 213bb6 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x213ac7: test %eax,%eax` | **public-bound** |
| jcc | `0x213ae0` | `je 213bb6 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x213ade: test %eax,%eax` | **public-bound** |
| jcc | `0x213afb` | `je 213bb6 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x213af9: test %eax,%eax` | **public-bound** |
| jcc | `0x213b65` | `je 213c92 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x282>` | `0x213b5b: test %eax,%eax` | **public-bound** |
| jcc | `0x213b88` | `je 213c92 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x282>` | `0x213b86: test %eax,%eax` | **public-bound** |
| jcc | `0x213b95` | `je 213cb4 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x2a4>` | `0x213b92: test %rax,%rax` | **public-bound** |
| jcc | `0x213b9f` | `jae 213cc3 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x2b3>` | `0x213b9b: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x213cc7` | `jae 213cda <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x2ca>` | `0x213cc3: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x213d1e` | `jne 213cf0 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x2e0>` | `0x213d1b: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x213d5f` | `je 213dd2 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x3c2>` | `0x213d54: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x213d63` | `je 213dbe <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x213d61: test $0x1c,%al` | **public-bound** |
| jcc | `0x213d96` | `jne 213d80 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x370>` | `0x213d93: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x213dd0` | `jne 213dbe <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x213dcd: cmp %rcx,%rax` | **public-bound** |
| setcc | `0x213dd6` | `setne %al` | `0x213dd4: test %dl,%dl` | **secret-derived** |
| cmov | `0x213df7` | `cmovne %rcx,%rdx` | `0x213dea: cmpl $0x0,0xa0(%rsp)` | **public-bound** |
| jcc | `0x213e47` | `jne 213e10 <_RNvNtNtCs1uDuBDmqPpp_10openssl_rs6ml_kem3key5decap+0x400>` | `0x213e43: cmp $0x20,%rcx` | **public-bound** |

- secret-derived conditional jumps: 0
- undetermined conditions: 0

## Divisions

- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xd36` (0x350056): `divq 0x80(%rsp)`
- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xd44` (0x350064): `divl 0x80(%rsp)`
- **Constant-time ladder core** `+0x3a4` (0x354314): `div %rcx`
- **Constant-time ladder core** `+0x3b1` (0x354321): `div %ecx`
- **EC wNAF multiply (verification / public-scalar core)** `+0xa1a` (0x3d3c5a): `div %rcx`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdcb` (0x3d400b): `div %rbx`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdd7` (0x3d4017): `div %ecx`
- **EC wNAF multiply (verification / public-scalar core)** `+0x1671` (0x3d48b1): `div %ebx`

## Dispatch-looking direct calls in the audited ranges

- none.

## cmov / setcc operand classes

Operand and address class only. `fixed` means a register or a stack/rip-based address; `register-based` means a memory operand addressed through an arbitrary register. Neither is a taint result.

| function | cmov | register | memory | fixed | register-based | setcc |
|---|---:|---:|---:|---:|---:|---:|
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | 0 | 0 | 0 | 0 | 0 | 10 |
| Montgomery ladder carrier (ladder multiplies inlined here) | 2 | 2 | 0 | 2 | 0 | 20 |
| Montgomery multiply (allocating wrapper) | 0 | 0 | 0 | 0 | 0 | 10 |
| Constant-time ladder core | 10 | 10 | 0 | 10 | 0 | 15 |
| Constant-time inversion | 3 | 3 | 0 | 3 | 0 | 24 |
| ECDSA scalar ladder (driver) | 7 | 7 | 0 | 7 | 0 | 7 |
| EC ladder step (secret core) | 2 | 2 | 0 | 2 | 0 | 0 |
| RSA CRT arms | 2 | 2 | 0 | 2 | 0 | 8 |
| P-256 Montgomery reduction | 0 | 0 | 0 | 0 | 0 | 2 |
| P-256 x86-64 multiply | 0 | 0 | 0 | 0 | 0 | 9 |
| DH key agreement (driver) | 3 | 3 | 0 | 3 | 0 | 0 |
| EC wNAF multiply (verification / public-scalar core) | 34 | 34 | 0 | 34 | 0 | 3 |
| ML-KEM decapsulation (provider driver) | 1 | 1 | 0 | 1 | 0 | 0 |
| ML-KEM K-PKE decrypt | 0 | 0 | 0 | 0 | 0 | 6 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | 6 | 6 | 0 | 6 | 0 | 46 |
| ML-KEM inverse NTT | 13 | 13 | 0 | 13 | 0 | 0 |
| ML-KEM inner product | 2 | 2 | 0 | 2 | 0 | 12 |
| ML-KEM matrix transpose-multiply-add | 3 | 3 | 0 | 3 | 0 | 12 |
| ML-KEM CBD vector sampling then NTT | 0 | 0 | 0 | 0 | 0 | 1 |
| ML-KEM hash H | 0 | 0 | 0 | 0 | 0 | 2 |
| ML-KEM hash G | 0 | 0 | 0 | 0 | 0 | 2 |
| ML-KEM public-key hash | 0 | 0 | 0 | 0 | 0 | 2 |
| ML-KEM PRF | 0 | 0 | 0 | 0 | 0 | 2 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | 1 | 1 | 0 | 1 | 0 | 1 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | 14 | 14 | 0 | 14 | 0 | 0 |
| Caller-supplied nonce-inverse limb staging (P-256) | 0 | 0 | 0 | 0 | 0 | 4 |

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x169cd8, 0x169cf9, 0x169d1a, 0x169d31, 0x169d83, 0x169d9a, 0x169f25, 0x16a033, 0x16a0d9, 0x16a298, 0x66cc45, 0x66cc6b, 0x66cc8d, 0x66cca1, 0x66cccc, 0x66ccdf

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x9 | jne | reg/arith | `0x162137: or %rax,%r14` | memory | 0x16220e | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x9 | jne | reg/arith | `0x1623c3: or %rax,%r14` | memory | 0x1624b2 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x7d | je | reg/arith | `0x162437: cmp %rbx,%r14` | memory | 0x162508 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x93 | je | reg/arith | `0x16244d: test %rax,%rax` | memory | 0x162408 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xe5 | jne | reg/arith | `0x16249f: cmp %r8,%r12` | arithmetic/control | 0x162460 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xea | jne | reg/arith | `0x1624a4: test $0x1,%bl` | arithmetic/control | 0x162408 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x4d | je | reg/arith | `0x16256f: cmp %rbx,%rdx` | memory | 0x16261a | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x5d | je | mem | `0x16257d: cmp 0x8(%rsp),%r13` | memory | 0x162759 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x8e | je | reg/arith | `0x1625b0: cmp %r9,%r12` | memory | 0x162733 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xbb | jne | reg/arith | `0x1625dd: cmp %r9,%rbx` | memory | 0x1625b0 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xcc | je | mem | `0x1625e9: cmp 0x80(%rsp),%r13` | memory | 0x162550 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xee | jne | reg/arith | `0x162610: cmp %rax,%rcx` | arithmetic/control | 0x162600 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x105 | je | reg/arith | `0x162627: test %rax,%rax` | memory | 0x16268d | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x15f | jne | reg/arith | `0x162681: cmp %rdx,%r10` | arithmetic/control | 0x16264c | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x164 | jne | reg/arith | `0x162686: test $0x1,%bl` | arithmetic/control | 0x1626a0 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x1d5 | ja | reg/arith | `0x1626f7: cmp %r14,%r9` | arithmetic/control | 0x162763 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x1da | je | reg/arith | `0x1626fc: cmp %rsi,%rbx` | memory | 0x16276c | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x207 | jne | reg/arith | `0x162728: add $0xfffffffffffffff8,%r10` | arithmetic/control | 0x1626f3 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x35 | jne | reg/arith | `0x34f351: shr $0x3a,%rax` | memory | 0x34f8a0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8b | jbe | reg/arith | `0x34f3a3: cmp %r14,%rdx` | call+memory | 0x34f49f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaf | je | reg/arith | `0x34f3cb: cmp $0xffffffffffffffff,%r13` | call+memory | 0x34f59d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe5 | je | reg/arith | `0x34f401: cmp $0xffffffffffffffff,%rax` | memory | 0x34f65f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11e | jne | reg/arith | `0x34f43c: or %al,%cl` | memory | 0x34f480 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x15e | jne | reg/arith | `0x34f47b: cmp %rax,%rsi` | arithmetic/control | 0x34f450 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x163 | je | reg/arith | `0x34f480: test %r13,%r13` | memory | 0x34f493 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x19d | je | reg/arith | `0x34f4b9: cmp $0xffffffffffffffff,%rbx` | memory | 0x34f5b0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1ec | jne | reg/arith | `0x34f508: cmp $0xffffffffffffffff,%rbp` | memory | 0x34f6e1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x21e | jne | reg/arith | `0x34f53c: or %al,%cl` | memory | 0x34f588 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x266 | jne | reg/arith | `0x34f583: cmp %rax,%rsi` | arithmetic/control | 0x34f550 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x26b | je | reg/arith | `0x34f588: test %rbx,%rbx` | memory | 0x34f5c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2c0 | jne | reg/arith | `0x34f5de: or %cl,%dl` | memory | 0x34f624 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2fe | jne | reg/arith | `0x34f61b: cmp %rdx,%rax` | memory | 0x34f5f0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x307 | je | reg/arith | `0x34f624: test %rsi,%rsi` | memory | 0x34f64d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x36b | jne | reg/arith | `0x34f689: or %al,%cl` | memory | 0x34f6c0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x39e | jne | reg/arith | `0x34f6bb: cmp %rax,%rsi` | memory | 0x34f690 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x3a8 | je | reg/arith | `0x34f6c0: test %r13,%r13` | memory | 0x34f5c6 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x409 | je | mem | `0x34f71c: cmpb $0x0,0x38(%rsp)` | call | 0x34f7e4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x41a | jne | mem | `0x34f736: cmpq $0x0,(%rax)` | call+memory | 0x34f754 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x468 | jne | reg/arith | `0x34f786: or %al,%cl` | memory | 0x34f7c8 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4a6 | jne | reg/arith | `0x34f7c3: cmp %rax,%rsi` | arithmetic/control | 0x34f790 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4ab | je | reg/arith | `0x34f7c8: test %rbp,%rbp` | memory | 0x34f51e | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4d5 | je | reg/arith | `0x34f7f1: cmp $0x1,%r15` | memory | 0x34f81d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x52d | je | mem | `0x34f848: cmpb $0x0,0x38(%rsp)` | call | 0x34f8ac | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x53a | jne | mem | `0x34f856: cmpq $0x0,(%rax)` | call+memory | 0x34f874 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x5ae | je | reg/arith | `0x34f8ca: cmp $0x1,%rcx` | memory | 0x34f8f2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x606 | je | mem | `0x34f921: cmpb $0x0,0x38(%rsp)` | call | 0x34f9b9 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x617 | jne | mem | `0x34f933: cmpq $0x0,(%rax)` | call+memory | 0x34f951 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x67a | jne | reg/arith | `0x34f997: cmp %rax,%rsi` | memory | 0x34f96b | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x6f5 | je | mem | `0x34fa10: cmpb $0x0,0x38(%rsp)` | call | 0x34fb35 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x706 | jne | mem | `0x34fa22: cmpq $0x0,(%rax)` | call+memory | 0x34fa40 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x780 | jne | reg/arith | `0x34fa9d: cmp %rax,%rcx` | memory | 0x34fa72 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7b5 | jne | reg/arith | `0x34fad3: or %al,%cl` | memory | 0x34fb0a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7e8 | jne | reg/arith | `0x34fb05: cmp %rax,%rsi` | arithmetic/control | 0x34fad9 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7ed | je | reg/arith | `0x34fb0a: test %rbx,%rbx` | memory | 0x34fb1d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x80a | je | reg/arith | `0x34fb1d: test %r13b,%r13b` | arithmetic/control | 0x34f760 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x824 | je | mem | `0x34fb3f: cmpq $0x1,(%rsp)` | memory | 0x34fb6d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x87a | je | mem | `0x34fb95: cmpb $0x0,0x38(%rsp)` | call | 0x34fbe6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x887 | jne | mem | `0x34fba3: cmpq $0x0,(%rax)` | call+memory | 0x34fbc1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8d8 | je | mem | `0x34fbf3: cmpq $0x1,(%rsp)` | memory | 0x34fc21 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x91c | ja | mem | `0x34fc37: cmpl $0x3f,0x30(%rsp)` | memory | 0x34fe75 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x942 | je | reg/arith | `0x34fc60: test %esi,%esi` | memory | 0x34fe75 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x954 | jo | mem | `0x34fc70: mulq (%rsp)` | call+memory | 0x34fe75 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x981 | je | reg/arith | `0x34fc9d: cmp $0xffffffffffffffff,%rax` | call+memory | 0x34fe75 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9c3 | je | reg/arith | `0x34fcdf: cmp $0xffffffffffffffff,%rax` | memory | 0x34ff39 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9d7 | ja | mem | `0x34fcf3: cmp %rax,(%rsp)` | memory | 0x3505e2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9ef | ja | mem | `0x34fd0b: cmp %rax,(%rsp)` | memory | 0x3505f9 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa38 | ja | mem | `0x34fd53: cmp 0x60(%rsp),%rbx` | memory | 0x35061a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa47 | jne | mem | `0x34fd63: cmp %rax,(%rsp)` | memory | 0x350632 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaaf | jb | reg/arith | `0x34fdcb: sub $0x1,%r13` | memory | 0x34ff42 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xabc | jo | mem | `0x34fdd8: mulq (%rsp)` | memory | 0x350683 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xacd | jb | reg/arith | `0x34fdea: sub %rax,%rcx` | memory | 0x350449 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xadb | jo | mem | `0x34fdf7: mulq (%rsp)` | arithmetic/control | 0x350674 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xae7 | jb | reg/arith | `0x34fe04: sub %rax,%rsi` | memory | 0x350475 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaf1 | ja | mem | `0x34fe0d: cmp %rcx,(%rsp)` | memory | 0x35047c | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb46 | jne | reg/arith | `0x34fe64: test %al,%al` | memory | 0x34fdcb | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xba1 | jae | reg/arith | `0x34febd: cmp $0x7,%rcx` | arithmetic/control | 0x34fec7 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbe5 | jne | reg/arith | `0x34ff02: cmp %rcx,%rdx` | arithmetic/control | 0x34fed7 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbea | je | reg/arith | `0x34ff07: test %rax,%rax` | memory | 0x34ff1f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbfd | jne | reg/arith | `0x34ff1a: cmp %rdx,%rax` | memory | 0x34ff13 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc3c | jb | reg/arith | `0x34ff59: cmp %rax,%rbx` | memory | 0x34fe6c | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc4b | jne | mem | `0x34ff67: cmp (%rsp),%rax` | memory | 0x350644 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc71 | jae | mem | `0x34ff89: cmp 0x80(%rsp),%rbx` | memory | 0x350048 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xcdc | je | reg/arith | `0x34fffa: test %al,%al` | call+memory | 0x3504c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd2f | je | reg/arith | `0x35004b: shr $0x20,%rax` | division | 0x350060 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe28 | jo | mem | `0x350140: mulq 0x80(%rsp)` | memory | 0x3504c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe56 | je | mem | `0x35016e: cmp %rcx,0x80(%rsp)` | arithmetic/control | 0x3501ba | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe5e | jb | reg/arith | `0x35017b: add %rax,%rsi` | memory | 0x3504c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe6c | jae | mem | `0x350184: cmp 0xf8(%rsp),%rsi` | memory | 0x35015e | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe7d | jae | mem | `0x350195: cmp 0x108(%rsp),%rdi` | memory | 0x3506a1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf17 | je | reg/arith | `0x350235: test %al,%al` | memory | 0x3504c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf42 | jne | reg/arith | `0x35025f: dec %r13` | memory | 0x3501d6 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf51 | je | mem | `0x350268: cmpq $0x0,0xd8(%rsp)` | memory | 0x350286 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf8d | je | mem | `0x3502a5: cmp 0xe0(%rsp),%rcx` | memory | 0x3503ba | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf9a | jo | mem | `0x3502b6: mulq (%rsp)` | memory | 0x3506c2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfa7 | jb | mem | `0x3502c3: add (%rsp),%rsi` | memory | 0x3506d1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfb2 | ja | mem | `0x3502cd: cmp 0x60(%rsp),%rsi` | memory | 0x3505c8 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfc1 | je | mem | `0x3502d8: cmpq $0x0,0xd8(%rsp)` | memory | 0x350297 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfcb | jne | mem | `0x3502e3: cmp %rcx,0xa8(%rsp)` | memory | 0x350297 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfdc | je | reg/arith | `0x3502fa: test $0x1,%al` | arithmetic/control | 0x350302 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1014 | jne | mem | `0x35032f: cmp %rax,0x50(%rsp)` | memory | 0x350304 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1026 | je | mem | `0x350341: cmp %rax,0x68(%rsp)` | memory | 0x350297 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1038 | je | mem | `0x35034f: cmpq $0x0,0x100(%rsp)` | memory | 0x350375 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1053 | jne | reg/arith | `0x350370: dec %rsi` | memory | 0x350365 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x105e | ja | reg/arith | `0x35037a: cmp $0xfffffffffffffffc,%rdx` | memory | 0x350297 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1093 | jne | mem | `0x3503ae: cmp %rax,0x68(%rsp)` | arithmetic/control | 0x350384 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10e9 | je | reg/arith | `0x350407: test %al,%al` | memory | 0x3504bc | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x111e | jne | mem | `0x350435: cmpq $0x0,0xc0(%rsp)` | arithmetic/control | 0x35012d | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11ce | jne | reg/arith | `0x3504ec: or %al,%cl` | memory | 0x35052a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1208 | jne | reg/arith | `0x350525: cmp %rax,%rsi` | memory | 0x3504f2 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1213 | je | mem | `0x35052a: cmpq $0x0,0xc8(%rsp)` | memory | 0x350543 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x124b | jne | reg/arith | `0x350569: or %al,%cl` | memory | 0x3505a4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1282 | jne | reg/arith | `0x35059f: cmp %rax,%rsi` | memory | 0x350574 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x128d | je | mem | `0x3505a4: cmpq $0x0,0xd0(%rsp)` | memory | 0x34fe79 | back |
| Montgomery multiply (allocating wrapper) | +0x3a | jne | reg/arith | `0x161ff7: test %rbx,%rbx` | memory | 0x162088 | fwd |
| Montgomery multiply (allocating wrapper) | +0x83 | je | mem | `0x16203e: cmpb $0x0,0x40(%rsp)` | call | 0x1620e4 | fwd |
| Montgomery multiply (allocating wrapper) | +0x94 | jne | mem | `0x162050: cmpq $0x0,(%rax)` | call+memory | 0x16206e | fwd |
| Montgomery multiply (allocating wrapper) | +0xbd | jne | reg/arith | `0x16207a: test %rbx,%rbx` | arithmetic/control | 0x16227e | fwd |
| Montgomery multiply (allocating wrapper) | +0xed | je | mem | `0x1620a8: cmpb $0x0,0x40(%rsp)` | call | 0x1622b6 | fwd |
| Montgomery multiply (allocating wrapper) | +0xfe | jne | mem | `0x1620ba: cmpq $0x0,(%rax)` | call+memory | 0x1620d8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x13a | je | reg/arith | `0x1620f6: cmp $0x1,%r12` | memory | 0x16211c | fwd |
| Montgomery multiply (allocating wrapper) | +0x166 | jne | reg/arith | `0x162123: test %rbx,%rbx` | memory | 0x1622e8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x17a | jne | reg/arith | `0x162137: or %rax,%r14` | memory | 0x16220e | fwd |
| Montgomery multiply (allocating wrapper) | +0x1b7 | je | reg/arith | `0x162174: test %rbx,%rbx` | memory | 0x1621be | fwd |
| Montgomery multiply (allocating wrapper) | +0x1ee | jne | reg/arith | `0x1621ab: cmp %rax,%r13` | memory | 0x162180 | back |
| Montgomery multiply (allocating wrapper) | +0x236 | jne | reg/arith | `0x1621f3: cmp %rax,%r12` | memory | 0x1621c0 | back |
| Montgomery multiply (allocating wrapper) | +0x2a6 | jne | reg/arith | `0x162263: cmp %rax,%r14` | memory | 0x162230 | back |
| Montgomery multiply (allocating wrapper) | +0x2bc | je | reg/arith | `0x162279: test %rbx,%rbx` | arithmetic/control | 0x1622a4 | fwd |
| Montgomery multiply (allocating wrapper) | +0x309 | jne | reg/arith | `0x1622c0: cmp $0x1,%rbx` | memory | 0x16234a | fwd |
| Montgomery multiply (allocating wrapper) | +0x34d | je | mem | `0x162308: cmpb $0x0,0x40(%rsp)` | call | 0x16237c | fwd |
| Montgomery multiply (allocating wrapper) | +0x35f | jne | mem | `0x162316: cmpq $0x0,(%rax)` | call+memory | 0x162339 | fwd |
| Montgomery multiply (allocating wrapper) | +0x3cd | je | reg/arith | `0x162384: cmp $0x1,%rbx` | memory | 0x1623b1 | fwd |
| Montgomery multiply (allocating wrapper) | +0x406 | jne | reg/arith | `0x1623c3: or %rax,%r14` | memory | 0x1624b2 | fwd |
| Montgomery multiply (allocating wrapper) | +0x47a | je | reg/arith | `0x162437: cmp %rbx,%r14` | memory | 0x162508 | fwd |
| Montgomery multiply (allocating wrapper) | +0x490 | je | reg/arith | `0x16244d: test %rax,%rax` | memory | 0x162408 | back |
| Montgomery multiply (allocating wrapper) | +0x4e2 | jne | reg/arith | `0x16249f: cmp %r8,%r12` | arithmetic/control | 0x162460 | back |
| Montgomery multiply (allocating wrapper) | +0x4e7 | jne | reg/arith | `0x1624a4: test $0x1,%bl` | arithmetic/control | 0x162408 | back |
| Montgomery multiply (allocating wrapper) | +0x536 | jne | reg/arith | `0x1624f3: cmp %rax,%rsi` | memory | 0x1624c8 | back |
| Montgomery multiply (allocating wrapper) | +0x5b2 | je | reg/arith | `0x16256f: cmp %rbx,%rdx` | memory | 0x16261a | fwd |
| Montgomery multiply (allocating wrapper) | +0x5c2 | je | mem | `0x16257d: cmp 0x8(%rsp),%r13` | memory | 0x162759 | fwd |
| Montgomery multiply (allocating wrapper) | +0x5f3 | je | reg/arith | `0x1625b0: cmp %r9,%r12` | memory | 0x162733 | fwd |
| Montgomery multiply (allocating wrapper) | +0x620 | jne | reg/arith | `0x1625dd: cmp %r9,%rbx` | memory | 0x1625b0 | back |
| Montgomery multiply (allocating wrapper) | +0x631 | je | mem | `0x1625e9: cmp 0x80(%rsp),%r13` | memory | 0x162550 | back |
| Montgomery multiply (allocating wrapper) | +0x653 | jne | reg/arith | `0x162610: cmp %rax,%rcx` | arithmetic/control | 0x162600 | back |
| Montgomery multiply (allocating wrapper) | +0x66a | je | reg/arith | `0x162627: test %rax,%rax` | memory | 0x16268d | fwd |
| Montgomery multiply (allocating wrapper) | +0x6c4 | jne | reg/arith | `0x162681: cmp %rdx,%r10` | arithmetic/control | 0x16264c | back |
| Montgomery multiply (allocating wrapper) | +0x6c9 | jne | reg/arith | `0x162686: test $0x1,%bl` | arithmetic/control | 0x1626a0 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73a | ja | reg/arith | `0x1626f7: cmp %r14,%r9` | arithmetic/control | 0x162763 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73f | je | reg/arith | `0x1626fc: cmp %rsi,%rbx` | memory | 0x16276c | fwd |
| Montgomery multiply (allocating wrapper) | +0x76c | jne | reg/arith | `0x162728: add $0xfffffffffffffff8,%r10` | arithmetic/control | 0x1626f3 | back |
| Montgomery multiply (allocating wrapper) | +0x7de | je | reg/arith | `0x16279b: test %rbx,%rbx` | memory | 0x1627b7 | fwd |
| Constant-time ladder core | +0x34 | jb | reg/arith | `0x353fa0: sub $0x1,%rax` | memory | 0x354000 | fwd |
| Constant-time ladder core | +0x3b | je | mem | `0x353fa6: cmpq $0x0,(%r9,%rax,8)` | memory | 0x353fa0 | back |
| Constant-time ladder core | +0x51 | jne | reg/arith | `0x353fbe: or %r10,%r11` | memory | 0x353fdc | fwd |
| Constant-time ladder core | +0x6e | jne | reg/arith | `0x353fdc: test $0x1,%al` | call | 0x353ff4 | fwd |
| Constant-time ladder core | +0x8e | jbe | reg/arith | `0x353ffb: cmp %rbx,%r8` | memory | 0x354016 | fwd |
| Constant-time ladder core | +0xf0 | je | mem | `0x35405b: cmpb $0x0,0x30(%rsp)` | call | 0x354098 | fwd |
| Constant-time ladder core | +0xfd | jne | mem | `0x354069: cmpq $0x0,(%rax)` | call+memory | 0x354087 | fwd |
| Constant-time ladder core | +0x134 | je | reg/arith | `0x3540a0: cmp $0x1,%rbx` | memory | 0x3540cf | fwd |
| Constant-time ladder core | +0x17e | jae | reg/arith | `0x3540ea: cmp $0x18,%rcx` | arithmetic/control | 0x354100 | fwd |
| Constant-time ladder core | +0x1b5 | je | reg/arith | `0x354122: cmp %r11,%r9` | arithmetic/control | 0x35418c | fwd |
| Constant-time ladder core | +0x1c0 | jae | reg/arith | `0x35412d: cmp %rsi,%r9` | memory | 0x354156 | fwd |
| Constant-time ladder core | +0x1d0 | jb | reg/arith | `0x35413d: cmp %rsi,%r9` | memory | 0x354165 | fwd |
| Constant-time ladder core | +0x1df | jb | reg/arith | `0x35414c: cmp %rsi,%r9` | arithmetic/control | 0x354176 | fwd |
| Constant-time ladder core | +0x1f3 | jae | reg/arith | `0x354160: cmp %rsi,%r9` | memory | 0x354142 | back |
| Constant-time ladder core | +0x204 | jae | reg/arith | `0x354171: cmp %rsi,%r9` | memory | 0x354151 | back |
| Constant-time ladder core | +0x215 | jb | reg/arith | `0x354182: cmp %rsi,%r9` | arithmetic/control | 0x354112 | back |
| Constant-time ladder core | +0x21f | je | reg/arith | `0x35418c: test %rax,%rax` | memory | 0x3541ca | fwd |
| Constant-time ladder core | +0x240 | je | reg/arith | `0x3541ad: cmp %r8,%rax` | memory | 0x3541ca | fwd |
| Constant-time ladder core | +0x249 | jb | reg/arith | `0x3541b6: cmp %rsi,%r9` | memory | 0x3541a2 | back |
| Constant-time ladder core | +0x258 | jne | reg/arith | `0x3541c5: cmp %r8,%rax` | arithmetic/control | 0x3541b2 | back |
| Constant-time ladder core | +0x261 | jne | reg/arith | `0x3541cd: shr $0x3a,%rax` | arithmetic/control | 0x3545c6 | fwd |
| Constant-time ladder core | +0x2a6 | jo | reg/arith | `0x35420f: mul %rdx` | arithmetic/control | 0x3545d2 | fwd |
| Constant-time ladder core | +0x2eb | je | reg/arith | `0x354258: cmp $0x1,%dl` | arithmetic/control | 0x3545de | fwd |
| Constant-time ladder core | +0x312 | je | reg/arith | `0x354280: cmp $0x1,%al` | arithmetic/control | 0x3545f1 | fwd |
| Constant-time ladder core | +0x34e | je | reg/arith | `0x3542bb: cmp $0x1,%cl` | memory | 0x354604 | fwd |
| Constant-time ladder core | +0x39d | je | mem | `0x354307: cmpq $0x0,0x48(%rsp)` | division | 0x35431c | fwd |
| Constant-time ladder core | +0x3c7 | jo | reg/arith | `0x354334: mul %rdx` | arithmetic/control | 0x35446c | fwd |
| Constant-time ladder core | +0x3e0 | jb | reg/arith | `0x35434d: add %rax,%r8` | arithmetic/control | 0x354355 | fwd |
| Constant-time ladder core | +0x418 | je | reg/arith | `0x354385: cmp $0x1,%dl` | arithmetic/control | 0x354478 | fwd |
| Constant-time ladder core | +0x43f | je | reg/arith | `0x3543ad: cmp $0x1,%al` | arithmetic/control | 0x35448b | fwd |
| Constant-time ladder core | +0x480 | je | reg/arith | `0x3543ed: cmp $0x1,%dl` | arithmetic/control | 0x35449e | fwd |
| Constant-time ladder core | +0x4a5 | je | reg/arith | `0x354412: cmp $0x1,%dl` | memory | 0x3544b1 | fwd |
| Constant-time ladder core | +0x4c4 | jb | reg/arith | `0x354423: adc %rbp,%r15` | memory | 0x35443c | fwd |
| Constant-time ladder core | +0x4ef | je | reg/arith | `0x354451: cmp $0x8,%rcx` | arithmetic/control | 0x3544c4 | fwd |
| Constant-time ladder core | +0x4f4 | jb | reg/arith | `0x354461: cmp $0x9,%esi` | arithmetic/control | 0x3542fa | back |
| Constant-time ladder core | +0x55c | je | reg/arith | `0x3544c9: test %rax,%rax` | call+memory | 0x354542 | fwd |
| Constant-time ladder core | +0x58d | je | mem | `0x3544e3: cmpq $0xffffffffffffffff,0x60(%rsp)` | memory | 0x35456d | fwd |
| Constant-time ladder core | +0x638 | jne | reg/arith | `0x3545a5: cmp %rax,%r13` | memory | 0x35457a | back |
| Constant-time inversion | +0x17 | je | reg/arith | `0x314a94: test %r8,%r8` | memory | 0x314b0a | fwd |
| Constant-time inversion | +0x1f | je | mem | `0x314a9c: testb $0x1,(%rcx)` | arithmetic/control | 0x314b0a | fwd |
| Constant-time inversion | +0x32 | jne | reg/arith | `0x314aae: shr $0x39,%rax` | call+memory | 0x314b0a | fwd |
| Constant-time inversion | +0x63 | je | mem | `0x314ade: cmpb $0x0,0x10(%rsp)` | call | 0x314b27 | fwd |
| Constant-time inversion | +0x70 | jne | mem | `0x314aec: cmpq $0x0,(%rax)` | call+memory | 0x314b0a | fwd |
| Constant-time inversion | +0xb3 | je | reg/arith | `0x314b2f: cmp $0x1,%rbx` | memory | 0x314b50 | fwd |
| Constant-time inversion | +0x10f | je | mem | `0x314b8a: cmpb $0x0,0x10(%rsp)` | call | 0x314c0e | fwd |
| Constant-time inversion | +0x11c | jne | mem | `0x314b98: cmpq $0x0,(%rax)` | call+memory | 0x314bb6 | fwd |
| Constant-time inversion | +0x176 | jne | reg/arith | `0x314bf3: cmp %rax,%rbx` | memory | 0x314bc0 | back |
| Constant-time inversion | +0x19a | je | reg/arith | `0x314c16: cmp $0x1,%rbx` | memory | 0x314c37 | fwd |
| Constant-time inversion | +0x200 | je | mem | `0x314c7b: cmpb $0x0,0x10(%rsp)` | call | 0x314cfc | fwd |
| Constant-time inversion | +0x20d | jne | mem | `0x314c89: cmpq $0x0,(%rax)` | call+memory | 0x314ca7 | fwd |
| Constant-time inversion | +0x267 | jne | reg/arith | `0x314ce4: cmp %rax,%rsi` | memory | 0x314cb1 | back |
| Constant-time inversion | +0x291 | je | mem | `0x314d04: cmpq $0x1,(%rsp)` | memory | 0x314d3c | fwd |
| Constant-time inversion | +0x2f0 | je | mem | `0x314d6b: cmpb $0x0,0x10(%rsp)` | call | 0x314e20 | fwd |
| Constant-time inversion | +0x301 | jne | mem | `0x314d7d: cmpq $0x0,(%rax)` | call+memory | 0x314d9b | fwd |
| Constant-time inversion | +0x33f | jne | reg/arith | `0x314dbd: or %cl,%dl` | memory | 0x314dff | fwd |
| Constant-time inversion | +0x379 | jne | reg/arith | `0x314df6: cmp %rax,%rsi` | memory | 0x314dcb | back |
| Constant-time inversion | +0x382 | je | reg/arith | `0x314dff: test %rax,%rax` | memory | 0x314ca7 | back |
| Constant-time inversion | +0x3b2 | je | mem | `0x314e2d: cmpq $0x1,(%rsp)` | memory | 0x314e5c | fwd |
| Constant-time inversion | +0x408 | je | mem | `0x314e83: cmpb $0x0,0x10(%rsp)` | call | 0x314f44 | fwd |
| Constant-time inversion | +0x419 | jne | mem | `0x314e95: cmpq $0x0,(%rax)` | call+memory | 0x314eb3 | fwd |
| Constant-time inversion | +0x460 | jne | reg/arith | `0x314ede: or %cl,%al` | memory | 0x314f1c | fwd |
| Constant-time inversion | +0x49a | jne | reg/arith | `0x314f17: cmp %rax,%rsi` | memory | 0x314eec | back |
| Constant-time inversion | +0x4a1 | je | mem | `0x314f1c: cmpq $0x0,(%rsp)` | memory | 0x314f36 | fwd |
| Constant-time inversion | +0x4d0 | je | reg/arith | `0x314f4c: cmp $0x1,%rbx` | memory | 0x314f70 | fwd |
| Constant-time inversion | +0x51c | je | mem | `0x314f97: cmpb $0x0,0x10(%rsp)` | call | 0x314fd1 | fwd |
| Constant-time inversion | +0x529 | jne | mem | `0x314fa5: cmpq $0x0,(%rax)` | call+memory | 0x314fc3 | fwd |
| Constant-time inversion | +0x55f | je | reg/arith | `0x314fdb: cmp $0x1,%rbx` | memory | 0x315003 | fwd |
| Constant-time inversion | +0x5b1 | je | reg/arith | `0x31502d: cmp $0xffffffffffffffff,%rax` | call+memory | 0x3155aa | fwd |
| Constant-time inversion | +0x5f8 | je | reg/arith | `0x315074: cmp $0xffffffffffffffff,%rax` | call+memory | 0x3155b8 | fwd |
| Constant-time inversion | +0x63f | je | reg/arith | `0x3150bb: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e04 | fwd |
| Constant-time inversion | +0x686 | je | reg/arith | `0x315102: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e12 | fwd |
| Constant-time inversion | +0x6ce | je | reg/arith | `0x31514a: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e20 | fwd |
| Constant-time inversion | +0x716 | je | reg/arith | `0x315192: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e2e | fwd |
| Constant-time inversion | +0x75e | je | reg/arith | `0x3151da: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e3c | fwd |
| Constant-time inversion | +0x7a3 | je | reg/arith | `0x31521f: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e4a | fwd |
| Constant-time inversion | +0x7e8 | je | reg/arith | `0x315264: cmp $0xffffffffffffffff,%rax` | call+memory | 0x316e58 | fwd |
| Constant-time inversion | +0x82d | je | reg/arith | `0x3152a9: cmp $0xffffffffffffffff,%rax` | call+memory | 0x317109 | fwd |
| Constant-time inversion | +0x873 | je | reg/arith | `0x3152ef: cmp $0xffffffffffffffff,%rax` | memory | 0x317114 | fwd |
| Constant-time inversion | +0xbe8 | je | mem | `0x315650: cmp 0x2b0(%rsp),%rdx` | memory | 0x316e66 | fwd |
| Constant-time inversion | +0xca3 | je | mem | `0x31571a: cmpq $0x0,0x148(%rsp)` | memory | 0x31577c | fwd |
| Constant-time inversion | +0xce2 | je | reg/arith | `0x31575e: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x31577e | fwd |
| Constant-time inversion | +0xce7 | jae | reg/arith | `0x315764: cmp %rbx,%rcx` | memory | 0x315770 | fwd |
| Constant-time inversion | +0xcf5 | jb | reg/arith | `0x315772: cmp %rbx,%rcx` | arithmetic/control | 0x315733 | back |
| Constant-time inversion | +0xd07 | je | mem | `0x31577e: cmpq $0x0,0x140(%rsp)` | memory | 0x3157e3 | fwd |
| Constant-time inversion | +0xd45 | je | reg/arith | `0x3157c1: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x3157e3 | fwd |
| Constant-time inversion | +0xd4a | jae | reg/arith | `0x3157c7: cmp %rbx,%rcx` | memory | 0x3157d7 | fwd |
| Constant-time inversion | +0xd5c | jb | reg/arith | `0x3157d9: cmp %rbx,%rcx` | arithmetic/control | 0x315798 | back |
| Constant-time inversion | +0xdb3 | je | mem | `0x31582a: cmpq $0x0,0x130(%rsp)` | memory | 0x315922 | fwd |
| Constant-time inversion | +0xdc2 | je | mem | `0x315839: cmpq $0x0,0x270(%rsp)` | memory | 0x3158ec | fwd |
| Constant-time inversion | +0xe1b | je | reg/arith | `0x315897: add $0xfffffffffffffffe,%r8` | memory | 0x3158db | fwd |
| Constant-time inversion | +0xe2c | jae | reg/arith | `0x3158a9: cmp %rbx,%rdi` | memory | 0x3158b9 | fwd |
| Constant-time inversion | +0xe55 | jb | reg/arith | `0x3158d2: cmp %rbx,%rcx` | arithmetic/control | 0x31586e | back |
| Constant-time inversion | +0xe63 | je | mem | `0x3158db: testb $0x1,0x250(%rsp)` | memory | 0x315922 | fwd |
| Constant-time inversion | +0xe8f | jae | reg/arith | `0x31590c: cmp %rbx,%rdi` | memory | 0x315918 | fwd |
| Constant-time inversion | +0xeab | je | mem | `0x315922: cmpq $0x0,0x150(%rsp)` | memory | 0x315a35 | fwd |
| Constant-time inversion | +0xeba | je | mem | `0x315931: cmpq $0x0,0x268(%rsp)` | memory | 0x3159f3 | fwd |
| Constant-time inversion | +0xf17 | je | reg/arith | `0x315993: add $0xfffffffffffffffe,%r8` | memory | 0x3159e2 | fwd |
| Constant-time inversion | +0xf2e | jae | mem | `0x3159a6: cmp 0x148(%rsp),%rdi` | memory | 0x3159bb | fwd |
| Constant-time inversion | +0xf5c | jb | mem | `0x3159d4: cmp 0x148(%rsp),%rcx` | arithmetic/control | 0x31596a | back |
| Constant-time inversion | +0xf6a | je | mem | `0x3159e2: testb $0x1,0x248(%rsp)` | memory | 0x315a35 | fwd |
| Constant-time inversion | +0xf9b | jae | mem | `0x315a13: cmp 0x148(%rsp),%rdi` | memory | 0x315a2b | fwd |
| Constant-time inversion | +0x1034 | je | reg/arith | `0x315ab0: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x315af8 | fwd |
| Constant-time inversion | +0x1039 | jae | reg/arith | `0x315ab6: cmp %rbx,%rcx` | memory | 0x315ac2 | fwd |
| Constant-time inversion | +0x104c | jae | mem | `0x315ac4: cmp 0x130(%rsp),%rcx` | memory | 0x315adc | fwd |
| Constant-time inversion | +0x1072 | jb | mem | `0x315aea: cmp 0x150(%rsp),%rcx` | arithmetic/control | 0x315a8f | back |
| Constant-time inversion | +0x1081 | je | mem | `0x315af8: cmpq $0x0,0x130(%rsp)` | memory | 0x315bf9 | fwd |
| Constant-time inversion | +0x1090 | je | mem | `0x315b07: cmpq $0x0,0x270(%rsp)` | memory | 0x315bbf | fwd |
| Constant-time inversion | +0x10ee | je | reg/arith | `0x315b6a: add $0xfffffffffffffffe,%r8` | memory | 0x315bae | fwd |
| Constant-time inversion | +0x10ff | jae | reg/arith | `0x315b7c: cmp %rbx,%rdi` | memory | 0x315b8c | fwd |
| Constant-time inversion | +0x1128 | jb | reg/arith | `0x315ba5: cmp %rbx,%rcx` | arithmetic/control | 0x315b41 | back |
| Constant-time inversion | +0x1136 | je | mem | `0x315bae: testb $0x1,0x250(%rsp)` | memory | 0x315bf9 | fwd |
| Constant-time inversion | +0x1162 | jae | reg/arith | `0x315bdf: cmp %rbx,%rdi` | memory | 0x315bef | fwd |
| Constant-time inversion | +0x1182 | je | mem | `0x315bf9: cmpq $0x0,0x150(%rsp)` | memory | 0x315d0c | fwd |
| Constant-time inversion | +0x1191 | je | mem | `0x315c08: cmpq $0x0,0x268(%rsp)` | memory | 0x315cca | fwd |
| Constant-time inversion | +0x11ee | je | reg/arith | `0x315c6a: add $0xfffffffffffffffe,%r8` | memory | 0x315cb9 | fwd |
| Constant-time inversion | +0x1205 | jae | mem | `0x315c7d: cmp 0x140(%rsp),%rdi` | memory | 0x315c92 | fwd |
| Constant-time inversion | +0x1233 | jb | mem | `0x315cab: cmp 0x140(%rsp),%rcx` | arithmetic/control | 0x315c41 | back |
| Constant-time inversion | +0x1241 | je | mem | `0x315cb9: testb $0x1,0x248(%rsp)` | memory | 0x315d0c | fwd |
| Constant-time inversion | +0x1272 | jae | mem | `0x315cea: cmp 0x140(%rsp),%rdi` | memory | 0x315d02 | fwd |
| Constant-time inversion | +0x12f3 | je | reg/arith | `0x315d6f: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x315dbb | fwd |
| Constant-time inversion | +0x12f8 | jae | reg/arith | `0x315d75: cmp %rbx,%rcx` | memory | 0x315d85 | fwd |
| Constant-time inversion | +0x130f | jae | mem | `0x315d87: cmp 0x130(%rsp),%rcx` | memory | 0x315d9f | fwd |
| Constant-time inversion | +0x1335 | jb | mem | `0x315dad: cmp 0x150(%rsp),%rcx` | arithmetic/control | 0x315d4e | back |
| Constant-time inversion | +0x1344 | je | mem | `0x315dbb: cmpq $0x0,0x80(%rsp)` | memory | 0x315dd3 | fwd |
| Constant-time inversion | +0x136b | je | mem | `0x315de2: cmpq $0x0,0x118(%rsp)` | memory | 0x315f03 | fwd |
| Constant-time inversion | +0x137a | je | mem | `0x315df1: cmpq $0x0,0x198(%rsp)` | memory | 0x315ec7 | fwd |
| Constant-time inversion | +0x13db | je | reg/arith | `0x315e57: add $0xfffffffffffffffe,%r8` | memory | 0x315eb3 | fwd |
| Constant-time inversion | +0x13f5 | jae | mem | `0x315e6d: cmp 0x80(%rsp),%rdi` | memory | 0x315e85 | fwd |
| Constant-time inversion | +0x1429 | jb | mem | `0x315ea1: cmp 0x80(%rsp),%rcx` | arithmetic/control | 0x315e28 | back |
| Constant-time inversion | +0x143b | je | mem | `0x315eb3: testb $0x1,0x180(%rsp)` | memory | 0x315f03 | fwd |
| Constant-time inversion | +0x146c | jae | mem | `0x315ee4: cmp 0x80(%rsp),%rdi` | memory | 0x315ef9 | fwd |
| Constant-time inversion | +0x148c | je | mem | `0x315f03: cmpq $0x0,0x188(%rsp)` | memory | 0x315f67 | fwd |
| Constant-time inversion | +0x14c3 | je | reg/arith | `0x315f3f: add $0xfffffffffffffff8,%rax` | memory | 0x315f67 | fwd |
| Constant-time inversion | +0x14cd | jae | mem | `0x315f45: cmp 0x80(%rsp),%rcx` | memory | 0x315f5a | fwd |
| Constant-time inversion | +0x14e0 | jb | mem | `0x315f5c: cmp (%rsp),%rcx` | arithmetic/control | 0x315f1c | back |
| Constant-time inversion | +0x14f3 | ja | mem | `0x315f6f: cmp %rax,(%rsp)` | arithmetic/control | 0x3172c5 | fwd |
| Constant-time inversion | +0x14f9 | jae | unknown | `?` | memory | 0x31737f | fwd |
| Constant-time inversion | +0x1505 | je | mem | `0x315f7f: cmpq $0x0,0x28(%rsp)` | memory | 0x316054 | fwd |
| Constant-time inversion | +0x1520 | jne | mem | `0x315f98: testb $0x8,0xa0(%rsp)` | memory | 0x315fc3 | fwd |
| Constant-time inversion | +0x152e | jae | mem | `0x315faa: cmp (%rsp),%rax` | memory | 0x315fcd | fwd |
| Constant-time inversion | +0x156e | je | mem | `0x315fe5: cmpq $0x0,0xa0(%rsp)` | memory | 0x316054 | fwd |
| Constant-time inversion | +0x159c | je | mem | `0x316017: cmp 0x30(%rsp),%rax` | memory | 0x316054 | fwd |
| Constant-time inversion | +0x15a9 | jae | mem | `0x316025: cmp (%rsp),%rdi` | memory | 0x316036 | fwd |
| Constant-time inversion | +0x15ce | jb | mem | `0x31604a: cmp (%rsp),%rcx` | arithmetic/control | 0x315ffd | back |
| Constant-time inversion | +0x15dd | je | mem | `0x316054: cmpq $0x0,0x118(%rsp)` | memory | 0x316123 | fwd |
| Constant-time inversion | +0x15ec | je | mem | `0x316063: cmpq $0x0,0x198(%rsp)` | memory | 0x3160f7 | fwd |
| Constant-time inversion | +0x1627 | je | mem | `0x31609f: cmp 0x1b0(%rsp),%rdx` | memory | 0x3160e3 | fwd |
| Constant-time inversion | +0x1634 | jae | mem | `0x3160af: cmp 0x28(%rsp),%rdx` | memory | 0x3160c1 | fwd |
| Constant-time inversion | +0x165d | jb | mem | `0x3160d8: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x31607b | back |
| Constant-time inversion | +0x166b | je | mem | `0x3160e3: testb $0x1,0x180(%rsp)` | arithmetic/control | 0x316123 | fwd |
| Constant-time inversion | +0x1683 | jae | mem | `0x3160fe: cmp 0x28(%rsp),%rax` | memory | 0x316110 | fwd |
| Constant-time inversion | +0x16a9 | je | mem | `0x316123: cmpq $0x0,0x28(%rsp)` | memory | 0x316192 | fwd |
| Constant-time inversion | +0x16e5 | je | reg/arith | `0x316161: add $0xfffffffffffffff8,%rax` | memory | 0x31618d | fwd |
| Constant-time inversion | +0x16ef | jae | mem | `0x316167: cmp 0x80(%rsp),%rcx` | memory | 0x31617c | fwd |
| Constant-time inversion | +0x1706 | jb | mem | `0x31617e: cmp 0x88(%rsp),%rcx` | arithmetic/control | 0x316139 | back |
| Constant-time inversion | +0x171a | je | mem | `0x316194: cmpq $0x0,0x68(%rsp)` | memory | 0x31620b | fwd |
| Constant-time inversion | +0x175c | je | reg/arith | `0x3161d8: add $0xfffffffffffffff8,%rax` | memory | 0x3161fb | fwd |
| Constant-time inversion | +0x1762 | jae | mem | `0x3161de: cmp (%rsp),%rcx` | memory | 0x3161ed | fwd |
| Constant-time inversion | +0x1774 | jb | mem | `0x3161ef: cmp 0x28(%rsp),%rcx` | arithmetic/control | 0x3161ab | back |
| Constant-time inversion | +0x17a3 | je | mem | `0x31621a: cmpq $0x0,0x110(%rsp)` | memory | 0x316330 | fwd |
| Constant-time inversion | +0x17b2 | je | mem | `0x316229: cmpq $0x0,0x190(%rsp)` | memory | 0x3162f4 | fwd |
| Constant-time inversion | +0x1812 | je | reg/arith | `0x31628e: add $0xfffffffffffffffe,%r8` | memory | 0x3162e0 | fwd |
| Constant-time inversion | +0x1829 | jae | mem | `0x3162a4: cmp 0x68(%rsp),%rdi` | memory | 0x3162b9 | fwd |
| Constant-time inversion | +0x185a | jb | mem | `0x3162d5: cmp 0x68(%rsp),%rcx` | arithmetic/control | 0x31625f | back |
| Constant-time inversion | +0x1868 | je | mem | `0x3162e0: testb $0x1,0x178(%rsp)` | memory | 0x316330 | fwd |
| Constant-time inversion | +0x1896 | jae | mem | `0x316311: cmp 0x68(%rsp),%rdi` | memory | 0x316326 | fwd |
| Constant-time inversion | +0x18e5 | je | reg/arith | `0x316361: add $0xfffffffffffffff8,%rax` | memory | 0x316389 | fwd |
| Constant-time inversion | +0x18ec | jae | mem | `0x316367: cmp 0x68(%rsp),%rcx` | memory | 0x31637c | fwd |
| Constant-time inversion | +0x1902 | jb | mem | `0x31637e: cmp (%rsp),%rcx` | arithmetic/control | 0x31633e | back |
| Constant-time inversion | +0x190f | je | mem | `0x316389: cmpq $0x0,0x28(%rsp)` | memory | 0x31645e | fwd |
| Constant-time inversion | +0x192a | jne | mem | `0x3163a2: testb $0x8,0xa0(%rsp)` | memory | 0x3163cd | fwd |
| Constant-time inversion | +0x1938 | jae | mem | `0x3163b4: cmp (%rsp),%rax` | memory | 0x3163d7 | fwd |
| Constant-time inversion | +0x1978 | je | mem | `0x3163ef: cmpq $0x0,0xa0(%rsp)` | memory | 0x31645e | fwd |
| Constant-time inversion | +0x19a6 | je | mem | `0x316421: cmp 0x30(%rsp),%rax` | memory | 0x31645e | fwd |
| Constant-time inversion | +0x19b3 | jae | mem | `0x31642f: cmp (%rsp),%rdi` | memory | 0x316440 | fwd |
| Constant-time inversion | +0x19d8 | jb | mem | `0x316454: cmp (%rsp),%rcx` | arithmetic/control | 0x316407 | back |
| Constant-time inversion | +0x19e7 | je | mem | `0x31645e: cmpq $0x0,0x110(%rsp)` | memory | 0x31652d | fwd |
| Constant-time inversion | +0x19f6 | je | mem | `0x31646d: cmpq $0x0,0x190(%rsp)` | memory | 0x316501 | fwd |
| Constant-time inversion | +0x1a31 | je | mem | `0x3164a9: cmp 0x1a8(%rsp),%rdx` | memory | 0x3164ed | fwd |
| Constant-time inversion | +0x1a3e | jae | mem | `0x3164b9: cmp 0x28(%rsp),%rdx` | memory | 0x3164cb | fwd |
| Constant-time inversion | +0x1a67 | jb | mem | `0x3164e2: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x316485 | back |
| Constant-time inversion | +0x1a75 | je | mem | `0x3164ed: testb $0x1,0x178(%rsp)` | arithmetic/control | 0x31652d | fwd |
| Constant-time inversion | +0x1a8d | jae | mem | `0x316508: cmp 0x28(%rsp),%rax` | memory | 0x31651a | fwd |
| Constant-time inversion | +0x1ad8 | je | mem | `0x31654f: cmpq $0x0,0x1f8(%rsp)` | memory | 0x3165e6 | fwd |
| Constant-time inversion | +0x1b27 | je | reg/arith | `0x3165a3: add $0xfffffffffffffff8,%rax` | memory | 0x3165e6 | fwd |
| Constant-time inversion | +0x1b31 | jae | mem | `0x3165a9: cmp 0x80(%rsp),%rcx` | memory | 0x3165be | fwd |
| Constant-time inversion | +0x1b48 | jae | mem | `0x3165c0: cmp 0x118(%rsp),%rcx` | memory | 0x3165d5 | fwd |
| Constant-time inversion | +0x1b60 | jb | mem | `0x3165d8: cmp 0x110(%rsp),%rcx` | arithmetic/control | 0x316572 | back |
| Constant-time inversion | +0x1b6f | je | mem | `0x3165e6: cmpq $0x0,0x88(%rsp)` | memory | 0x3165fe | fwd |
| Constant-time inversion | +0x1b96 | je | mem | `0x31660d: cmpq $0x0,0x118(%rsp)` | memory | 0x31672e | fwd |
| Constant-time inversion | +0x1ba5 | je | mem | `0x31661c: cmpq $0x0,0x198(%rsp)` | memory | 0x3166f2 | fwd |
| Constant-time inversion | +0x1c06 | je | reg/arith | `0x316682: add $0xfffffffffffffffe,%r8` | memory | 0x3166de | fwd |
| Constant-time inversion | +0x1c20 | jae | mem | `0x316698: cmp 0x88(%rsp),%rdi` | memory | 0x3166b0 | fwd |
| Constant-time inversion | +0x1c54 | jb | mem | `0x3166cc: cmp 0x88(%rsp),%rcx` | arithmetic/control | 0x316653 | back |
| Constant-time inversion | +0x1c66 | je | mem | `0x3166de: testb $0x1,0x180(%rsp)` | memory | 0x31672e | fwd |
| Constant-time inversion | +0x1c97 | jae | mem | `0x31670f: cmp 0x88(%rsp),%rdi` | memory | 0x316724 | fwd |
| Constant-time inversion | +0x1ce3 | je | reg/arith | `0x31675f: add $0xfffffffffffffff8,%rax` | memory | 0x316787 | fwd |
| Constant-time inversion | +0x1ced | jae | mem | `0x316765: cmp 0x88(%rsp),%rcx` | memory | 0x31677a | fwd |
| Constant-time inversion | +0x1d00 | jb | mem | `0x31677c: cmp (%rsp),%rcx` | arithmetic/control | 0x31673c | back |
| Constant-time inversion | +0x1d0d | je | mem | `0x316787: cmpq $0x0,0x28(%rsp)` | memory | 0x31685c | fwd |
| Constant-time inversion | +0x1d28 | jne | mem | `0x3167a0: testb $0x8,0xa0(%rsp)` | memory | 0x3167cb | fwd |
| Constant-time inversion | +0x1d36 | jae | mem | `0x3167b2: cmp (%rsp),%rax` | memory | 0x3167d5 | fwd |
| Constant-time inversion | +0x1d76 | je | mem | `0x3167ed: cmpq $0x0,0xa0(%rsp)` | memory | 0x31685c | fwd |
| Constant-time inversion | +0x1da4 | je | mem | `0x31681f: cmp 0x30(%rsp),%rax` | memory | 0x31685c | fwd |
| Constant-time inversion | +0x1db1 | jae | mem | `0x31682d: cmp (%rsp),%rdi` | memory | 0x31683e | fwd |
| Constant-time inversion | +0x1dd6 | jb | mem | `0x316852: cmp (%rsp),%rcx` | arithmetic/control | 0x316805 | back |
| Constant-time inversion | +0x1de5 | je | mem | `0x31685c: cmpq $0x0,0x118(%rsp)` | memory | 0x31692b | fwd |
| Constant-time inversion | +0x1df4 | je | mem | `0x31686b: cmpq $0x0,0x198(%rsp)` | memory | 0x3168ff | fwd |
| Constant-time inversion | +0x1e2f | je | mem | `0x3168a7: cmp 0x1b0(%rsp),%rdx` | memory | 0x3168eb | fwd |
| Constant-time inversion | +0x1e3c | jae | mem | `0x3168b7: cmp 0x28(%rsp),%rdx` | memory | 0x3168c9 | fwd |
| Constant-time inversion | +0x1e65 | jb | mem | `0x3168e0: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x316883 | back |
| Constant-time inversion | +0x1e73 | je | mem | `0x3168eb: testb $0x1,0x180(%rsp)` | arithmetic/control | 0x31692b | fwd |
| Constant-time inversion | +0x1e8b | jae | mem | `0x316906: cmp 0x28(%rsp),%rax` | memory | 0x316918 | fwd |
| Constant-time inversion | +0x1eb1 | je | mem | `0x31692b: cmpq $0x0,0x28(%rsp)` | memory | 0x31699a | fwd |
| Constant-time inversion | +0x1eed | je | reg/arith | `0x316969: add $0xfffffffffffffff8,%rax` | memory | 0x316995 | fwd |
| Constant-time inversion | +0x1ef7 | jae | mem | `0x31696f: cmp 0x88(%rsp),%rcx` | memory | 0x316984 | fwd |
| Constant-time inversion | +0x1f0e | jb | mem | `0x316986: cmp 0x80(%rsp),%rcx` | arithmetic/control | 0x316941 | back |
| Constant-time inversion | +0x1f22 | je | mem | `0x31699c: cmpq $0x0,0x68(%rsp)` | memory | 0x316a13 | fwd |
| Constant-time inversion | +0x1f64 | je | reg/arith | `0x3169e0: add $0xfffffffffffffff8,%rax` | memory | 0x316a03 | fwd |
| Constant-time inversion | +0x1f6a | jae | mem | `0x3169e6: cmp (%rsp),%rcx` | memory | 0x3169f5 | fwd |
| Constant-time inversion | +0x1f7c | jb | mem | `0x3169f7: cmp 0x28(%rsp),%rcx` | arithmetic/control | 0x3169b3 | back |
| Constant-time inversion | +0x1fab | je | mem | `0x316a22: cmpq $0x0,0x110(%rsp)` | memory | 0x316b38 | fwd |
| Constant-time inversion | +0x1fba | je | mem | `0x316a31: cmpq $0x0,0x190(%rsp)` | memory | 0x316afc | fwd |
| Constant-time inversion | +0x201a | je | reg/arith | `0x316a96: add $0xfffffffffffffffe,%r8` | memory | 0x316ae8 | fwd |
| Constant-time inversion | +0x2031 | jae | mem | `0x316aac: cmp 0x68(%rsp),%rdi` | memory | 0x316ac1 | fwd |
| Constant-time inversion | +0x2062 | jb | mem | `0x316add: cmp 0x68(%rsp),%rcx` | arithmetic/control | 0x316a67 | back |
| Constant-time inversion | +0x2070 | je | mem | `0x316ae8: testb $0x1,0x178(%rsp)` | memory | 0x316b38 | fwd |
| Constant-time inversion | +0x209e | jae | mem | `0x316b19: cmp 0x68(%rsp),%rdi` | memory | 0x316b2e | fwd |
| Constant-time inversion | +0x20ed | je | reg/arith | `0x316b69: add $0xfffffffffffffff8,%rax` | memory | 0x316b91 | fwd |
| Constant-time inversion | +0x20f4 | jae | mem | `0x316b6f: cmp 0x68(%rsp),%rcx` | memory | 0x316b84 | fwd |
| Constant-time inversion | +0x210a | jb | mem | `0x316b86: cmp (%rsp),%rcx` | arithmetic/control | 0x316b46 | back |
| Constant-time inversion | +0x2117 | je | mem | `0x316b91: cmpq $0x0,0x28(%rsp)` | memory | 0x316c66 | fwd |
| Constant-time inversion | +0x2132 | jne | mem | `0x316baa: testb $0x8,0xa0(%rsp)` | memory | 0x316bd5 | fwd |
| Constant-time inversion | +0x2140 | jae | mem | `0x316bbc: cmp (%rsp),%rax` | memory | 0x316bdf | fwd |
| Constant-time inversion | +0x2180 | je | mem | `0x316bf7: cmpq $0x0,0xa0(%rsp)` | memory | 0x316c66 | fwd |
| Constant-time inversion | +0x21ae | je | mem | `0x316c29: cmp 0x30(%rsp),%rax` | memory | 0x316c66 | fwd |
| Constant-time inversion | +0x21bb | jae | mem | `0x316c37: cmp (%rsp),%rdi` | memory | 0x316c48 | fwd |
| Constant-time inversion | +0x21e0 | jb | mem | `0x316c5c: cmp (%rsp),%rcx` | arithmetic/control | 0x316c0f | back |
| Constant-time inversion | +0x21ef | je | mem | `0x316c66: cmpq $0x0,0x110(%rsp)` | memory | 0x316d35 | fwd |
| Constant-time inversion | +0x21fe | je | mem | `0x316c75: cmpq $0x0,0x190(%rsp)` | memory | 0x316d09 | fwd |
| Constant-time inversion | +0x2239 | je | mem | `0x316cb1: cmp 0x1a8(%rsp),%rdx` | memory | 0x316cf5 | fwd |
| Constant-time inversion | +0x2246 | jae | mem | `0x316cc1: cmp 0x28(%rsp),%rdx` | memory | 0x316cd3 | fwd |
| Constant-time inversion | +0x226f | jb | mem | `0x316cea: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x316c8d | back |
| Constant-time inversion | +0x227d | je | mem | `0x316cf5: testb $0x1,0x178(%rsp)` | arithmetic/control | 0x316d35 | fwd |
| Constant-time inversion | +0x2295 | jae | mem | `0x316d10: cmp 0x28(%rsp),%rax` | memory | 0x316d22 | fwd |
| Constant-time inversion | +0x22fa | je | reg/arith | `0x316d77: test %rax,%rax` | memory | 0x3155c6 | back |
| Constant-time inversion | +0x2341 | je | reg/arith | `0x316dbd: add $0xfffffffffffffff8,%rax` | memory | 0x3155c6 | back |
| Constant-time inversion | +0x234f | jae | mem | `0x316dc7: cmp 0x88(%rsp),%rcx` | memory | 0x316ddc | fwd |
| Constant-time inversion | +0x2366 | jae | mem | `0x316dde: cmp 0x118(%rsp),%rcx` | memory | 0x316df3 | fwd |
| Constant-time inversion | +0x237e | jb | mem | `0x316df6: cmp 0x110(%rsp),%rcx` | arithmetic/control | 0x316d8c | back |
| Constant-time inversion | +0x23f1 | je | reg/arith | `0x316e6d: cmp $0x1,%rbx` | memory | 0x316f01 | fwd |
| Constant-time inversion | +0x240b | jb | reg/arith | `0x316e87: cmp $0x18,%rdx` | memory | 0x316ef0 | fwd |
| Constant-time inversion | +0x2457 | jne | reg/arith | `0x316ed4: cmp %rcx,%rdx` | arithmetic/control | 0x316eba | back |
| Constant-time inversion | +0x246e | je | reg/arith | `0x316eeb: cmp %rdx,%rsi` | memory | 0x316f01 | fwd |
| Constant-time inversion | +0x247f | jne | mem | `0x316ef7: cmp 0x2b8(%rsp),%rax` | memory | 0x316ef0 | back |
| Constant-time inversion | +0x24e8 | je | reg/arith | `0x316f64: cmp $0xffffffffffffffff,%rax` | memory | 0x31711f | fwd |
| Constant-time inversion | +0x2505 | jne | mem | `0x316f7d: cmp 0x138(%rsp),%rdi` | memory | 0x317365 | fwd |
| Constant-time inversion | +0x2653 | je | reg/arith | `0x3170d0: test %r12,%r12` | memory | 0x3172a3 | fwd |
| Constant-time inversion | +0x2666 | je | mem | `0x3170e1: cmpq $0x0,(%rsp)` | memory | 0x314b12 | back |
| Constant-time inversion | +0x280e | jne | reg/arith | `0x31728b: cmp %rax,%rsi` | memory | 0x317257 | back |
| Constant-time inversion | +0x2a6e | je | mem | `0x3174e9: cmpq $0x0,(%rsp)` | memory | 0x317561 | fwd |
| ECDSA scalar ladder (driver) | +0x23 | je | reg/arith | `0x3d5250: test %rcx,%rcx` | memory | 0x3d52c4 | fwd |
| ECDSA scalar ladder (driver) | +0x33 | je | reg/arith | `0x3d5260: test %rax,%rax` | memory | 0x3d52b8 | fwd |
| ECDSA scalar ladder (driver) | +0x3f | jne | mem | `0x3d526c: cmp (%r15),%rcx` | memory | 0x3d52bf | fwd |
| ECDSA scalar ladder (driver) | +0x47 | je | reg/arith | `0x3d5275: test %ecx,%ecx` | memory | 0x3d5285 | fwd |
| ECDSA scalar ladder (driver) | +0x4f | je | reg/arith | `0x3d527d: test %edx,%edx` | arithmetic/control | 0x3d5285 | fwd |
| ECDSA scalar ladder (driver) | +0x53 | jne | reg/arith | `0x3d5281: cmp %edx,%ecx` | call | 0x3d52bf | fwd |
| ECDSA scalar ladder (driver) | +0x5f | je | reg/arith | `0x3d528d: test %eax,%eax` | memory | 0x3d52c4 | fwd |
| ECDSA scalar ladder (driver) | +0x6c | je | reg/arith | `0x3d5299: test %rax,%rax` | memory | 0x3d53f2 | fwd |
| ECDSA scalar ladder (driver) | +0x76 | je | mem | `0x3d52a2: cmp (%r12),%rcx` | memory | 0x3d56c1 | fwd |
| ECDSA scalar ladder (driver) | +0xa2 | je | reg/arith | `0x3d52cf: test %rcx,%rcx` | memory | 0x3d53d0 | fwd |
| ECDSA scalar ladder (driver) | +0xc3 | je | reg/arith | `0x3d52f0: cmp %rdx,%rcx` | memory | 0x3d53d0 | fwd |
| ECDSA scalar ladder (driver) | +0xd2 | je | mem | `0x3d52f9: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x3d52f0 | back |
| ECDSA scalar ladder (driver) | +0xe2 | je | reg/arith | `0x3d530f: test %rcx,%rcx` | memory | 0x3d53d0 | fwd |
| ECDSA scalar ladder (driver) | +0x103 | je | reg/arith | `0x3d5330: cmp %rdx,%rcx` | memory | 0x3d53d0 | fwd |
| ECDSA scalar ladder (driver) | +0x112 | je | mem | `0x3d5339: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x3d5330 | back |
| ECDSA scalar ladder (driver) | +0x120 | je | reg/arith | `0x3d534d: test %r13,%r13` | memory | 0x3d53e9 | fwd |
| ECDSA scalar ladder (driver) | +0x12f | je | mem | `0x3d535a: cmpq $0x0,0x50(%rax)` | memory | 0x3d5400 | fwd |
| ECDSA scalar ladder (driver) | +0x14f | je | reg/arith | `0x3d537c: test %rax,%rax` | memory | 0x3d53cb | fwd |
| ECDSA scalar ladder (driver) | +0x16a | je | reg/arith | `0x3d5397: test %rax,%rax` | call | 0x3d53a5 | fwd |
| ECDSA scalar ladder (driver) | +0x173 | jne | reg/arith | `0x3d53a1: test %eax,%eax` | call+memory | 0x3d5418 | fwd |
| ECDSA scalar ladder (driver) | +0x1e2 | je | reg/arith | `0x3d540f: test %r13,%r13` | memory | 0x3d559a | fwd |
| ECDSA scalar ladder (driver) | +0x1f1 | je | mem | `0x3d541c: cmpq $0x0,0x50(%rax)` | memory | 0x3d5591 | fwd |
| ECDSA scalar ladder (driver) | +0x216 | je | reg/arith | `0x3d5443: test %rax,%rax` | memory | 0x3d55ce | fwd |
| ECDSA scalar ladder (driver) | +0x235 | je | reg/arith | `0x3d5462: test %rax,%rax` | call | 0x3d55a8 | fwd |
| ECDSA scalar ladder (driver) | +0x242 | je | reg/arith | `0x3d5470: test %eax,%eax` | memory | 0x3d55a8 | fwd |
| ECDSA scalar ladder (driver) | +0x255 | je | reg/arith | `0x3d5482: test %r14,%r14` | arithmetic/control | 0x3d56da | fwd |
| ECDSA scalar ladder (driver) | +0x25e | je | reg/arith | `0x3d548b: test %r15,%r15` | memory | 0x3d56e5 | fwd |
| ECDSA scalar ladder (driver) | +0x271 | je | reg/arith | `0x3d549e: test %rcx,%rcx` | memory | 0x3d54d8 | fwd |
| ECDSA scalar ladder (driver) | +0x27a | je | reg/arith | `0x3d54a7: test %rax,%rax` | memory | 0x3d54d8 | fwd |
| ECDSA scalar ladder (driver) | +0x286 | jne | mem | `0x3d54b3: cmp (%r15),%rcx` | memory | 0x3d54d8 | fwd |
| ECDSA scalar ladder (driver) | +0x28e | je | reg/arith | `0x3d54bc: test %ecx,%ecx` | memory | 0x3d5828 | fwd |
| ECDSA scalar ladder (driver) | +0x29a | je | reg/arith | `0x3d54c8: test %edx,%edx` | arithmetic/control | 0x3d5828 | fwd |
| ECDSA scalar ladder (driver) | +0x2a2 | je | reg/arith | `0x3d54d0: cmp %ecx,%edx` | call | 0x3d5828 | fwd |
| ECDSA scalar ladder (driver) | +0x2c5 | je | reg/arith | `0x3d54f2: test %rax,%rax` | memory | 0x3d5505 | fwd |
| ECDSA scalar ladder (driver) | +0x2ce | je | reg/arith | `0x3d54fb: test %rax,%rax` | call | 0x3d5505 | fwd |
| ECDSA scalar ladder (driver) | +0x309 | je | reg/arith | `0x3d5536: test %rbx,%rbx` | memory | 0x3d57fc | fwd |
| ECDSA scalar ladder (driver) | +0x334 | jne | reg/arith | `0x3d555e: test %rdi,%rdi` | memory | 0x3d566d | fwd |
| ECDSA scalar ladder (driver) | +0x341 | je | reg/arith | `0x3d556e: test %rcx,%rcx` | memory | 0x3d53d7 | back |
| ECDSA scalar ladder (driver) | +0x3c7 | jne | reg/arith | `0x3d55ef: test %bpl,%bpl` | memory | 0x3d5635 | fwd |
| ECDSA scalar ladder (driver) | +0x3cf | je | reg/arith | `0x3d55fc: test %rax,%rax` | memory | 0x3d560f | fwd |
| ECDSA scalar ladder (driver) | +0x3d8 | je | reg/arith | `0x3d5605: test %rax,%rax` | call | 0x3d560f | fwd |
| ECDSA scalar ladder (driver) | +0x413 | je | reg/arith | `0x3d5640: test %rbx,%rbx` | memory | 0x3d53d7 | back |
| ECDSA scalar ladder (driver) | +0x43b | je | reg/arith | `0x3d5668: test %rdi,%rdi` | memory | 0x3d569a | fwd |
| ECDSA scalar ladder (driver) | +0x471 | je | reg/arith | `0x3d569e: test %rcx,%rcx` | memory | 0x3d53d7 | back |
| ECDSA scalar ladder (driver) | +0x4c4 | je | reg/arith | `0x3d56f2: test %eax,%eax` | memory | 0x3d5804 | fwd |
| ECDSA scalar ladder (driver) | +0x4d1 | je | reg/arith | `0x3d56fe: test %rax,%rax` | memory | 0x3d5707 | fwd |
| ECDSA scalar ladder (driver) | +0x4de | je | reg/arith | `0x3d570b: test %rax,%rax` | memory | 0x3d5714 | fwd |
| ECDSA scalar ladder (driver) | +0x4eb | je | reg/arith | `0x3d5718: test %rax,%rax` | memory | 0x3d5721 | fwd |
| ECDSA scalar ladder (driver) | +0x4f9 | je | reg/arith | `0x3d5726: test %rax,%rax` | memory | 0x3d572f | fwd |
| ECDSA scalar ladder (driver) | +0x507 | je | reg/arith | `0x3d5734: test %rax,%rax` | memory | 0x3d573d | fwd |
| ECDSA scalar ladder (driver) | +0x515 | je | reg/arith | `0x3d5742: test %rax,%rax` | memory | 0x3d574b | fwd |
| ECDSA scalar ladder (driver) | +0x527 | je | reg/arith | `0x3d5754: test %rax,%rax` | memory | 0x3d575d | fwd |
| ECDSA scalar ladder (driver) | +0x539 | je | reg/arith | `0x3d5766: test %rax,%rax` | memory | 0x3d576f | fwd |
| ECDSA scalar ladder (driver) | +0x54b | je | reg/arith | `0x3d5778: test %rax,%rax` | call+memory | 0x3d5781 | fwd |
| ECDSA scalar ladder (driver) | +0x57c | je | reg/arith | `0x3d57a9: test %rax,%rax` | memory | 0x3d5810 | fwd |
| ECDSA scalar ladder (driver) | +0x599 | je | reg/arith | `0x3d57c7: test %eax,%eax` | memory | 0x3d581c | fwd |
| ECDSA scalar ladder (driver) | +0x5ab | je | reg/arith | `0x3d57d8: test %r15,%r15` | memory | 0x3d5846 | fwd |
| ECDSA scalar ladder (driver) | +0x5bc | je | reg/arith | `0x3d57e1: test $0xffffffff80000000,%rax` | memory | 0x3d5859 | fwd |
| ECDSA scalar ladder (driver) | +0x5fb | je | reg/arith | `0x3d5828: cmp %r15,%r14` | call | 0x3d56fa | back |
| ECDSA scalar ladder (driver) | +0x60b | jne | reg/arith | `0x3d5839: test %eax,%eax` | arithmetic/control | 0x3d56fa | back |
| ECDSA scalar ladder (driver) | +0x636 | jne | reg/arith | `0x3d5864: test $0x1,%al` | memory | 0x3d5ea6 | fwd |
| ECDSA scalar ladder (driver) | +0x643 | js | reg/arith | `0x3d5871: test %eax,%eax` | memory | 0x3d589f | fwd |
| ECDSA scalar ladder (driver) | +0x64f | jae | mem | `0x3d587c: cmp %rsi,(%rdi)` | call+memory | 0x3d58a9 | fwd |
| ECDSA scalar ladder (driver) | +0x668 | jne | reg/arith | `0x3d5891: test %al,%cl` | arithmetic/control | 0x3d58b2 | fwd |
| ECDSA scalar ladder (driver) | +0x672 | jne | reg/arith | `0x3d589f: test %r15,%r15` | arithmetic/control | 0x3d58c7 | fwd |
| ECDSA scalar ladder (driver) | +0x67c | je | reg/arith | `0x3d58a9: test %r15,%r15` | memory | 0x3d5992 | fwd |
| ECDSA scalar ladder (driver) | +0x685 | jae | mem | `0x3d58b2: cmp %rsi,(%r15)` | call | 0x3d58c7 | fwd |
| ECDSA scalar ladder (driver) | +0x691 | je | reg/arith | `0x3d58bf: test %al,%al` | memory | 0x3d5992 | fwd |
| ECDSA scalar ladder (driver) | +0x6ab | je | reg/arith | `0x3d58d8: test %rax,%rax` | memory | 0x3d599e | fwd |
| ECDSA scalar ladder (driver) | +0x6c3 | jg | mem | `0x3d58ef: cmp 0x24(%rsp),%eax` | memory | 0x3d58fc | fwd |
| ECDSA scalar ladder (driver) | +0x6ca | je | mem | `0x3d58f5: cmpl $0x0,0x18(%r15)` | memory | 0x3d5918 | fwd |
| ECDSA scalar ladder (driver) | +0x6e2 | je | reg/arith | `0x3d5910: test %eax,%eax` | memory | 0x3d59aa | fwd |
| ECDSA scalar ladder (driver) | +0x700 | je | reg/arith | `0x3d592e: test %eax,%eax` | memory | 0x3d59b6 | fwd |
| ECDSA scalar ladder (driver) | +0x71d | je | reg/arith | `0x3d594b: test %eax,%eax` | memory | 0x3d5b8c | fwd |
| ECDSA scalar ladder (driver) | +0x731 | js | mem | `0x3d595c: cmpl $0x0,0x24(%rsp)` | memory | 0x3d59c2 | fwd |
| ECDSA scalar ladder (driver) | +0x743 | jae | mem | `0x3d596f: cmp 0x10(%rcx),%rax` | memory | 0x3d59c2 | fwd |
| ECDSA scalar ladder (driver) | +0x7b0 | je | reg/arith | `0x3d59dd: test %rax,%rax` | memory | 0x3d59fa | fwd |
| ECDSA scalar ladder (driver) | +0x7dd | je | reg/arith | `0x3d5a0a: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x7eb | jae | mem | `0x3d5a18: cmp %r15,(%rdi)` | call | 0x3d5a2d | fwd |
| ECDSA scalar ladder (driver) | +0x7f7 | je | reg/arith | `0x3d5a25: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x809 | je | reg/arith | `0x3d5a36: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x812 | jae | mem | `0x3d5a3f: cmp %r15,(%rdi)` | call | 0x3d5a54 | fwd |
| ECDSA scalar ladder (driver) | +0x81e | je | reg/arith | `0x3d5a4c: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x830 | je | reg/arith | `0x3d5a5d: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x839 | jae | mem | `0x3d5a66: cmp %r15,(%rdi)` | call | 0x3d5a7b | fwd |
| ECDSA scalar ladder (driver) | +0x845 | je | reg/arith | `0x3d5a73: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x853 | je | reg/arith | `0x3d5a80: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x85c | jae | mem | `0x3d5a89: cmp %r15,(%rdi)` | call | 0x3d5a9e | fwd |
| ECDSA scalar ladder (driver) | +0x868 | je | reg/arith | `0x3d5a96: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x876 | je | reg/arith | `0x3d5aa3: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x87f | jae | mem | `0x3d5aac: cmp %r15,(%rdi)` | call | 0x3d5ac1 | fwd |
| ECDSA scalar ladder (driver) | +0x88b | je | reg/arith | `0x3d5ab9: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x899 | je | reg/arith | `0x3d5ac6: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x8a2 | jae | mem | `0x3d5acf: cmp %r15,(%rdi)` | call | 0x3d5ae4 | fwd |
| ECDSA scalar ladder (driver) | +0x8ae | je | reg/arith | `0x3d5adc: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x8c0 | je | reg/arith | `0x3d5aed: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x8c9 | jae | mem | `0x3d5af6: cmp %r15,(%rdi)` | call | 0x3d5b0b | fwd |
| ECDSA scalar ladder (driver) | +0x8d5 | je | reg/arith | `0x3d5b03: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x8e7 | je | reg/arith | `0x3d5b14: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x8f0 | jae | mem | `0x3d5b1d: cmp %r15,(%rdi)` | call | 0x3d5b32 | fwd |
| ECDSA scalar ladder (driver) | +0x8fc | je | reg/arith | `0x3d5b2a: test %al,%al` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x90e | je | reg/arith | `0x3d5b3b: test %rdi,%rdi` | memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0x91c | jae | mem | `0x3d5b44: cmp %r15,(%rdi)` | call | 0x3d5b5e | fwd |
| ECDSA scalar ladder (driver) | +0x928 | je | reg/arith | `0x3d5b56: test %al,%al` | memory | 0x3d54e4 | back |
| ECDSA scalar ladder (driver) | +0x933 | je | mem | `0x3d5b5e: cmpl $0x0,0x28(%r14)` | call+memory | 0x3d5cc0 | fwd |
| ECDSA scalar ladder (driver) | +0x947 | je | reg/arith | `0x3d5b75: test %al,%al` | memory | 0x3d5b98 | fwd |
| ECDSA scalar ladder (driver) | +0x976 | jne | reg/arith | `0x3d5ba2: cmp $0x4,%rdx` | memory | 0x3d5beb | fwd |
| ECDSA scalar ladder (driver) | +0x9b0 | jne | reg/arith | `0x3d5bdc: cmp $0x1,%dil` | call | 0x3d5bed | fwd |
| ECDSA scalar ladder (driver) | +0x9c2 | je | reg/arith | `0x3d5bf0: test %cl,%cl` | arithmetic/control | 0x3d5c66 | fwd |
| ECDSA scalar ladder (driver) | +0x9c7 | jne | reg/arith | `0x3d5bf4: test %sil,%sil` | memory | 0x3d5c66 | fwd |
| ECDSA scalar ladder (driver) | +0xa13 | je | mem | `0x3d5c3a: cmpq $0xffffffffffffffff,0x230(%rsp)` | memory | 0x3d5d30 | fwd |
| ECDSA scalar ladder (driver) | +0xa59 | je | reg/arith | `0x3d5c87: test %eax,%eax` | arithmetic/control | 0x3d5cfe | fwd |
| ECDSA scalar ladder (driver) | +0xa62 | jg | reg/arith | `0x3d5c8f: cmp $0x1,%eax` | arithmetic/control | 0x3d5d0a | fwd |
| ECDSA scalar ladder (driver) | +0xa66 | jne | reg/arith | `0x3d5c94: test %eax,%eax` | call+memory | 0x3d5d41 | fwd |
| ECDSA scalar ladder (driver) | +0xaa5 | je | reg/arith | `0x3d5cd2: test %rax,%rax` | call+memory | 0x3d5cf4 | fwd |
| ECDSA scalar ladder (driver) | +0xab9 | jne | reg/arith | `0x3d5ce7: test %eax,%eax` | arithmetic/control | 0x3d5b69 | back |
| ECDSA scalar ladder (driver) | +0xadd | jne | reg/arith | `0x3d5d0a: cmp $0x2,%eax` | call+memory | 0x3d5d74 | fwd |
| ECDSA scalar ladder (driver) | +0xb32 | jne | reg/arith | `0x3d5d60: test %eax,%eax` | memory | 0x3d5e39 | fwd |
| ECDSA scalar ladder (driver) | +0xb48 | jo | mem | `0x3d5d74: decl 0x24(%rsp)` | arithmetic/control | 0x3d5eb5 | fwd |
| ECDSA scalar ladder (driver) | +0xb4e | js | unknown | `?` | memory | 0x3d5e20 | fwd |
| ECDSA scalar ladder (driver) | +0xb77 | jae | mem | `0x3d5da3: cmp 0x10(%rcx),%rax` | memory | 0x3d5dc0 | fwd |
| ECDSA scalar ladder (driver) | +0xbaa | je | mem | `0x3d5dd4: cmpq $0xffffffffffffffff,0x58(%rsp)` | call+memory | 0x3d5df3 | fwd |
| ECDSA scalar ladder (driver) | +0xbdd | je | reg/arith | `0x3d5e0b: test %eax,%eax` | memory | 0x3d5e7b | fwd |
| ECDSA scalar ladder (driver) | +0xbe8 | jg | reg/arith | `0x3d5e11: test %r15,%r15` | arithmetic/control | 0x3d5d95 | back |
| ECDSA scalar ladder (driver) | +0xc17 | je | reg/arith | `0x3d5e44: test %rax,%rax` | call+memory | 0x3d5e62 | fwd |
| ECDSA scalar ladder (driver) | +0xc30 | je | reg/arith | `0x3d5e5e: test %eax,%eax` | call+memory | 0x3d5e74 | fwd |
| ECDSA scalar ladder (driver) | +0xc6b | jne | reg/arith | `0x3d5e98: test %rax,%rax` | arithmetic/control | 0x3d54f7 | back |
| EC ladder step (secret core) | +0x7d | je | reg/arith | `0x56e46a: test %rax,%rax` | memory | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0x93 | je | reg/arith | `0x56e480: test %r15,%r15` | memory | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0xa3 | je | reg/arith | `0x56e490: test %rax,%rax` | call+memory | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0xcf | je | reg/arith | `0x56e4bd: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0xee | je | reg/arith | `0x56e4dc: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x10d | je | reg/arith | `0x56e4fb: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x12c | je | reg/arith | `0x56e51a: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x14e | je | reg/arith | `0x56e53c: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x174 | je | reg/arith | `0x56e55c: test %eax,%eax` | arithmetic/control | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0x182 | je | reg/arith | `0x56e56f: test %r12,%r12` | memory | 0x56e580 | fwd |
| EC ladder step (secret core) | +0x1a4 | je | reg/arith | `0x56e591: test %rdx,%rdx` | memory | 0x56e5a0 | fwd |
| EC ladder step (secret core) | +0x1c7 | jb | reg/arith | `0x56e5b3: sub $0x1,%rsi` | memory | 0x56e5d7 | fwd |
| EC ladder step (secret core) | +0x1ce | je | mem | `0x56e5b9: cmpq $0x0,(%rcx,%rsi,8)` | arithmetic/control | 0x56e5b0 | back |
| EC ladder step (secret core) | +0x1e5 | jne | mem | `0x56e5d0: cmpq $0x0,(%rax,%rdi,8)` | arithmetic/control | 0x56e5e0 | fwd |
| EC ladder step (secret core) | +0x1ee | jae | reg/arith | `0x56e5da: sub $0x1,%rdi` | arithmetic/control | 0x56e5d0 | back |
| EC ladder step (secret core) | +0x1f3 | jne | reg/arith | `0x56e5e0: cmp %rsi,%r8` | memory | 0x56e600 | fwd |
| EC ladder step (secret core) | +0x204 | jb | reg/arith | `0x56e5f0: sub $0x1,%r8` | memory | 0x56e602 | fwd |
| EC ladder step (secret core) | +0x20e | je | mem | `0x56e5fa: cmp %rsi,(%rcx,%r8,8)` | arithmetic/control | 0x56e5f0 | back |
| EC ladder step (secret core) | +0x210 | jb | unknown | `?` | memory | 0x56e618 | fwd |
| EC ladder step (secret core) | +0x222 | je | reg/arith | `0x56e610: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x23f | je | reg/arith | `0x56e62d: test %eax,%eax` | arithmetic/control | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x248 | je | reg/arith | `0x56e635: test %r12,%r12` | memory | 0x56e646 | fwd |
| EC ladder step (secret core) | +0x277 | jb | reg/arith | `0x56e663: sub $0x1,%rdi` | memory | 0x56e687 | fwd |
| EC ladder step (secret core) | +0x27e | je | mem | `0x56e669: cmpq $0x0,(%rcx,%rdi,8)` | arithmetic/control | 0x56e660 | back |
| EC ladder step (secret core) | +0x295 | jne | mem | `0x56e680: cmpq $0x0,(%rax,%rsi,8)` | arithmetic/control | 0x56e690 | fwd |
| EC ladder step (secret core) | +0x29e | jae | reg/arith | `0x56e68a: sub $0x1,%rsi` | arithmetic/control | 0x56e680 | back |
| EC ladder step (secret core) | +0x2a3 | jne | reg/arith | `0x56e690: cmp %rdi,%rdx` | arithmetic/control | 0x56e6a5 | fwd |
| EC ladder step (secret core) | +0x2a9 | jb | reg/arith | `0x56e695: sub $0x1,%rdx` | memory | 0x56e6a7 | fwd |
| EC ladder step (secret core) | +0x2b3 | je | mem | `0x56e69f: cmp %rsi,(%rcx,%rdx,8)` | arithmetic/control | 0x56e695 | back |
| EC ladder step (secret core) | +0x2b5 | jb | unknown | `?` | memory | 0x56e6be | fwd |
| EC ladder step (secret core) | +0x2c8 | je | reg/arith | `0x56e6b6: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x2e7 | je | reg/arith | `0x56e6d5: test %eax,%eax` | memory | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0x301 | je | reg/arith | `0x56e6ef: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x324 | je | reg/arith | `0x56e712: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x340 | je | reg/arith | `0x56e72e: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x35a | je | reg/arith | `0x56e748: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x37c | je | reg/arith | `0x56e76a: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x395 | je | reg/arith | `0x56e783: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x3b8 | je | reg/arith | `0x56e7a6: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x3da | je | reg/arith | `0x56e7c8: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x3fb | je | reg/arith | `0x56e7e9: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x41d | je | reg/arith | `0x56e80b: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x437 | je | reg/arith | `0x56e825: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x454 | je | reg/arith | `0x56e842: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x478 | je | reg/arith | `0x56e866: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x492 | je | reg/arith | `0x56e880: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x4b1 | je | reg/arith | `0x56e89f: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x4d0 | je | reg/arith | `0x56e8be: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x4ef | je | reg/arith | `0x56e8dd: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x509 | je | reg/arith | `0x56e8f7: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x529 | je | reg/arith | `0x56e917: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x547 | je | reg/arith | `0x56e935: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x56c | je | reg/arith | `0x56e95a: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x58b | je | reg/arith | `0x56e979: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x5a7 | je | reg/arith | `0x56e995: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x5c1 | je | reg/arith | `0x56e9af: test %eax,%eax` | call+memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x5db | je | reg/arith | `0x56e9c9: test %eax,%eax` | memory | 0x56ea0b | fwd |
| EC ladder step (secret core) | +0x5f7 | je | reg/arith | `0x56e9df: test %eax,%eax` | memory | 0x56ea0e | fwd |
| EC ladder step (secret core) | +0x621 | je | reg/arith | `0x56ea0e: test %rbx,%rbx` | memory | 0x56ea82 | fwd |
| EC ladder step (secret core) | +0x645 | je | reg/arith | `0x56ea32: test %rsi,%rsi` | memory | 0x56ea64 | fwd |
| EC ladder step (secret core) | +0x67b | je | reg/arith | `0x56ea68: test %rax,%rax` | memory | 0x56ea82 | fwd |
| RSA CRT arms | +0x4e | je | reg/arith | `0x18327b: test %rax,%rax` | memory | 0x183ce8 | fwd |
| RSA CRT arms | +0x69 | jne | mem | `0x183295: cmpl $0x1,0x10(%rbp)` | memory | 0x1832bd | fwd |
| RSA CRT arms | +0x78 | je | reg/arith | `0x1832a5: test %rax,%rax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x87 | jb | reg/arith | `0x1832b4: cmp $0xfffffffd,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x9c | jne | mem | `0x1832c5: testb $0x4,0xa4(%rbp)` | memory | 0x1832e5 | fwd |
| RSA CRT arms | +0xa5 | jne | mem | `0x1832ce: testb $0x2,0xa4(%rbp)` | arithmetic/control | 0x183346 | fwd |
| RSA CRT arms | +0xaa | jne | reg/arith | `0x1832d7: test %r13b,%r13b` | arithmetic/control | 0x183420 | fwd |
| RSA CRT arms | +0xbe | je | reg/arith | `0x1832eb: test %rax,%rax` | memory | 0x183ce8 | fwd |
| RSA CRT arms | +0xec | jne | reg/arith | `0x183319: test %rax,%rax` | arithmetic/control | 0x183830 | fwd |
| RSA CRT arms | +0xf5 | je | reg/arith | `0x183322: test %r15,%r15` | memory | 0x183330 | fwd |
| RSA CRT arms | +0x10d | je | reg/arith | `0x18333a: test %rax,%rax` | arithmetic/control | 0x1833a8 | fwd |
| RSA CRT arms | +0x136 | jne | reg/arith | `0x183363: test %r15,%r15` | arithmetic/control | 0x183400 | fwd |
| RSA CRT arms | +0x13f | je | reg/arith | `0x18336c: test %r14,%r14` | memory | 0x18337a | fwd |
| RSA CRT arms | +0x154 | jne | reg/arith | `0x183381: test %r15,%r15` | memory | 0x1833f2 | fwd |
| RSA CRT arms | +0x16d | je | reg/arith | `0x18339b: test %eax,%eax` | memory | 0x1833e6 | fwd |
| RSA CRT arms | +0x196 | je | reg/arith | `0x1833c4: test %eax,%eax` | memory | 0x183807 | fwd |
| RSA CRT arms | +0x1c5 | je | reg/arith | `0x1833f2: test %r14,%r14` | memory | 0x183400 | fwd |
| RSA CRT arms | +0x1e1 | je | reg/arith | `0x183406: or %r13b,%al` | arithmetic/control | 0x183632 | fwd |
| RSA CRT arms | +0x1ea | je | reg/arith | `0x183417: test %r15,%r15` | memory | 0x183ce8 | fwd |
| RSA CRT arms | +0x1f9 | je | reg/arith | `0x183426: test %rax,%rax` | memory | 0x183ce8 | fwd |
| RSA CRT arms | +0x23b | je | reg/arith | `0x183469: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0x24a | je | reg/arith | `0x183477: test %rax,%rax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0x270 | je | reg/arith | `0x18349d: test %rax,%rax` | call+memory | 0x1841e3 | fwd |
| RSA CRT arms | +0x298 | je | reg/arith | `0x1834c6: test %eax,%eax` | call+memory | 0x1841e3 | fwd |
| RSA CRT arms | +0x2ed | je | mem | `0x183514: test %al,0x38(%rsp)` | memory | 0x183593 | fwd |
| RSA CRT arms | +0x2f8 | je | reg/arith | `0x183525: test %rax,%rax` | memory | 0x183ce8 | fwd |
| RSA CRT arms | +0x31e | je | reg/arith | `0x18354b: test %rax,%rax` | call+memory | 0x183be2 | fwd |
| RSA CRT arms | +0x35d | je | reg/arith | `0x183585: test %ebp,%ebp` | arithmetic/control | 0x183ceb | fwd |
| RSA CRT arms | +0x367 | jle | reg/arith | `0x183595: test %ebx,%ebx` | memory | 0x183a4e | fwd |
| RSA CRT arms | +0x380 | jne | reg/arith | `0x1835a7: test %r15b,%r15b` | call+memory | 0x183a58 | fwd |
| RSA CRT arms | +0x3a6 | je | reg/arith | `0x1835ce: test %r13,%r13` | arithmetic/control | 0x1841de | fwd |
| RSA CRT arms | +0x3af | je | reg/arith | `0x1835dc: test %rax,%rax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0x3c1 | je | reg/arith | `0x1835ee: test %rax,%rax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0x3e0 | je | reg/arith | `0x1835fe: test %rcx,%rcx` | memory | 0x183bef | fwd |
| RSA CRT arms | +0x3f0 | je | mem | `0x183616: cmpq $0x0,0x10(%rcx)` | memory | 0x183bf9 | fwd |
| RSA CRT arms | +0x429 | je | reg/arith | `0x183657: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x447 | je | reg/arith | `0x183675: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x471 | je | reg/arith | `0x18369f: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x48f | je | reg/arith | `0x1836bd: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x4c8 | je | reg/arith | `0x1836f6: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x4ea | je | reg/arith | `0x183718: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x503 | je | reg/arith | `0x183731: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x516 | je | reg/arith | `0x183739: test %rbx,%rbx` | memory | 0x183784 | fwd |
| RSA CRT arms | +0x51c | je | mem | `0x183748: cmpl $0x0,0x18(%rbx)` | memory | 0x183784 | fwd |
| RSA CRT arms | +0x530 | je | reg/arith | `0x18375e: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x53a | je | mem | `0x183766: cmpl $0x0,0x18(%rbx)` | memory | 0x183784 | fwd |
| RSA CRT arms | +0x54e | je | reg/arith | `0x18377c: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x56c | je | reg/arith | `0x18379a: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x58e | je | reg/arith | `0x1837bc: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x5b0 | je | reg/arith | `0x1837d9: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x5ea | je | reg/arith | `0x183817: test %r15,%r15` | memory | 0x183825 | fwd |
| RSA CRT arms | +0x5fa | jne | reg/arith | `0x183825: test %bl,%bl` | memory | 0x1838d8 | fwd |
| RSA CRT arms | +0x625 | jne | reg/arith | `0x183852: test %rax,%rax` | arithmetic/control | 0x1838e0 | fwd |
| RSA CRT arms | +0x62e | je | reg/arith | `0x18385b: test %r15,%r15` | memory | 0x183869 | fwd |
| RSA CRT arms | +0x646 | je | reg/arith | `0x183873: test %rax,%rax` | arithmetic/control | 0x18387c | fwd |
| RSA CRT arms | +0x66a | je | reg/arith | `0x183898: test %eax,%eax` | memory | 0x1838b3 | fwd |
| RSA CRT arms | +0x696 | je | reg/arith | `0x1838c3: test %r15,%r15` | memory | 0x1838d1 | fwd |
| RSA CRT arms | +0x6a6 | je | reg/arith | `0x1838d1: test %bl,%bl` | arithmetic/control | 0x1838e0 | fwd |
| RSA CRT arms | +0x6c1 | je | reg/arith | `0x1838ea: test %ebx,%ebx` | memory | 0x1839db | fwd |
| RSA CRT arms | +0x6eb | jne | reg/arith | `0x183919: test %bl,%bl` | arithmetic/control | 0x183a41 | fwd |
| RSA CRT arms | +0x6f7 | je | reg/arith | `0x183924: cmp %r14,%r13` | memory | 0x1839db | fwd |
| RSA CRT arms | +0x72b | jne | reg/arith | `0x183958: test %rax,%rax` | arithmetic/control | 0x183921 | back |
| RSA CRT arms | +0x730 | je | reg/arith | `0x18395d: test %r15,%r15` | memory | 0x18396b | fwd |
| RSA CRT arms | +0x742 | je | reg/arith | `0x18396f: test %rax,%rax` | arithmetic/control | 0x18397d | fwd |
| RSA CRT arms | +0x749 | jne | reg/arith | `0x183976: test %r15,%r15` | arithmetic/control | 0x183910 | back |
| RSA CRT arms | +0x764 | je | reg/arith | `0x183992: test %eax,%eax` | memory | 0x1839b8 | fwd |
| RSA CRT arms | +0x77d | jne | reg/arith | `0x1839aa: test %r15,%r15` | arithmetic/control | 0x183910 | back |
| RSA CRT arms | +0x7a0 | jne | reg/arith | `0x1839cd: test %r15,%r15` | arithmetic/control | 0x183910 | back |
| RSA CRT arms | +0x7bb | jne | reg/arith | `0x1839e9: test %ebx,%ebx` | memory | 0x183a34 | fwd |
| RSA CRT arms | +0x7d4 | jne | mem | `0x1839f5: cmp 0x76d8ec(%rip),%rax        # 8f12e8 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x5bb188>` | call+memory | 0x1832ce | back |
| RSA CRT arms | +0x830 | je | reg/arith | `0x183a5d: test %al,%r14b` | memory | 0x183cdf | fwd |
| RSA CRT arms | +0x865 | je | reg/arith | `0x183a93: test %eax,%eax` | arithmetic/control | 0x183ceb | fwd |
| RSA CRT arms | +0x86e | je | reg/arith | `0x183a9b: test %rbx,%rbx` | memory | 0x183abe | fwd |
| RSA CRT arms | +0x874 | je | mem | `0x183aa0: cmpl $0x0,0x18(%rbx)` | memory | 0x183abe | fwd |
| RSA CRT arms | +0x888 | je | reg/arith | `0x183ab6: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x8a5 | je | reg/arith | `0x183ad3: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x8b4 | je | reg/arith | `0x183ae1: test %rax,%rax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x8ff | je | reg/arith | `0x183b2d: test %ebp,%ebp` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x90d | je | reg/arith | `0x183b35: test %rbx,%rbx` | memory | 0x183b5d | fwd |
| RSA CRT arms | +0x913 | je | mem | `0x183b3f: cmpl $0x0,0x18(%rbx)` | memory | 0x183b5d | fwd |
| RSA CRT arms | +0x927 | je | reg/arith | `0x183b55: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x947 | je | reg/arith | `0x183b75: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x960 | je | reg/arith | `0x183b8e: test %eax,%eax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x96b | jle | mem | `0x183b96: cmpl $0x0,0x28(%rsp)` | memory | 0x183f3f | fwd |
| RSA CRT arms | +0x97f | je | reg/arith | `0x183bac: test %rax,%rax` | memory | 0x183ceb | fwd |
| RSA CRT arms | +0x995 | je | reg/arith | `0x183bc2: test %rax,%rax` | memory | 0x183e4c | fwd |
| RSA CRT arms | +0x9a0 | je | mem | `0x183bcb: cmpq $0x0,0x10(%rax)` | memory | 0x183e4c | fwd |
| RSA CRT arms | +0xa0f | je | reg/arith | `0x183c3d: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xa25 | je | reg/arith | `0x183c52: test %rax,%rax` | call+memory | 0x1841de | fwd |
| RSA CRT arms | +0xa48 | je | reg/arith | `0x183c76: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xa53 | jne | mem | `0x183c7e: cmpl $0x1,0x28(%rsp)` | call+memory | 0x183d77 | fwd |
| RSA CRT arms | +0xaa9 | jne | reg/arith | `0x183cd6: test %al,%r14b` | arithmetic/control | 0x183a66 | back |
| RSA CRT arms | +0xab2 | je | reg/arith | `0x183cdf: test %r15b,%r15b` | arithmetic/control | 0x183f3f | fwd |
| RSA CRT arms | +0xabe | je | reg/arith | `0x183ceb: test %r12,%r12` | memory | 0x183d65 | fwd |
| RSA CRT arms | +0xae4 | je | reg/arith | `0x183d11: test %rsi,%rsi` | memory | 0x183d43 | fwd |
| RSA CRT arms | +0xb1b | je | reg/arith | `0x183d48: test %rax,%rax` | memory | 0x183d65 | fwd |
| RSA CRT arms | +0xb53 | je | reg/arith | `0x183d80: test %rax,%rax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xb6d | je | reg/arith | `0x183d9a: test %rax,%rax` | memory | 0x183db0 | fwd |
| RSA CRT arms | +0xb74 | jb | mem | `0x183d9f: cmpq $0x2,0x10(%rax)` | memory | 0x183db0 | fwd |
| RSA CRT arms | +0xbbf | je | reg/arith | `0x183ded: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xbd5 | je | reg/arith | `0x183e02: test %rax,%rax` | call+memory | 0x1841de | fwd |
| RSA CRT arms | +0xbf8 | je | reg/arith | `0x183e26: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xc03 | jne | mem | `0x183e2e: cmpl $0x2,0x28(%rsp)` | memory | 0x1840f6 | fwd |
| RSA CRT arms | +0xc36 | je | reg/arith | `0x183e64: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xc53 | je | reg/arith | `0x183e81: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xc8a | je | reg/arith | `0x183eb8: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xc96 | je | mem | `0x183ec0: cmpq $0x0,0x8(%rsp)` | memory | 0x183eec | fwd |
| RSA CRT arms | +0xca1 | je | mem | `0x183ecd: cmpl $0x0,0x18(%rax)` | memory | 0x183eec | fwd |
| RSA CRT arms | +0xcb6 | je | reg/arith | `0x183ee4: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xcd3 | je | reg/arith | `0x183f01: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xcee | je | reg/arith | `0x183f1c: test %eax,%eax` | memory | 0x1841f6 | fwd |
| RSA CRT arms | +0xcf9 | jne | mem | `0x183f24: cmpl $0x1,0x28(%rsp)` | memory | 0x18420e | fwd |
| RSA CRT arms | +0xd16 | je | reg/arith | `0x183f43: test %rdx,%rdx` | memory | 0x1840d5 | fwd |
| RSA CRT arms | +0xd23 | je | reg/arith | `0x183f50: test %rcx,%rcx` | memory | 0x1840d5 | fwd |
| RSA CRT arms | +0xd38 | je | mem | `0x183f61: cmp 0x76d380(%rip),%rax        # 8f12e8 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x5bb188>` | memory | 0x183f8b | fwd |
| RSA CRT arms | +0xd47 | je | reg/arith | `0x183f6a: test %rax,%rax` | call+memory | 0x183ce8 | back |
| RSA CRT arms | +0xd7a | je | reg/arith | `0x183fa8: test %eax,%eax` | memory | 0x183ceb | back |
| RSA CRT arms | +0xd95 | je | reg/arith | `0x183fc3: test %eax,%eax` | memory | 0x183ceb | back |
| RSA CRT arms | +0xdb6 | je | reg/arith | `0x183fe3: cmp %rdx,%rcx` | memory | 0x1840d5 | fwd |
| RSA CRT arms | +0xdc5 | je | mem | `0x183fec: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x183fe3 | back |
| RSA CRT arms | +0xde9 | je | reg/arith | `0x184017: test %eax,%eax` | memory | 0x1840e0 | fwd |
| RSA CRT arms | +0xdf8 | je | mem | `0x184024: cmpl $0x0,0x18(%rax)` | memory | 0x184047 | fwd |
| RSA CRT arms | +0xe11 | je | reg/arith | `0x18403f: test %eax,%eax` | memory | 0x183ceb | back |
| RSA CRT arms | +0xe2d | je | reg/arith | `0x18405a: cmp %rdx,%rcx` | memory | 0x1840e8 | fwd |
| RSA CRT arms | +0xe3c | je | mem | `0x184063: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x18405a | back |
| RSA CRT arms | +0xe4c | je | reg/arith | `0x184079: test %rax,%rax` | memory | 0x18412f | fwd |
| RSA CRT arms | +0xe71 | je | reg/arith | `0x18409e: test %rax,%rax` | call+memory | 0x184206 | fwd |
| RSA CRT arms | +0xed7 | je | reg/arith | `0x184104: test %rax,%rax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xeec | je | reg/arith | `0x184119: test %rax,%rax` | memory | 0x18413a | fwd |
| RSA CRT arms | +0xef3 | jb | mem | `0x18411e: cmpq $0x3,0x10(%rax)` | memory | 0x18413a | fwd |
| RSA CRT arms | +0xf49 | je | reg/arith | `0x184177: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xf5b | je | reg/arith | `0x184188: test %rax,%rax` | call+memory | 0x1841de | fwd |
| RSA CRT arms | +0xf7a | je | reg/arith | `0x1841a8: test %eax,%eax` | memory | 0x1841de | fwd |
| RSA CRT arms | +0xf86 | je | mem | `0x1841ac: cmpl $0x3,0x28(%rsp)` | memory | 0x183c9b | back |
| RSA CRT arms | +0xff0 | je | reg/arith | `0x18421d: test %rax,%rax` | memory | 0x184233 | fwd |
| RSA CRT arms | +0xff7 | jb | mem | `0x184222: cmpq $0x2,0x10(%rax)` | memory | 0x184233 | fwd |
| RSA CRT arms | +0x101d | je | reg/arith | `0x18424b: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x1036 | je | reg/arith | `0x184264: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x1069 | je | reg/arith | `0x184297: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x1075 | je | mem | `0x18429f: cmpq $0x0,0x8(%rsp)` | memory | 0x1842cb | fwd |
| RSA CRT arms | +0x1080 | je | mem | `0x1842ac: cmpl $0x0,0x18(%rax)` | memory | 0x1842cb | fwd |
| RSA CRT arms | +0x1095 | je | reg/arith | `0x1842c3: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x10b2 | je | reg/arith | `0x1842e0: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x10cd | je | reg/arith | `0x1842fb: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x10d8 | je | mem | `0x184303: cmpl $0x2,0x28(%rsp)` | memory | 0x183f2f | back |
| RSA CRT arms | +0x10f0 | je | reg/arith | `0x18431d: test %rax,%rax` | memory | 0x184333 | fwd |
| RSA CRT arms | +0x10f7 | jb | mem | `0x184322: cmpq $0x3,0x10(%rax)` | memory | 0x184333 | fwd |
| RSA CRT arms | +0x111d | je | reg/arith | `0x18434b: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x113a | je | reg/arith | `0x184368: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x1171 | je | reg/arith | `0x18439f: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x117d | je | mem | `0x1843a7: cmpq $0x0,0x8(%rsp)` | memory | 0x1843d3 | fwd |
| RSA CRT arms | +0x1188 | je | mem | `0x1843b4: cmpl $0x0,0x18(%rax)` | memory | 0x1843d3 | fwd |
| RSA CRT arms | +0x119d | je | reg/arith | `0x1843cb: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x11ba | je | reg/arith | `0x1843e8: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x11d5 | je | reg/arith | `0x184403: test %eax,%eax` | memory | 0x1841f6 | back |
| RSA CRT arms | +0x11e0 | je | mem | `0x18440b: cmpl $0x3,0x28(%rsp)` | memory | 0x183f2f | back |
| P-256 Montgomery reduction | +0x2ed | je | reg/arith | `0x3d6e2a: test %r8,%r8` | memory | 0x3d6f5b | fwd |
| P-256 Montgomery reduction | +0x415 | jne | reg/arith | `0x3d6f52: dec %r8` | memory | 0x3d6e40 | back |
| DH key agreement (driver) | +0x26 | jle | reg/arith | `0x41d241: cmp $0x2710,%eax` | memory | 0x41d251 | fwd |
| DH key agreement (driver) | +0x38 | je | reg/arith | `0x41d255: test %rdi,%rdi` | memory | 0x41d27d | fwd |
| DH key agreement (driver) | +0x45 | jle | reg/arith | `0x41d260: cmp $0x2710,%eax` | call+memory | 0x41d27d | fwd |
| DH key agreement (driver) | +0x6c | jge | reg/arith | `0x41d287: cmp $0x200,%eax` | call+memory | 0x41d2a1 | fwd |
| DH key agreement (driver) | +0x96 | je | reg/arith | `0x41d2b3: test %rax,%rax` | memory | 0x41d69d | fwd |
| DH key agreement (driver) | +0xc3 | je | reg/arith | `0x41d2e0: test %rax,%rax` | memory | 0x41d625 | fwd |
| DH key agreement (driver) | +0xd1 | je | mem | `0x41d2ec: cmpq $0x0,0x78(%r13)` | memory | 0x41d304 | fwd |
| DH key agreement (driver) | +0xdb | jne | mem | `0x41d2f3: testb $0x1,0x80(%r13)` | arithmetic/control | 0x41d336 | fwd |
| DH key agreement (driver) | +0xf6 | je | reg/arith | `0x41d313: test %rdx,%rdx` | memory | 0x41d610 | fwd |
| DH key agreement (driver) | +0x109 | jae | reg/arith | `0x41d325: cmp $0x8,%rdx` | arithmetic/control | 0x41d3b2 | fwd |
| DH key agreement (driver) | +0x12b | jne | reg/arith | `0x41d348: test %rdx,%rdx` | memory | 0x41d45c | fwd |
| DH key agreement (driver) | +0x13e | je | reg/arith | `0x41d351: test %rdi,%rdi` | memory | 0x41d370 | fwd |
| DH key agreement (driver) | +0x15a | jne | reg/arith | `0x41d377: test %rdx,%rdx` | memory | 0x41d447 | fwd |
| DH key agreement (driver) | +0x17b | je | reg/arith | `0x41d399: test %eax,%eax` | memory | 0x41d435 | fwd |
| DH key agreement (driver) | +0x1ee | jne | reg/arith | `0x41d40b: cmp %rsi,%rdx` | arithmetic/control | 0x41d3c0 | back |
| DH key agreement (driver) | +0x1f3 | je | reg/arith | `0x41d410: test %rax,%rax` | memory | 0x41d610 | fwd |
| DH key agreement (driver) | +0x20e | jne | reg/arith | `0x41d42b: cmp %rdx,%rax` | arithmetic/control | 0x41d420 | back |
| DH key agreement (driver) | +0x22a | je | reg/arith | `0x41d447: test %rdi,%rdi` | memory | 0x41d45c | fwd |
| DH key agreement (driver) | +0x243 | je | reg/arith | `0x41d460: test %rax,%rax` | memory | 0x41d469 | fwd |
| DH key agreement (driver) | +0x24c | je | reg/arith | `0x41d469: test %rdx,%rdx` | memory | 0x41d547 | fwd |
| DH key agreement (driver) | +0x261 | je | reg/arith | `0x41d47e: test %rax,%rax` | memory | 0x41d56c | fwd |
| DH key agreement (driver) | +0x26e | je | reg/arith | `0x41d48b: test %rax,%rax` | call+memory | 0x41d56c | fwd |
| DH key agreement (driver) | +0x290 | je | reg/arith | `0x41d4ae: test %eax,%eax` | memory | 0x41d557 | fwd |
| DH key agreement (driver) | +0x2b2 | je | reg/arith | `0x41d4cf: test %rax,%rax` | memory | 0x41d567 | fwd |
| DH key agreement (driver) | +0x2c8 | je | reg/arith | `0x41d4e6: test %eax,%eax` | memory | 0x41d560 | fwd |
| DH key agreement (driver) | +0x2de | jle | reg/arith | `0x41d4fc: test %eax,%eax` | memory | 0x41d560 | fwd |
| DH key agreement (driver) | +0x2f7 | je | reg/arith | `0x41d50e: test %eax,%eax` | memory | 0x41d567 | fwd |
| DH key agreement (driver) | +0x306 | jo | reg/arith | `0x41d523: add $0x7,%eax` | memory | 0x41d6ae | fwd |
| DH key agreement (driver) | +0x352 | je | reg/arith | `0x41d56f: test %rdx,%rdx` | memory | 0x41d610 | fwd |
| DH key agreement (driver) | +0x365 | jae | reg/arith | `0x41d581: cmp $0x8,%rdx` | arithmetic/control | 0x41d58b | fwd |
| DH key agreement (driver) | +0x3ce | jne | reg/arith | `0x41d5eb: cmp %rsi,%rdx` | arithmetic/control | 0x41d5a0 | back |
| DH key agreement (driver) | +0x3d3 | je | reg/arith | `0x41d5f0: test %rax,%rax` | memory | 0x41d610 | fwd |
| DH key agreement (driver) | +0x3ee | jne | reg/arith | `0x41d60b: cmp %rdx,%rax` | memory | 0x41d600 | back |
| DH key agreement (driver) | +0x427 | je | reg/arith | `0x41d644: test %rsi,%rsi` | memory | 0x41d676 | fwd |
| DH key agreement (driver) | +0x45d | je | reg/arith | `0x41d67a: test %rax,%rax` | memory | 0x41d694 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x3f | je | reg/arith | `0x3d327c: test %rax,%rax` | memory | 0x3d37a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x63 | je | reg/arith | `0x3d32a0: cmp %rsi,%rdx` | memory | 0x3d37a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x72 | je | mem | `0x3d32a9: cmpq $0x0,(%rcx,%rsi,1)` | memory | 0x3d32a0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x7b | je | reg/arith | `0x3d32b8: test %rdx,%rdx` | memory | 0x3d37a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x93 | je | reg/arith | `0x3d32d0: cmp %rsi,%rdx` | memory | 0x3d37a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa2 | je | mem | `0x3d32d9: cmpq $0x0,(%rcx,%rsi,1)` | arithmetic/control | 0x3d32d0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xa7 | je | reg/arith | `0x3d32e4: cmp %rax,%r15` | arithmetic/control | 0x3d3768 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbb | je | reg/arith | `0x3d32f9: test %dl,%cl` | memory | 0x3d3768 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcc | je | reg/arith | `0x3d3309: test %r13,%r13` | call | 0x3d49d7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xdc | je | reg/arith | `0x3d331a: test %al,%al` | memory | 0x3d49d7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe7 | jne | mem | `0x3d3322: cmpl $0x0,0x18(%r15)` | memory | 0x3d49d7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf5 | ja | reg/arith | `0x3d3331: cmp $0x4,%rdx` | memory | 0x3d49d7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x244 | je | reg/arith | `0x3d3482: test %al,%al` | arithmetic/control | 0x3d34a7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x24f | je | reg/arith | `0x3d348c: cmp $0x2,%eax` | arithmetic/control | 0x3d49c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x25a | jne | reg/arith | `0x3d3495: cmp $0xff,%eax` | call+memory | 0x3d49d4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x307 | jne | reg/arith | `0x3d3545: test %eax,%eax` | call+memory | 0x3d4c65 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x366 | je | reg/arith | `0x3d35a4: test %al,%al` | call+memory | 0x3d35f1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x380 | je | reg/arith | `0x3d35be: test %al,%al` | call+memory | 0x3d35f1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x39a | je | reg/arith | `0x3d35d8: test %al,%al` | call+memory | 0x3d35f1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x532 | jne | reg/arith | `0x3d376f: or %r15,%rcx` | memory | 0x3d37a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x542 | je | reg/arith | `0x3d377f: cmp %rax,%rdx` | call+memory | 0x3d3863 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x567 | je | reg/arith | `0x3d37a4: test %r15,%r15` | memory | 0x3d3863 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x57c | je | reg/arith | `0x3d37b9: test %rcx,%rcx` | memory | 0x3d389b | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x59b | je | reg/arith | `0x3d37d3: test %rax,%rax` | memory | 0x3d3906 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5a6 | je | mem | `0x3d37e1: cmpq $0x0,0x10(%rax)` | memory | 0x3d3906 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5be | je | reg/arith | `0x3d37fb: test %rax,%rax` | memory | 0x3d38ae | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5d6 | jne | mem | `0x3d3813: cmp (%rdx),%rcx` | memory | 0x3d38b5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5ee | je | reg/arith | `0x3d382c: test %esi,%esi` | memory | 0x3d38e9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x603 | je | reg/arith | `0x3d3840: test %r8d,%r8d` | arithmetic/control | 0x3d384a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x608 | jne | reg/arith | `0x3d3845: cmp %r8d,%esi` | memory | 0x3d38b5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x60d | jne | mem | `0x3d384a: cmp (%rdx),%rcx` | memory | 0x3d38b5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x614 | je | reg/arith | `0x3d3852: test %ecx,%ecx` | arithmetic/control | 0x3d38ee | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x61c | jne | reg/arith | `0x3d385a: cmp %ecx,%esi` | arithmetic/control | 0x3d38b5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6ac | jne | mem | `0x3d38e9: cmp (%rdx),%rcx` | call+memory | 0x3d38b5 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x6c0 | je | reg/arith | `0x3d38fe: test %eax,%eax` | memory | 0x3d3fd8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x70e | jb | reg/arith | `0x3d394b: add %r13,%r15` | call+memory | 0x3d4c53 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x76c | je | reg/arith | `0x3d39a8: cmp $0xffffffffffffffff,%r15` | call+memory | 0x3d4c5c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7af | je | reg/arith | `0x3d39ec: test %r13,%r13` | memory | 0x3d3c65 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7c8 | je | mem | `0x3d39fd: cmpq $0x0,0x18(%rsp)` | arithmetic/control | 0x3d3cc9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7d1 | je | reg/arith | `0x3d3a0e: test %r14,%r14` | arithmetic/control | 0x3d3cc9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7da | je | reg/arith | `0x3d3a17: test %r12,%r12` | memory | 0x3d3cc9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7f0 | jb | mem | `0x3d3a28: add 0xa0(%rsp),%rax` | memory | 0x3d4c7e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x813 | je | unknown | `?` | memory | 0x3d3dc0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x84d | jae | mem | `0x3d3a85: cmp 0xa0(%rsp),%rbx` | memory | 0x3d3a93 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x863 | ja | reg/arith | `0x3d3a9e: cmp $0x7cf,%eax` | arithmetic/control | 0x3d3ae0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x86f | ja | reg/arith | `0x3d3aaa: cmp $0x31f,%eax` | arithmetic/control | 0x3d3ae0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x87b | ja | reg/arith | `0x3d3ab6: cmp $0x12b,%eax` | arithmetic/control | 0x3d3ae0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x885 | ja | reg/arith | `0x3d3ac2: cmp $0x45,%eax` | memory | 0x3d3ae0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8b6 | jb | reg/arith | `0x3d3af3: add %rax,%r15` | memory | 0x3d4c96 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8d7 | jae | mem | `0x3d3b0f: cmp 0xa0(%rsp),%rbx` | call+memory | 0x3d3b25 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x905 | je | reg/arith | `0x3d3b42: test %rax,%rax` | memory | 0x3d3df2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x93c | jne | reg/arith | `0x3d3b6c: dec %r13` | memory | 0x3d3a80 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x952 | je | reg/arith | `0x3d3b87: test %rbx,%rbx` | memory | 0x3d3de5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x968 | je | reg/arith | `0x3d3b9d: test %rax,%rax` | memory | 0x3d3ec1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x982 | je | mem | `0x3d3bba: cmpb $0x0,0xa8(%rsp)` | call+memory | 0x3d3ef6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9b2 | je | reg/arith | `0x3d3bef: test %rax,%rax` | memory | 0x3d3edb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9d0 | jbe | mem | `0x3d3c03: cmp 0xb8(%rsp),%rsi` | memory | 0x3d3f99 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9e4 | jo | reg/arith | `0x3d3c21: mul %rcx` | memory | 0x3d4ca6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9f6 | jae | reg/arith | `0x3d3c33: cmp %rax,%rsi` | arithmetic/control | 0x3d4074 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9ff | je | reg/arith | `0x3d3c3c: test %rcx,%rcx` | arithmetic/control | 0x3d4cb8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa0f | je | reg/arith | `0x3d3c4b: shr $0x20,%rax` | division | 0x3d4013 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa32 | je | reg/arith | `0x3d3c6a: test %rdi,%rdi` | call+memory | 0x3d3c97 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa5a | je | reg/arith | `0x3d3c97: test %rbx,%rbx` | memory | 0x3d3d8a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa91 | je | reg/arith | `0x3d3cce: test %rdi,%rdi` | call+memory | 0x3d3cf6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xab9 | je | reg/arith | `0x3d3cf6: test %r14,%r14` | call+memory | 0x3d3d21 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xae8 | je | reg/arith | `0x3d3d25: test %rdi,%rdi` | memory | 0x3d3d64 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb22 | jne | reg/arith | `0x3d3d5f: test %rdi,%rdi` | call+memory | 0x3d3d40 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb4f | je | reg/arith | `0x3d3d8c: test %r12,%r12` | call+memory | 0x3d45a0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb9f | jne | reg/arith | `0x3d3dd4: test %rbx,%rbx` | memory | 0x3d3b98 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc06 | je | reg/arith | `0x3d3e43: test %rdi,%rdi` | call+memory | 0x3d3e84 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc42 | jne | reg/arith | `0x3d3e7f: test %rdi,%rdi` | call+memory | 0x3d3e60 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc89 | jne | mem | `0x3d3ec1: cmpb $0x0,0xe8(%rsp)` | call+memory | 0x3d41c0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd15 | je | reg/arith | `0x3d3f52: test %rdi,%rdi` | call+memory | 0x3d43f4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd52 | jne | reg/arith | `0x3d3f8f: test %rdi,%rdi` | arithmetic/control | 0x3d3f70 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xd65 | je | reg/arith | `0x3d3fa1: cmp $0xffffffffffffffff,%rdx` | memory | 0x3d4caf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xdad | je | reg/arith | `0x3d3fea: test %rbx,%rbx` | arithmetic/control | 0x3d4cc1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xdc0 | je | reg/arith | `0x3d3ffc: shr $0x20,%rdx` | division | 0x3d48af | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xded | jbe | mem | `0x3d4029: cmp 0x10(%rax),%r12` | call+memory | 0x3d4066 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe2e | jb | mem | `0x3d4066: add 0xa0(%rsp),%r12` | memory | 0x3d4d20 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe47 | jae | reg/arith | `0x3d407c: cmp %r12,%rbx` | memory | 0x3d418d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe77 | jae | mem | `0x3d40ad: cmp 0x38(%rsp),%rbx` | memory | 0x3d40da | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe85 | jb | reg/arith | `0x3d40c2: sub %rcx,%rsi` | memory | 0x3d493e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xed2 | je | reg/arith | `0x3d410f: test %rax,%rax` | memory | 0x3d481c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xef1 | je | mem | `0x3d412d: cmpq $0x0,(%rdi)` | memory | 0x3d486d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf47 | jne | reg/arith | `0x3d417c: cmp %rbx,%r12` | call+memory | 0x3d40ad | back |
| EC wNAF multiply (verification / public-scalar core) | +0xf84 | je | reg/arith | `0x3d41c0: cmp $0xffffffffffffffff,%r15` | memory | 0x3d4c87 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xfa8 | je | reg/arith | `0x3d41e5: test %rax,%rax` | memory | 0x3d4365 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xfd1 | je | reg/arith | `0x3d4201: test %rcx,%rcx` | memory | 0x3d4327 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1008 | je | reg/arith | `0x3d4245: test %rcx,%rcx` | memory | 0x3d4ce8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1017 | je | mem | `0x3d424e: cmpq $0x0,0x88(%rsp)` | arithmetic/control | 0x3d47fc | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1024 | ja | reg/arith | `0x3d4260: cmp $0x40,%rcx` | arithmetic/control | 0x3d4d04 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1035 | jne | reg/arith | `0x3d4272: test %rax,%rax` | memory | 0x3d4306 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x104b | je | mem | `0x3d4286: cmpq $0x0,0x50(%rax)` | memory | 0x3d4450 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x106b | je | reg/arith | `0x3d42a8: test %rax,%rax` | memory | 0x3d4441 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1092 | je | reg/arith | `0x3d42cf: test %rax,%rax` | call | 0x3d441b | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x109f | je | reg/arith | `0x3d42dd: test %eax,%eax` | memory | 0x3d441b | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x10bb | jne | reg/arith | `0x3d42f8: test %rcx,%rcx` | arithmetic/control | 0x3d4260 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x10e1 | jne | reg/arith | `0x3d4311: cmp %rcx,%rbx` | memory | 0x3d4237 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x10ee | je | reg/arith | `0x3d432b: cmp %rax,%r14` | call+memory | 0x3d45b1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1178 | je | reg/arith | `0x3d43b5: test %rdi,%rdi` | call+memory | 0x3d43f4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11b2 | jne | reg/arith | `0x3d43ef: test %rdi,%rdi` | memory | 0x3d43d0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1281 | je | reg/arith | `0x3d44be: test %rdi,%rdi` | call+memory | 0x3d4504 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x12c2 | jne | reg/arith | `0x3d44ff: test %rdi,%rdi` | call+memory | 0x3d44e0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x12f0 | je | reg/arith | `0x3d452d: test %rdi,%rdi` | call+memory | 0x3d455f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x131d | jne | reg/arith | `0x3d455a: test %rdi,%rdi` | call+memory | 0x3d4550 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1385 | je | reg/arith | `0x3d45c2: test %rax,%rax` | memory | 0x3d4340 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1393 | je | reg/arith | `0x3d45d0: test %r14,%r14` | memory | 0x3d4772 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x13bf | je | reg/arith | `0x3d45fc: cmp %r14,%r12` | memory | 0x3d4772 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x13d5 | jae | mem | `0x3d460d: cmp 0xa0(%rsp),%r12` | memory | 0x3d4625 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x13f5 | je | reg/arith | `0x3d4633: test %eax,%eax` | memory | 0x3d47d6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1405 | jbe | mem | `0x3d4640: cmpq $0x1,(%rax,%r12,8)` | memory | 0x3d45f9 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1428 | je | reg/arith | `0x3d4666: test %eax,%eax` | memory | 0x3d47d6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x143a | je | reg/arith | `0x3d4677: test %rcx,%rcx` | arithmetic/control | 0x3d4ce8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1449 | ja | reg/arith | `0x3d4685: cmp $0x40,%rcx` | arithmetic/control | 0x3d4d04 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x145a | jne | reg/arith | `0x3d4697: test %rax,%rax` | memory | 0x3d45f9 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1475 | je | reg/arith | `0x3d46b2: test %rax,%rax` | memory | 0x3d49ba | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1487 | jne | mem | `0x3d46c4: cmp (%rsi),%r9` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x149f | je | reg/arith | `0x3d46dd: test %edi,%edi` | memory | 0x3d472f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14a8 | je | reg/arith | `0x3d46e5: test %r8d,%r8d` | arithmetic/control | 0x3d46f3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14ad | jne | reg/arith | `0x3d46ea: cmp %r8d,%edi` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14b6 | jne | mem | `0x3d46f3: cmp (%rdx),%r9` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14c3 | je | reg/arith | `0x3d4700: test %r8d,%r8d` | arithmetic/control | 0x3d470e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14c8 | jne | reg/arith | `0x3d4705: cmp %r8d,%edi` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14d6 | jne | mem | `0x3d4713: cmp (%rcx),%r9` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14e3 | je | reg/arith | `0x3d4720: test %r8d,%r8d` | arithmetic/control | 0x3d4746 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14e8 | je | reg/arith | `0x3d4725: cmp %r8d,%edi` | arithmetic/control | 0x3d4746 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x14f2 | jne | mem | `0x3d472f: cmp (%rdx),%r9` | memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1500 | jne | mem | `0x3d473d: cmp (%rcx),%r9` | call+memory | 0x3d47ca | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1516 | je | reg/arith | `0x3d4754: test %eax,%eax` | memory | 0x3d47d6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1527 | jne | reg/arith | `0x3d4764: test %rcx,%rcx` | arithmetic/control | 0x3d4685 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1547 | je | reg/arith | `0x3d4784: test %rax,%rax` | call+memory | 0x3d47d6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1561 | je | reg/arith | `0x3d479a: test %eax,%eax` | memory | 0x3d49a0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x157a | jbe | reg/arith | `0x3d47af: cmp $0x7fffffff,%rax` | memory | 0x3d49f1 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15c0 | jae | reg/arith | `0x3d47fc: cmp $0x41,%rcx` | memory | 0x3d4d04 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x167c | je | reg/arith | `0x3d48b8: cmp $0xffffffffffffffff,%rax` | memory | 0x3d4cd0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x169e | jb | reg/arith | `0x3d48da: sub $0x1,%rcx` | arithmetic/control | 0x3d4cd9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16a8 | jae | reg/arith | `0x3d48e4: cmp $0x41,%rdx` | memory | 0x3d4cf8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16c1 | jo | reg/arith | `0x3d48fe: mul %rdx` | memory | 0x3d4d11 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16d0 | jne | mem | `0x3d490c: cmp %rax,0x28(%rcx)` | memory | 0x3d4932 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x178d | je | reg/arith | `0x3d49cb: test %al,%al` | call | 0x3d49d4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x17b4 | je | reg/arith | `0x3d49f1: test %rax,%rax` | memory | 0x3d4d2c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x17f3 | jle | mem | `0x3d4a16: cmpl $0x1,0x98(%rsp)` | arithmetic/control | 0x3d4ba6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x17ff | jne | reg/arith | `0x3d4a3c: test %r15d,%r15d` | memory | 0x3d4a66 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1820 | je | reg/arith | `0x3d4a5e: test %eax,%eax` | memory | 0x3d4bc3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x183e | je | reg/arith | `0x3d4a73: test %r14,%r14` | arithmetic/control | 0x3d4a16 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x186a | je | reg/arith | `0x3d4aa8: test %eax,%eax` | memory | 0x3d47d6 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x187b | je | mem | `0x3d4ab3: cmp %r14,0xd0(%rsp)` | memory | 0x3d4a16 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x188a | jbe | mem | `0x3d4ac6: cmp %r12,(%rax,%r14,8)` | memory | 0x3d4ab0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x189c | je | reg/arith | `0x3d4ada: test %ebx,%ebx` | memory | 0x3d4ab0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x18aa | je | mem | `0x3d4ae3: cmp %eax,0xa0(%rsp)` | arithmetic/control | 0x3d4b28 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x18af | jne | reg/arith | `0x3d4aec: test %r15d,%r15d` | memory | 0x3d4b13 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x18cd | je | reg/arith | `0x3d4b0b: test %eax,%eax` | memory | 0x3d47d6 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1902 | je | reg/arith | `0x3d4b3f: test %r15d,%r15d` | memory | 0x3d4a88 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x191b | je | reg/arith | `0x3d4b59: test %eax,%eax` | memory | 0x3d47d6 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1939 | je | reg/arith | `0x3d4b76: test %rax,%rax` | call+memory | 0x3d4ab0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x194f | jne | reg/arith | `0x3d4b8d: test %eax,%eax` | call+memory | 0x3d4ab0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1969 | je | reg/arith | `0x3d4ba6: test %r15d,%r15d` | memory | 0x3d4bd5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x199d | je | mem | `0x3d4bd5: cmpl $0x0,0xa0(%rsp)` | memory | 0x3d4bfd | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x19bb | je | reg/arith | `0x3d4bf9: test %eax,%eax` | call+memory | 0x3d4c2d | fwd |
| ML-KEM decapsulation (provider driver) | +0x27 | je | mem | `0x211332: cmpq $0x0,0x50(%rcx)` | memory | 0x2114af | fwd |
| ML-KEM decapsulation (provider driver) | +0x36 | je | reg/arith | `0x211343: test %rsi,%rsi` | memory | 0x211499 | fwd |
| ML-KEM decapsulation (provider driver) | +0x40 | jne | mem | `0x21134c: cmp 0x28(%r15),%rdx` | memory | 0x211499 | fwd |
| ML-KEM decapsulation (provider driver) | +0x6c | je | reg/arith | `0x211379: test %rax,%rax` | memory | 0x211499 | fwd |
| ML-KEM decapsulation (provider driver) | +0x7e | je | reg/arith | `0x211389: cmp $0x5ae,%eax` | arithmetic/control | 0x2115b9 | fwd |
| ML-KEM decapsulation (provider driver) | +0x89 | je | reg/arith | `0x211394: cmp $0x5af,%eax` | arithmetic/control | 0x2114c3 | fwd |
| ML-KEM decapsulation (provider driver) | +0x96 | jne | reg/arith | `0x2113a1: cmp $0x5b0,%eax` | call+memory | 0x2116a4 | fwd |
| ML-KEM decapsulation (provider driver) | +0x143 | jne | reg/arith | `0x21144c: cmp $0x1000,%r15` | memory | 0x211400 | back |
| ML-KEM decapsulation (provider driver) | +0x182 | jne | reg/arith | `0x21148c: cmp $0x627,%rax` | arithmetic/control | 0x211460 | back |
| ML-KEM decapsulation (provider driver) | +0x25a | jne | reg/arith | `0x211564: cmp $0xc07,%rax` | memory | 0x211520 | back |
| ML-KEM decapsulation (provider driver) | +0x2a2 | jne | reg/arith | `0x2115ac: cmp $0x447,%rax` | arithmetic/control | 0x211580 | back |
| ML-KEM decapsulation (provider driver) | +0x353 | jne | reg/arith | `0x21165c: cmp $0x800,%r15` | memory | 0x211610 | back |
| ML-KEM decapsulation (provider driver) | +0x392 | jne | reg/arith | `0x21169c: cmp $0x307,%rax` | arithmetic/control | 0x211670 | back |
| ML-KEM decapsulation (provider driver) | +0x397 | jne | reg/arith | `0x2116a4: test $0x7,%bl` | memory | 0x2114af | back |
| ML-KEM K-PKE decrypt | +0x65 | js | reg/arith | `0x35c452: test %r14,%r14` | memory | 0x35ce1b | fwd |
| ML-KEM K-PKE decrypt | +0x70 | jle | reg/arith | `0x35c45e: test %ebp,%ebp` | arithmetic/control | 0x35c675 | fwd |
| ML-KEM K-PKE decrypt | +0x84 | ja | reg/arith | `0x35c470: cmp $0xf,%r14d` | memory | 0x35ce0e | fwd |
| ML-KEM K-PKE decrypt | +0x9f | jae | reg/arith | `0x35c487: cmp $0x20,%eax` | memory | 0x35ce28 | fwd |
| ML-KEM K-PKE decrypt | +0x140 | jae | reg/arith | `0x35c529: cmp $0x100,%rdx` | arithmetic/control | 0x35c5cb | fwd |
| ML-KEM K-PKE decrypt | +0x148 | jne | reg/arith | `0x35c536: test %ecx,%ecx` | memory | 0x35c546 | fwd |
| ML-KEM K-PKE decrypt | +0x169 | je | reg/arith | `0x35c556: test %bl,%r11b` | memory | 0x35c580 | fwd |
| ML-KEM K-PKE decrypt | +0x18b | jb | reg/arith | `0x35c574: cmp $0x100,%rdx` | arithmetic/control | 0x35c536 | back |
| ML-KEM K-PKE decrypt | +0x196 | jb | reg/arith | `0x35c583: sub %eax,%r10d` | arithmetic/control | 0x35c510 | back |
| ML-KEM K-PKE decrypt | +0x19d | jb | reg/arith | `0x35c58b: sub %eax,%ecx` | arithmetic/control | 0x35cf13 | fwd |
| ML-KEM K-PKE decrypt | +0x1a6 | ja | reg/arith | `0x35c593: cmp $0xf,%ecx` | memory | 0x35cf06 | fwd |
| ML-KEM K-PKE decrypt | +0x1d5 | jb | reg/arith | `0x35c5be: cmp $0x100,%rdx` | memory | 0x35c536 | back |
| ML-KEM K-PKE decrypt | +0x24e | jne | reg/arith | `0x35c638: cmp $0x100,%rax` | call | 0x35c5d0 | back |
| ML-KEM K-PKE decrypt | +0x27f | jg | reg/arith | `0x35c66c: dec %r13d` | memory | 0x35c4f0 | back |
| ML-KEM K-PKE decrypt | +0x28e | ja | reg/arith | `0x35c67a: cmp $0xf,%r15d` | memory | 0x35ce0e | fwd |
| ML-KEM K-PKE decrypt | +0x2ef | jbe | reg/arith | `0x35c6d8: cmp $0xff,%rsi` | arithmetic/control | 0x35c712 | fwd |
| ML-KEM K-PKE decrypt | +0x320 | ja | reg/arith | `0x35c709: cmp $0xff,%rsi` | arithmetic/control | 0x35c772 | fwd |
| ML-KEM K-PKE decrypt | +0x324 | jne | reg/arith | `0x35c712: test %ecx,%ecx` | memory | 0x35c722 | fwd |
| ML-KEM K-PKE decrypt | +0x345 | jne | reg/arith | `0x35c732: test %bl,%r11b` | arithmetic/control | 0x35c6f0 | back |
| ML-KEM K-PKE decrypt | +0x34d | jb | reg/arith | `0x35c73a: sub %eax,%r10d` | arithmetic/control | 0x35c6c0 | back |
| ML-KEM K-PKE decrypt | +0x354 | jb | reg/arith | `0x35c742: sub %eax,%ecx` | arithmetic/control | 0x35cf13 | fwd |
| ML-KEM K-PKE decrypt | +0x35d | jae | reg/arith | `0x35c74a: cmp $0x10,%ecx` | memory | 0x35cf06 | fwd |
| ML-KEM K-PKE decrypt | +0x389 | ja | reg/arith | `0x35c776: cmp $0x1f,%eax` | memory | 0x35cef9 | fwd |
| ML-KEM K-PKE decrypt | +0x43e | jne | reg/arith | `0x35c828: cmp $0x100,%rax` | call+memory | 0x35c7c0 | back |
| ML-KEM K-PKE decrypt | +0x4fc | jne | reg/arith | `0x35c8e6: cmp $0x100,%rax` | memory | 0x35c870 | back |
| ML-KEM K-PKE decrypt | +0x614 | jne | reg/arith | `0x35c9fe: cmp $0x100,%rax` | memory | 0x35c930 | back |
| ML-KEM K-PKE decrypt | +0x96b | jne | reg/arith | `0x35cd57: cmp $0x20,%rcx` | memory | 0x35ca60 | back |
| ML-KEM K-PKE decrypt | +0x9b2 | jne | reg/arith | `0x35cd9c: cmp $0x200,%rax` | memory | 0x35cd70 | back |
| ML-KEM K-PKE decrypt | +0xa0a | jne | reg/arith | `0x35cdf4: cmp $0x200,%rax` | arithmetic/control | 0x35cdb0 | back |
| ML-KEM K-PKE decrypt | +0xa66 | ja | reg/arith | `0x35ce4f: cmp $0xff,%rdx` | arithmetic/control | 0x35cef9 | fwd |
| ML-KEM K-PKE decrypt | +0xa6e | jne | reg/arith | `0x35ce5c: test %ecx,%ecx` | memory | 0x35ce6c | fwd |
| ML-KEM K-PKE decrypt | +0xa90 | je | reg/arith | `0x35ce7d: test %r11b,%r10b` | memory | 0x35ceb0 | fwd |
| ML-KEM K-PKE decrypt | +0xab5 | jbe | reg/arith | `0x35ce9e: cmp $0xff,%rdx` | arithmetic/control | 0x35ce5c | back |
| ML-KEM K-PKE decrypt | +0xac6 | jb | reg/arith | `0x35ceb3: sub %eax,%r9d` | arithmetic/control | 0x35ce37 | back |
| ML-KEM K-PKE decrypt | +0xad1 | jb | reg/arith | `0x35cebf: sub %eax,%ecx` | arithmetic/control | 0x35cf13 | fwd |
| ML-KEM K-PKE decrypt | +0xad6 | jae | reg/arith | `0x35cec3: cmp $0x10,%ecx` | memory | 0x35cf06 | fwd |
| ML-KEM K-PKE decrypt | +0xb03 | jbe | reg/arith | `0x35ceec: cmp $0xff,%rdx` | memory | 0x35ce5c | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xc3 | jle | reg/arith | `0x35cfd0: test %r12,%r12` | call+memory | 0x35d044 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x103 | je | reg/arith | `0x35d021: test %eax,%eax` | call | 0x35ef38 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x120 | jg | reg/arith | `0x35d03d: cmp $0x1,%ebp` | arithmetic/control | 0x35d000 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x237 | jle | reg/arith | `0x35d144: test %r14d,%r14d` | memory | 0x35debd | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x47e | jle | reg/arith | `0x35d38f: cmp $0x1,%r12d` | memory | 0x35dcab | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x528 | je | reg/arith | `0x35d43c: test $0x1,%sil` | memory | 0x35d530 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x603 | jne | reg/arith | `0x35d51c: cmp $0x100,%rcx` | arithmetic/control | 0x35d450 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x856 | jne | reg/arith | `0x35d76f: cmp $0x100,%rdx` | memory | 0x35d540 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x867 | je | reg/arith | `0x35d784: cmp $0x1,%edx` | memory | 0x35d330 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa04 | jle | reg/arith | `0x35d91e: cmp $0x2,%edx` | arithmetic/control | 0x35d330 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa0e | je | reg/arith | `0x35d92c: test $0x1,%al` | memory | 0x35da40 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xb11 | jne | reg/arith | `0x35da2a: cmp $0x100,%rsi` | arithmetic/control | 0x35d940 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xd80 | jne | reg/arith | `0x35dc99: cmp $0x100,%rsi` | arithmetic/control | 0x35da40 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xe57 | je | reg/arith | `0x35dd75: test %eax,%eax` | memory | 0x35de55 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf2f | jne | reg/arith | `0x35de48: cmp $0x80,%rcx` | memory | 0x35dd80 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf83 | jne | reg/arith | `0x35de9c: cmp $0x80,%rcx` | arithmetic/control | 0x35de70 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf87 | je | reg/arith | `0x35dea5: test %eax,%eax` | arithmetic/control | 0x35efe5 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf97 | jg | reg/arith | `0x35deb4: dec %r14d` | memory | 0x35dcf0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x10b2 | je | reg/arith | `0x35dfd0: test %al,%al` | memory | 0x35e060 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x112b | jne | reg/arith | `0x35e044: cmp $0x101,%r8` | arithmetic/control | 0x35dfe0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d5 | jne | reg/arith | `0x35e0ee: cmp $0x108,%r9` | arithmetic/control | 0x35e080 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d9 | jo | reg/arith | `0x35e0f7: dec %edx` | arithmetic/control | 0x35f19f | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11ef | jg | reg/arith | `0x35e10d: test %edx,%edx` | memory | 0x35dfd0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1206 | ja | reg/arith | `0x35e123: cmp $0x1f,%ecx` | memory | 0x35f1ed | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13b9 | jne | reg/arith | `0x35e2d2: cmp $0x100,%rdx` | arithmetic/control | 0x35e190 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13c1 | jo | reg/arith | `0x35e2df: dec %eax` | arithmetic/control | 0x35f1ac | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13d0 | jg | reg/arith | `0x35e2ee: test %eax,%eax` | call | 0x35e180 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x147f | je | reg/arith | `0x35e39d: test %eax,%eax` | memory | 0x35e494 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x156e | jne | reg/arith | `0x35e487: cmp $0x80,%rcx` | memory | 0x35e3c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c3 | jne | reg/arith | `0x35e4dc: cmp $0x80,%rcx` | arithmetic/control | 0x35e4b0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c7 | je | reg/arith | `0x35e4e5: test %eax,%eax` | memory | 0x35f092 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x165f | jne | reg/arith | `0x35e579: cmp $0x100,%rax` | memory | 0x35e500 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dc8 | jne | reg/arith | `0x35ece4: cmp $0x20,%rax` | arithmetic/control | 0x35e590 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dd1 | ja | reg/arith | `0x35ecee: cmp $0x1f,%ebx` | arithmetic/control | 0x35f1ed | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1f70 | jne | reg/arith | `0x35ee8a: cmp $0x100,%rax` | memory | 0x35ed40 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa2 | je | reg/arith | `0x35eebc: cmp $0x200,%rax` | arithmetic/control | 0x35ef2e | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa8 | jb | reg/arith | `0x35eec6: add %ebx,%esi` | memory | 0x35f1b9 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fb9 | jb | reg/arith | `0x35eed6: cmp $0x40,%esi` | arithmetic/control | 0x35eeb0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fbb | jne | unknown | `?` | arithmetic/control | 0x35ef00 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fc0 | jae | reg/arith | `0x35eedd: cmp $0x40,%ecx` | memory | 0x35f1e0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fe3 | jae | reg/arith | `0x35ef00: cmp $0x40,%ecx` | memory | 0x35f1c6 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1ff7 | je | reg/arith | `0x35ef15: test %ecx,%ecx` | arithmetic/control | 0x35f1d3 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x216c | je | reg/arith | `0x35f089: test %r14d,%r14d` | memory | 0x35df61 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x226b | jne | reg/arith | `0x35f184: cmp $0x200,%rcx` | arithmetic/control | 0x35f140 | back |
| ML-KEM inverse NTT | +0x56 | jb | reg/arith | `0x360183: add %rsi,%rbx` | memory | 0x360664 | fwd |
| ML-KEM inverse NTT | +0x64 | ja | reg/arith | `0x360190: cmp $0x7e,%r8` | memory | 0x360671 | fwd |
| ML-KEM inverse NTT | +0xb8 | jbe | reg/arith | `0x3601e4: cmp $0x7,%r8` | memory | 0x36023f | fwd |
| ML-KEM inverse NTT | +0x101 | jae | reg/arith | `0x36022e: cmp %r13,%r14` | memory | 0x360250 | fwd |
| ML-KEM inverse NTT | +0x10d | jae | reg/arith | `0x36023a: cmp %r12,%r15` | arithmetic/control | 0x360250 | fwd |
| ML-KEM inverse NTT | +0x2fa | jne | reg/arith | `0x360427: cmp %r13,%r8` | memory | 0x360280 | back |
| ML-KEM inverse NTT | +0x317 | ja | reg/arith | `0x360440: cmp $0xff,%r8` | arithmetic/control | 0x36064f | fwd |
| ML-KEM inverse NTT | +0x324 | jae | reg/arith | `0x36044d: cmp $0x100,%rcx` | memory | 0x36063a | fwd |
| ML-KEM inverse NTT | +0x3b4 | jb | reg/arith | `0x3604e1: cmp %rbx,%r8` | arithmetic/control | 0x360440 | back |
| ML-KEM inverse NTT | +0x3c4 | jne | reg/arith | `0x3604ed: cmp $0x100,%rcx` | arithmetic/control | 0x360180 | back |
| ML-KEM inverse NTT | +0x3d4 | jb | reg/arith | `0x3604fd: cmp $0x100,%rsi` | memory | 0x360170 | back |
| ML-KEM inverse NTT | +0x4f5 | jne | reg/arith | `0x36061f: cmp $0x100,%rax` | arithmetic/control | 0x360520 | back |
| ML-KEM inner product | +0x5b | jne | reg/arith | `0x35f3c8: test %r12b,%r15b` | arithmetic/control | 0x35f67b | fwd |
| ML-KEM inner product | +0x64 | jne | reg/arith | `0x35f3d1: and %bpl,%r8b` | arithmetic/control | 0x35f67b | fwd |
| ML-KEM inner product | +0x6d | jne | reg/arith | `0x35f3da: and %r14b,%r10b` | memory | 0x35f67b | fwd |
| ML-KEM inner product | +0x300 | jne | reg/arith | `0x35f669: cmp $0x100,%r8` | arithmetic/control | 0x35f410 | back |
| ML-KEM inner product | +0x3fa | jne | reg/arith | `0x35f763: cmp $0x100,%r14` | arithmetic/control | 0x35f690 | back |
| ML-KEM inner product | +0x406 | jo | reg/arith | `0x35f773: dec %r8d` | arithmetic/control | 0x35fc04 | fwd |
| ML-KEM inner product | +0x40f | jle | reg/arith | `0x35f77c: test %r8d,%r8d` | memory | 0x35fbf5 | fwd |
| ML-KEM inner product | +0x4c1 | jle | reg/arith | `0x35f82e: dec %r8d` | arithmetic/control | 0x35fbf5 | fwd |
| ML-KEM inner product | +0x4cc | je | reg/arith | `0x35f83a: test %cl,%cl` | memory | 0x35f960 | fwd |
| ML-KEM inner product | +0x5dc | jne | reg/arith | `0x35f945: cmp $0x100,%r10` | arithmetic/control | 0x35f850 | back |
| ML-KEM inner product | +0x87a | jne | reg/arith | `0x35fbe3: cmp $0x100,%r10` | arithmetic/control | 0x35f960 | back |
| ML-KEM matrix transpose-multiply-add | +0x1b | jle | reg/arith | `0x3606a9: test %ecx,%ecx` | memory | 0x36100c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x16f | jle | reg/arith | `0x3607f1: cmp $0x1,%eax` | memory | 0x36100c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x17f | je | mem | `0x36080a: cmpb $0x0,-0x62(%rsp)` | memory | 0x360910 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x26e | jne | reg/arith | `0x3608f7: cmp $0x100,%r11` | arithmetic/control | 0x360820 | back |
| ML-KEM matrix transpose-multiply-add | +0x510 | jne | reg/arith | `0x360b9a: cmp $0x100,%rax` | memory | 0x360920 | back |
| ML-KEM matrix transpose-multiply-add | +0x51b | je | mem | `0x360ba6: cmpl $0x1,-0x60(%rsp)` | memory | 0x3607d0 | back |
| ML-KEM matrix transpose-multiply-add | +0x5c7 | jle | reg/arith | `0x360c4c: cmp $0x2,%r9d` | memory | 0x3607d0 | back |
| ML-KEM matrix transpose-multiply-add | +0x5d2 | je | mem | `0x360c5d: cmpb $0x0,-0x61(%rsp)` | memory | 0x360d70 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x6d1 | jne | reg/arith | `0x360d5a: cmp $0x100,%rbp` | arithmetic/control | 0x360c70 | back |
| ML-KEM matrix transpose-multiply-add | +0x971 | jne | reg/arith | `0x360ffa: cmp $0x100,%rbp` | arithmetic/control | 0x360d80 | back |
| ML-KEM matrix expansion (public) | +0x3f | jle | reg/arith | `0x35fc5d: test %ecx,%ecx` | memory | 0x35fe21 | fwd |
| ML-KEM matrix expansion (public) | +0x6c | je | mem | `0x35fc87: cmp 0x4(%rsp),%r14d` | call+memory | 0x35fe12 | fwd |
| ML-KEM matrix expansion (public) | +0x92 | je | reg/arith | `0x35fcb0: test %eax,%eax` | memory | 0x35fe47 | fwd |
| ML-KEM matrix expansion (public) | +0xad | je | reg/arith | `0x35fccb: test %eax,%eax` | memory | 0x35fe47 | fwd |
| ML-KEM matrix expansion (public) | +0x116 | je | reg/arith | `0x35fd33: test %rax,%rax` | memory | 0x35fe29 | fwd |
| ML-KEM matrix expansion (public) | +0x121 | je | mem | `0x35fd3c: cmpq $0x0,0x70(%rax)` | memory | 0x35fe32 | fwd |
| ML-KEM matrix expansion (public) | +0x131 | je | reg/arith | `0x35fd4e: test %rax,%rax` | memory | 0x35fe3b | fwd |
| ML-KEM matrix expansion (public) | +0x13e | je | reg/arith | `0x35fd5b: test %rdi,%rdi` | call+memory | 0x35fe47 | fwd |
| ML-KEM matrix expansion (public) | +0x160 | je | reg/arith | `0x35fd7e: test %eax,%eax` | arithmetic/control | 0x35fe47 | fwd |
| ML-KEM matrix expansion (public) | +0x17a | je | reg/arith | `0x35fd94: cmp $0xaa,%rax` | arithmetic/control | 0x35fe00 | fwd |
| ML-KEM matrix expansion (public) | +0x183 | ja | reg/arith | `0x35fd9c: cmp $0xff,%r13` | memory | 0x35fc80 | back |
| ML-KEM matrix expansion (public) | +0x1a9 | ja | reg/arith | `0x35fdc3: cmp $0xd00,%esi` | memory | 0x35fde0 | fwd |
| ML-KEM matrix expansion (public) | +0x1b7 | je | reg/arith | `0x35fdd0: cmp $0xff,%r13` | arithmetic/control | 0x35fc80 | back |
| ML-KEM matrix expansion (public) | +0x1d4 | ja | reg/arith | `0x35fdee: cmp $0xd00,%ecx` | memory | 0x35fd90 | back |
| ML-KEM matrix expansion (public) | +0x1e7 | jb | reg/arith | `0x35fe00: cmp $0x100,%r13` | arithmetic/control | 0x35fd2f | back |
| ML-KEM matrix expansion (public) | +0x1fb | jne | mem | `0x35fe17: cmp 0x4(%rsp),%ebp` | arithmetic/control | 0x35fc6a | back |
| ML-KEM vector decode 12-bit | +0x2 | jle | reg/arith | `0x35ff60: test %edx,%edx` | memory | 0x35ffe2 | fwd |
| ML-KEM vector decode 12-bit | +0x17 | je | reg/arith | `0x35ff70: cmp $0x80,%rcx` | memory | 0x35ffd0 | fwd |
| ML-KEM vector decode 12-bit | +0x54 | ja | reg/arith | `0x35ffad: cmp $0xd00,%r11d` | arithmetic/control | 0x35ffe7 | fwd |
| ML-KEM vector decode 12-bit | +0x68 | jb | reg/arith | `0x35ffc1: cmp $0xd01,%r9d` | arithmetic/control | 0x35ff70 | back |
| ML-KEM vector decode 12-bit | +0x80 | jg | reg/arith | `0x35ffde: dec %edx` | arithmetic/control | 0x35ff64 | back |
| ML-KEM vector encode | +0x7 | js | reg/arith | `0x35fe75: test %edx,%edx` | arithmetic/control | 0x35ff50 | fwd |
| ML-KEM vector encode | +0x11 | jle | reg/arith | `0x35fe7f: test %ecx,%ecx` | arithmetic/control | 0x35ff16 | fwd |
| ML-KEM vector encode | +0x2c | jle | reg/arith | `0x35fe9a: dec %eax` | arithmetic/control | 0x35ff16 | fwd |
| ML-KEM vector encode | +0x53 | je | reg/arith | `0x35febc: cmp $0x200,%r10` | arithmetic/control | 0x35fe90 | back |
| ML-KEM vector encode | +0x59 | jb | reg/arith | `0x35fec7: add %edx,%ebx` | memory | 0x35ff1c | fwd |
| ML-KEM vector encode | +0x63 | jb | reg/arith | `0x35fed0: cmp $0x40,%ebx` | arithmetic/control | 0x35feb0 | back |
| ML-KEM vector encode | +0x65 | jne | unknown | `?` | arithmetic/control | 0x35fef0 | fwd |
| ML-KEM vector encode | +0x6a | jae | reg/arith | `0x35fed7: cmp $0x40,%ecx` | memory | 0x35ff43 | fwd |
| ML-KEM vector encode | +0x83 | jae | reg/arith | `0x35fef0: cmp $0x40,%ecx` | memory | 0x35ff29 | fwd |
| ML-KEM vector encode | +0x93 | je | reg/arith | `0x35ff01: test %ecx,%ecx` | arithmetic/control | 0x35ff36 | fwd |
| ML-KEM CBD sampling eta=2 | +0x5a | je | reg/arith | `0x3611b8: test %eax,%eax` | memory | 0x3612b7 | fwd |
| ML-KEM CBD sampling eta=2 | +0x14a | jne | reg/arith | `0x3612a4: cmp $0x80,%rax` | arithmetic/control | 0x3611e0 | back |
| ML-KEM CBD sampling eta=2 | +0x192 | jne | reg/arith | `0x3612eb: cmp $0x80,%rcx` | arithmetic/control | 0x3612c0 | back |
| ML-KEM CBD sampling eta=3 | +0x7e | je | reg/arith | `0x36137c: test %eax,%eax` | memory | 0x3616b7 | fwd |
| ML-KEM CBD sampling eta=3 | +0x3aa | jne | reg/arith | `0x3616a6: cmp $0x40,%rcx` | arithmetic/control | 0x3613a0 | back |
| ML-KEM CBD sampling eta=3 | +0x3f2 | jne | reg/arith | `0x3616eb: cmp $0xc7,%rcx` | arithmetic/control | 0x3616c0 | back |
| ML-KEM CBD vector sampling then NTT | +0x21 | jle | reg/arith | `0x36000e: test %r8d,%r8d` | memory | 0x360070 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x60 | je | reg/arith | `0x36004e: test %eax,%eax` | call | 0x360067 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x73 | jg | reg/arith | `0x360061: dec %ebx` | arithmetic/control | 0x360030 | back |
| ML-KEM hash H | +0x2e | je | reg/arith | `0x3617ec: test %eax,%eax` | memory | 0x36185d | fwd |
| ML-KEM hash H | +0x49 | je | reg/arith | `0x361807: test %eax,%eax` | arithmetic/control | 0x361844 | fwd |
| ML-KEM hash H | +0x4e | je | reg/arith | `0x36180b: test %rbx,%rbx` | memory | 0x36181e | fwd |
| ML-KEM hash H | +0x56 | je | reg/arith | `0x361813: test %rax,%rax` | memory | 0x36181e | fwd |
| ML-KEM hash H | +0x5c | jne | mem | `0x361818: testb $0x2,0x10(%rax)` | memory | 0x361849 | fwd |
| ML-KEM hash G | +0x2e | je | reg/arith | `0x36172c: test %eax,%eax` | memory | 0x36179d | fwd |
| ML-KEM hash G | +0x49 | je | reg/arith | `0x361747: test %eax,%eax` | arithmetic/control | 0x361784 | fwd |
| ML-KEM hash G | +0x4e | je | reg/arith | `0x36174b: test %rbx,%rbx` | memory | 0x36175e | fwd |
| ML-KEM hash G | +0x56 | je | reg/arith | `0x361753: test %rax,%rax` | memory | 0x36175e | fwd |
| ML-KEM hash G | +0x5c | jne | mem | `0x361758: testb $0x2,0x10(%rax)` | memory | 0x361789 | fwd |
| ML-KEM public-key hash | +0x59 | je | reg/arith | `0x35f257: test %eax,%eax` | memory | 0x35f34b | fwd |
| ML-KEM public-key hash | +0x96 | je | reg/arith | `0x35f28f: cmp $0x200,%rsi` | memory | 0x35f2e0 | fwd |
| ML-KEM public-key hash | +0xa5 | jbe | reg/arith | `0x35f2a2: cmp $0x33,%eax` | memory | 0x35f280 | back |
| ML-KEM public-key hash | +0xb9 | je | reg/arith | `0x35f2b5: cmp $0x40,%r8d` | arithmetic/control | 0x35f2d1 | fwd |
| ML-KEM public-key hash | +0xf6 | je | reg/arith | `0x35f2f4: test %eax,%eax` | memory | 0x35f34b | fwd |
| ML-KEM public-key hash | +0x109 | jb | reg/arith | `0x35f306: cmp %rax,%rbp` | memory | 0x35f270 | back |
| ML-KEM public-key hash | +0x123 | je | reg/arith | `0x35f321: test %eax,%eax` | memory | 0x35f34b | fwd |
| ML-KEM KDF | +0x2a | je | reg/arith | `0x361048: test %eax,%eax` | memory | 0x36108e | fwd |
| ML-KEM KDF | +0x3f | je | reg/arith | `0x36105d: test %eax,%eax` | memory | 0x36108e | fwd |
| ML-KEM KDF | +0x52 | je | reg/arith | `0x361070: test %eax,%eax` | memory | 0x36108e | fwd |
| ML-KEM PRF | +0x2d | je | reg/arith | `0x3610cb: test %eax,%eax` | memory | 0x36113a | fwd |
| ML-KEM PRF | +0x46 | je | reg/arith | `0x3610e4: test %eax,%eax` | arithmetic/control | 0x361123 | fwd |
| ML-KEM PRF | +0x4b | je | reg/arith | `0x3610e8: test %r14,%r14` | memory | 0x3610fb | fwd |
| ML-KEM PRF | +0x53 | je | reg/arith | `0x3610f0: test %rax,%rax` | memory | 0x3610fb | fwd |
| ML-KEM PRF | +0x59 | jne | mem | `0x3610f5: testb $0x2,0x10(%rax)` | memory | 0x361128 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x213aae: test %eax,%eax` | memory | 0x213bb6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x213ac7: test %eax,%eax` | memory | 0x213bb6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x213ade: test %eax,%eax` | memory | 0x213bb6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x213af9: test %eax,%eax` | call+memory | 0x213bb6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x213b5b: test %eax,%eax` | call+memory | 0x213c92 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x213b86: test %eax,%eax` | memory | 0x213c92 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x213b92: test %rax,%rax` | arithmetic/control | 0x213cb4 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x213b9b: cmp $0x4,%rax` | memory | 0x213cc3 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2b7 | jae | reg/arith | `0x213cc3: cmp $0x20,%rax` | memory | 0x213cda | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x30e | jne | reg/arith | `0x213d1b: cmp %rdx,%rcx` | arithmetic/control | 0x213cf0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x34f | je | reg/arith | `0x213d54: cmp %rcx,%rax` | arithmetic/control | 0x213dd2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x353 | je | reg/arith | `0x213d61: test $0x1c,%al` | memory | 0x213dbe | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x386 | jne | reg/arith | `0x213d93: cmp %rsi,%rcx` | arithmetic/control | 0x213d80 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3c0 | jne | reg/arith | `0x213dcd: cmp %rcx,%rax` | memory | 0x213dbe | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x437 | jne | reg/arith | `0x213e43: cmp $0x20,%rcx` | memory | 0x213e10 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x58 | ja | reg/arith | `0x35c030: cmp $0x7e,%rax` | memory | 0x35c3d1 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xb0 | jbe | reg/arith | `0x35c08c: cmp $0x7,%r8` | memory | 0x35c0e7 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xf9 | jae | reg/arith | `0x35c0d6: cmp %r13,%r14` | memory | 0x35c0f0 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x105 | jae | reg/arith | `0x35c0e2: cmp %r12,%r15` | arithmetic/control | 0x35c0f0 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2c0 | jne | reg/arith | `0x35c29d: cmp %r13,%r8` | memory | 0x35c130 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2d7 | ja | reg/arith | `0x35c2b0: cmp $0xff,%r8` | arithmetic/control | 0x35c3bc | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2e4 | jae | reg/arith | `0x35c2bd: cmp $0x100,%rcx` | memory | 0x35c3a7 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x392 | jb | reg/arith | `0x35c36f: cmp %rbx,%r8` | arithmetic/control | 0x35c2b0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x39f | jne | reg/arith | `0x35c378: cmp $0x100,%rcx` | arithmetic/control | 0x35c030 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x3b2 | ja | reg/arith | `0x35c38b: cmp $0x3,%rsi` | arithmetic/control | 0x35c020 | back |
| Caller-supplied nonce-inverse limb staging (P-256) | +0x3 | je | reg/arith | `0x3fac20: test %rsi,%rsi` | memory | 0x3fac2f | fwd |
| Caller-supplied nonce-inverse limb staging (P-256) | +0xd | jb | reg/arith | `0x3fac29: cmp $0x5,%rcx` | memory | 0x3fac35 | fwd |
| Caller-supplied nonce-inverse limb staging (P-256) | +0x2b | je | reg/arith | `0x3fac3b: test %rcx,%rcx` | memory | 0x3fac5a | fwd |
| Caller-supplied nonce-inverse limb staging (P-256) | +0x64 | jae | reg/arith | `0x3fac81: cmp %rcx,%r9` | memory | 0x3fac8d | fwd |
| Caller-supplied nonce-inverse limb staging (P-256) | +0x97 | jae | reg/arith | `0x3facb4: cmp %rcx,%r10` | memory | 0x3facc0 | fwd |
| Caller-supplied nonce-inverse limb staging (P-256) | +0xca | jae | reg/arith | `0x3face7: cmp %rcx,%r11` | memory | 0x3facf3 | fwd |
