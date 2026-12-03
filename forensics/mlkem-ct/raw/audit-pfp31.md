# Binary branch audit — review aid, not a proof

- DSO: `court/tmp/pqmlkem/candidate/distribution/libcrypto.so.3`
- SHA-256: `b46e464251fa06e176d98c35c13772d78421c7ef207388ea2c8b551b5f932503`
- `.text` SHA-256: `b55199eb294fb1186ddcc96671631c6124011615b377a7bb005fa2f3de473a00`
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
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | **missing** (`arith::mont_mul_sos_into`) | | | | | | | | | | |
| Montgomery ladder carrier (ladder multiplies inlined here) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5arith15run_mont_ladder` @ 0x3e6910 | 5608 | 1174 | 97 | 2 | 3 | 18 | 5 | 0 | 76 | 0 |
| Montgomery multiply (allocating wrapper) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5arith17mont_mul_fallible` @ 0x163c90 | 2047 | 488 | 37 | 0 | 0 | 10 | 0 | 0 | 23 | 0 |
| Constant-time ladder core | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` @ 0x3eb680 (carries `mod_exp_core_consttime_from_parts`) | 1671 | 440 | 37 | 2 | 10 | 15 | 2 | 0 | 9 | 0 |
| Constant-time inversion | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5limbs21mod_inverse_consttime` @ 0x5a6140 | 11378 | 2450 | 223 | 0 | 3 | 24 | 0 | 0 | 96 | 0 |
| ECDSA scalar ladder (driver) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2ec4mult25ossl_ec_scalar_mul_ladder` @ 0x4c40d0 | 3158 | 785 | 125 | 0 | 5 | 6 | 1 | 0 | 72 | 0 |
| EC ladder step (secret core) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2ec4smpl30ossl_ec_GFp_simple_ladder_step` @ 0x487a20 | 1695 | 447 | 62 | 0 | 2 | 0 | 0 | 0 | 45 | 0 |
| RSA CRT arms | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs3rsa4ossl16rsa_ossl_mod_exp` @ 0x4ca320 | 4600 | 1126 | 156 | 0 | 2 | 8 | 0 | 0 | 123 | 0 |
| P-256 Montgomery reduction | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2ec4p25616mont_reduce_into` @ 0x398f90 | 1086 | 296 | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| P-256 x86-64 multiply | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2ec4p25612wide_mul_x86` @ 0x398d50 | 396 | 112 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 0 |
| DH key agreement (driver) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2dh3key19ossl_dh_compute_key` @ 0x53bca0 | 1187 | 277 | 35 | 0 | 3 | 0 | 1 | 0 | 28 | 0 |
| EC wNAF multiply (verification / public-scalar core) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2ec4mult16ossl_ec_wNAF_mul` @ 0x4c23e0 | 6688 | 1433 | 194 | 4 | 18 | 3 | 2 | 0 | 114 | 0 |
| ML-KEM decapsulation (provider driver) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key17ossl_ml_kem_decap` @ 0x41d7d0 | 1088 | 233 | 20 | 0 | 1 | 0 | 0 | 0 | 18 | 0 |
| ML-KEM K-PKE decrypt | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11decrypt_cpa` @ 0x3fc480 | 2864 | 683 | 37 | 0 | 0 | 6 | 0 | 0 | 10 | 0 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11encrypt_cpa` @ 0x3fcfb0 | 8922 | 1844 | 44 | 0 | 6 | 46 | 2 | 0 | 16 | 0 |
| ML-KEM inverse NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith18scalar_inverse_ntt` @ 0x4001c0 | 1366 | 295 | 12 | 0 | 13 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM inner product | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13inner_product` @ 0x3ff400 | 2209 | 455 | 11 | 0 | 2 | 12 | 1 | 0 | 1 | 0 |
| ML-KEM matrix transpose-multiply-add | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith25matrix_mult_transpose_add` @ 0x400720 | 2439 | 513 | 10 | 0 | 3 | 12 | 0 | 0 | 0 | 0 |
| ML-KEM matrix expansion (public) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13matrix_expand` @ 0x3ffcb0 | 584 | 134 | 16 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| ML-KEM vector decode 12-bit | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith16vector_decode_12` @ 0x3ffff0 | 136 | 35 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ML-KEM vector encode | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13vector_encode` @ 0x3fff00 | 237 | 71 | 10 | 0 | 0 | 0 | 0 | 0 | 5 | 0 |
| ML-KEM CBD sampling eta=2 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_2` @ 0x4011f0 | 413 | 93 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD sampling eta=3 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_3` @ 0x401390 | 1021 | 239 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD vector sampling then NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` @ 0x400080 | 312 | 83 | 3 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |
| ML-KEM hash H | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_h` @ 0x401850 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM hash G | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_g` @ 0x401790 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM public-key hash | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13hash_h_pubkey` @ 0x3ff290 | 358 | 104 | 7 | 0 | 0 | 2 | 0 | 0 | 6 | 0 |
| ML-KEM KDF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3kdf` @ 0x4010b0 | 128 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM PRF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3prf` @ 0x401130 | 177 | 60 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap` @ 0x41fc00 | 1570 | 340 | 15 | 0 | 1 | 1 | 0 | 0 | 9 | 0 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith10scalar_ntt.llvm.11115038320806151304` @ 0x3fc070 | 1030 | 235 | 10 | 0 | 14 | 0 | 0 | 0 | 3 | 0 |

## Coverage

- expected targets: 31
- resolved uniquely and disassembled: 30
- of those, audited through a verified inline mapping: 1
  - Constant-time ladder core: intended `mod_exp_core_consttime_from_parts` -> carrier `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared`
- failed: 1
  - Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) (`arith::mont_mul_sos_into`): missing

## Inline mappings declared by the inventory

A mapping is admitted only when the audit re-establishes the name derivation (`resolves_to` is `symbol` + `suffix`), the carrier's extent, a direct call from the declared caller, the wrapper's constant argument at that site, and the producer string in this DSO. It does not prove the wrapper was inlined rather than source-edited away; those are the same instructions (see the module docstring).

| target | carrier | state | caller | call site | constant | carrier extent | producer |
|---|---|---|---|---|---|---:|---|
| `mod_exp_core_consttime_from_parts` | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` | **verified, audited** | `BN_mod_exp` | +0x1a3 | `push $0x0` | 1671 B | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **Constant-time ladder core** recorded check: mod_exp_core_consttime_from_parts(ad, pd, md, n) is the one-line forwarder to mod_exp_core_consttime_from_parts_prepared(ad, pd, md, n, None); in the release DSO its only non-test caller BN_mod_exp calls the prepared entry directly with the None tag, so no out-of-line body of the wrapper is emitted

## LLVM-suffixed local copies declared by the inventory

The exact-identifier rule is unchanged. A suffixed copy is admitted only when the whole symbol matches the v0 structural form with exact length prefixes, no alias shares its start address, the producer string is in this DSO, and a declared caller has a direct call to the copy. The call site is the witness that the reviewed path reaches this body; it does not prove source identity beyond those facts (see the module docstring).

| target | observed suffix | extent | caller | direct call sites | producer |
|---|---|---:|---|---|---|
| `arith::scalar_ntt` | `5arith10scalar_ntt.llvm.11115038320806151304` | 1030 B | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` | +0x65 | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **ML-KEM forward NTT (used by re-encryption on secret-derived data)** recorded check: src/ml_kem/arith.rs::scalar_ntt has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol of that identifier is the .llvm.<digits> local copy. gencbd_vector_ntt calls that entry directly, and the same single entry is the target of two further direct calls in the file (recorded in MLKEM-REJECTION.md). The loop bounds are fixed by the degree; the value-dependent reductions compile to cmovcc, which the per-function counts report.

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x41fee0..0x41ff0e: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x41fca0` | `je 41fda6 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x41fc9e: test %eax,%eax` | **public-bound** |
| jcc | `0x41fcb9` | `je 41fda6 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x41fcb7: test %eax,%eax` | **public-bound** |
| jcc | `0x41fcd0` | `je 41fda6 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x41fcce: test %eax,%eax` | **public-bound** |
| jcc | `0x41fceb` | `je 41fda6 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x41fce9: test %eax,%eax` | **public-bound** |
| jcc | `0x41fd55` | `je 41fe82 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x282>` | `0x41fd4b: test %eax,%eax` | **public-bound** |
| jcc | `0x41fd78` | `je 41fe82 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x282>` | `0x41fd76: test %eax,%eax` | **public-bound** |
| jcc | `0x41fd85` | `je 41fea4 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2a4>` | `0x41fd82: test %rax,%rax` | **public-bound** |
| jcc | `0x41fd8f` | `jae 41feb3 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2b3>` | `0x41fd8b: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x41feb7` | `jae 41feca <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2ca>` | `0x41feb3: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x41ff0e` | `jne 41fee0 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2e0>` | `0x41ff0b: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x41ff4f` | `je 41ffc2 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3c2>` | `0x41ff44: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x41ff53` | `je 41ffae <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x41ff51: test $0x1c,%al` | **public-bound** |
| jcc | `0x41ff86` | `jne 41ff70 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x370>` | `0x41ff83: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x41ffc0` | `jne 41ffae <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x41ffbd: cmp %rcx,%rax` | **public-bound** |
| setcc | `0x41ffc6` | `setne %al` | `0x41ffc4: test %dl,%dl` | **secret-derived** |
| cmov | `0x41ffe7` | `cmovne %rcx,%rdx` | `0x41ffda: cmpl $0x0,0xa0(%rsp)` | **public-bound** |
| jcc | `0x420037` | `jne 420000 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x400>` | `0x420033: cmp $0x20,%rcx` | **public-bound** |

- secret-derived conditional jumps: 0
- undetermined conditions: 0

## Divisions

- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xdeb` (0x3e76fb): `divq 0x80(%rsp)`
- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xdfa` (0x3e770a): `divl 0x80(%rsp)`
- **Constant-time ladder core** `+0x3bd` (0x3eba3d): `div %rcx`
- **Constant-time ladder core** `+0x3ca` (0x3eba4a): `div %ecx`
- **EC wNAF multiply (verification / public-scalar core)** `+0x6f1` (0x4c2ad1): `div %rsi`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdc2` (0x4c31a2): `div %rbx`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdd1` (0x4c31b1): `div %esi`
- **EC wNAF multiply (verification / public-scalar core)** `+0x159d` (0x4c397d): `div %ebx`

## Dispatch-looking direct calls in the audited ranges

- none.

## cmov / setcc operand classes

Operand and address class only. `fixed` means a register or a stack/rip-based address; `register-based` means a memory operand addressed through an arbitrary register. Neither is a taint result.

| function | cmov | register | memory | fixed | register-based | setcc |
|---|---:|---:|---:|---:|---:|---:|
| Montgomery ladder carrier (ladder multiplies inlined here) | 3 | 3 | 0 | 3 | 0 | 18 |
| Montgomery multiply (allocating wrapper) | 0 | 0 | 0 | 0 | 0 | 10 |
| Constant-time ladder core | 10 | 10 | 0 | 10 | 0 | 15 |
| Constant-time inversion | 3 | 3 | 0 | 3 | 0 | 24 |
| ECDSA scalar ladder (driver) | 5 | 5 | 0 | 5 | 0 | 6 |
| EC ladder step (secret core) | 2 | 2 | 0 | 2 | 0 | 0 |
| RSA CRT arms | 2 | 2 | 0 | 2 | 0 | 8 |
| P-256 Montgomery reduction | 0 | 0 | 0 | 0 | 0 | 2 |
| P-256 x86-64 multiply | 0 | 0 | 0 | 0 | 0 | 9 |
| DH key agreement (driver) | 3 | 3 | 0 | 3 | 0 | 0 |
| EC wNAF multiply (verification / public-scalar core) | 18 | 18 | 0 | 18 | 0 | 3 |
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

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x16ac78, 0x16ac99, 0x16acba, 0x16acd1, 0x16ad23, 0x16ad3a, 0x16aec5, 0x16afd3, 0x16b079, 0x16b238, 0x663445, 0x66346b, 0x66348d, 0x6634a1, 0x6634cc, 0x6634df

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2b | jne | reg/arith | `0x3e6937: shr $0x3a,%rax` | memory | 0x3e69b8 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x83 | jbe | reg/arith | `0x3e6970: cmp %rbx,%rdx` | call+memory | 0x3e6a5e | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa2 | jne | reg/arith | `0x3e69ae: cmp $0xffffffffffffffff,%rbp` | memory | 0x3e6ac2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd3 | jne | reg/arith | `0x3e69e1: or %cl,%dl` | memory | 0x3e6a23 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10e | jne | reg/arith | `0x3e6a1b: cmp %rdx,%rax` | memory | 0x3e69f0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x116 | je | reg/arith | `0x3e6a23: test %rsi,%rsi` | memory | 0x3e6a4c | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x17e | je | mem | `0x3e6a89: cmpb $0x0,0x30(%rsp)` | call | 0x3e6bb5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x18f | jne | mem | `0x3e6a9b: cmpq $0x0,(%rax)` | call+memory | 0x3e69b8 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1eb | je | mem | `0x3e6af6: cmpb $0x0,0x30(%rsp)` | call | 0x3e6c0c | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1fc | jne | mem | `0x3e6b08: cmpq $0x0,(%rax)` | call+memory | 0x3e6b26 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x242 | jne | reg/arith | `0x3e6b50: or %al,%cl` | memory | 0x3e6b99 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x287 | jne | reg/arith | `0x3e6b94: cmp %rax,%rsi` | arithmetic/control | 0x3e6b60 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x28c | je | reg/arith | `0x3e6b99: test %rbp,%rbp` | memory | 0x3e69c0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2be | je | reg/arith | `0x3e6bca: cmp $0x1,%rbp` | memory | 0x3e6beb | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x30d | je | reg/arith | `0x3e6c19: cmp $0x1,%rbx` | memory | 0x3e6c3a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x372 | jne | reg/arith | `0x3e6c80: or %al,%cl` | memory | 0x3e6cc9 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x3b7 | jne | reg/arith | `0x3e6cc4: cmp %rax,%rsi` | arithmetic/control | 0x3e6c90 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x3bc | je | reg/arith | `0x3e6cc9: test %rbp,%rbp` | memory | 0x3e6cdc | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x405 | jne | reg/arith | `0x3e6d11: cmp $0xffffffffffffffff,%rbp` | memory | 0x3e6d83 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x456 | jne | reg/arith | `0x3e6d63: cmp %rax,%r13` | memory | 0x3e6d30 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4a2 | je | mem | `0x3e6dad: cmpb $0x0,0x30(%rsp)` | call | 0x3e6e61 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4b3 | jne | mem | `0x3e6dbf: cmpq $0x0,(%rax)` | call+memory | 0x3e6ddd | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4f9 | jne | reg/arith | `0x3e6e07: or %al,%cl` | memory | 0x3e6e45 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x533 | jne | reg/arith | `0x3e6e40: cmp %rax,%rsi` | arithmetic/control | 0x3e6e0d | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x538 | je | reg/arith | `0x3e6e45: test %rbp,%rbp` | memory | 0x3e6d23 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x55f | je | reg/arith | `0x3e6e6b: cmp $0x1,%r13` | memory | 0x3e6e91 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x5ad | je | mem | `0x3e6eb8: cmpb $0x0,0x30(%rsp)` | call | 0x3e6f0d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x5ba | jne | mem | `0x3e6ec6: cmpq $0x0,(%rax)` | call+memory | 0x3e6ee4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x62b | je | reg/arith | `0x3e6f37: cmp $0x1,%r13` | memory | 0x3e6f5d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x67b | je | mem | `0x3e6f86: cmpb $0x0,0x30(%rsp)` | call | 0x3e7031 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x68c | jne | mem | `0x3e6f98: cmpq $0x0,(%rax)` | call+memory | 0x3e6fb6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x6f7 | jne | reg/arith | `0x3e7004: cmp %rax,%rsi` | memory | 0x3e6fd1 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x77e | je | mem | `0x3e7089: cmpb $0x0,0x30(%rsp)` | call | 0x3e71c5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x78f | jne | mem | `0x3e709b: cmpq $0x0,(%rax)` | call+memory | 0x3e70b9 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x809 | jne | mem | `0x3e7111: cmp %rax,0x108(%rsp)` | memory | 0x3e70e6 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x843 | jne | reg/arith | `0x3e7151: or %al,%cl` | memory | 0x3e718f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x87d | jne | reg/arith | `0x3e718a: cmp %rax,%rsi` | arithmetic/control | 0x3e7157 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x882 | je | reg/arith | `0x3e718f: test %r15,%r15` | memory | 0x3e71a2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8aa | je | reg/arith | `0x3e71a2: test %r13b,%r13b` | arithmetic/control | 0x3e6de9 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8c5 | je | mem | `0x3e71cf: cmpq $0x1,0x8(%rsp)` | memory | 0x3e71ff | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x91d | je | mem | `0x3e7228: cmpb $0x0,0x30(%rsp)` | call | 0x3e727a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x92a | jne | mem | `0x3e7236: cmpq $0x0,(%rax)` | call+memory | 0x3e7254 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x97d | je | mem | `0x3e7287: cmpq $0x1,0x8(%rsp)` | memory | 0x3e72ba | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9c5 | ja | mem | `0x3e72d0: cmpl $0x3f,0x28(%rsp)` | memory | 0x3e751a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9eb | je | reg/arith | `0x3e72f9: test %esi,%esi` | memory | 0x3e751a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9fe | jo | mem | `0x3e7309: mulq 0x8(%rsp)` | call+memory | 0x3e751a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa2b | je | reg/arith | `0x3e7337: cmp $0xffffffffffffffff,%rax` | call+memory | 0x3e751a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa6e | je | reg/arith | `0x3e737a: cmp $0xffffffffffffffff,%rax` | memory | 0x3e75e0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa83 | ja | mem | `0x3e738e: cmp %rax,0x8(%rsp)` | memory | 0x3e7c7f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa9f | ja | mem | `0x3e73aa: cmp %rax,0x8(%rsp)` | memory | 0x3e7c92 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xae9 | ja | mem | `0x3e73f4: cmp 0x60(%rsp),%r15` | memory | 0x3e7cb2 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaf4 | jne | mem | `0x3e73ff: cmp %rbx,0x8(%rsp)` | memory | 0x3e7cc6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb5e | jb | reg/arith | `0x3e746a: sub $0x1,%r13` | memory | 0x3e75ea | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb6c | jo | mem | `0x3e7477: mulq 0x8(%rsp)` | memory | 0x3e7d19 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb7d | jb | reg/arith | `0x3e748a: sub %rax,%rcx` | memory | 0x3e7af1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb8c | jo | mem | `0x3e7497: mulq 0x8(%rsp)` | arithmetic/control | 0x3e7d0a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb98 | jb | reg/arith | `0x3e74a5: sub %rax,%rsi` | memory | 0x3e7b1e | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xba3 | ja | mem | `0x3e74ae: cmp %rcx,0x8(%rsp)` | memory | 0x3e7b25 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbfa | jne | reg/arith | `0x3e7508: test %al,%al` | memory | 0x3e746a | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc58 | jae | reg/arith | `0x3e7564: cmp $0x7,%rcx` | arithmetic/control | 0x3e756e | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc9c | jne | reg/arith | `0x3e75a9: cmp %rcx,%rdx` | arithmetic/control | 0x3e757e | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xca1 | je | reg/arith | `0x3e75ae: test %rax,%rax` | memory | 0x3e75c6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xcb4 | jne | reg/arith | `0x3e75c1: cmp %rdx,%rax` | memory | 0x3e75ba | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xcf4 | jb | reg/arith | `0x3e7601: cmp %rax,%r15` | memory | 0x3e7510 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd07 | jne | mem | `0x3e7612: cmp 0x8(%rsp),%rax` | memory | 0x3e7cdc | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd2d | jae | mem | `0x3e7635: cmp 0x80(%rsp),%r15` | memory | 0x3e76ed | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd93 | je | reg/arith | `0x3e76a1: test %al,%al` | call+memory | 0x3e7b6a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xde4 | je | reg/arith | `0x3e76f0: shr $0x20,%rax` | division | 0x3e7705 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xee7 | jo | mem | `0x3e77ef: mulq 0x80(%rsp)` | arithmetic/control | 0x3e7b6a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf06 | je | mem | `0x3e780e: cmp %rcx,0x80(%rsp)` | arithmetic/control | 0x3e785a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf0e | jb | reg/arith | `0x3e781b: add %rax,%rsi` | memory | 0x3e7b6a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf1c | jae | mem | `0x3e7824: cmp 0xf8(%rsp),%rsi` | memory | 0x3e7803 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf2d | jae | mem | `0x3e7835: cmp 0x110(%rsp),%rdi` | memory | 0x3e7d38 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfc4 | je | reg/arith | `0x3e78d2: test %al,%al` | memory | 0x3e7b6a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xff0 | jne | reg/arith | `0x3e78fd: dec %r13` | memory | 0x3e7876 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfff | je | mem | `0x3e7906: cmpq $0x0,0xe8(%rsp)` | memory | 0x3e7924 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x103b | je | mem | `0x3e7943: cmp 0xf0(%rsp),%rcx` | memory | 0x3e7a64 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1049 | jo | mem | `0x3e7954: mulq 0x8(%rsp)` | memory | 0x3e7d59 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1057 | jb | mem | `0x3e7962: add 0x8(%rsp),%rsi` | memory | 0x3e7d68 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1062 | ja | mem | `0x3e796d: cmp 0x60(%rsp),%rsi` | memory | 0x3e7c65 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1071 | je | mem | `0x3e7978: cmpq $0x0,0xe8(%rsp)` | arithmetic/control | 0x3e7935 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1076 | jne | reg/arith | `0x3e7983: cmp %rcx,%rbx` | memory | 0x3e7935 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x108a | je | reg/arith | `0x3e7998: test $0x1,%al` | arithmetic/control | 0x3e79a0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10c3 | jne | mem | `0x3e79cb: cmp %rax,0xa8(%rsp)` | memory | 0x3e79a2 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10d8 | je | mem | `0x3e79e0: cmp %rax,0x88(%rsp)` | memory | 0x3e7935 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10ea | je | mem | `0x3e79f1: cmpq $0x0,0x100(%rsp)` | memory | 0x3e7a18 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1106 | jne | reg/arith | `0x3e7a13: dec %rsi` | memory | 0x3e7a07 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1114 | ja | reg/arith | `0x3e7a20: cmp $0xfffffffffffffffc,%rdx` | memory | 0x3e7935 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x114d | jne | mem | `0x3e7a55: cmp %rax,0x88(%rsp)` | arithmetic/control | 0x3e7a2a | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11a0 | je | reg/arith | `0x3e7aae: test %al,%al` | memory | 0x3e7b60 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11d6 | jne | mem | `0x3e7add: cmpq $0x0,0xd0(%rsp)` | arithmetic/control | 0x3e77dc | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1282 | jne | reg/arith | `0x3e7b90: or %al,%cl` | memory | 0x3e7bc7 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x12b5 | jne | reg/arith | `0x3e7bc2: cmp %rax,%rsi` | memory | 0x3e7b96 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x12c0 | je | mem | `0x3e7bc7: cmpq $0x0,0xd8(%rsp)` | memory | 0x3e7be0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x12f8 | jne | reg/arith | `0x3e7c06: or %al,%cl` | memory | 0x3e7c41 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x132f | jne | reg/arith | `0x3e7c3c: cmp %rax,%rsi` | memory | 0x3e7c11 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x133a | je | mem | `0x3e7c41: cmpq $0x0,0xe0(%rsp)` | memory | 0x3e751f | back |
| Montgomery multiply (allocating wrapper) | +0x3a | jne | reg/arith | `0x163cc7: test %rbx,%rbx` | memory | 0x163d58 | fwd |
| Montgomery multiply (allocating wrapper) | +0x83 | je | mem | `0x163d0e: cmpb $0x0,0x40(%rsp)` | call | 0x163db4 | fwd |
| Montgomery multiply (allocating wrapper) | +0x94 | jne | mem | `0x163d20: cmpq $0x0,(%rax)` | call+memory | 0x163d3e | fwd |
| Montgomery multiply (allocating wrapper) | +0xbd | jne | reg/arith | `0x163d4a: test %rbx,%rbx` | arithmetic/control | 0x163f4e | fwd |
| Montgomery multiply (allocating wrapper) | +0xed | je | mem | `0x163d78: cmpb $0x0,0x40(%rsp)` | call | 0x163f86 | fwd |
| Montgomery multiply (allocating wrapper) | +0xfe | jne | mem | `0x163d8a: cmpq $0x0,(%rax)` | call+memory | 0x163da8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x13a | je | reg/arith | `0x163dc6: cmp $0x1,%r12` | memory | 0x163dec | fwd |
| Montgomery multiply (allocating wrapper) | +0x166 | jne | reg/arith | `0x163df3: test %rbx,%rbx` | memory | 0x163fb8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x17a | jne | reg/arith | `0x163e07: or %rax,%r14` | memory | 0x163ede | fwd |
| Montgomery multiply (allocating wrapper) | +0x1b7 | je | reg/arith | `0x163e44: test %rbx,%rbx` | memory | 0x163e8e | fwd |
| Montgomery multiply (allocating wrapper) | +0x1ee | jne | reg/arith | `0x163e7b: cmp %rax,%r13` | memory | 0x163e50 | back |
| Montgomery multiply (allocating wrapper) | +0x236 | jne | reg/arith | `0x163ec3: cmp %rax,%r12` | memory | 0x163e90 | back |
| Montgomery multiply (allocating wrapper) | +0x2a6 | jne | reg/arith | `0x163f33: cmp %rax,%r14` | memory | 0x163f00 | back |
| Montgomery multiply (allocating wrapper) | +0x2bc | je | reg/arith | `0x163f49: test %rbx,%rbx` | arithmetic/control | 0x163f74 | fwd |
| Montgomery multiply (allocating wrapper) | +0x309 | jne | reg/arith | `0x163f90: cmp $0x1,%rbx` | memory | 0x16401a | fwd |
| Montgomery multiply (allocating wrapper) | +0x34d | je | mem | `0x163fd8: cmpb $0x0,0x40(%rsp)` | call | 0x16404c | fwd |
| Montgomery multiply (allocating wrapper) | +0x35f | jne | mem | `0x163fe6: cmpq $0x0,(%rax)` | call+memory | 0x164009 | fwd |
| Montgomery multiply (allocating wrapper) | +0x3cd | je | reg/arith | `0x164054: cmp $0x1,%rbx` | memory | 0x164081 | fwd |
| Montgomery multiply (allocating wrapper) | +0x406 | jne | reg/arith | `0x164093: or %rax,%r14` | memory | 0x164182 | fwd |
| Montgomery multiply (allocating wrapper) | +0x47a | je | reg/arith | `0x164107: cmp %rbx,%r14` | memory | 0x1641d8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x490 | je | reg/arith | `0x16411d: test %rax,%rax` | memory | 0x1640d8 | back |
| Montgomery multiply (allocating wrapper) | +0x4e2 | jne | reg/arith | `0x16416f: cmp %r8,%r12` | arithmetic/control | 0x164130 | back |
| Montgomery multiply (allocating wrapper) | +0x4e7 | jne | reg/arith | `0x164174: test $0x1,%bl` | arithmetic/control | 0x1640d8 | back |
| Montgomery multiply (allocating wrapper) | +0x536 | jne | reg/arith | `0x1641c3: cmp %rax,%rsi` | memory | 0x164198 | back |
| Montgomery multiply (allocating wrapper) | +0x5b2 | je | reg/arith | `0x16423f: cmp %rbx,%rdx` | memory | 0x1642ea | fwd |
| Montgomery multiply (allocating wrapper) | +0x5c2 | je | mem | `0x16424d: cmp 0x8(%rsp),%r13` | memory | 0x164429 | fwd |
| Montgomery multiply (allocating wrapper) | +0x5f3 | je | reg/arith | `0x164280: cmp %r9,%r12` | memory | 0x164403 | fwd |
| Montgomery multiply (allocating wrapper) | +0x620 | jne | reg/arith | `0x1642ad: cmp %r9,%rbx` | memory | 0x164280 | back |
| Montgomery multiply (allocating wrapper) | +0x631 | je | mem | `0x1642b9: cmp 0x80(%rsp),%r13` | memory | 0x164220 | back |
| Montgomery multiply (allocating wrapper) | +0x653 | jne | reg/arith | `0x1642e0: cmp %rax,%rcx` | arithmetic/control | 0x1642d0 | back |
| Montgomery multiply (allocating wrapper) | +0x66a | je | reg/arith | `0x1642f7: test %rax,%rax` | memory | 0x16435d | fwd |
| Montgomery multiply (allocating wrapper) | +0x6c4 | jne | reg/arith | `0x164351: cmp %rdx,%r10` | arithmetic/control | 0x16431c | back |
| Montgomery multiply (allocating wrapper) | +0x6c9 | jne | reg/arith | `0x164356: test $0x1,%bl` | arithmetic/control | 0x164370 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73a | ja | reg/arith | `0x1643c7: cmp %r14,%r9` | arithmetic/control | 0x164433 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73f | je | reg/arith | `0x1643cc: cmp %rsi,%rbx` | memory | 0x16443c | fwd |
| Montgomery multiply (allocating wrapper) | +0x76c | jne | reg/arith | `0x1643f8: add $0xfffffffffffffff8,%r10` | arithmetic/control | 0x1643c3 | back |
| Montgomery multiply (allocating wrapper) | +0x7de | je | reg/arith | `0x16446b: test %rbx,%rbx` | memory | 0x164487 | fwd |
| Constant-time ladder core | +0x34 | jb | reg/arith | `0x3eb6b0: sub $0x1,%rax` | memory | 0x3eb70d | fwd |
| Constant-time ladder core | +0x3b | je | mem | `0x3eb6b6: cmpq $0x0,(%r9,%rax,8)` | memory | 0x3eb6b0 | back |
| Constant-time ladder core | +0x51 | jne | reg/arith | `0x3eb6ce: or %r10,%r11` | memory | 0x3eb6ec | fwd |
| Constant-time ladder core | +0x6e | jne | reg/arith | `0x3eb6ec: test $0x1,%al` | call | 0x3eb701 | fwd |
| Constant-time ladder core | +0x8b | jbe | reg/arith | `0x3eb708: cmp %rbx,%r8` | memory | 0x3eb723 | fwd |
| Constant-time ladder core | +0xef | je | mem | `0x3eb76a: cmpb $0x0,0x50(%rsp)` | call | 0x3eb7a2 | fwd |
| Constant-time ladder core | +0xfc | jne | mem | `0x3eb778: cmpq $0x0,(%rax)` | call+memory | 0x3eb796 | fwd |
| Constant-time ladder core | +0x12e | je | reg/arith | `0x3eb7aa: cmp $0x1,%rbx` | memory | 0x3eb7db | fwd |
| Constant-time ladder core | +0x17f | jae | reg/arith | `0x3eb7fb: cmp $0x18,%rcx` | memory | 0x3eb815 | fwd |
| Constant-time ladder core | +0x1be | je | reg/arith | `0x3eb83b: cmp %r11,%r9` | arithmetic/control | 0x3eb8a5 | fwd |
| Constant-time ladder core | +0x1c9 | jae | reg/arith | `0x3eb846: cmp %rsi,%r9` | memory | 0x3eb86f | fwd |
| Constant-time ladder core | +0x1d9 | jb | reg/arith | `0x3eb856: cmp %rsi,%r9` | memory | 0x3eb87e | fwd |
| Constant-time ladder core | +0x1e8 | jb | reg/arith | `0x3eb865: cmp %rsi,%r9` | arithmetic/control | 0x3eb88f | fwd |
| Constant-time ladder core | +0x1fc | jae | reg/arith | `0x3eb879: cmp %rsi,%r9` | memory | 0x3eb85b | back |
| Constant-time ladder core | +0x20d | jae | reg/arith | `0x3eb88a: cmp %rsi,%r9` | memory | 0x3eb86a | back |
| Constant-time ladder core | +0x21e | jb | reg/arith | `0x3eb89b: cmp %rsi,%r9` | arithmetic/control | 0x3eb82b | back |
| Constant-time ladder core | +0x228 | je | reg/arith | `0x3eb8a5: test %rax,%rax` | memory | 0x3eb8e3 | fwd |
| Constant-time ladder core | +0x249 | je | reg/arith | `0x3eb8c6: cmp %r8,%rax` | memory | 0x3eb8e3 | fwd |
| Constant-time ladder core | +0x252 | jb | reg/arith | `0x3eb8cf: cmp %rsi,%r9` | memory | 0x3eb8bb | back |
| Constant-time ladder core | +0x261 | jne | reg/arith | `0x3eb8de: cmp %r8,%rax` | arithmetic/control | 0x3eb8cb | back |
| Constant-time ladder core | +0x26a | jne | reg/arith | `0x3eb8e6: shr $0x3a,%rax` | arithmetic/control | 0x3ebc9e | fwd |
| Constant-time ladder core | +0x2b0 | jo | reg/arith | `0x3eb928: mul %rdx` | arithmetic/control | 0x3ebcaa | fwd |
| Constant-time ladder core | +0x2ff | je | reg/arith | `0x3eb972: cmp $0x1,%dl` | arithmetic/control | 0x3ebcb6 | fwd |
| Constant-time ladder core | +0x326 | je | reg/arith | `0x3eb9a4: cmp $0x1,%al` | arithmetic/control | 0x3ebcc9 | fwd |
| Constant-time ladder core | +0x367 | je | reg/arith | `0x3eb9df: cmp $0x1,%cl` | memory | 0x3ebcdc | fwd |
| Constant-time ladder core | +0x3b6 | je | mem | `0x3eba30: cmpq $0x0,0x10(%rsp)` | division | 0x3eba45 | fwd |
| Constant-time ladder core | +0x3e1 | jo | reg/arith | `0x3eba5e: mul %rdx` | arithmetic/control | 0x3ebb96 | fwd |
| Constant-time ladder core | +0x3fa | jb | reg/arith | `0x3eba77: add %rax,%r8` | arithmetic/control | 0x3eba7f | fwd |
| Constant-time ladder core | +0x432 | je | reg/arith | `0x3ebaaf: cmp $0x1,%dl` | arithmetic/control | 0x3ebba2 | fwd |
| Constant-time ladder core | +0x459 | je | reg/arith | `0x3ebad7: cmp $0x1,%al` | arithmetic/control | 0x3ebbb5 | fwd |
| Constant-time ladder core | +0x49a | je | reg/arith | `0x3ebb17: cmp $0x1,%dl` | arithmetic/control | 0x3ebbc8 | fwd |
| Constant-time ladder core | +0x4bf | je | reg/arith | `0x3ebb3c: cmp $0x1,%dl` | memory | 0x3ebbdb | fwd |
| Constant-time ladder core | +0x4de | jb | reg/arith | `0x3ebb4d: adc %r13,%r15` | memory | 0x3ebb66 | fwd |
| Constant-time ladder core | +0x509 | je | reg/arith | `0x3ebb7b: cmp $0x8,%rcx` | arithmetic/control | 0x3ebbee | fwd |
| Constant-time ladder core | +0x50e | jb | reg/arith | `0x3ebb8b: cmp $0x9,%edi` | arithmetic/control | 0x3eba23 | back |
| Constant-time ladder core | +0x576 | je | reg/arith | `0x3ebbf3: test %rax,%rax` | call+memory | 0x3ebc22 | fwd |
| Constant-time ladder core | +0x600 | jne | reg/arith | `0x3ebc7d: cmp %rax,%r15` | memory | 0x3ebc52 | back |
| Constant-time inversion | +0x17 | je | reg/arith | `0x5a6154: test %r8,%r8` | memory | 0x5a61ca | fwd |
| Constant-time inversion | +0x1f | je | mem | `0x5a615c: testb $0x1,(%rcx)` | arithmetic/control | 0x5a61ca | fwd |
| Constant-time inversion | +0x32 | jne | reg/arith | `0x5a616e: shr $0x39,%rax` | call+memory | 0x5a61ca | fwd |
| Constant-time inversion | +0x63 | je | mem | `0x5a619e: cmpb $0x0,0x10(%rsp)` | call | 0x5a61e7 | fwd |
| Constant-time inversion | +0x70 | jne | mem | `0x5a61ac: cmpq $0x0,(%rax)` | call+memory | 0x5a61ca | fwd |
| Constant-time inversion | +0xb3 | je | reg/arith | `0x5a61ef: cmp $0x1,%rbx` | memory | 0x5a6210 | fwd |
| Constant-time inversion | +0x10f | je | mem | `0x5a624a: cmpb $0x0,0x10(%rsp)` | call | 0x5a62ce | fwd |
| Constant-time inversion | +0x11c | jne | mem | `0x5a6258: cmpq $0x0,(%rax)` | call+memory | 0x5a6276 | fwd |
| Constant-time inversion | +0x176 | jne | reg/arith | `0x5a62b3: cmp %rax,%rbx` | memory | 0x5a6280 | back |
| Constant-time inversion | +0x19a | je | reg/arith | `0x5a62d6: cmp $0x1,%rbx` | memory | 0x5a62f7 | fwd |
| Constant-time inversion | +0x200 | je | mem | `0x5a633b: cmpb $0x0,0x10(%rsp)` | call | 0x5a63bc | fwd |
| Constant-time inversion | +0x20d | jne | mem | `0x5a6349: cmpq $0x0,(%rax)` | call+memory | 0x5a6367 | fwd |
| Constant-time inversion | +0x267 | jne | reg/arith | `0x5a63a4: cmp %rax,%rsi` | memory | 0x5a6371 | back |
| Constant-time inversion | +0x291 | je | mem | `0x5a63c4: cmpq $0x1,(%rsp)` | memory | 0x5a63fc | fwd |
| Constant-time inversion | +0x2f0 | je | mem | `0x5a642b: cmpb $0x0,0x10(%rsp)` | call | 0x5a64e0 | fwd |
| Constant-time inversion | +0x301 | jne | mem | `0x5a643d: cmpq $0x0,(%rax)` | call+memory | 0x5a645b | fwd |
| Constant-time inversion | +0x33f | jne | reg/arith | `0x5a647d: or %cl,%dl` | memory | 0x5a64bf | fwd |
| Constant-time inversion | +0x379 | jne | reg/arith | `0x5a64b6: cmp %rax,%rsi` | memory | 0x5a648b | back |
| Constant-time inversion | +0x382 | je | reg/arith | `0x5a64bf: test %rax,%rax` | memory | 0x5a6367 | back |
| Constant-time inversion | +0x3b2 | je | mem | `0x5a64ed: cmpq $0x1,(%rsp)` | memory | 0x5a651c | fwd |
| Constant-time inversion | +0x408 | je | mem | `0x5a6543: cmpb $0x0,0x10(%rsp)` | call | 0x5a6604 | fwd |
| Constant-time inversion | +0x419 | jne | mem | `0x5a6555: cmpq $0x0,(%rax)` | call+memory | 0x5a6573 | fwd |
| Constant-time inversion | +0x460 | jne | reg/arith | `0x5a659e: or %cl,%al` | memory | 0x5a65dc | fwd |
| Constant-time inversion | +0x49a | jne | reg/arith | `0x5a65d7: cmp %rax,%rsi` | memory | 0x5a65ac | back |
| Constant-time inversion | +0x4a1 | je | mem | `0x5a65dc: cmpq $0x0,(%rsp)` | memory | 0x5a65f6 | fwd |
| Constant-time inversion | +0x4d0 | je | reg/arith | `0x5a660c: cmp $0x1,%rbx` | memory | 0x5a6630 | fwd |
| Constant-time inversion | +0x51c | je | mem | `0x5a6657: cmpb $0x0,0x10(%rsp)` | call | 0x5a6691 | fwd |
| Constant-time inversion | +0x529 | jne | mem | `0x5a6665: cmpq $0x0,(%rax)` | call+memory | 0x5a6683 | fwd |
| Constant-time inversion | +0x55f | je | reg/arith | `0x5a669b: cmp $0x1,%rbx` | memory | 0x5a66c3 | fwd |
| Constant-time inversion | +0x5b1 | je | reg/arith | `0x5a66ed: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a6c6a | fwd |
| Constant-time inversion | +0x5f8 | je | reg/arith | `0x5a6734: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a6c78 | fwd |
| Constant-time inversion | +0x63f | je | reg/arith | `0x5a677b: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a84c4 | fwd |
| Constant-time inversion | +0x686 | je | reg/arith | `0x5a67c2: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a84d2 | fwd |
| Constant-time inversion | +0x6ce | je | reg/arith | `0x5a680a: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a84e0 | fwd |
| Constant-time inversion | +0x716 | je | reg/arith | `0x5a6852: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a84ee | fwd |
| Constant-time inversion | +0x75e | je | reg/arith | `0x5a689a: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a84fc | fwd |
| Constant-time inversion | +0x7a3 | je | reg/arith | `0x5a68df: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a850a | fwd |
| Constant-time inversion | +0x7e8 | je | reg/arith | `0x5a6924: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a8518 | fwd |
| Constant-time inversion | +0x82d | je | reg/arith | `0x5a6969: cmp $0xffffffffffffffff,%rax` | call+memory | 0x5a87c9 | fwd |
| Constant-time inversion | +0x873 | je | reg/arith | `0x5a69af: cmp $0xffffffffffffffff,%rax` | memory | 0x5a87d4 | fwd |
| Constant-time inversion | +0xbe8 | je | mem | `0x5a6d10: cmp 0x2b0(%rsp),%rdx` | memory | 0x5a8526 | fwd |
| Constant-time inversion | +0xca3 | je | mem | `0x5a6dda: cmpq $0x0,0x148(%rsp)` | memory | 0x5a6e3c | fwd |
| Constant-time inversion | +0xce2 | je | reg/arith | `0x5a6e1e: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x5a6e3e | fwd |
| Constant-time inversion | +0xce7 | jae | reg/arith | `0x5a6e24: cmp %rbx,%rcx` | memory | 0x5a6e30 | fwd |
| Constant-time inversion | +0xcf5 | jb | reg/arith | `0x5a6e32: cmp %rbx,%rcx` | arithmetic/control | 0x5a6df3 | back |
| Constant-time inversion | +0xd07 | je | mem | `0x5a6e3e: cmpq $0x0,0x140(%rsp)` | memory | 0x5a6ea3 | fwd |
| Constant-time inversion | +0xd45 | je | reg/arith | `0x5a6e81: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x5a6ea3 | fwd |
| Constant-time inversion | +0xd4a | jae | reg/arith | `0x5a6e87: cmp %rbx,%rcx` | memory | 0x5a6e97 | fwd |
| Constant-time inversion | +0xd5c | jb | reg/arith | `0x5a6e99: cmp %rbx,%rcx` | arithmetic/control | 0x5a6e58 | back |
| Constant-time inversion | +0xdb3 | je | mem | `0x5a6eea: cmpq $0x0,0x130(%rsp)` | memory | 0x5a6fe2 | fwd |
| Constant-time inversion | +0xdc2 | je | mem | `0x5a6ef9: cmpq $0x0,0x270(%rsp)` | memory | 0x5a6fac | fwd |
| Constant-time inversion | +0xe1b | je | reg/arith | `0x5a6f57: add $0xfffffffffffffffe,%r8` | memory | 0x5a6f9b | fwd |
| Constant-time inversion | +0xe2c | jae | reg/arith | `0x5a6f69: cmp %rbx,%rdi` | memory | 0x5a6f79 | fwd |
| Constant-time inversion | +0xe55 | jb | reg/arith | `0x5a6f92: cmp %rbx,%rcx` | arithmetic/control | 0x5a6f2e | back |
| Constant-time inversion | +0xe63 | je | mem | `0x5a6f9b: testb $0x1,0x250(%rsp)` | memory | 0x5a6fe2 | fwd |
| Constant-time inversion | +0xe8f | jae | reg/arith | `0x5a6fcc: cmp %rbx,%rdi` | memory | 0x5a6fd8 | fwd |
| Constant-time inversion | +0xeab | je | mem | `0x5a6fe2: cmpq $0x0,0x150(%rsp)` | memory | 0x5a70f5 | fwd |
| Constant-time inversion | +0xeba | je | mem | `0x5a6ff1: cmpq $0x0,0x268(%rsp)` | memory | 0x5a70b3 | fwd |
| Constant-time inversion | +0xf17 | je | reg/arith | `0x5a7053: add $0xfffffffffffffffe,%r8` | memory | 0x5a70a2 | fwd |
| Constant-time inversion | +0xf2e | jae | mem | `0x5a7066: cmp 0x148(%rsp),%rdi` | memory | 0x5a707b | fwd |
| Constant-time inversion | +0xf5c | jb | mem | `0x5a7094: cmp 0x148(%rsp),%rcx` | arithmetic/control | 0x5a702a | back |
| Constant-time inversion | +0xf6a | je | mem | `0x5a70a2: testb $0x1,0x248(%rsp)` | memory | 0x5a70f5 | fwd |
| Constant-time inversion | +0xf9b | jae | mem | `0x5a70d3: cmp 0x148(%rsp),%rdi` | memory | 0x5a70eb | fwd |
| Constant-time inversion | +0x1034 | je | reg/arith | `0x5a7170: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x5a71b8 | fwd |
| Constant-time inversion | +0x1039 | jae | reg/arith | `0x5a7176: cmp %rbx,%rcx` | memory | 0x5a7182 | fwd |
| Constant-time inversion | +0x104c | jae | mem | `0x5a7184: cmp 0x130(%rsp),%rcx` | memory | 0x5a719c | fwd |
| Constant-time inversion | +0x1072 | jb | mem | `0x5a71aa: cmp 0x150(%rsp),%rcx` | arithmetic/control | 0x5a714f | back |
| Constant-time inversion | +0x1081 | je | mem | `0x5a71b8: cmpq $0x0,0x130(%rsp)` | memory | 0x5a72b9 | fwd |
| Constant-time inversion | +0x1090 | je | mem | `0x5a71c7: cmpq $0x0,0x270(%rsp)` | memory | 0x5a727f | fwd |
| Constant-time inversion | +0x10ee | je | reg/arith | `0x5a722a: add $0xfffffffffffffffe,%r8` | memory | 0x5a726e | fwd |
| Constant-time inversion | +0x10ff | jae | reg/arith | `0x5a723c: cmp %rbx,%rdi` | memory | 0x5a724c | fwd |
| Constant-time inversion | +0x1128 | jb | reg/arith | `0x5a7265: cmp %rbx,%rcx` | arithmetic/control | 0x5a7201 | back |
| Constant-time inversion | +0x1136 | je | mem | `0x5a726e: testb $0x1,0x250(%rsp)` | memory | 0x5a72b9 | fwd |
| Constant-time inversion | +0x1162 | jae | reg/arith | `0x5a729f: cmp %rbx,%rdi` | memory | 0x5a72af | fwd |
| Constant-time inversion | +0x1182 | je | mem | `0x5a72b9: cmpq $0x0,0x150(%rsp)` | memory | 0x5a73cc | fwd |
| Constant-time inversion | +0x1191 | je | mem | `0x5a72c8: cmpq $0x0,0x268(%rsp)` | memory | 0x5a738a | fwd |
| Constant-time inversion | +0x11ee | je | reg/arith | `0x5a732a: add $0xfffffffffffffffe,%r8` | memory | 0x5a7379 | fwd |
| Constant-time inversion | +0x1205 | jae | mem | `0x5a733d: cmp 0x140(%rsp),%rdi` | memory | 0x5a7352 | fwd |
| Constant-time inversion | +0x1233 | jb | mem | `0x5a736b: cmp 0x140(%rsp),%rcx` | arithmetic/control | 0x5a7301 | back |
| Constant-time inversion | +0x1241 | je | mem | `0x5a7379: testb $0x1,0x248(%rsp)` | memory | 0x5a73cc | fwd |
| Constant-time inversion | +0x1272 | jae | mem | `0x5a73aa: cmp 0x140(%rsp),%rdi` | memory | 0x5a73c2 | fwd |
| Constant-time inversion | +0x12f3 | je | reg/arith | `0x5a742f: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x5a747b | fwd |
| Constant-time inversion | +0x12f8 | jae | reg/arith | `0x5a7435: cmp %rbx,%rcx` | memory | 0x5a7445 | fwd |
| Constant-time inversion | +0x130f | jae | mem | `0x5a7447: cmp 0x130(%rsp),%rcx` | memory | 0x5a745f | fwd |
| Constant-time inversion | +0x1335 | jb | mem | `0x5a746d: cmp 0x150(%rsp),%rcx` | arithmetic/control | 0x5a740e | back |
| Constant-time inversion | +0x1344 | je | mem | `0x5a747b: cmpq $0x0,0x80(%rsp)` | memory | 0x5a7493 | fwd |
| Constant-time inversion | +0x136b | je | mem | `0x5a74a2: cmpq $0x0,0x118(%rsp)` | memory | 0x5a75c3 | fwd |
| Constant-time inversion | +0x137a | je | mem | `0x5a74b1: cmpq $0x0,0x198(%rsp)` | memory | 0x5a7587 | fwd |
| Constant-time inversion | +0x13db | je | reg/arith | `0x5a7517: add $0xfffffffffffffffe,%r8` | memory | 0x5a7573 | fwd |
| Constant-time inversion | +0x13f5 | jae | mem | `0x5a752d: cmp 0x80(%rsp),%rdi` | memory | 0x5a7545 | fwd |
| Constant-time inversion | +0x1429 | jb | mem | `0x5a7561: cmp 0x80(%rsp),%rcx` | arithmetic/control | 0x5a74e8 | back |
| Constant-time inversion | +0x143b | je | mem | `0x5a7573: testb $0x1,0x180(%rsp)` | memory | 0x5a75c3 | fwd |
| Constant-time inversion | +0x146c | jae | mem | `0x5a75a4: cmp 0x80(%rsp),%rdi` | memory | 0x5a75b9 | fwd |
| Constant-time inversion | +0x148c | je | mem | `0x5a75c3: cmpq $0x0,0x188(%rsp)` | memory | 0x5a7627 | fwd |
| Constant-time inversion | +0x14c3 | je | reg/arith | `0x5a75ff: add $0xfffffffffffffff8,%rax` | memory | 0x5a7627 | fwd |
| Constant-time inversion | +0x14cd | jae | mem | `0x5a7605: cmp 0x80(%rsp),%rcx` | memory | 0x5a761a | fwd |
| Constant-time inversion | +0x14e0 | jb | mem | `0x5a761c: cmp (%rsp),%rcx` | arithmetic/control | 0x5a75dc | back |
| Constant-time inversion | +0x14f3 | ja | mem | `0x5a762f: cmp %rax,(%rsp)` | arithmetic/control | 0x5a8985 | fwd |
| Constant-time inversion | +0x14f9 | jae | unknown | `?` | memory | 0x5a8a3f | fwd |
| Constant-time inversion | +0x1505 | je | mem | `0x5a763f: cmpq $0x0,0x28(%rsp)` | memory | 0x5a7714 | fwd |
| Constant-time inversion | +0x1520 | jne | mem | `0x5a7658: testb $0x8,0xa0(%rsp)` | memory | 0x5a7683 | fwd |
| Constant-time inversion | +0x152e | jae | mem | `0x5a766a: cmp (%rsp),%rax` | memory | 0x5a768d | fwd |
| Constant-time inversion | +0x156e | je | mem | `0x5a76a5: cmpq $0x0,0xa0(%rsp)` | memory | 0x5a7714 | fwd |
| Constant-time inversion | +0x159c | je | mem | `0x5a76d7: cmp 0x30(%rsp),%rax` | memory | 0x5a7714 | fwd |
| Constant-time inversion | +0x15a9 | jae | mem | `0x5a76e5: cmp (%rsp),%rdi` | memory | 0x5a76f6 | fwd |
| Constant-time inversion | +0x15ce | jb | mem | `0x5a770a: cmp (%rsp),%rcx` | arithmetic/control | 0x5a76bd | back |
| Constant-time inversion | +0x15dd | je | mem | `0x5a7714: cmpq $0x0,0x118(%rsp)` | memory | 0x5a77e3 | fwd |
| Constant-time inversion | +0x15ec | je | mem | `0x5a7723: cmpq $0x0,0x198(%rsp)` | memory | 0x5a77b7 | fwd |
| Constant-time inversion | +0x1627 | je | mem | `0x5a775f: cmp 0x1b0(%rsp),%rdx` | memory | 0x5a77a3 | fwd |
| Constant-time inversion | +0x1634 | jae | mem | `0x5a776f: cmp 0x28(%rsp),%rdx` | memory | 0x5a7781 | fwd |
| Constant-time inversion | +0x165d | jb | mem | `0x5a7798: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x5a773b | back |
| Constant-time inversion | +0x166b | je | mem | `0x5a77a3: testb $0x1,0x180(%rsp)` | arithmetic/control | 0x5a77e3 | fwd |
| Constant-time inversion | +0x1683 | jae | mem | `0x5a77be: cmp 0x28(%rsp),%rax` | memory | 0x5a77d0 | fwd |
| Constant-time inversion | +0x16a9 | je | mem | `0x5a77e3: cmpq $0x0,0x28(%rsp)` | memory | 0x5a7852 | fwd |
| Constant-time inversion | +0x16e5 | je | reg/arith | `0x5a7821: add $0xfffffffffffffff8,%rax` | memory | 0x5a784d | fwd |
| Constant-time inversion | +0x16ef | jae | mem | `0x5a7827: cmp 0x80(%rsp),%rcx` | memory | 0x5a783c | fwd |
| Constant-time inversion | +0x1706 | jb | mem | `0x5a783e: cmp 0x88(%rsp),%rcx` | arithmetic/control | 0x5a77f9 | back |
| Constant-time inversion | +0x171a | je | mem | `0x5a7854: cmpq $0x0,0x68(%rsp)` | memory | 0x5a78cb | fwd |
| Constant-time inversion | +0x175c | je | reg/arith | `0x5a7898: add $0xfffffffffffffff8,%rax` | memory | 0x5a78bb | fwd |
| Constant-time inversion | +0x1762 | jae | mem | `0x5a789e: cmp (%rsp),%rcx` | memory | 0x5a78ad | fwd |
| Constant-time inversion | +0x1774 | jb | mem | `0x5a78af: cmp 0x28(%rsp),%rcx` | arithmetic/control | 0x5a786b | back |
| Constant-time inversion | +0x17a3 | je | mem | `0x5a78da: cmpq $0x0,0x110(%rsp)` | memory | 0x5a79f0 | fwd |
| Constant-time inversion | +0x17b2 | je | mem | `0x5a78e9: cmpq $0x0,0x190(%rsp)` | memory | 0x5a79b4 | fwd |
| Constant-time inversion | +0x1812 | je | reg/arith | `0x5a794e: add $0xfffffffffffffffe,%r8` | memory | 0x5a79a0 | fwd |
| Constant-time inversion | +0x1829 | jae | mem | `0x5a7964: cmp 0x68(%rsp),%rdi` | memory | 0x5a7979 | fwd |
| Constant-time inversion | +0x185a | jb | mem | `0x5a7995: cmp 0x68(%rsp),%rcx` | arithmetic/control | 0x5a791f | back |
| Constant-time inversion | +0x1868 | je | mem | `0x5a79a0: testb $0x1,0x178(%rsp)` | memory | 0x5a79f0 | fwd |
| Constant-time inversion | +0x1896 | jae | mem | `0x5a79d1: cmp 0x68(%rsp),%rdi` | memory | 0x5a79e6 | fwd |
| Constant-time inversion | +0x18e5 | je | reg/arith | `0x5a7a21: add $0xfffffffffffffff8,%rax` | memory | 0x5a7a49 | fwd |
| Constant-time inversion | +0x18ec | jae | mem | `0x5a7a27: cmp 0x68(%rsp),%rcx` | memory | 0x5a7a3c | fwd |
| Constant-time inversion | +0x1902 | jb | mem | `0x5a7a3e: cmp (%rsp),%rcx` | arithmetic/control | 0x5a79fe | back |
| Constant-time inversion | +0x190f | je | mem | `0x5a7a49: cmpq $0x0,0x28(%rsp)` | memory | 0x5a7b1e | fwd |
| Constant-time inversion | +0x192a | jne | mem | `0x5a7a62: testb $0x8,0xa0(%rsp)` | memory | 0x5a7a8d | fwd |
| Constant-time inversion | +0x1938 | jae | mem | `0x5a7a74: cmp (%rsp),%rax` | memory | 0x5a7a97 | fwd |
| Constant-time inversion | +0x1978 | je | mem | `0x5a7aaf: cmpq $0x0,0xa0(%rsp)` | memory | 0x5a7b1e | fwd |
| Constant-time inversion | +0x19a6 | je | mem | `0x5a7ae1: cmp 0x30(%rsp),%rax` | memory | 0x5a7b1e | fwd |
| Constant-time inversion | +0x19b3 | jae | mem | `0x5a7aef: cmp (%rsp),%rdi` | memory | 0x5a7b00 | fwd |
| Constant-time inversion | +0x19d8 | jb | mem | `0x5a7b14: cmp (%rsp),%rcx` | arithmetic/control | 0x5a7ac7 | back |
| Constant-time inversion | +0x19e7 | je | mem | `0x5a7b1e: cmpq $0x0,0x110(%rsp)` | memory | 0x5a7bed | fwd |
| Constant-time inversion | +0x19f6 | je | mem | `0x5a7b2d: cmpq $0x0,0x190(%rsp)` | memory | 0x5a7bc1 | fwd |
| Constant-time inversion | +0x1a31 | je | mem | `0x5a7b69: cmp 0x1a8(%rsp),%rdx` | memory | 0x5a7bad | fwd |
| Constant-time inversion | +0x1a3e | jae | mem | `0x5a7b79: cmp 0x28(%rsp),%rdx` | memory | 0x5a7b8b | fwd |
| Constant-time inversion | +0x1a67 | jb | mem | `0x5a7ba2: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x5a7b45 | back |
| Constant-time inversion | +0x1a75 | je | mem | `0x5a7bad: testb $0x1,0x178(%rsp)` | arithmetic/control | 0x5a7bed | fwd |
| Constant-time inversion | +0x1a8d | jae | mem | `0x5a7bc8: cmp 0x28(%rsp),%rax` | memory | 0x5a7bda | fwd |
| Constant-time inversion | +0x1ad8 | je | mem | `0x5a7c0f: cmpq $0x0,0x1f8(%rsp)` | memory | 0x5a7ca6 | fwd |
| Constant-time inversion | +0x1b27 | je | reg/arith | `0x5a7c63: add $0xfffffffffffffff8,%rax` | memory | 0x5a7ca6 | fwd |
| Constant-time inversion | +0x1b31 | jae | mem | `0x5a7c69: cmp 0x80(%rsp),%rcx` | memory | 0x5a7c7e | fwd |
| Constant-time inversion | +0x1b48 | jae | mem | `0x5a7c80: cmp 0x118(%rsp),%rcx` | memory | 0x5a7c95 | fwd |
| Constant-time inversion | +0x1b60 | jb | mem | `0x5a7c98: cmp 0x110(%rsp),%rcx` | arithmetic/control | 0x5a7c32 | back |
| Constant-time inversion | +0x1b6f | je | mem | `0x5a7ca6: cmpq $0x0,0x88(%rsp)` | memory | 0x5a7cbe | fwd |
| Constant-time inversion | +0x1b96 | je | mem | `0x5a7ccd: cmpq $0x0,0x118(%rsp)` | memory | 0x5a7dee | fwd |
| Constant-time inversion | +0x1ba5 | je | mem | `0x5a7cdc: cmpq $0x0,0x198(%rsp)` | memory | 0x5a7db2 | fwd |
| Constant-time inversion | +0x1c06 | je | reg/arith | `0x5a7d42: add $0xfffffffffffffffe,%r8` | memory | 0x5a7d9e | fwd |
| Constant-time inversion | +0x1c20 | jae | mem | `0x5a7d58: cmp 0x88(%rsp),%rdi` | memory | 0x5a7d70 | fwd |
| Constant-time inversion | +0x1c54 | jb | mem | `0x5a7d8c: cmp 0x88(%rsp),%rcx` | arithmetic/control | 0x5a7d13 | back |
| Constant-time inversion | +0x1c66 | je | mem | `0x5a7d9e: testb $0x1,0x180(%rsp)` | memory | 0x5a7dee | fwd |
| Constant-time inversion | +0x1c97 | jae | mem | `0x5a7dcf: cmp 0x88(%rsp),%rdi` | memory | 0x5a7de4 | fwd |
| Constant-time inversion | +0x1ce3 | je | reg/arith | `0x5a7e1f: add $0xfffffffffffffff8,%rax` | memory | 0x5a7e47 | fwd |
| Constant-time inversion | +0x1ced | jae | mem | `0x5a7e25: cmp 0x88(%rsp),%rcx` | memory | 0x5a7e3a | fwd |
| Constant-time inversion | +0x1d00 | jb | mem | `0x5a7e3c: cmp (%rsp),%rcx` | arithmetic/control | 0x5a7dfc | back |
| Constant-time inversion | +0x1d0d | je | mem | `0x5a7e47: cmpq $0x0,0x28(%rsp)` | memory | 0x5a7f1c | fwd |
| Constant-time inversion | +0x1d28 | jne | mem | `0x5a7e60: testb $0x8,0xa0(%rsp)` | memory | 0x5a7e8b | fwd |
| Constant-time inversion | +0x1d36 | jae | mem | `0x5a7e72: cmp (%rsp),%rax` | memory | 0x5a7e95 | fwd |
| Constant-time inversion | +0x1d76 | je | mem | `0x5a7ead: cmpq $0x0,0xa0(%rsp)` | memory | 0x5a7f1c | fwd |
| Constant-time inversion | +0x1da4 | je | mem | `0x5a7edf: cmp 0x30(%rsp),%rax` | memory | 0x5a7f1c | fwd |
| Constant-time inversion | +0x1db1 | jae | mem | `0x5a7eed: cmp (%rsp),%rdi` | memory | 0x5a7efe | fwd |
| Constant-time inversion | +0x1dd6 | jb | mem | `0x5a7f12: cmp (%rsp),%rcx` | arithmetic/control | 0x5a7ec5 | back |
| Constant-time inversion | +0x1de5 | je | mem | `0x5a7f1c: cmpq $0x0,0x118(%rsp)` | memory | 0x5a7feb | fwd |
| Constant-time inversion | +0x1df4 | je | mem | `0x5a7f2b: cmpq $0x0,0x198(%rsp)` | memory | 0x5a7fbf | fwd |
| Constant-time inversion | +0x1e2f | je | mem | `0x5a7f67: cmp 0x1b0(%rsp),%rdx` | memory | 0x5a7fab | fwd |
| Constant-time inversion | +0x1e3c | jae | mem | `0x5a7f77: cmp 0x28(%rsp),%rdx` | memory | 0x5a7f89 | fwd |
| Constant-time inversion | +0x1e65 | jb | mem | `0x5a7fa0: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x5a7f43 | back |
| Constant-time inversion | +0x1e73 | je | mem | `0x5a7fab: testb $0x1,0x180(%rsp)` | arithmetic/control | 0x5a7feb | fwd |
| Constant-time inversion | +0x1e8b | jae | mem | `0x5a7fc6: cmp 0x28(%rsp),%rax` | memory | 0x5a7fd8 | fwd |
| Constant-time inversion | +0x1eb1 | je | mem | `0x5a7feb: cmpq $0x0,0x28(%rsp)` | memory | 0x5a805a | fwd |
| Constant-time inversion | +0x1eed | je | reg/arith | `0x5a8029: add $0xfffffffffffffff8,%rax` | memory | 0x5a8055 | fwd |
| Constant-time inversion | +0x1ef7 | jae | mem | `0x5a802f: cmp 0x88(%rsp),%rcx` | memory | 0x5a8044 | fwd |
| Constant-time inversion | +0x1f0e | jb | mem | `0x5a8046: cmp 0x80(%rsp),%rcx` | arithmetic/control | 0x5a8001 | back |
| Constant-time inversion | +0x1f22 | je | mem | `0x5a805c: cmpq $0x0,0x68(%rsp)` | memory | 0x5a80d3 | fwd |
| Constant-time inversion | +0x1f64 | je | reg/arith | `0x5a80a0: add $0xfffffffffffffff8,%rax` | memory | 0x5a80c3 | fwd |
| Constant-time inversion | +0x1f6a | jae | mem | `0x5a80a6: cmp (%rsp),%rcx` | memory | 0x5a80b5 | fwd |
| Constant-time inversion | +0x1f7c | jb | mem | `0x5a80b7: cmp 0x28(%rsp),%rcx` | arithmetic/control | 0x5a8073 | back |
| Constant-time inversion | +0x1fab | je | mem | `0x5a80e2: cmpq $0x0,0x110(%rsp)` | memory | 0x5a81f8 | fwd |
| Constant-time inversion | +0x1fba | je | mem | `0x5a80f1: cmpq $0x0,0x190(%rsp)` | memory | 0x5a81bc | fwd |
| Constant-time inversion | +0x201a | je | reg/arith | `0x5a8156: add $0xfffffffffffffffe,%r8` | memory | 0x5a81a8 | fwd |
| Constant-time inversion | +0x2031 | jae | mem | `0x5a816c: cmp 0x68(%rsp),%rdi` | memory | 0x5a8181 | fwd |
| Constant-time inversion | +0x2062 | jb | mem | `0x5a819d: cmp 0x68(%rsp),%rcx` | arithmetic/control | 0x5a8127 | back |
| Constant-time inversion | +0x2070 | je | mem | `0x5a81a8: testb $0x1,0x178(%rsp)` | memory | 0x5a81f8 | fwd |
| Constant-time inversion | +0x209e | jae | mem | `0x5a81d9: cmp 0x68(%rsp),%rdi` | memory | 0x5a81ee | fwd |
| Constant-time inversion | +0x20ed | je | reg/arith | `0x5a8229: add $0xfffffffffffffff8,%rax` | memory | 0x5a8251 | fwd |
| Constant-time inversion | +0x20f4 | jae | mem | `0x5a822f: cmp 0x68(%rsp),%rcx` | memory | 0x5a8244 | fwd |
| Constant-time inversion | +0x210a | jb | mem | `0x5a8246: cmp (%rsp),%rcx` | arithmetic/control | 0x5a8206 | back |
| Constant-time inversion | +0x2117 | je | mem | `0x5a8251: cmpq $0x0,0x28(%rsp)` | memory | 0x5a8326 | fwd |
| Constant-time inversion | +0x2132 | jne | mem | `0x5a826a: testb $0x8,0xa0(%rsp)` | memory | 0x5a8295 | fwd |
| Constant-time inversion | +0x2140 | jae | mem | `0x5a827c: cmp (%rsp),%rax` | memory | 0x5a829f | fwd |
| Constant-time inversion | +0x2180 | je | mem | `0x5a82b7: cmpq $0x0,0xa0(%rsp)` | memory | 0x5a8326 | fwd |
| Constant-time inversion | +0x21ae | je | mem | `0x5a82e9: cmp 0x30(%rsp),%rax` | memory | 0x5a8326 | fwd |
| Constant-time inversion | +0x21bb | jae | mem | `0x5a82f7: cmp (%rsp),%rdi` | memory | 0x5a8308 | fwd |
| Constant-time inversion | +0x21e0 | jb | mem | `0x5a831c: cmp (%rsp),%rcx` | arithmetic/control | 0x5a82cf | back |
| Constant-time inversion | +0x21ef | je | mem | `0x5a8326: cmpq $0x0,0x110(%rsp)` | memory | 0x5a83f5 | fwd |
| Constant-time inversion | +0x21fe | je | mem | `0x5a8335: cmpq $0x0,0x190(%rsp)` | memory | 0x5a83c9 | fwd |
| Constant-time inversion | +0x2239 | je | mem | `0x5a8371: cmp 0x1a8(%rsp),%rdx` | memory | 0x5a83b5 | fwd |
| Constant-time inversion | +0x2246 | jae | mem | `0x5a8381: cmp 0x28(%rsp),%rdx` | memory | 0x5a8393 | fwd |
| Constant-time inversion | +0x226f | jb | mem | `0x5a83aa: cmp 0x28(%rsp),%rdx` | arithmetic/control | 0x5a834d | back |
| Constant-time inversion | +0x227d | je | mem | `0x5a83b5: testb $0x1,0x178(%rsp)` | arithmetic/control | 0x5a83f5 | fwd |
| Constant-time inversion | +0x2295 | jae | mem | `0x5a83d0: cmp 0x28(%rsp),%rax` | memory | 0x5a83e2 | fwd |
| Constant-time inversion | +0x22fa | je | reg/arith | `0x5a8437: test %rax,%rax` | memory | 0x5a6c86 | back |
| Constant-time inversion | +0x2341 | je | reg/arith | `0x5a847d: add $0xfffffffffffffff8,%rax` | memory | 0x5a6c86 | back |
| Constant-time inversion | +0x234f | jae | mem | `0x5a8487: cmp 0x88(%rsp),%rcx` | memory | 0x5a849c | fwd |
| Constant-time inversion | +0x2366 | jae | mem | `0x5a849e: cmp 0x118(%rsp),%rcx` | memory | 0x5a84b3 | fwd |
| Constant-time inversion | +0x237e | jb | mem | `0x5a84b6: cmp 0x110(%rsp),%rcx` | arithmetic/control | 0x5a844c | back |
| Constant-time inversion | +0x23f1 | je | reg/arith | `0x5a852d: cmp $0x1,%rbx` | memory | 0x5a85c1 | fwd |
| Constant-time inversion | +0x240b | jb | reg/arith | `0x5a8547: cmp $0x18,%rdx` | memory | 0x5a85b0 | fwd |
| Constant-time inversion | +0x2457 | jne | reg/arith | `0x5a8594: cmp %rcx,%rdx` | arithmetic/control | 0x5a857a | back |
| Constant-time inversion | +0x246e | je | reg/arith | `0x5a85ab: cmp %rdx,%rsi` | memory | 0x5a85c1 | fwd |
| Constant-time inversion | +0x247f | jne | mem | `0x5a85b7: cmp 0x2b8(%rsp),%rax` | memory | 0x5a85b0 | back |
| Constant-time inversion | +0x24e8 | je | reg/arith | `0x5a8624: cmp $0xffffffffffffffff,%rax` | memory | 0x5a87df | fwd |
| Constant-time inversion | +0x2505 | jne | mem | `0x5a863d: cmp 0x138(%rsp),%rdi` | memory | 0x5a8a25 | fwd |
| Constant-time inversion | +0x2653 | je | reg/arith | `0x5a8790: test %r12,%r12` | memory | 0x5a8963 | fwd |
| Constant-time inversion | +0x2666 | je | mem | `0x5a87a1: cmpq $0x0,(%rsp)` | memory | 0x5a61d2 | back |
| Constant-time inversion | +0x280e | jne | reg/arith | `0x5a894b: cmp %rax,%rsi` | memory | 0x5a8917 | back |
| Constant-time inversion | +0x2a6e | je | mem | `0x5a8ba9: cmpq $0x0,(%rsp)` | memory | 0x5a8c21 | fwd |
| ECDSA scalar ladder (driver) | +0x23 | je | reg/arith | `0x4c40f0: test %rcx,%rcx` | memory | 0x4c4164 | fwd |
| ECDSA scalar ladder (driver) | +0x33 | je | reg/arith | `0x4c4100: test %rax,%rax` | memory | 0x4c4158 | fwd |
| ECDSA scalar ladder (driver) | +0x3f | jne | mem | `0x4c410c: cmp (%r14),%rcx` | memory | 0x4c415f | fwd |
| ECDSA scalar ladder (driver) | +0x47 | je | reg/arith | `0x4c4115: test %ecx,%ecx` | memory | 0x4c4125 | fwd |
| ECDSA scalar ladder (driver) | +0x4f | je | reg/arith | `0x4c411d: test %edx,%edx` | arithmetic/control | 0x4c4125 | fwd |
| ECDSA scalar ladder (driver) | +0x53 | jne | reg/arith | `0x4c4121: cmp %edx,%ecx` | call | 0x4c415f | fwd |
| ECDSA scalar ladder (driver) | +0x5f | je | reg/arith | `0x4c412d: test %eax,%eax` | memory | 0x4c4164 | fwd |
| ECDSA scalar ladder (driver) | +0x6c | je | reg/arith | `0x4c4139: test %rax,%rax` | memory | 0x4c4464 | fwd |
| ECDSA scalar ladder (driver) | +0x76 | je | mem | `0x4c4142: cmp (%r12),%rcx` | memory | 0x4c45b2 | fwd |
| ECDSA scalar ladder (driver) | +0xa2 | je | reg/arith | `0x4c416f: test %rcx,%rcx` | memory | 0x4c435c | fwd |
| ECDSA scalar ladder (driver) | +0xc3 | je | reg/arith | `0x4c4190: cmp %rdx,%rcx` | memory | 0x4c435c | fwd |
| ECDSA scalar ladder (driver) | +0xd2 | je | mem | `0x4c4199: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x4c4190 | back |
| ECDSA scalar ladder (driver) | +0xe2 | je | reg/arith | `0x4c41af: test %rcx,%rcx` | memory | 0x4c435c | fwd |
| ECDSA scalar ladder (driver) | +0x103 | je | reg/arith | `0x4c41d0: cmp %rdx,%rcx` | memory | 0x4c435c | fwd |
| ECDSA scalar ladder (driver) | +0x112 | je | mem | `0x4c41d9: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x4c41d0 | back |
| ECDSA scalar ladder (driver) | +0x140 | je | reg/arith | `0x4c420d: test %rbx,%rbx` | arithmetic/control | 0x4c4375 | fwd |
| ECDSA scalar ladder (driver) | +0x149 | je | reg/arith | `0x4c4216: test %rax,%rax` | memory | 0x4c4375 | fwd |
| ECDSA scalar ladder (driver) | +0x157 | je | reg/arith | `0x4c4224: test %r14,%r14` | memory | 0x4c4475 | fwd |
| ECDSA scalar ladder (driver) | +0x174 | je | reg/arith | `0x4c423c: test %rcx,%rcx` | memory | 0x4c427f | fwd |
| ECDSA scalar ladder (driver) | +0x17d | je | reg/arith | `0x4c424a: test %rax,%rax` | memory | 0x4c427f | fwd |
| ECDSA scalar ladder (driver) | +0x189 | jne | mem | `0x4c4256: cmp (%r14),%rcx` | memory | 0x4c427f | fwd |
| ECDSA scalar ladder (driver) | +0x191 | je | reg/arith | `0x4c425f: test %ecx,%ecx` | memory | 0x4c4612 | fwd |
| ECDSA scalar ladder (driver) | +0x1a1 | je | reg/arith | `0x4c426f: test %edx,%edx` | arithmetic/control | 0x4c4612 | fwd |
| ECDSA scalar ladder (driver) | +0x1a9 | je | reg/arith | `0x4c4277: cmp %ecx,%edx` | call | 0x4c4612 | fwd |
| ECDSA scalar ladder (driver) | +0x1d2 | je | reg/arith | `0x4c429f: test %rax,%rax` | memory | 0x4c42b2 | fwd |
| ECDSA scalar ladder (driver) | +0x1db | je | reg/arith | `0x4c42a8: test %rax,%rax` | call | 0x4c42b2 | fwd |
| ECDSA scalar ladder (driver) | +0x1f2 | je | mem | `0x4c42bc: cmpq $0x0,0x58(%rsp)` | memory | 0x4c42d7 | fwd |
| ECDSA scalar ladder (driver) | +0x200 | je | mem | `0x4c42c9: cmp 0x427dc8(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c42d7 | fwd |
| ECDSA scalar ladder (driver) | +0x205 | jne | reg/arith | `0x4c42d2: test %rax,%rax` | call+memory | 0x4c42ec | fwd |
| ECDSA scalar ladder (driver) | +0x23b | je | reg/arith | `0x4c4308: test %rbx,%rbx` | memory | 0x4c45aa | fwd |
| ECDSA scalar ladder (driver) | +0x266 | jne | reg/arith | `0x4c4330: test %rdi,%rdi` | memory | 0x4c4430 | fwd |
| ECDSA scalar ladder (driver) | +0x273 | je | reg/arith | `0x4c4340: test %rcx,%rcx` | memory | 0x4c4363 | fwd |
| ECDSA scalar ladder (driver) | +0x2c1 | je | reg/arith | `0x4c438e: test %r14,%r14` | memory | 0x4c43f4 | fwd |
| ECDSA scalar ladder (driver) | +0x2c9 | je | reg/arith | `0x4c4396: test %rax,%rax` | memory | 0x4c43a9 | fwd |
| ECDSA scalar ladder (driver) | +0x2d2 | je | reg/arith | `0x4c439f: test %rax,%rax` | call | 0x4c43a9 | fwd |
| ECDSA scalar ladder (driver) | +0x2e9 | je | mem | `0x4c43b3: cmpq $0x0,0x58(%rsp)` | memory | 0x4c43ce | fwd |
| ECDSA scalar ladder (driver) | +0x2f7 | je | mem | `0x4c43c0: cmp 0x427cd1(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c43ce | fwd |
| ECDSA scalar ladder (driver) | +0x2fc | jne | reg/arith | `0x4c43c9: test %rax,%rax` | call+memory | 0x4c43e3 | fwd |
| ECDSA scalar ladder (driver) | +0x332 | je | reg/arith | `0x4c43ff: test %rbx,%rbx` | memory | 0x4c4363 | back |
| ECDSA scalar ladder (driver) | +0x35a | je | reg/arith | `0x4c4427: test %rdi,%rdi` | memory | 0x4c45cb | fwd |
| ECDSA scalar ladder (driver) | +0x3be | je | reg/arith | `0x4c4487: test %eax,%eax` | memory | 0x4c45ee | fwd |
| ECDSA scalar ladder (driver) | +0x3cb | je | reg/arith | `0x4c4498: test %rax,%rax` | memory | 0x4c44a1 | fwd |
| ECDSA scalar ladder (driver) | +0x3dd | je | reg/arith | `0x4c44aa: test %rax,%rax` | memory | 0x4c44b3 | fwd |
| ECDSA scalar ladder (driver) | +0x3ef | je | reg/arith | `0x4c44bc: test %rax,%rax` | memory | 0x4c44c5 | fwd |
| ECDSA scalar ladder (driver) | +0x3fd | je | reg/arith | `0x4c44ca: test %rax,%rax` | memory | 0x4c44d3 | fwd |
| ECDSA scalar ladder (driver) | +0x40b | je | reg/arith | `0x4c44d8: test %rax,%rax` | memory | 0x4c44e1 | fwd |
| ECDSA scalar ladder (driver) | +0x419 | je | reg/arith | `0x4c44e6: test %rax,%rax` | memory | 0x4c44ef | fwd |
| ECDSA scalar ladder (driver) | +0x42b | je | reg/arith | `0x4c44f8: test %rax,%rax` | memory | 0x4c4501 | fwd |
| ECDSA scalar ladder (driver) | +0x43d | je | reg/arith | `0x4c450a: test %rax,%rax` | memory | 0x4c4513 | fwd |
| ECDSA scalar ladder (driver) | +0x44f | je | reg/arith | `0x4c451c: test %rax,%rax` | call+memory | 0x4c4525 | fwd |
| ECDSA scalar ladder (driver) | +0x479 | je | reg/arith | `0x4c4546: test %rax,%rax` | memory | 0x4c45fa | fwd |
| ECDSA scalar ladder (driver) | +0x498 | je | reg/arith | `0x4c4566: test %eax,%eax` | memory | 0x4c4606 | fwd |
| ECDSA scalar ladder (driver) | +0x4b3 | je | reg/arith | `0x4c4580: test %r14,%r14` | memory | 0x4c4635 | fwd |
| ECDSA scalar ladder (driver) | +0x4c3 | je | reg/arith | `0x4c458d: test $0xffffffff80000000,%rax` | memory | 0x4c4643 | fwd |
| ECDSA scalar ladder (driver) | +0x502 | je | reg/arith | `0x4c45cf: test %rcx,%rcx` | memory | 0x4c4363 | back |
| ECDSA scalar ladder (driver) | +0x54a | je | reg/arith | `0x4c4617: cmp %r14,%r15` | call | 0x4c4494 | back |
| ECDSA scalar ladder (driver) | +0x55a | jne | reg/arith | `0x4c4628: test %eax,%eax` | arithmetic/control | 0x4c4494 | back |
| ECDSA scalar ladder (driver) | +0x580 | jne | reg/arith | `0x4c464e: test $0x1,%al` | memory | 0x4c4cbe | fwd |
| ECDSA scalar ladder (driver) | +0x58d | js | reg/arith | `0x4c465b: test %eax,%eax` | memory | 0x4c4688 | fwd |
| ECDSA scalar ladder (driver) | +0x59a | jae | mem | `0x4c4667: cmp %r15,(%rdi)` | call | 0x4c4695 | fwd |
| ECDSA scalar ladder (driver) | +0x5b1 | jne | reg/arith | `0x4c467f: test %al,%cl` | arithmetic/control | 0x4c46a3 | fwd |
| ECDSA scalar ladder (driver) | +0x5be | jne | mem | `0x4c4688: cmpq $0x0,0x40(%rsp)` | arithmetic/control | 0x4c46bd | fwd |
| ECDSA scalar ladder (driver) | +0x5cd | je | reg/arith | `0x4c469a: test %rdx,%rdx` | memory | 0x4c4770 | fwd |
| ECDSA scalar ladder (driver) | +0x5d6 | jae | mem | `0x4c46a3: cmp %r15,(%rdx)` | call+memory | 0x4c46bd | fwd |
| ECDSA scalar ladder (driver) | +0x5e7 | je | reg/arith | `0x4c46b5: test %al,%al` | memory | 0x4c4770 | fwd |
| ECDSA scalar ladder (driver) | +0x601 | je | reg/arith | `0x4c46ce: test %rax,%rax` | memory | 0x4c477c | fwd |
| ECDSA scalar ladder (driver) | +0x61b | jg | reg/arith | `0x4c46e9: cmp %ebp,%eax` | memory | 0x4c46f4 | fwd |
| ECDSA scalar ladder (driver) | +0x622 | je | mem | `0x4c46ed: cmpl $0x0,0x18(%r15)` | memory | 0x4c470a | fwd |
| ECDSA scalar ladder (driver) | +0x638 | je | reg/arith | `0x4c4706: test %eax,%eax` | memory | 0x4c4788 | fwd |
| ECDSA scalar ladder (driver) | +0x650 | je | reg/arith | `0x4c471e: test %eax,%eax` | memory | 0x4c4794 | fwd |
| ECDSA scalar ladder (driver) | +0x667 | je | reg/arith | `0x4c4735: test %eax,%eax` | memory | 0x4c47a0 | fwd |
| ECDSA scalar ladder (driver) | +0x672 | js | reg/arith | `0x4c4740: test %edx,%edx` | memory | 0x4c47ac | fwd |
| ECDSA scalar ladder (driver) | +0x687 | jae | mem | `0x4c474e: cmp 0x10(%rsi),%rax` | memory | 0x4c47ba | fwd |
| ECDSA scalar ladder (driver) | +0x701 | je | reg/arith | `0x4c47ce: test %rax,%rax` | memory | 0x4c47e7 | fwd |
| ECDSA scalar ladder (driver) | +0x72a | je | reg/arith | `0x4c47f7: test %rdi,%rdi` | memory | 0x4c428b | back |
| ECDSA scalar ladder (driver) | +0x736 | jae | mem | `0x4c4803: cmp %rsi,(%rdi)` | call+memory | 0x4c481f | fwd |
| ECDSA scalar ladder (driver) | +0x749 | je | reg/arith | `0x4c4812: test %al,%al` | memory | 0x4c428b | back |
| ECDSA scalar ladder (driver) | +0x75b | je | reg/arith | `0x4c4828: test %rdi,%rdi` | memory | 0x4c428b | back |
| ECDSA scalar ladder (driver) | +0x764 | jae | mem | `0x4c4831: cmp %rsi,(%rdi)` | call+memory | 0x4c484d | fwd |
| ECDSA scalar ladder (driver) | +0x777 | je | reg/arith | `0x4c4840: test %al,%al` | memory | 0x4c428b | back |
| ECDSA scalar ladder (driver) | +0x78e | je | reg/arith | `0x4c485b: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x79a | jae | mem | `0x4c4867: cmp %rsi,(%rdi)` | call | 0x4c487c | fwd |
| ECDSA scalar ladder (driver) | +0x7a6 | je | reg/arith | `0x4c4874: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x7b4 | je | reg/arith | `0x4c4881: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x7bd | jae | mem | `0x4c488a: cmp %r14,(%rdi)` | call | 0x4c489f | fwd |
| ECDSA scalar ladder (driver) | +0x7c9 | je | reg/arith | `0x4c4897: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x7d7 | je | reg/arith | `0x4c48a4: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x7e0 | jae | mem | `0x4c48ad: cmp %r14,(%rdi)` | call | 0x4c48c2 | fwd |
| ECDSA scalar ladder (driver) | +0x7ec | je | reg/arith | `0x4c48ba: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x7fa | je | reg/arith | `0x4c48c7: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x803 | jae | mem | `0x4c48d0: cmp %r14,(%rdi)` | call | 0x4c48e5 | fwd |
| ECDSA scalar ladder (driver) | +0x80f | je | reg/arith | `0x4c48dd: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x821 | je | reg/arith | `0x4c48ee: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x82a | jae | mem | `0x4c48f7: cmp %r14,(%rdi)` | call | 0x4c490c | fwd |
| ECDSA scalar ladder (driver) | +0x836 | je | reg/arith | `0x4c4904: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x848 | je | reg/arith | `0x4c4915: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x851 | jae | mem | `0x4c491e: cmp %r14,(%rdi)` | call | 0x4c4933 | fwd |
| ECDSA scalar ladder (driver) | +0x85d | je | reg/arith | `0x4c492b: test %al,%al` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x86f | je | reg/arith | `0x4c493c: test %rdi,%rdi` | memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0x87d | jae | mem | `0x4c4945: cmp %r14,(%rdi)` | call | 0x4c495f | fwd |
| ECDSA scalar ladder (driver) | +0x889 | je | reg/arith | `0x4c4957: test %al,%al` | memory | 0x4c428b | back |
| ECDSA scalar ladder (driver) | +0x898 | je | mem | `0x4c4964: cmpl $0x0,0x28(%rax)` | memory | 0x4c4abd | fwd |
| ECDSA scalar ladder (driver) | +0x8a5 | je | reg/arith | `0x4c4972: test %r14,%r14` | call | 0x4c4996 | fwd |
| ECDSA scalar ladder (driver) | +0x8b1 | je | reg/arith | `0x4c497f: test %al,%al` | memory | 0x4c4996 | fwd |
| ECDSA scalar ladder (driver) | +0x8d4 | jne | reg/arith | `0x4c49a0: cmp $0x4,%rdx` | memory | 0x4c49e9 | fwd |
| ECDSA scalar ladder (driver) | +0x90e | jne | reg/arith | `0x4c49da: cmp $0x1,%dil` | call | 0x4c49eb | fwd |
| ECDSA scalar ladder (driver) | +0x920 | je | reg/arith | `0x4c49ee: test %al,%al` | arithmetic/control | 0x4c4a5e | fwd |
| ECDSA scalar ladder (driver) | +0x925 | jne | reg/arith | `0x4c49f2: test %sil,%sil` | memory | 0x4c4a5e | fwd |
| ECDSA scalar ladder (driver) | +0x96b | je | mem | `0x4c4a35: cmpq $0xffffffffffffffff,0x58(%rsp)` | memory | 0x4c4b2f | fwd |
| ECDSA scalar ladder (driver) | +0x9b6 | je | reg/arith | `0x4c4a84: test %eax,%eax` | arithmetic/control | 0x4c4afd | fwd |
| ECDSA scalar ladder (driver) | +0x9bf | jg | reg/arith | `0x4c4a8c: cmp $0x1,%eax` | arithmetic/control | 0x4c4b09 | fwd |
| ECDSA scalar ladder (driver) | +0x9c3 | jne | reg/arith | `0x4c4a91: test %eax,%eax` | call+memory | 0x4c4b40 | fwd |
| ECDSA scalar ladder (driver) | +0xa02 | je | reg/arith | `0x4c4acf: test %rax,%rax` | call+memory | 0x4c4af3 | fwd |
| ECDSA scalar ladder (driver) | +0xa18 | jne | reg/arith | `0x4c4ae6: test %eax,%eax` | arithmetic/control | 0x4c496e | back |
| ECDSA scalar ladder (driver) | +0xa3c | jne | reg/arith | `0x4c4b09: cmp $0x2,%eax` | call+memory | 0x4c4b73 | fwd |
| ECDSA scalar ladder (driver) | +0xa91 | jne | reg/arith | `0x4c4b5f: test %eax,%eax` | memory | 0x4c4c43 | fwd |
| ECDSA scalar ladder (driver) | +0xaa7 | jo | mem | `0x4c4b73: decl 0x3c(%rsp)` | arithmetic/control | 0x4c4ccd | fwd |
| ECDSA scalar ladder (driver) | +0xaad | js | unknown | `?` | memory | 0x4c4c2a | fwd |
| ECDSA scalar ladder (driver) | +0xade | jae | mem | `0x4c4baa: cmp 0x10(%rcx),%rax` | memory | 0x4c4bc7 | fwd |
| ECDSA scalar ladder (driver) | +0xb14 | je | mem | `0x4c4bdb: cmpq $0xffffffffffffffff,0x230(%rsp)` | call+memory | 0x4c4bfb | fwd |
| ECDSA scalar ladder (driver) | +0xb47 | je | reg/arith | `0x4c4c15: test %eax,%eax` | memory | 0x4c4c8a | fwd |
| ECDSA scalar ladder (driver) | +0xb52 | jg | reg/arith | `0x4c4c1b: test %r14,%r14` | arithmetic/control | 0x4c4b9c | back |
| ECDSA scalar ladder (driver) | +0xb81 | je | reg/arith | `0x4c4c4e: test %rax,%rax` | call+memory | 0x4c4c6e | fwd |
| ECDSA scalar ladder (driver) | +0xb9c | je | reg/arith | `0x4c4c6a: test %eax,%eax` | call+memory | 0x4c4c83 | fwd |
| ECDSA scalar ladder (driver) | +0xbe3 | jne | reg/arith | `0x4c4cb0: test %rax,%rax` | arithmetic/control | 0x4c42a4 | back |
| EC ladder step (secret core) | +0x7b | je | reg/arith | `0x487a98: test %rax,%rax` | memory | 0x488039 | fwd |
| EC ladder step (secret core) | +0x96 | je | reg/arith | `0x487ab3: test %rbp,%rbp` | memory | 0x488039 | fwd |
| EC ladder step (secret core) | +0xa6 | je | reg/arith | `0x487ac3: test %rax,%rax` | call+memory | 0x488039 | fwd |
| EC ladder step (secret core) | +0xc7 | je | reg/arith | `0x487ae5: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0xe5 | je | reg/arith | `0x487b03: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x103 | je | reg/arith | `0x487b21: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x121 | je | reg/arith | `0x487b3f: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x147 | je | reg/arith | `0x487b65: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x167 | je | reg/arith | `0x487b85: test %eax,%eax` | arithmetic/control | 0x488036 | fwd |
| EC ladder step (secret core) | +0x170 | je | reg/arith | `0x487b8d: test %r15,%r15` | memory | 0x487bb3 | fwd |
| EC ladder step (secret core) | +0x187 | jne | reg/arith | `0x487b9f: test %rdx,%rdx` | arithmetic/control | 0x487bd5 | fwd |
| EC ladder step (secret core) | +0x1b3 | je | reg/arith | `0x487bcb: test %rdx,%rdx` | memory | 0x487be0 | fwd |
| EC ladder step (secret core) | +0x1c7 | jb | reg/arith | `0x487be3: sub $0x1,%r9` | memory | 0x487c07 | fwd |
| EC ladder step (secret core) | +0x1ce | je | mem | `0x487be9: cmpq $0x0,(%rax,%r9,8)` | arithmetic/control | 0x487be0 | back |
| EC ladder step (secret core) | +0x1e5 | jne | mem | `0x487c00: cmpq $0x0,(%rcx,%r8,8)` | arithmetic/control | 0x487c10 | fwd |
| EC ladder step (secret core) | +0x1ee | jae | reg/arith | `0x487c0a: sub $0x1,%r8` | arithmetic/control | 0x487c00 | back |
| EC ladder step (secret core) | +0x1f3 | jne | reg/arith | `0x487c10: cmp %r9,%rdi` | memory | 0x487c30 | fwd |
| EC ladder step (secret core) | +0x204 | jb | reg/arith | `0x487c20: sub $0x1,%rdi` | memory | 0x487c32 | fwd |
| EC ladder step (secret core) | +0x20e | je | mem | `0x487c2a: cmp %r8,(%rax,%rdi,8)` | arithmetic/control | 0x487c20 | back |
| EC ladder step (secret core) | +0x210 | jb | unknown | `?` | memory | 0x487c4d | fwd |
| EC ladder step (secret core) | +0x227 | je | reg/arith | `0x487c45: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x247 | je | reg/arith | `0x487c5f: test %eax,%eax` | arithmetic/control | 0x488039 | fwd |
| EC ladder step (secret core) | +0x250 | je | reg/arith | `0x487c6d: test %r15,%r15` | memory | 0x487c7c | fwd |
| EC ladder step (secret core) | +0x277 | jb | reg/arith | `0x487c93: sub $0x1,%rdi` | memory | 0x487cb7 | fwd |
| EC ladder step (secret core) | +0x27e | je | mem | `0x487c99: cmpq $0x0,(%rcx,%rdi,8)` | arithmetic/control | 0x487c90 | back |
| EC ladder step (secret core) | +0x295 | jne | mem | `0x487cb0: cmpq $0x0,(%rax,%rsi,8)` | arithmetic/control | 0x487cc0 | fwd |
| EC ladder step (secret core) | +0x29e | jae | reg/arith | `0x487cba: sub $0x1,%rsi` | arithmetic/control | 0x487cb0 | back |
| EC ladder step (secret core) | +0x2a3 | jne | reg/arith | `0x487cc0: cmp %rdi,%rdx` | arithmetic/control | 0x487cd5 | fwd |
| EC ladder step (secret core) | +0x2a9 | jb | reg/arith | `0x487cc5: sub $0x1,%rdx` | memory | 0x487cd7 | fwd |
| EC ladder step (secret core) | +0x2b3 | je | mem | `0x487ccf: cmp %rsi,(%rcx,%rdx,8)` | arithmetic/control | 0x487cc5 | back |
| EC ladder step (secret core) | +0x2b5 | jb | unknown | `?` | memory | 0x487cee | fwd |
| EC ladder step (secret core) | +0x2c8 | je | reg/arith | `0x487ce6: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x2e6 | je | reg/arith | `0x487d04: test %eax,%eax` | memory | 0x488039 | fwd |
| EC ladder step (secret core) | +0x300 | je | reg/arith | `0x487d1e: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x323 | je | reg/arith | `0x487d41: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x33e | je | reg/arith | `0x487d5c: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x358 | je | reg/arith | `0x487d76: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x37a | je | reg/arith | `0x487d98: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x394 | je | reg/arith | `0x487db2: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x3b7 | je | reg/arith | `0x487dd5: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x3d9 | je | reg/arith | `0x487df7: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x3fb | je | reg/arith | `0x487e19: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x41d | je | reg/arith | `0x487e3b: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x437 | je | reg/arith | `0x487e55: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x453 | je | reg/arith | `0x487e71: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x477 | je | reg/arith | `0x487e95: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x491 | je | reg/arith | `0x487eaf: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x4b0 | je | reg/arith | `0x487ece: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x4cf | je | reg/arith | `0x487eed: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x4ee | je | reg/arith | `0x487f0c: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x508 | je | reg/arith | `0x487f26: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x527 | je | reg/arith | `0x487f45: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x544 | je | reg/arith | `0x487f62: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x569 | je | reg/arith | `0x487f87: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x588 | je | reg/arith | `0x487fa6: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x5a4 | je | reg/arith | `0x487fc2: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x5bd | je | reg/arith | `0x487fdb: test %eax,%eax` | call+memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x5d6 | je | reg/arith | `0x487ff4: test %eax,%eax` | memory | 0x488036 | fwd |
| EC ladder step (secret core) | +0x5f2 | je | reg/arith | `0x48800a: test %eax,%eax` | memory | 0x488039 | fwd |
| EC ladder step (secret core) | +0x61c | je | reg/arith | `0x488039: test %rbx,%rbx` | memory | 0x4880ad | fwd |
| EC ladder step (secret core) | +0x640 | je | reg/arith | `0x48805d: test %rsi,%rsi` | memory | 0x48808f | fwd |
| EC ladder step (secret core) | +0x676 | je | reg/arith | `0x488093: test %rax,%rax` | memory | 0x4880ad | fwd |
| RSA CRT arms | +0x4e | je | reg/arith | `0x4ca36b: test %rax,%rax` | memory | 0x4cadd8 | fwd |
| RSA CRT arms | +0x69 | jne | mem | `0x4ca385: cmpl $0x1,0x10(%rbp)` | memory | 0x4ca3ad | fwd |
| RSA CRT arms | +0x78 | je | reg/arith | `0x4ca395: test %rax,%rax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x87 | jb | reg/arith | `0x4ca3a4: cmp $0xfffffffd,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x9c | jne | mem | `0x4ca3b5: testb $0x4,0xa4(%rbp)` | memory | 0x4ca3d5 | fwd |
| RSA CRT arms | +0xa5 | jne | mem | `0x4ca3be: testb $0x2,0xa4(%rbp)` | arithmetic/control | 0x4ca436 | fwd |
| RSA CRT arms | +0xaa | jne | reg/arith | `0x4ca3c7: test %r13b,%r13b` | arithmetic/control | 0x4ca510 | fwd |
| RSA CRT arms | +0xbe | je | reg/arith | `0x4ca3db: test %rax,%rax` | memory | 0x4cadd8 | fwd |
| RSA CRT arms | +0xec | jne | reg/arith | `0x4ca409: test %rax,%rax` | arithmetic/control | 0x4ca920 | fwd |
| RSA CRT arms | +0xf5 | je | reg/arith | `0x4ca412: test %r15,%r15` | memory | 0x4ca420 | fwd |
| RSA CRT arms | +0x10d | je | reg/arith | `0x4ca42a: test %rax,%rax` | arithmetic/control | 0x4ca498 | fwd |
| RSA CRT arms | +0x136 | jne | reg/arith | `0x4ca453: test %r15,%r15` | arithmetic/control | 0x4ca4f0 | fwd |
| RSA CRT arms | +0x13f | je | reg/arith | `0x4ca45c: test %r14,%r14` | memory | 0x4ca46a | fwd |
| RSA CRT arms | +0x154 | jne | reg/arith | `0x4ca471: test %r15,%r15` | memory | 0x4ca4e2 | fwd |
| RSA CRT arms | +0x16d | je | reg/arith | `0x4ca48b: test %eax,%eax` | memory | 0x4ca4d6 | fwd |
| RSA CRT arms | +0x196 | je | reg/arith | `0x4ca4b4: test %eax,%eax` | memory | 0x4ca8f7 | fwd |
| RSA CRT arms | +0x1c5 | je | reg/arith | `0x4ca4e2: test %r14,%r14` | memory | 0x4ca4f0 | fwd |
| RSA CRT arms | +0x1e1 | je | reg/arith | `0x4ca4f6: or %r13b,%al` | arithmetic/control | 0x4ca722 | fwd |
| RSA CRT arms | +0x1ea | je | reg/arith | `0x4ca507: test %r15,%r15` | memory | 0x4cadd8 | fwd |
| RSA CRT arms | +0x1f9 | je | reg/arith | `0x4ca516: test %rax,%rax` | memory | 0x4cadd8 | fwd |
| RSA CRT arms | +0x23b | je | reg/arith | `0x4ca559: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0x24a | je | reg/arith | `0x4ca567: test %rax,%rax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0x270 | je | reg/arith | `0x4ca58d: test %rax,%rax` | call+memory | 0x4cb2d3 | fwd |
| RSA CRT arms | +0x298 | je | reg/arith | `0x4ca5b6: test %eax,%eax` | call+memory | 0x4cb2d3 | fwd |
| RSA CRT arms | +0x2ed | je | mem | `0x4ca604: test %al,0x38(%rsp)` | memory | 0x4ca683 | fwd |
| RSA CRT arms | +0x2f8 | je | reg/arith | `0x4ca615: test %rax,%rax` | memory | 0x4cadd8 | fwd |
| RSA CRT arms | +0x31e | je | reg/arith | `0x4ca63b: test %rax,%rax` | call+memory | 0x4cacd2 | fwd |
| RSA CRT arms | +0x35d | je | reg/arith | `0x4ca675: test %ebp,%ebp` | arithmetic/control | 0x4caddb | fwd |
| RSA CRT arms | +0x367 | jle | reg/arith | `0x4ca685: test %ebx,%ebx` | memory | 0x4cab3e | fwd |
| RSA CRT arms | +0x380 | jne | reg/arith | `0x4ca697: test %r15b,%r15b` | call+memory | 0x4cab48 | fwd |
| RSA CRT arms | +0x3a6 | je | reg/arith | `0x4ca6be: test %r13,%r13` | arithmetic/control | 0x4cb2ce | fwd |
| RSA CRT arms | +0x3af | je | reg/arith | `0x4ca6cc: test %rax,%rax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0x3c1 | je | reg/arith | `0x4ca6de: test %rax,%rax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0x3e0 | je | reg/arith | `0x4ca6ee: test %rcx,%rcx` | memory | 0x4cacdf | fwd |
| RSA CRT arms | +0x3f0 | je | mem | `0x4ca706: cmpq $0x0,0x10(%rcx)` | memory | 0x4cace9 | fwd |
| RSA CRT arms | +0x429 | je | reg/arith | `0x4ca747: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x447 | je | reg/arith | `0x4ca765: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x471 | je | reg/arith | `0x4ca78f: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x48f | je | reg/arith | `0x4ca7ad: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x4c8 | je | reg/arith | `0x4ca7e6: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x4ea | je | reg/arith | `0x4ca808: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x503 | je | reg/arith | `0x4ca821: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x516 | je | reg/arith | `0x4ca829: test %rbx,%rbx` | memory | 0x4ca874 | fwd |
| RSA CRT arms | +0x51c | je | mem | `0x4ca838: cmpl $0x0,0x18(%rbx)` | memory | 0x4ca874 | fwd |
| RSA CRT arms | +0x530 | je | reg/arith | `0x4ca84e: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x53a | je | mem | `0x4ca856: cmpl $0x0,0x18(%rbx)` | memory | 0x4ca874 | fwd |
| RSA CRT arms | +0x54e | je | reg/arith | `0x4ca86c: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x56c | je | reg/arith | `0x4ca88a: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x58e | je | reg/arith | `0x4ca8ac: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x5b0 | je | reg/arith | `0x4ca8c9: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x5ea | je | reg/arith | `0x4ca907: test %r15,%r15` | memory | 0x4ca915 | fwd |
| RSA CRT arms | +0x5fa | jne | reg/arith | `0x4ca915: test %bl,%bl` | memory | 0x4ca9c8 | fwd |
| RSA CRT arms | +0x625 | jne | reg/arith | `0x4ca942: test %rax,%rax` | arithmetic/control | 0x4ca9d0 | fwd |
| RSA CRT arms | +0x62e | je | reg/arith | `0x4ca94b: test %r15,%r15` | memory | 0x4ca959 | fwd |
| RSA CRT arms | +0x646 | je | reg/arith | `0x4ca963: test %rax,%rax` | arithmetic/control | 0x4ca96c | fwd |
| RSA CRT arms | +0x66a | je | reg/arith | `0x4ca988: test %eax,%eax` | memory | 0x4ca9a3 | fwd |
| RSA CRT arms | +0x696 | je | reg/arith | `0x4ca9b3: test %r15,%r15` | memory | 0x4ca9c1 | fwd |
| RSA CRT arms | +0x6a6 | je | reg/arith | `0x4ca9c1: test %bl,%bl` | arithmetic/control | 0x4ca9d0 | fwd |
| RSA CRT arms | +0x6c1 | je | reg/arith | `0x4ca9da: test %ebx,%ebx` | memory | 0x4caacb | fwd |
| RSA CRT arms | +0x6eb | jne | reg/arith | `0x4caa09: test %bl,%bl` | arithmetic/control | 0x4cab31 | fwd |
| RSA CRT arms | +0x6f7 | je | reg/arith | `0x4caa14: cmp %r14,%r13` | memory | 0x4caacb | fwd |
| RSA CRT arms | +0x72b | jne | reg/arith | `0x4caa48: test %rax,%rax` | arithmetic/control | 0x4caa11 | back |
| RSA CRT arms | +0x730 | je | reg/arith | `0x4caa4d: test %r15,%r15` | memory | 0x4caa5b | fwd |
| RSA CRT arms | +0x742 | je | reg/arith | `0x4caa5f: test %rax,%rax` | arithmetic/control | 0x4caa6d | fwd |
| RSA CRT arms | +0x749 | jne | reg/arith | `0x4caa66: test %r15,%r15` | arithmetic/control | 0x4caa00 | back |
| RSA CRT arms | +0x764 | je | reg/arith | `0x4caa82: test %eax,%eax` | memory | 0x4caaa8 | fwd |
| RSA CRT arms | +0x77d | jne | reg/arith | `0x4caa9a: test %r15,%r15` | arithmetic/control | 0x4caa00 | back |
| RSA CRT arms | +0x7a0 | jne | reg/arith | `0x4caabd: test %r15,%r15` | arithmetic/control | 0x4caa00 | back |
| RSA CRT arms | +0x7bb | jne | reg/arith | `0x4caad9: test %ebx,%ebx` | memory | 0x4cab24 | fwd |
| RSA CRT arms | +0x7d4 | jne | mem | `0x4caae5: cmp 0x4206ec(%rip),%rax        # 8eb1d8 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x517848>` | call+memory | 0x4ca3be | back |
| RSA CRT arms | +0x830 | je | reg/arith | `0x4cab4d: test %al,%r14b` | memory | 0x4cadcf | fwd |
| RSA CRT arms | +0x865 | je | reg/arith | `0x4cab83: test %eax,%eax` | arithmetic/control | 0x4caddb | fwd |
| RSA CRT arms | +0x86e | je | reg/arith | `0x4cab8b: test %rbx,%rbx` | memory | 0x4cabae | fwd |
| RSA CRT arms | +0x874 | je | mem | `0x4cab90: cmpl $0x0,0x18(%rbx)` | memory | 0x4cabae | fwd |
| RSA CRT arms | +0x888 | je | reg/arith | `0x4caba6: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x8a5 | je | reg/arith | `0x4cabc3: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x8b4 | je | reg/arith | `0x4cabd1: test %rax,%rax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x8ff | je | reg/arith | `0x4cac1d: test %ebp,%ebp` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x90d | je | reg/arith | `0x4cac25: test %rbx,%rbx` | memory | 0x4cac4d | fwd |
| RSA CRT arms | +0x913 | je | mem | `0x4cac2f: cmpl $0x0,0x18(%rbx)` | memory | 0x4cac4d | fwd |
| RSA CRT arms | +0x927 | je | reg/arith | `0x4cac45: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x947 | je | reg/arith | `0x4cac65: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x960 | je | reg/arith | `0x4cac7e: test %eax,%eax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x96b | jle | mem | `0x4cac86: cmpl $0x0,0x28(%rsp)` | memory | 0x4cb02f | fwd |
| RSA CRT arms | +0x97f | je | reg/arith | `0x4cac9c: test %rax,%rax` | memory | 0x4caddb | fwd |
| RSA CRT arms | +0x995 | je | reg/arith | `0x4cacb2: test %rax,%rax` | memory | 0x4caf3c | fwd |
| RSA CRT arms | +0x9a0 | je | mem | `0x4cacbb: cmpq $0x0,0x10(%rax)` | memory | 0x4caf3c | fwd |
| RSA CRT arms | +0xa0f | je | reg/arith | `0x4cad2d: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xa25 | je | reg/arith | `0x4cad42: test %rax,%rax` | call+memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xa48 | je | reg/arith | `0x4cad66: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xa53 | jne | mem | `0x4cad6e: cmpl $0x1,0x28(%rsp)` | call+memory | 0x4cae67 | fwd |
| RSA CRT arms | +0xaa9 | jne | reg/arith | `0x4cadc6: test %al,%r14b` | arithmetic/control | 0x4cab56 | back |
| RSA CRT arms | +0xab2 | je | reg/arith | `0x4cadcf: test %r15b,%r15b` | arithmetic/control | 0x4cb02f | fwd |
| RSA CRT arms | +0xabe | je | reg/arith | `0x4caddb: test %r12,%r12` | memory | 0x4cae55 | fwd |
| RSA CRT arms | +0xae4 | je | reg/arith | `0x4cae01: test %rsi,%rsi` | memory | 0x4cae33 | fwd |
| RSA CRT arms | +0xb1b | je | reg/arith | `0x4cae38: test %rax,%rax` | memory | 0x4cae55 | fwd |
| RSA CRT arms | +0xb53 | je | reg/arith | `0x4cae70: test %rax,%rax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xb6d | je | reg/arith | `0x4cae8a: test %rax,%rax` | memory | 0x4caea0 | fwd |
| RSA CRT arms | +0xb74 | jb | mem | `0x4cae8f: cmpq $0x2,0x10(%rax)` | memory | 0x4caea0 | fwd |
| RSA CRT arms | +0xbbf | je | reg/arith | `0x4caedd: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xbd5 | je | reg/arith | `0x4caef2: test %rax,%rax` | call+memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xbf8 | je | reg/arith | `0x4caf16: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xc03 | jne | mem | `0x4caf1e: cmpl $0x2,0x28(%rsp)` | memory | 0x4cb1e6 | fwd |
| RSA CRT arms | +0xc36 | je | reg/arith | `0x4caf54: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xc53 | je | reg/arith | `0x4caf71: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xc8a | je | reg/arith | `0x4cafa8: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xc96 | je | mem | `0x4cafb0: cmpq $0x0,0x8(%rsp)` | memory | 0x4cafdc | fwd |
| RSA CRT arms | +0xca1 | je | mem | `0x4cafbd: cmpl $0x0,0x18(%rax)` | memory | 0x4cafdc | fwd |
| RSA CRT arms | +0xcb6 | je | reg/arith | `0x4cafd4: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xcd3 | je | reg/arith | `0x4caff1: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xcee | je | reg/arith | `0x4cb00c: test %eax,%eax` | memory | 0x4cb2e6 | fwd |
| RSA CRT arms | +0xcf9 | jne | mem | `0x4cb014: cmpl $0x1,0x28(%rsp)` | memory | 0x4cb2fe | fwd |
| RSA CRT arms | +0xd16 | je | reg/arith | `0x4cb033: test %rdx,%rdx` | memory | 0x4cb1c5 | fwd |
| RSA CRT arms | +0xd23 | je | reg/arith | `0x4cb040: test %rcx,%rcx` | memory | 0x4cb1c5 | fwd |
| RSA CRT arms | +0xd38 | je | mem | `0x4cb051: cmp 0x420180(%rip),%rax        # 8eb1d8 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x517848>` | memory | 0x4cb07b | fwd |
| RSA CRT arms | +0xd47 | je | reg/arith | `0x4cb05a: test %rax,%rax` | call+memory | 0x4cadd8 | back |
| RSA CRT arms | +0xd7a | je | reg/arith | `0x4cb098: test %eax,%eax` | memory | 0x4caddb | back |
| RSA CRT arms | +0xd95 | je | reg/arith | `0x4cb0b3: test %eax,%eax` | memory | 0x4caddb | back |
| RSA CRT arms | +0xdb6 | je | reg/arith | `0x4cb0d3: cmp %rdx,%rcx` | memory | 0x4cb1c5 | fwd |
| RSA CRT arms | +0xdc5 | je | mem | `0x4cb0dc: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x4cb0d3 | back |
| RSA CRT arms | +0xde9 | je | reg/arith | `0x4cb107: test %eax,%eax` | memory | 0x4cb1d0 | fwd |
| RSA CRT arms | +0xdf8 | je | mem | `0x4cb114: cmpl $0x0,0x18(%rax)` | memory | 0x4cb137 | fwd |
| RSA CRT arms | +0xe11 | je | reg/arith | `0x4cb12f: test %eax,%eax` | memory | 0x4caddb | back |
| RSA CRT arms | +0xe2d | je | reg/arith | `0x4cb14a: cmp %rdx,%rcx` | memory | 0x4cb1d8 | fwd |
| RSA CRT arms | +0xe3c | je | mem | `0x4cb153: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x4cb14a | back |
| RSA CRT arms | +0xe4c | je | reg/arith | `0x4cb169: test %rax,%rax` | memory | 0x4cb21f | fwd |
| RSA CRT arms | +0xe71 | je | reg/arith | `0x4cb18e: test %rax,%rax` | call+memory | 0x4cb2f6 | fwd |
| RSA CRT arms | +0xed7 | je | reg/arith | `0x4cb1f4: test %rax,%rax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xeec | je | reg/arith | `0x4cb209: test %rax,%rax` | memory | 0x4cb22a | fwd |
| RSA CRT arms | +0xef3 | jb | mem | `0x4cb20e: cmpq $0x3,0x10(%rax)` | memory | 0x4cb22a | fwd |
| RSA CRT arms | +0xf49 | je | reg/arith | `0x4cb267: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xf5b | je | reg/arith | `0x4cb278: test %rax,%rax` | call+memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xf7a | je | reg/arith | `0x4cb298: test %eax,%eax` | memory | 0x4cb2ce | fwd |
| RSA CRT arms | +0xf86 | je | mem | `0x4cb29c: cmpl $0x3,0x28(%rsp)` | memory | 0x4cad8b | back |
| RSA CRT arms | +0xff0 | je | reg/arith | `0x4cb30d: test %rax,%rax` | memory | 0x4cb323 | fwd |
| RSA CRT arms | +0xff7 | jb | mem | `0x4cb312: cmpq $0x2,0x10(%rax)` | memory | 0x4cb323 | fwd |
| RSA CRT arms | +0x101d | je | reg/arith | `0x4cb33b: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x1036 | je | reg/arith | `0x4cb354: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x1069 | je | reg/arith | `0x4cb387: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x1075 | je | mem | `0x4cb38f: cmpq $0x0,0x8(%rsp)` | memory | 0x4cb3bb | fwd |
| RSA CRT arms | +0x1080 | je | mem | `0x4cb39c: cmpl $0x0,0x18(%rax)` | memory | 0x4cb3bb | fwd |
| RSA CRT arms | +0x1095 | je | reg/arith | `0x4cb3b3: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x10b2 | je | reg/arith | `0x4cb3d0: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x10cd | je | reg/arith | `0x4cb3eb: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x10d8 | je | mem | `0x4cb3f3: cmpl $0x2,0x28(%rsp)` | memory | 0x4cb01f | back |
| RSA CRT arms | +0x10f0 | je | reg/arith | `0x4cb40d: test %rax,%rax` | memory | 0x4cb423 | fwd |
| RSA CRT arms | +0x10f7 | jb | mem | `0x4cb412: cmpq $0x3,0x10(%rax)` | memory | 0x4cb423 | fwd |
| RSA CRT arms | +0x111d | je | reg/arith | `0x4cb43b: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x113a | je | reg/arith | `0x4cb458: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x1171 | je | reg/arith | `0x4cb48f: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x117d | je | mem | `0x4cb497: cmpq $0x0,0x8(%rsp)` | memory | 0x4cb4c3 | fwd |
| RSA CRT arms | +0x1188 | je | mem | `0x4cb4a4: cmpl $0x0,0x18(%rax)` | memory | 0x4cb4c3 | fwd |
| RSA CRT arms | +0x119d | je | reg/arith | `0x4cb4bb: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x11ba | je | reg/arith | `0x4cb4d8: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x11d5 | je | reg/arith | `0x4cb4f3: test %eax,%eax` | memory | 0x4cb2e6 | back |
| RSA CRT arms | +0x11e0 | je | mem | `0x4cb4fb: cmpl $0x3,0x28(%rsp)` | memory | 0x4cb01f | back |
| P-256 Montgomery reduction | +0x2ed | je | reg/arith | `0x39927a: test %r8,%r8` | memory | 0x3993ab | fwd |
| P-256 Montgomery reduction | +0x415 | jne | reg/arith | `0x3993a2: dec %r8` | memory | 0x399290 | back |
| DH key agreement (driver) | +0x26 | jle | reg/arith | `0x53bcc1: cmp $0x2710,%eax` | memory | 0x53bcd1 | fwd |
| DH key agreement (driver) | +0x38 | je | reg/arith | `0x53bcd5: test %rdi,%rdi` | memory | 0x53bcfd | fwd |
| DH key agreement (driver) | +0x45 | jle | reg/arith | `0x53bce0: cmp $0x2710,%eax` | call+memory | 0x53bcfd | fwd |
| DH key agreement (driver) | +0x6c | jge | reg/arith | `0x53bd07: cmp $0x200,%eax` | call+memory | 0x53bd21 | fwd |
| DH key agreement (driver) | +0x96 | je | reg/arith | `0x53bd33: test %rax,%rax` | memory | 0x53c11d | fwd |
| DH key agreement (driver) | +0xc3 | je | reg/arith | `0x53bd60: test %rax,%rax` | memory | 0x53c0a5 | fwd |
| DH key agreement (driver) | +0xd1 | je | mem | `0x53bd6c: cmpq $0x0,0x78(%r13)` | memory | 0x53bd84 | fwd |
| DH key agreement (driver) | +0xdb | jne | mem | `0x53bd73: testb $0x1,0x80(%r13)` | arithmetic/control | 0x53bdb6 | fwd |
| DH key agreement (driver) | +0xf6 | je | reg/arith | `0x53bd93: test %rdx,%rdx` | memory | 0x53c090 | fwd |
| DH key agreement (driver) | +0x109 | jae | reg/arith | `0x53bda5: cmp $0x8,%rdx` | arithmetic/control | 0x53be32 | fwd |
| DH key agreement (driver) | +0x12b | jne | reg/arith | `0x53bdc8: test %rdx,%rdx` | memory | 0x53bedc | fwd |
| DH key agreement (driver) | +0x13e | je | reg/arith | `0x53bdd1: test %rdi,%rdi` | memory | 0x53bdf0 | fwd |
| DH key agreement (driver) | +0x15a | jne | reg/arith | `0x53bdf7: test %rdx,%rdx` | memory | 0x53bec7 | fwd |
| DH key agreement (driver) | +0x17b | je | reg/arith | `0x53be19: test %eax,%eax` | memory | 0x53beb5 | fwd |
| DH key agreement (driver) | +0x1ee | jne | reg/arith | `0x53be8b: cmp %rsi,%rdx` | arithmetic/control | 0x53be40 | back |
| DH key agreement (driver) | +0x1f3 | je | reg/arith | `0x53be90: test %rax,%rax` | memory | 0x53c090 | fwd |
| DH key agreement (driver) | +0x20e | jne | reg/arith | `0x53beab: cmp %rdx,%rax` | arithmetic/control | 0x53bea0 | back |
| DH key agreement (driver) | +0x22a | je | reg/arith | `0x53bec7: test %rdi,%rdi` | memory | 0x53bedc | fwd |
| DH key agreement (driver) | +0x243 | je | reg/arith | `0x53bee0: test %rax,%rax` | memory | 0x53bee9 | fwd |
| DH key agreement (driver) | +0x24c | je | reg/arith | `0x53bee9: test %rdx,%rdx` | memory | 0x53bfc7 | fwd |
| DH key agreement (driver) | +0x261 | je | reg/arith | `0x53befe: test %rax,%rax` | memory | 0x53bfec | fwd |
| DH key agreement (driver) | +0x26e | je | reg/arith | `0x53bf0b: test %rax,%rax` | call+memory | 0x53bfec | fwd |
| DH key agreement (driver) | +0x290 | je | reg/arith | `0x53bf2e: test %eax,%eax` | memory | 0x53bfd7 | fwd |
| DH key agreement (driver) | +0x2b2 | je | reg/arith | `0x53bf4f: test %rax,%rax` | memory | 0x53bfe7 | fwd |
| DH key agreement (driver) | +0x2c8 | je | reg/arith | `0x53bf66: test %eax,%eax` | memory | 0x53bfe0 | fwd |
| DH key agreement (driver) | +0x2de | jle | reg/arith | `0x53bf7c: test %eax,%eax` | memory | 0x53bfe0 | fwd |
| DH key agreement (driver) | +0x2f7 | je | reg/arith | `0x53bf8e: test %eax,%eax` | memory | 0x53bfe7 | fwd |
| DH key agreement (driver) | +0x306 | jo | reg/arith | `0x53bfa3: add $0x7,%eax` | memory | 0x53c12e | fwd |
| DH key agreement (driver) | +0x352 | je | reg/arith | `0x53bfef: test %rdx,%rdx` | memory | 0x53c090 | fwd |
| DH key agreement (driver) | +0x365 | jae | reg/arith | `0x53c001: cmp $0x8,%rdx` | arithmetic/control | 0x53c00b | fwd |
| DH key agreement (driver) | +0x3ce | jne | reg/arith | `0x53c06b: cmp %rsi,%rdx` | arithmetic/control | 0x53c020 | back |
| DH key agreement (driver) | +0x3d3 | je | reg/arith | `0x53c070: test %rax,%rax` | memory | 0x53c090 | fwd |
| DH key agreement (driver) | +0x3ee | jne | reg/arith | `0x53c08b: cmp %rdx,%rax` | memory | 0x53c080 | back |
| DH key agreement (driver) | +0x427 | je | reg/arith | `0x53c0c4: test %rsi,%rsi` | memory | 0x53c0f6 | fwd |
| DH key agreement (driver) | +0x45d | je | reg/arith | `0x53c0fa: test %rax,%rax` | memory | 0x53c114 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x39 | je | reg/arith | `0x4c2416: test %rax,%rax` | memory | 0x4c266d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x53 | je | reg/arith | `0x4c2430: cmp %rsi,%rdx` | memory | 0x4c266d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x62 | je | mem | `0x4c2439: cmpq $0x0,(%rcx,%rsi,1)` | memory | 0x4c2430 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x6b | je | reg/arith | `0x4c2448: test %rdx,%rdx` | memory | 0x4c266d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x83 | je | reg/arith | `0x4c2460: cmp %rsi,%rdx` | memory | 0x4c266d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x92 | je | mem | `0x4c2469: cmpq $0x0,(%rcx,%rsi,1)` | arithmetic/control | 0x4c2460 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x97 | je | reg/arith | `0x4c2474: cmp %rax,%r12` | arithmetic/control | 0x4c2638 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xab | je | reg/arith | `0x4c2489: test %dl,%cl` | memory | 0x4c2638 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb9 | je | reg/arith | `0x4c2496: test %r13,%r13` | call | 0x4c261e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc9 | je | reg/arith | `0x4c24a7: test %al,%al` | memory | 0x4c261e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd5 | jne | mem | `0x4c24af: cmpl $0x0,0x18(%r12)` | memory | 0x4c261e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe4 | ja | reg/arith | `0x4c24c0: cmp $0x4,%rdx` | memory | 0x4c261e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x235 | je | reg/arith | `0x4c2613: test %al,%al` | call | 0x4c3704 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x262 | jne | reg/arith | `0x4c263f: or %r12,%rcx` | memory | 0x4c266d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x26f | je | reg/arith | `0x4c264c: cmp %rax,%rdx` | call+memory | 0x4c2727 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x290 | je | reg/arith | `0x4c266d: test %r12,%r12` | memory | 0x4c2727 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2a5 | je | reg/arith | `0x4c2682: test %rcx,%rcx` | memory | 0x4c275a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2bf | je | reg/arith | `0x4c269c: test %rax,%rax` | memory | 0x4c27c5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2ca | je | mem | `0x4c26a5: cmpq $0x0,0x10(%rax)` | memory | 0x4c27c5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2e2 | je | reg/arith | `0x4c26bf: test %rax,%rax` | memory | 0x4c276d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2fa | jne | mem | `0x4c26d7: cmp (%rdx),%rcx` | memory | 0x4c2774 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x312 | je | reg/arith | `0x4c26f0: test %esi,%esi` | memory | 0x4c27a8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x327 | je | reg/arith | `0x4c2704: test %r8d,%r8d` | arithmetic/control | 0x4c270e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x32c | jne | reg/arith | `0x4c2709: cmp %r8d,%esi` | memory | 0x4c2774 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x331 | jne | mem | `0x4c270e: cmp (%rdx),%rcx` | memory | 0x4c2774 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x338 | je | reg/arith | `0x4c2716: test %ecx,%ecx` | arithmetic/control | 0x4c27ad | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x340 | jne | reg/arith | `0x4c271e: cmp %ecx,%esi` | arithmetic/control | 0x4c2774 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x3cb | jne | mem | `0x4c27a8: cmp (%rdx),%rcx` | call+memory | 0x4c2774 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x3df | je | reg/arith | `0x4c27bd: test %eax,%eax` | memory | 0x4c3167 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x434 | jb | reg/arith | `0x4c2811: add %r13,%rdi` | call+memory | 0x4c3ca5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x48b | je | reg/arith | `0x4c2867: cmp $0xffffffffffffffff,%r12` | call+memory | 0x4c3cae | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4ca | je | reg/arith | `0x4c28a7: test %r15,%r15` | memory | 0x4c2ad9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4e7 | je | mem | `0x4c28b7: cmpq $0x0,0x10(%rsp)` | arithmetic/control | 0x4c2ba0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4f0 | je | reg/arith | `0x4c28cd: test %r13,%r13` | arithmetic/control | 0x4c2ba0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4f9 | je | reg/arith | `0x4c28d6: test %r14,%r14` | memory | 0x4c2ba0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x50c | jb | mem | `0x4c28e7: add 0x58(%rsp),%r12` | memory | 0x4c3cb7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x524 | je | unknown | `?` | memory | 0x4c2da5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x55a | jae | mem | `0x4c2935: cmp 0x58(%rsp),%rbx` | memory | 0x4c2940 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x570 | ja | reg/arith | `0x4c294b: cmp $0x7cf,%eax` | arithmetic/control | 0x4c2980 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x57c | ja | reg/arith | `0x4c2957: cmp $0x31f,%eax` | arithmetic/control | 0x4c2980 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x588 | ja | reg/arith | `0x4c2963: cmp $0x12b,%eax` | arithmetic/control | 0x4c2980 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x592 | ja | reg/arith | `0x4c296f: cmp $0x45,%eax` | memory | 0x4c2980 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5bb | jb | mem | `0x4c2993: add %rax,0x90(%rsp)` | memory | 0x4c3ccc | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5d4 | jae | mem | `0x4c29af: cmp 0x58(%rsp),%rbx` | call+memory | 0x4c29bf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x605 | je | reg/arith | `0x4c29e2: test %rax,%rax` | memory | 0x4c2dcf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x629 | jne | reg/arith | `0x4c29fc: dec %r12` | memory | 0x4c2930 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x63a | je | reg/arith | `0x4c2a17: test %rbx,%rbx` | memory | 0x4c2dc5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x64d | je | reg/arith | `0x4c2a25: test %rax,%rax` | memory | 0x4c2f0a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x664 | je | mem | `0x4c2a3f: cmpb $0x0,0x30(%rsp)` | call+memory | 0x4c2f29 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x696 | je | reg/arith | `0x4c2a73: test %rax,%rax` | memory | 0x4c3468 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6a7 | jbe | reg/arith | `0x4c2a84: cmp %r14,%rcx` | memory | 0x4c3119 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6bb | jo | reg/arith | `0x4c2a98: mul %rsi` | memory | 0x4c3cd9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6cd | jae | reg/arith | `0x4c2aaa: cmp %rax,%rcx` | arithmetic/control | 0x4c3214 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6d6 | je | reg/arith | `0x4c2ab3: test %rsi,%rsi` | arithmetic/control | 0x4c3ceb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6e6 | je | reg/arith | `0x4c2ac2: shr $0x20,%rax` | division | 0x4c31ad | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6ff | je | mem | `0x4c2ad9: cmpq $0x0,0x10(%rsp)` | call+memory | 0x4c2b37 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x717 | je | mem | `0x4c2aee: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2b0f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x728 | je | mem | `0x4c2b01: cmp 0x429590(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2b0f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x72d | jne | reg/arith | `0x4c2b0a: test %rax,%rax` | call+memory | 0x4c2b24 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x75a | je | reg/arith | `0x4c2b37: test %r13,%r13` | call+memory | 0x4c2b90 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x772 | je | mem | `0x4c2b49: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2b6a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x783 | je | mem | `0x4c2b5c: cmp 0x429535(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2b6a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x788 | jne | reg/arith | `0x4c2b65: test %rax,%rax` | call+memory | 0x4c2b7f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7b5 | jne | reg/arith | `0x4c2b92: test %r14,%r14` | arithmetic/control | 0x4c2d4c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7c6 | je | mem | `0x4c2ba0: cmpq $0x0,0x10(%rsp)` | call+memory | 0x4c2bfe | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7de | je | mem | `0x4c2bb5: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2bd6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7ef | je | mem | `0x4c2bc8: cmp 0x4294c9(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2bd6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7f4 | jne | reg/arith | `0x4c2bd1: test %rax,%rax` | call+memory | 0x4c2beb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x821 | je | reg/arith | `0x4c2bfe: test %r13,%r13` | call+memory | 0x4c2c57 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x839 | je | mem | `0x4c2c10: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2c31 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x84a | je | mem | `0x4c2c23: cmp 0x42946e(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2c31 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x84f | jne | reg/arith | `0x4c2c2c: test %rax,%rax` | call+memory | 0x4c2c46 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x87d | je | reg/arith | `0x4c2c5a: test %rbx,%rbx` | memory | 0x4c2ce6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8dd | je | reg/arith | `0x4c2cba: test %rbx,%rbx` | call | 0x4c2ce6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8f0 | je | mem | `0x4c2cc7: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2c90 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x8fd | je | reg/arith | `0x4c2cda: cmp %r13,%rax` | arithmetic/control | 0x4c2c90 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x902 | jne | reg/arith | `0x4c2cdf: test %rax,%rax` | arithmetic/control | 0x4c2ca5 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x91c | je | mem | `0x4c2cf3: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2d14 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x92d | je | mem | `0x4c2d06: cmp 0x42938b(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2d14 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x932 | jne | reg/arith | `0x4c2d0f: test %rax,%rax` | call+memory | 0x4c2d29 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x966 | je | reg/arith | `0x4c2d43: test %r14,%r14` | call+memory | 0x4c34a3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x982 | je | mem | `0x4c2d59: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2d7a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x993 | je | mem | `0x4c2d6c: cmp 0x429325(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2d7a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x998 | jne | reg/arith | `0x4c2d75: test %rax,%rax` | call+memory | 0x4c2d8f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9df | jne | reg/arith | `0x4c2dbc: test %rbx,%rbx` | memory | 0x4c2a20 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xa05 | je | mem | `0x4c2ddc: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2dfd | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa16 | je | mem | `0x4c2def: cmp 0x4292a2(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2dfd | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa1b | jne | reg/arith | `0x4c2df8: test %rax,%rax` | call+memory | 0x4c2e12 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa65 | je | mem | `0x4c2e32: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2e5d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa76 | je | mem | `0x4c2e4f: cmp 0x429242(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2e5d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa7b | jne | reg/arith | `0x4c2e58: test %rax,%rax` | call+memory | 0x4c2e72 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xaa6 | je | reg/arith | `0x4c2e83: test %rbx,%rbx` | memory | 0x4c3066 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xafd | je | reg/arith | `0x4c2eda: test %rbx,%rbx` | call | 0x4c3066 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb14 | je | mem | `0x4c2eeb: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2eb0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb21 | je | reg/arith | `0x4c2efe: cmp %r13,%rax` | arithmetic/control | 0x4c2eb0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb26 | jne | reg/arith | `0x4c2f03: test %rax,%rax` | arithmetic/control | 0x4c2ec5 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb32 | jne | mem | `0x4c2f0a: cmpb $0x0,0x118(%rsp)` | call+memory | 0x4c333d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb6b | je | mem | `0x4c2f42: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2f63 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb7c | je | mem | `0x4c2f55: cmp 0x42913c(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2f63 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb81 | jne | reg/arith | `0x4c2f5e: test %rax,%rax` | call+memory | 0x4c2f78 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbc6 | je | mem | `0x4c2f98: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c2fbe | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbd7 | je | mem | `0x4c2fb0: cmp 0x4290e1(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c2fbe | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbdc | jne | reg/arith | `0x4c2fb9: test %rax,%rax` | call+memory | 0x4c2fd3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc07 | je | reg/arith | `0x4c2fe4: test %rbx,%rbx` | memory | 0x4c3066 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc5d | je | reg/arith | `0x4c303a: test %rbx,%rbx` | call | 0x4c3066 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc70 | je | mem | `0x4c3047: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c3010 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc7d | je | reg/arith | `0x4c305a: cmp %r13,%rax` | arithmetic/control | 0x4c3010 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc82 | jne | reg/arith | `0x4c305f: test %rax,%rax` | arithmetic/control | 0x4c3025 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc9c | je | mem | `0x4c3073: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c3094 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcad | je | mem | `0x4c3086: cmp 0x42900b(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c3094 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcb2 | jne | reg/arith | `0x4c308f: test %rax,%rax` | call+memory | 0x4c30a9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcf7 | je | mem | `0x4c30c9: cmpq $0x0,0xa0(%rsp)` | memory | 0x4c30ef | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd08 | je | mem | `0x4c30e1: cmp 0x428fb0(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x4c30ef | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd0d | jne | reg/arith | `0x4c30ea: test %rax,%rax` | call+memory | 0x4c3104 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd42 | je | reg/arith | `0x4c311e: cmp $0xffffffffffffffff,%rdx` | memory | 0x4c3ce2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd9c | je | reg/arith | `0x4c3179: test %rbx,%rbx` | memory | 0x4c3cf4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xdb7 | je | reg/arith | `0x4c318b: shr $0x20,%rdx` | division | 0x4c397b | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xde4 | jbe | mem | `0x4c31c0: cmp 0x10(%rcx),%rax` | call+memory | 0x4c3204 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe2e | jb | mem | `0x4c3204: add 0x58(%rsp),%rax` | memory | 0x4c3d53 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe41 | jae | reg/arith | `0x4c321e: cmp %rax,%rbx` | memory | 0x4c3316 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe6a | jae | mem | `0x4c3240: cmp 0x40(%rsp),%rbx` | memory | 0x4c3278 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe80 | jb | reg/arith | `0x4c325d: sub %rsi,%rax` | memory | 0x4c3a03 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xed7 | je | reg/arith | `0x4c32b4: test %rax,%rax` | memory | 0x4c391f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xef1 | je | mem | `0x4c32cd: cmpq $0x0,(%r14)` | memory | 0x4c394f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf2e | jne | mem | `0x4c3309: cmp %rbx,0x60(%rsp)` | arithmetic/control | 0x4c3240 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xf6e | je | reg/arith | `0x4c334a: cmp $0xffffffffffffffff,%rbx` | memory | 0x4c3cc0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf92 | je | reg/arith | `0x4c336f: test %rax,%rax` | memory | 0x4c3468 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xfb3 | je | reg/arith | `0x4c3390: test %r14,%r14` | memory | 0x4c342e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xff4 | je | reg/arith | `0x4c33d1: test %rcx,%rcx` | memory | 0x4c3d18 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1004 | ja | reg/arith | `0x4c33e0: cmp $0x40,%rcx` | arithmetic/control | 0x4c3d34 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1015 | jne | reg/arith | `0x4c33f2: test %rax,%rax` | call+memory | 0x4c3421 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1025 | je | reg/arith | `0x4c3402: test %rax,%rax` | memory | 0x4c3481 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x103a | jne | reg/arith | `0x4c3417: test %rcx,%rcx` | arithmetic/control | 0x4c33e0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x104c | jne | reg/arith | `0x4c3424: cmp %r14,%r15` | memory | 0x4c33c3 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1062 | je | reg/arith | `0x4c343f: cmp %rax,%rbx` | call+memory | 0x4c34b4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x10e2 | je | reg/arith | `0x4c34bf: test %rax,%rax` | memory | 0x4c3664 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x10f0 | je | reg/arith | `0x4c34cd: test %r14,%r14` | memory | 0x4c367c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x111c | je | reg/arith | `0x4c34f9: cmp %r14,%r15` | memory | 0x4c367c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x112f | jae | mem | `0x4c350a: cmp 0x58(%rsp),%r15` | memory | 0x4c351f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x114f | je | reg/arith | `0x4c352d: test %eax,%eax` | memory | 0x4c36de | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x115f | jbe | mem | `0x4c353a: cmpq $0x1,(%rax,%r15,8)` | memory | 0x4c34f6 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x117f | je | reg/arith | `0x4c355d: test %eax,%eax` | memory | 0x4c36de | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1191 | je | reg/arith | `0x4c356e: test %rcx,%rcx` | arithmetic/control | 0x4c3d18 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11a0 | ja | reg/arith | `0x4c357c: cmp $0x40,%rcx` | arithmetic/control | 0x4c3d34 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11b1 | jne | reg/arith | `0x4c358e: test %rax,%rax` | memory | 0x4c34f6 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x11c9 | je | reg/arith | `0x4c35a6: test %rax,%rax` | memory | 0x4c3a4c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11db | jne | mem | `0x4c35b8: cmp (%rsi),%r9` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11f0 | je | reg/arith | `0x4c35ce: test %edi,%edi` | memory | 0x4c3620 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11f9 | je | reg/arith | `0x4c35d6: test %r8d,%r8d` | arithmetic/control | 0x4c35e4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11fe | jne | reg/arith | `0x4c35db: cmp %r8d,%edi` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1207 | jne | mem | `0x4c35e4: cmp (%rdx),%r9` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1214 | je | reg/arith | `0x4c35f1: test %r8d,%r8d` | arithmetic/control | 0x4c35ff | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1219 | jne | reg/arith | `0x4c35f6: cmp %r8d,%edi` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1227 | jne | mem | `0x4c3604: cmp (%rcx),%r9` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1234 | je | reg/arith | `0x4c3611: test %r8d,%r8d` | arithmetic/control | 0x4c3637 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1239 | je | reg/arith | `0x4c3616: cmp %r8d,%edi` | arithmetic/control | 0x4c3637 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1243 | jne | mem | `0x4c3620: cmp (%rdx),%r9` | memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1251 | jne | mem | `0x4c362e: cmp (%rcx),%r9` | call+memory | 0x4c36d2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1264 | je | reg/arith | `0x4c3642: test %eax,%eax` | memory | 0x4c36de | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1279 | jne | reg/arith | `0x4c3656: test %rcx,%rcx` | arithmetic/control | 0x4c357c | back |
| EC wNAF multiply (verification / public-scalar core) | +0x12ae | je | reg/arith | `0x4c368b: test %rax,%rax` | call+memory | 0x4c36de | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x12cb | je | reg/arith | `0x4c36a4: test %eax,%eax` | memory | 0x4c36be | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x12d8 | jbe | reg/arith | `0x4c36b2: cmp $0x7fffffff,%rax` | memory | 0x4c3a58 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x13d4 | jne | reg/arith | `0x4c37b2: test %eax,%eax` | call+memory | 0x4c3c8f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1431 | je | reg/arith | `0x4c380e: test %rdi,%rdi` | memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x143c | je | mem | `0x4c3817: cmpq $0x0,0x18(%r13)` | memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1447 | je | mem | `0x4c3822: cmpq $0x0,0x20(%r13)` | call+memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1461 | je | reg/arith | `0x4c383f: test %al,%al` | call+memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x147b | je | reg/arith | `0x4c3859: test %al,%al` | call+memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1495 | je | reg/arith | `0x4c3873: test %al,%al` | call+memory | 0x4c38b6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15aa | je | reg/arith | `0x4c3986: cmp $0xffffffffffffffff,%rdi` | memory | 0x4c3d03 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15c9 | jb | reg/arith | `0x4c39a5: sub $0x1,%rcx` | arithmetic/control | 0x4c3d0c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15d3 | jae | reg/arith | `0x4c39af: cmp $0x41,%rdx` | memory | 0x4c3d25 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15ec | jo | reg/arith | `0x4c39c9: mul %rdx` | memory | 0x4c3d44 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15fb | jne | mem | `0x4c39d7: cmp %rax,0x28(%rcx)` | memory | 0x4c39f7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x167b | je | reg/arith | `0x4c3a58: test %rax,%rax` | memory | 0x4c3d5f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16a8 | jle | mem | `0x4c3a76: cmpl $0x1,0x90(%rsp)` | memory | 0x4c3c0a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16b5 | jne | reg/arith | `0x4c3a93: test %edx,%edx` | memory | 0x4c3abf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16d9 | je | reg/arith | `0x4c3ab7: test %eax,%eax` | memory | 0x4c36be | back |
| EC wNAF multiply (verification / public-scalar core) | +0x16f3 | je | reg/arith | `0x4c3acb: test %rcx,%rcx` | arithmetic/control | 0x4c3a76 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x171d | je | reg/arith | `0x4c3af6: test %eax,%eax` | arithmetic/control | 0x4c36de | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1729 | je | reg/arith | `0x4c3b06: cmp %r15,%rcx` | memory | 0x4c3a76 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1738 | jbe | mem | `0x4c3b14: cmp %r14,(%rax,%r15,8)` | memory | 0x4c3b03 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x174a | je | reg/arith | `0x4c3b28: test %ebx,%ebx` | memory | 0x4c3b03 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1755 | je | mem | `0x4c3b31: cmp %eax,0x58(%rsp)` | arithmetic/control | 0x4c3b74 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1759 | jne | reg/arith | `0x4c3b37: test %edx,%edx` | memory | 0x4c3b65 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x177f | je | reg/arith | `0x4c3b5d: test %eax,%eax` | memory | 0x4c36de | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17ad | je | reg/arith | `0x4c3b8b: test %edx,%edx` | memory | 0x4c3add | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17c3 | je | reg/arith | `0x4c3ba1: test %eax,%eax` | memory | 0x4c36de | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17dd | je | reg/arith | `0x4c3bba: test %rax,%rax` | call+memory | 0x4c3bdb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x17f3 | jne | reg/arith | `0x4c3bcc: test %eax,%eax` | arithmetic/control | 0x4c3b03 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x182c | je | reg/arith | `0x4c3c0a: test %edx,%edx` | memory | 0x4c3c20 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1845 | je | mem | `0x4c3c20: cmpl $0x0,0x58(%rsp)` | memory | 0x4c3c3f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x185d | je | reg/arith | `0x4c3c3b: test %eax,%eax` | call+memory | 0x4c3c6c | fwd |
| ML-KEM decapsulation (provider driver) | +0x27 | je | mem | `0x41d7f2: cmpq $0x0,0x50(%rcx)` | memory | 0x41dbf6 | fwd |
| ML-KEM decapsulation (provider driver) | +0x36 | je | reg/arith | `0x41d803: test %rsi,%rsi` | memory | 0x41d959 | fwd |
| ML-KEM decapsulation (provider driver) | +0x40 | jne | mem | `0x41d80c: cmp 0x28(%r13),%rdx` | memory | 0x41d959 | fwd |
| ML-KEM decapsulation (provider driver) | +0x6c | je | reg/arith | `0x41d839: test %rax,%rax` | memory | 0x41d959 | fwd |
| ML-KEM decapsulation (provider driver) | +0x7e | je | reg/arith | `0x41d849: cmp $0x5ae,%eax` | arithmetic/control | 0x41daa9 | fwd |
| ML-KEM decapsulation (provider driver) | +0x89 | je | reg/arith | `0x41d854: cmp $0x5af,%eax` | arithmetic/control | 0x41d9bd | fwd |
| ML-KEM decapsulation (provider driver) | +0x96 | jne | reg/arith | `0x41d861: cmp $0x5b0,%eax` | call+memory | 0x41db94 | fwd |
| ML-KEM decapsulation (provider driver) | +0x143 | jne | reg/arith | `0x41d90c: cmp $0x1000,%r15` | memory | 0x41d8c0 | back |
| ML-KEM decapsulation (provider driver) | +0x182 | jne | reg/arith | `0x41d94c: cmp $0x627,%rax` | arithmetic/control | 0x41d920 | back |
| ML-KEM decapsulation (provider driver) | +0x19a | je | reg/arith | `0x41d967: test %rax,%rax` | memory | 0x41d990 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1a6 | je | reg/arith | `0x41d973: cmp %rcx,%rax` | memory | 0x41d990 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1af | je | reg/arith | `0x41d97c: test %rax,%rax` | call | 0x41d9ac | fwd |
| ML-KEM decapsulation (provider driver) | +0x28a | jne | reg/arith | `0x41da54: cmp $0xc07,%rax` | memory | 0x41da10 | back |
| ML-KEM decapsulation (provider driver) | +0x2d2 | jne | reg/arith | `0x41da9c: cmp $0x447,%rax` | arithmetic/control | 0x41da70 | back |
| ML-KEM decapsulation (provider driver) | +0x383 | jne | reg/arith | `0x41db4c: cmp $0x800,%r15` | memory | 0x41db00 | back |
| ML-KEM decapsulation (provider driver) | +0x3c2 | jne | reg/arith | `0x41db8c: cmp $0x307,%rax` | arithmetic/control | 0x41db60 | back |
| ML-KEM decapsulation (provider driver) | +0x3c7 | jne | reg/arith | `0x41db94: test $0x7,%bl` | memory | 0x41dbf6 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3e8 | je | mem | `0x41dbaf: cmpq $0x0,0x628(%rsp)` | memory | 0x41dbd0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3f9 | je | mem | `0x41dbc2: cmp 0x4ce4cf(%rip),%rax        # 8ec098 <CRYPTO_free@@OPENSSL_3.0.0+0x5e5098>` | arithmetic/control | 0x41dbd0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3fe | jne | reg/arith | `0x41dbcb: test %rax,%rax` | call+memory | 0x41dbe5 | fwd |
| ML-KEM K-PKE decrypt | +0x65 | js | reg/arith | `0x3fc4e2: test %r14,%r14` | memory | 0x3fceab | fwd |
| ML-KEM K-PKE decrypt | +0x70 | jle | reg/arith | `0x3fc4ee: test %ebp,%ebp` | arithmetic/control | 0x3fc705 | fwd |
| ML-KEM K-PKE decrypt | +0x84 | ja | reg/arith | `0x3fc500: cmp $0xf,%r14d` | memory | 0x3fce9e | fwd |
| ML-KEM K-PKE decrypt | +0x9f | jae | reg/arith | `0x3fc517: cmp $0x20,%eax` | memory | 0x3fceb8 | fwd |
| ML-KEM K-PKE decrypt | +0x140 | jae | reg/arith | `0x3fc5b9: cmp $0x100,%rdx` | arithmetic/control | 0x3fc65b | fwd |
| ML-KEM K-PKE decrypt | +0x148 | jne | reg/arith | `0x3fc5c6: test %ecx,%ecx` | memory | 0x3fc5d6 | fwd |
| ML-KEM K-PKE decrypt | +0x169 | je | reg/arith | `0x3fc5e6: test %bl,%r11b` | memory | 0x3fc610 | fwd |
| ML-KEM K-PKE decrypt | +0x18b | jb | reg/arith | `0x3fc604: cmp $0x100,%rdx` | arithmetic/control | 0x3fc5c6 | back |
| ML-KEM K-PKE decrypt | +0x196 | jb | reg/arith | `0x3fc613: sub %eax,%r10d` | arithmetic/control | 0x3fc5a0 | back |
| ML-KEM K-PKE decrypt | +0x19d | jb | reg/arith | `0x3fc61b: sub %eax,%ecx` | arithmetic/control | 0x3fcfa3 | fwd |
| ML-KEM K-PKE decrypt | +0x1a6 | ja | reg/arith | `0x3fc623: cmp $0xf,%ecx` | memory | 0x3fcf96 | fwd |
| ML-KEM K-PKE decrypt | +0x1d5 | jb | reg/arith | `0x3fc64e: cmp $0x100,%rdx` | memory | 0x3fc5c6 | back |
| ML-KEM K-PKE decrypt | +0x24e | jne | reg/arith | `0x3fc6c8: cmp $0x100,%rax` | call | 0x3fc660 | back |
| ML-KEM K-PKE decrypt | +0x27f | jg | reg/arith | `0x3fc6fc: dec %r13d` | memory | 0x3fc580 | back |
| ML-KEM K-PKE decrypt | +0x28e | ja | reg/arith | `0x3fc70a: cmp $0xf,%r15d` | memory | 0x3fce9e | fwd |
| ML-KEM K-PKE decrypt | +0x2ef | jbe | reg/arith | `0x3fc768: cmp $0xff,%rsi` | arithmetic/control | 0x3fc7a2 | fwd |
| ML-KEM K-PKE decrypt | +0x320 | ja | reg/arith | `0x3fc799: cmp $0xff,%rsi` | arithmetic/control | 0x3fc802 | fwd |
| ML-KEM K-PKE decrypt | +0x324 | jne | reg/arith | `0x3fc7a2: test %ecx,%ecx` | memory | 0x3fc7b2 | fwd |
| ML-KEM K-PKE decrypt | +0x345 | jne | reg/arith | `0x3fc7c2: test %bl,%r11b` | arithmetic/control | 0x3fc780 | back |
| ML-KEM K-PKE decrypt | +0x34d | jb | reg/arith | `0x3fc7ca: sub %eax,%r10d` | arithmetic/control | 0x3fc750 | back |
| ML-KEM K-PKE decrypt | +0x354 | jb | reg/arith | `0x3fc7d2: sub %eax,%ecx` | arithmetic/control | 0x3fcfa3 | fwd |
| ML-KEM K-PKE decrypt | +0x35d | jae | reg/arith | `0x3fc7da: cmp $0x10,%ecx` | memory | 0x3fcf96 | fwd |
| ML-KEM K-PKE decrypt | +0x389 | ja | reg/arith | `0x3fc806: cmp $0x1f,%eax` | memory | 0x3fcf89 | fwd |
| ML-KEM K-PKE decrypt | +0x43e | jne | reg/arith | `0x3fc8b8: cmp $0x100,%rax` | call+memory | 0x3fc850 | back |
| ML-KEM K-PKE decrypt | +0x4fc | jne | reg/arith | `0x3fc976: cmp $0x100,%rax` | memory | 0x3fc900 | back |
| ML-KEM K-PKE decrypt | +0x614 | jne | reg/arith | `0x3fca8e: cmp $0x100,%rax` | memory | 0x3fc9c0 | back |
| ML-KEM K-PKE decrypt | +0x96b | jne | reg/arith | `0x3fcde7: cmp $0x20,%rcx` | memory | 0x3fcaf0 | back |
| ML-KEM K-PKE decrypt | +0x9b2 | jne | reg/arith | `0x3fce2c: cmp $0x200,%rax` | memory | 0x3fce00 | back |
| ML-KEM K-PKE decrypt | +0xa0a | jne | reg/arith | `0x3fce84: cmp $0x200,%rax` | arithmetic/control | 0x3fce40 | back |
| ML-KEM K-PKE decrypt | +0xa66 | ja | reg/arith | `0x3fcedf: cmp $0xff,%rdx` | arithmetic/control | 0x3fcf89 | fwd |
| ML-KEM K-PKE decrypt | +0xa6e | jne | reg/arith | `0x3fceec: test %ecx,%ecx` | memory | 0x3fcefc | fwd |
| ML-KEM K-PKE decrypt | +0xa90 | je | reg/arith | `0x3fcf0d: test %r11b,%r10b` | memory | 0x3fcf40 | fwd |
| ML-KEM K-PKE decrypt | +0xab5 | jbe | reg/arith | `0x3fcf2e: cmp $0xff,%rdx` | arithmetic/control | 0x3fceec | back |
| ML-KEM K-PKE decrypt | +0xac6 | jb | reg/arith | `0x3fcf43: sub %eax,%r9d` | arithmetic/control | 0x3fcec7 | back |
| ML-KEM K-PKE decrypt | +0xad1 | jb | reg/arith | `0x3fcf4f: sub %eax,%ecx` | arithmetic/control | 0x3fcfa3 | fwd |
| ML-KEM K-PKE decrypt | +0xad6 | jae | reg/arith | `0x3fcf53: cmp $0x10,%ecx` | memory | 0x3fcf96 | fwd |
| ML-KEM K-PKE decrypt | +0xb03 | jbe | reg/arith | `0x3fcf7c: cmp $0xff,%rdx` | memory | 0x3fceec | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xc3 | jle | reg/arith | `0x3fd060: test %r12,%r12` | call+memory | 0x3fd0d4 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x103 | je | reg/arith | `0x3fd0b1: test %eax,%eax` | call | 0x3fefc8 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x120 | jg | reg/arith | `0x3fd0cd: cmp $0x1,%ebp` | arithmetic/control | 0x3fd090 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x237 | jle | reg/arith | `0x3fd1d4: test %r14d,%r14d` | memory | 0x3fdf4d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x47e | jle | reg/arith | `0x3fd41f: cmp $0x1,%r12d` | memory | 0x3fdd3b | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x528 | je | reg/arith | `0x3fd4cc: test $0x1,%sil` | memory | 0x3fd5c0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x603 | jne | reg/arith | `0x3fd5ac: cmp $0x100,%rcx` | arithmetic/control | 0x3fd4e0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x856 | jne | reg/arith | `0x3fd7ff: cmp $0x100,%rdx` | memory | 0x3fd5d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x867 | je | reg/arith | `0x3fd814: cmp $0x1,%edx` | memory | 0x3fd3c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa04 | jle | reg/arith | `0x3fd9ae: cmp $0x2,%edx` | arithmetic/control | 0x3fd3c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa0e | je | reg/arith | `0x3fd9bc: test $0x1,%al` | memory | 0x3fdad0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xb11 | jne | reg/arith | `0x3fdaba: cmp $0x100,%rsi` | arithmetic/control | 0x3fd9d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xd80 | jne | reg/arith | `0x3fdd29: cmp $0x100,%rsi` | arithmetic/control | 0x3fdad0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xe57 | je | reg/arith | `0x3fde05: test %eax,%eax` | memory | 0x3fdee5 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf2f | jne | reg/arith | `0x3fded8: cmp $0x80,%rcx` | memory | 0x3fde10 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf83 | jne | reg/arith | `0x3fdf2c: cmp $0x80,%rcx` | arithmetic/control | 0x3fdf00 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf87 | je | reg/arith | `0x3fdf35: test %eax,%eax` | arithmetic/control | 0x3ff075 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf97 | jg | reg/arith | `0x3fdf44: dec %r14d` | memory | 0x3fdd80 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x10b2 | je | reg/arith | `0x3fe060: test %al,%al` | memory | 0x3fe0f0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x112b | jne | reg/arith | `0x3fe0d4: cmp $0x101,%r8` | arithmetic/control | 0x3fe070 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d5 | jne | reg/arith | `0x3fe17e: cmp $0x108,%r9` | arithmetic/control | 0x3fe110 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d9 | jo | reg/arith | `0x3fe187: dec %edx` | arithmetic/control | 0x3ff22f | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11ef | jg | reg/arith | `0x3fe19d: test %edx,%edx` | memory | 0x3fe060 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1206 | ja | reg/arith | `0x3fe1b3: cmp $0x1f,%ecx` | memory | 0x3ff27d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13b9 | jne | reg/arith | `0x3fe362: cmp $0x100,%rdx` | arithmetic/control | 0x3fe220 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13c1 | jo | reg/arith | `0x3fe36f: dec %eax` | arithmetic/control | 0x3ff23c | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13d0 | jg | reg/arith | `0x3fe37e: test %eax,%eax` | call | 0x3fe210 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x147f | je | reg/arith | `0x3fe42d: test %eax,%eax` | memory | 0x3fe524 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x156e | jne | reg/arith | `0x3fe517: cmp $0x80,%rcx` | memory | 0x3fe450 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c3 | jne | reg/arith | `0x3fe56c: cmp $0x80,%rcx` | arithmetic/control | 0x3fe540 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c7 | je | reg/arith | `0x3fe575: test %eax,%eax` | memory | 0x3ff122 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x165f | jne | reg/arith | `0x3fe609: cmp $0x100,%rax` | memory | 0x3fe590 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dc8 | jne | reg/arith | `0x3fed74: cmp $0x20,%rax` | arithmetic/control | 0x3fe620 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dd1 | ja | reg/arith | `0x3fed7e: cmp $0x1f,%ebx` | arithmetic/control | 0x3ff27d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1f70 | jne | reg/arith | `0x3fef1a: cmp $0x100,%rax` | memory | 0x3fedd0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa2 | je | reg/arith | `0x3fef4c: cmp $0x200,%rax` | arithmetic/control | 0x3fefbe | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa8 | jb | reg/arith | `0x3fef56: add %ebx,%esi` | memory | 0x3ff249 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fb9 | jb | reg/arith | `0x3fef66: cmp $0x40,%esi` | arithmetic/control | 0x3fef40 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fbb | jne | unknown | `?` | arithmetic/control | 0x3fef90 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fc0 | jae | reg/arith | `0x3fef6d: cmp $0x40,%ecx` | memory | 0x3ff270 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fe3 | jae | reg/arith | `0x3fef90: cmp $0x40,%ecx` | memory | 0x3ff256 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1ff7 | je | reg/arith | `0x3fefa5: test %ecx,%ecx` | arithmetic/control | 0x3ff263 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x216c | je | reg/arith | `0x3ff119: test %r14d,%r14d` | memory | 0x3fdff1 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x226b | jne | reg/arith | `0x3ff214: cmp $0x200,%rcx` | arithmetic/control | 0x3ff1d0 | back |
| ML-KEM inverse NTT | +0x56 | jb | reg/arith | `0x400213: add %rsi,%rbx` | memory | 0x4006f4 | fwd |
| ML-KEM inverse NTT | +0x64 | ja | reg/arith | `0x400220: cmp $0x7e,%r8` | memory | 0x400701 | fwd |
| ML-KEM inverse NTT | +0xb8 | jbe | reg/arith | `0x400274: cmp $0x7,%r8` | memory | 0x4002cf | fwd |
| ML-KEM inverse NTT | +0x101 | jae | reg/arith | `0x4002be: cmp %r13,%r14` | memory | 0x4002e0 | fwd |
| ML-KEM inverse NTT | +0x10d | jae | reg/arith | `0x4002ca: cmp %r12,%r15` | arithmetic/control | 0x4002e0 | fwd |
| ML-KEM inverse NTT | +0x2fa | jne | reg/arith | `0x4004b7: cmp %r13,%r8` | memory | 0x400310 | back |
| ML-KEM inverse NTT | +0x317 | ja | reg/arith | `0x4004d0: cmp $0xff,%r8` | arithmetic/control | 0x4006df | fwd |
| ML-KEM inverse NTT | +0x324 | jae | reg/arith | `0x4004dd: cmp $0x100,%rcx` | memory | 0x4006ca | fwd |
| ML-KEM inverse NTT | +0x3b4 | jb | reg/arith | `0x400571: cmp %rbx,%r8` | arithmetic/control | 0x4004d0 | back |
| ML-KEM inverse NTT | +0x3c4 | jne | reg/arith | `0x40057d: cmp $0x100,%rcx` | arithmetic/control | 0x400210 | back |
| ML-KEM inverse NTT | +0x3d4 | jb | reg/arith | `0x40058d: cmp $0x100,%rsi` | memory | 0x400200 | back |
| ML-KEM inverse NTT | +0x4f5 | jne | reg/arith | `0x4006af: cmp $0x100,%rax` | arithmetic/control | 0x4005b0 | back |
| ML-KEM inner product | +0x5b | jne | reg/arith | `0x3ff458: test %r12b,%r15b` | arithmetic/control | 0x3ff70b | fwd |
| ML-KEM inner product | +0x64 | jne | reg/arith | `0x3ff461: and %bpl,%r8b` | arithmetic/control | 0x3ff70b | fwd |
| ML-KEM inner product | +0x6d | jne | reg/arith | `0x3ff46a: and %r14b,%r10b` | memory | 0x3ff70b | fwd |
| ML-KEM inner product | +0x300 | jne | reg/arith | `0x3ff6f9: cmp $0x100,%r8` | arithmetic/control | 0x3ff4a0 | back |
| ML-KEM inner product | +0x3fa | jne | reg/arith | `0x3ff7f3: cmp $0x100,%r14` | arithmetic/control | 0x3ff720 | back |
| ML-KEM inner product | +0x406 | jo | reg/arith | `0x3ff803: dec %r8d` | arithmetic/control | 0x3ffc94 | fwd |
| ML-KEM inner product | +0x40f | jle | reg/arith | `0x3ff80c: test %r8d,%r8d` | memory | 0x3ffc85 | fwd |
| ML-KEM inner product | +0x4c1 | jle | reg/arith | `0x3ff8be: dec %r8d` | arithmetic/control | 0x3ffc85 | fwd |
| ML-KEM inner product | +0x4cc | je | reg/arith | `0x3ff8ca: test %cl,%cl` | memory | 0x3ff9f0 | fwd |
| ML-KEM inner product | +0x5dc | jne | reg/arith | `0x3ff9d5: cmp $0x100,%r10` | arithmetic/control | 0x3ff8e0 | back |
| ML-KEM inner product | +0x87a | jne | reg/arith | `0x3ffc73: cmp $0x100,%r10` | arithmetic/control | 0x3ff9f0 | back |
| ML-KEM matrix transpose-multiply-add | +0x1b | jle | reg/arith | `0x400739: test %ecx,%ecx` | memory | 0x40109c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x16f | jle | reg/arith | `0x400881: cmp $0x1,%eax` | memory | 0x40109c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x17f | je | mem | `0x40089a: cmpb $0x0,-0x62(%rsp)` | memory | 0x4009a0 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x26e | jne | reg/arith | `0x400987: cmp $0x100,%r11` | arithmetic/control | 0x4008b0 | back |
| ML-KEM matrix transpose-multiply-add | +0x510 | jne | reg/arith | `0x400c2a: cmp $0x100,%rax` | memory | 0x4009b0 | back |
| ML-KEM matrix transpose-multiply-add | +0x51b | je | mem | `0x400c36: cmpl $0x1,-0x60(%rsp)` | memory | 0x400860 | back |
| ML-KEM matrix transpose-multiply-add | +0x5c7 | jle | reg/arith | `0x400cdc: cmp $0x2,%r9d` | memory | 0x400860 | back |
| ML-KEM matrix transpose-multiply-add | +0x5d2 | je | mem | `0x400ced: cmpb $0x0,-0x61(%rsp)` | memory | 0x400e00 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x6d1 | jne | reg/arith | `0x400dea: cmp $0x100,%rbp` | arithmetic/control | 0x400d00 | back |
| ML-KEM matrix transpose-multiply-add | +0x971 | jne | reg/arith | `0x40108a: cmp $0x100,%rbp` | arithmetic/control | 0x400e10 | back |
| ML-KEM matrix expansion (public) | +0x3f | jle | reg/arith | `0x3ffced: test %ecx,%ecx` | memory | 0x3ffeb1 | fwd |
| ML-KEM matrix expansion (public) | +0x6c | je | mem | `0x3ffd17: cmp 0x4(%rsp),%r14d` | call+memory | 0x3ffea2 | fwd |
| ML-KEM matrix expansion (public) | +0x92 | je | reg/arith | `0x3ffd40: test %eax,%eax` | memory | 0x3ffed7 | fwd |
| ML-KEM matrix expansion (public) | +0xad | je | reg/arith | `0x3ffd5b: test %eax,%eax` | memory | 0x3ffed7 | fwd |
| ML-KEM matrix expansion (public) | +0x116 | je | reg/arith | `0x3ffdc3: test %rax,%rax` | memory | 0x3ffeb9 | fwd |
| ML-KEM matrix expansion (public) | +0x121 | je | mem | `0x3ffdcc: cmpq $0x0,0x70(%rax)` | memory | 0x3ffec2 | fwd |
| ML-KEM matrix expansion (public) | +0x131 | je | reg/arith | `0x3ffdde: test %rax,%rax` | memory | 0x3ffecb | fwd |
| ML-KEM matrix expansion (public) | +0x13e | je | reg/arith | `0x3ffdeb: test %rdi,%rdi` | call+memory | 0x3ffed7 | fwd |
| ML-KEM matrix expansion (public) | +0x160 | je | reg/arith | `0x3ffe0e: test %eax,%eax` | arithmetic/control | 0x3ffed7 | fwd |
| ML-KEM matrix expansion (public) | +0x17a | je | reg/arith | `0x3ffe24: cmp $0xaa,%rax` | arithmetic/control | 0x3ffe90 | fwd |
| ML-KEM matrix expansion (public) | +0x183 | ja | reg/arith | `0x3ffe2c: cmp $0xff,%r13` | memory | 0x3ffd10 | back |
| ML-KEM matrix expansion (public) | +0x1a9 | ja | reg/arith | `0x3ffe53: cmp $0xd00,%esi` | memory | 0x3ffe70 | fwd |
| ML-KEM matrix expansion (public) | +0x1b7 | je | reg/arith | `0x3ffe60: cmp $0xff,%r13` | arithmetic/control | 0x3ffd10 | back |
| ML-KEM matrix expansion (public) | +0x1d4 | ja | reg/arith | `0x3ffe7e: cmp $0xd00,%ecx` | memory | 0x3ffe20 | back |
| ML-KEM matrix expansion (public) | +0x1e7 | jb | reg/arith | `0x3ffe90: cmp $0x100,%r13` | arithmetic/control | 0x3ffdbf | back |
| ML-KEM matrix expansion (public) | +0x1fb | jne | mem | `0x3ffea7: cmp 0x4(%rsp),%ebp` | arithmetic/control | 0x3ffcfa | back |
| ML-KEM vector decode 12-bit | +0x2 | jle | reg/arith | `0x3ffff0: test %edx,%edx` | memory | 0x400072 | fwd |
| ML-KEM vector decode 12-bit | +0x17 | je | reg/arith | `0x400000: cmp $0x80,%rcx` | memory | 0x400060 | fwd |
| ML-KEM vector decode 12-bit | +0x54 | ja | reg/arith | `0x40003d: cmp $0xd00,%r11d` | arithmetic/control | 0x400077 | fwd |
| ML-KEM vector decode 12-bit | +0x68 | jb | reg/arith | `0x400051: cmp $0xd01,%r9d` | arithmetic/control | 0x400000 | back |
| ML-KEM vector decode 12-bit | +0x80 | jg | reg/arith | `0x40006e: dec %edx` | arithmetic/control | 0x3ffff4 | back |
| ML-KEM vector encode | +0x7 | js | reg/arith | `0x3fff05: test %edx,%edx` | arithmetic/control | 0x3fffe0 | fwd |
| ML-KEM vector encode | +0x11 | jle | reg/arith | `0x3fff0f: test %ecx,%ecx` | arithmetic/control | 0x3fffa6 | fwd |
| ML-KEM vector encode | +0x2c | jle | reg/arith | `0x3fff2a: dec %eax` | arithmetic/control | 0x3fffa6 | fwd |
| ML-KEM vector encode | +0x53 | je | reg/arith | `0x3fff4c: cmp $0x200,%r10` | arithmetic/control | 0x3fff20 | back |
| ML-KEM vector encode | +0x59 | jb | reg/arith | `0x3fff57: add %edx,%ebx` | memory | 0x3fffac | fwd |
| ML-KEM vector encode | +0x63 | jb | reg/arith | `0x3fff60: cmp $0x40,%ebx` | arithmetic/control | 0x3fff40 | back |
| ML-KEM vector encode | +0x65 | jne | unknown | `?` | arithmetic/control | 0x3fff80 | fwd |
| ML-KEM vector encode | +0x6a | jae | reg/arith | `0x3fff67: cmp $0x40,%ecx` | memory | 0x3fffd3 | fwd |
| ML-KEM vector encode | +0x83 | jae | reg/arith | `0x3fff80: cmp $0x40,%ecx` | memory | 0x3fffb9 | fwd |
| ML-KEM vector encode | +0x93 | je | reg/arith | `0x3fff91: test %ecx,%ecx` | arithmetic/control | 0x3fffc6 | fwd |
| ML-KEM CBD sampling eta=2 | +0x5a | je | reg/arith | `0x401248: test %eax,%eax` | memory | 0x401347 | fwd |
| ML-KEM CBD sampling eta=2 | +0x14a | jne | reg/arith | `0x401334: cmp $0x80,%rax` | arithmetic/control | 0x401270 | back |
| ML-KEM CBD sampling eta=2 | +0x192 | jne | reg/arith | `0x40137b: cmp $0x80,%rcx` | arithmetic/control | 0x401350 | back |
| ML-KEM CBD sampling eta=3 | +0x7e | je | reg/arith | `0x40140c: test %eax,%eax` | memory | 0x401747 | fwd |
| ML-KEM CBD sampling eta=3 | +0x3aa | jne | reg/arith | `0x401736: cmp $0x40,%rcx` | arithmetic/control | 0x401430 | back |
| ML-KEM CBD sampling eta=3 | +0x3f2 | jne | reg/arith | `0x40177b: cmp $0xc7,%rcx` | arithmetic/control | 0x401750 | back |
| ML-KEM CBD vector sampling then NTT | +0x21 | jle | reg/arith | `0x40009e: test %r8d,%r8d` | memory | 0x400100 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x60 | je | reg/arith | `0x4000de: test %eax,%eax` | call | 0x4000f7 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x73 | jg | reg/arith | `0x4000f1: dec %ebx` | arithmetic/control | 0x4000c0 | back |
| ML-KEM hash H | +0x2e | je | reg/arith | `0x40187c: test %eax,%eax` | memory | 0x4018ed | fwd |
| ML-KEM hash H | +0x49 | je | reg/arith | `0x401897: test %eax,%eax` | arithmetic/control | 0x4018d4 | fwd |
| ML-KEM hash H | +0x4e | je | reg/arith | `0x40189b: test %rbx,%rbx` | memory | 0x4018ae | fwd |
| ML-KEM hash H | +0x56 | je | reg/arith | `0x4018a3: test %rax,%rax` | memory | 0x4018ae | fwd |
| ML-KEM hash H | +0x5c | jne | mem | `0x4018a8: testb $0x2,0x10(%rax)` | memory | 0x4018d9 | fwd |
| ML-KEM hash G | +0x2e | je | reg/arith | `0x4017bc: test %eax,%eax` | memory | 0x40182d | fwd |
| ML-KEM hash G | +0x49 | je | reg/arith | `0x4017d7: test %eax,%eax` | arithmetic/control | 0x401814 | fwd |
| ML-KEM hash G | +0x4e | je | reg/arith | `0x4017db: test %rbx,%rbx` | memory | 0x4017ee | fwd |
| ML-KEM hash G | +0x56 | je | reg/arith | `0x4017e3: test %rax,%rax` | memory | 0x4017ee | fwd |
| ML-KEM hash G | +0x5c | jne | mem | `0x4017e8: testb $0x2,0x10(%rax)` | memory | 0x401819 | fwd |
| ML-KEM public-key hash | +0x59 | je | reg/arith | `0x3ff2e7: test %eax,%eax` | memory | 0x3ff3db | fwd |
| ML-KEM public-key hash | +0x96 | je | reg/arith | `0x3ff31f: cmp $0x200,%rsi` | memory | 0x3ff370 | fwd |
| ML-KEM public-key hash | +0xa5 | jbe | reg/arith | `0x3ff332: cmp $0x33,%eax` | memory | 0x3ff310 | back |
| ML-KEM public-key hash | +0xb9 | je | reg/arith | `0x3ff345: cmp $0x40,%r8d` | arithmetic/control | 0x3ff361 | fwd |
| ML-KEM public-key hash | +0xf6 | je | reg/arith | `0x3ff384: test %eax,%eax` | memory | 0x3ff3db | fwd |
| ML-KEM public-key hash | +0x109 | jb | reg/arith | `0x3ff396: cmp %rax,%rbp` | memory | 0x3ff300 | back |
| ML-KEM public-key hash | +0x123 | je | reg/arith | `0x3ff3b1: test %eax,%eax` | memory | 0x3ff3db | fwd |
| ML-KEM KDF | +0x2a | je | reg/arith | `0x4010d8: test %eax,%eax` | memory | 0x40111e | fwd |
| ML-KEM KDF | +0x3f | je | reg/arith | `0x4010ed: test %eax,%eax` | memory | 0x40111e | fwd |
| ML-KEM KDF | +0x52 | je | reg/arith | `0x401100: test %eax,%eax` | memory | 0x40111e | fwd |
| ML-KEM PRF | +0x2d | je | reg/arith | `0x40115b: test %eax,%eax` | memory | 0x4011ca | fwd |
| ML-KEM PRF | +0x46 | je | reg/arith | `0x401174: test %eax,%eax` | arithmetic/control | 0x4011b3 | fwd |
| ML-KEM PRF | +0x4b | je | reg/arith | `0x401178: test %r14,%r14` | memory | 0x40118b | fwd |
| ML-KEM PRF | +0x53 | je | reg/arith | `0x401180: test %rax,%rax` | memory | 0x40118b | fwd |
| ML-KEM PRF | +0x59 | jne | mem | `0x401185: testb $0x2,0x10(%rax)` | memory | 0x4011b8 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x41fc9e: test %eax,%eax` | memory | 0x41fda6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x41fcb7: test %eax,%eax` | memory | 0x41fda6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x41fcce: test %eax,%eax` | memory | 0x41fda6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x41fce9: test %eax,%eax` | call+memory | 0x41fda6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x41fd4b: test %eax,%eax` | call+memory | 0x41fe82 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x41fd76: test %eax,%eax` | memory | 0x41fe82 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x41fd82: test %rax,%rax` | arithmetic/control | 0x41fea4 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x41fd8b: cmp $0x4,%rax` | memory | 0x41feb3 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2b7 | jae | reg/arith | `0x41feb3: cmp $0x20,%rax` | memory | 0x41feca | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x30e | jne | reg/arith | `0x41ff0b: cmp %rdx,%rcx` | arithmetic/control | 0x41fee0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x34f | je | reg/arith | `0x41ff44: cmp %rcx,%rax` | arithmetic/control | 0x41ffc2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x353 | je | reg/arith | `0x41ff51: test $0x1c,%al` | memory | 0x41ffae | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x386 | jne | reg/arith | `0x41ff83: cmp %rsi,%rcx` | arithmetic/control | 0x41ff70 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3c0 | jne | reg/arith | `0x41ffbd: cmp %rcx,%rax` | memory | 0x41ffae | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x437 | jne | reg/arith | `0x420033: cmp $0x20,%rcx` | memory | 0x420000 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x58 | ja | reg/arith | `0x3fc0c0: cmp $0x7e,%rax` | memory | 0x3fc461 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xb0 | jbe | reg/arith | `0x3fc11c: cmp $0x7,%r8` | memory | 0x3fc177 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xf9 | jae | reg/arith | `0x3fc166: cmp %r13,%r14` | memory | 0x3fc180 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x105 | jae | reg/arith | `0x3fc172: cmp %r12,%r15` | arithmetic/control | 0x3fc180 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2c0 | jne | reg/arith | `0x3fc32d: cmp %r13,%r8` | memory | 0x3fc1c0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2d7 | ja | reg/arith | `0x3fc340: cmp $0xff,%r8` | arithmetic/control | 0x3fc44c | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2e4 | jae | reg/arith | `0x3fc34d: cmp $0x100,%rcx` | memory | 0x3fc437 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x392 | jb | reg/arith | `0x3fc3ff: cmp %rbx,%r8` | arithmetic/control | 0x3fc340 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x39f | jne | reg/arith | `0x3fc408: cmp $0x100,%rcx` | arithmetic/control | 0x3fc0c0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x3b2 | ja | reg/arith | `0x3fc41b: cmp $0x3,%rsi` | arithmetic/control | 0x3fc0b0 | back |
