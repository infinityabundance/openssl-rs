# Binary branch audit — review aid, not a proof

- DSO: `/work/court/frc4/bw-mlkem/candidate/libcrypto.so.3.stripped`
- SHA-256: `aa4f64f9dd55972eb1484b8d37842b819b6e33b77c0ec9d25c1a93b59e8d9455`
- `.text` SHA-256: `37624b42d13d9430984c189236ad4d5df28462d05dc6c5bbf74f24311d9a21fc`
- debug file: `/work/court/frc4/bw-mlkem/candidate/libcrypto.so.3.debug`
- build-id: `7e285b704f387b644d3b4bcdb45d4e1d2bd8f9d6` (DSO and debug file, identical)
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
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith17mont_mul_fallible` @ 0x164501 | 887 | 224 | 18 | 0 | 0 | 10 | 0 | 0 | 3 | 0 |
| Montgomery ladder carrier (ladder multiplies inlined here) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith15run_mont_ladder` @ 0x59cb60 | 5423 | 1145 | 95 | 2 | 2 | 20 | 5 | 0 | 68 | 0 |
| Montgomery multiply (allocating wrapper) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith17mont_mul_fallible` @ 0x164390 | 2047 | 488 | 37 | 0 | 0 | 10 | 0 | 0 | 23 | 0 |
| Constant-time ladder core | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` @ 0x5a17b0 (carries `mod_exp_core_consttime_from_parts`) | 1726 | 456 | 38 | 2 | 10 | 15 | 2 | 0 | 10 | 0 |
| Constant-time inversion | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5limbs21mod_inverse_consttime` @ 0x196850 | 12259 | 2605 | 229 | 0 | 3 | 30 | 0 | 0 | 96 | 0 |
| ECDSA scalar ladder (driver) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2ec4mult25ossl_ec_scalar_mul_ladder` @ 0x5400e0 | 3158 | 785 | 125 | 0 | 5 | 6 | 1 | 0 | 72 | 0 |
| EC ladder step (secret core) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2ec4smpl30ossl_ec_GFp_simple_ladder_step` @ 0x3e9660 | 1700 | 442 | 61 | 0 | 2 | 0 | 0 | 0 | 45 | 0 |
| RSA CRT arms | `_RNvNtNtCslddWxb5Ci21_10openssl_rs3rsa4ossl16rsa_ossl_mod_exp` @ 0x545ea0 | 4600 | 1126 | 156 | 0 | 2 | 8 | 0 | 0 | 123 | 0 |
| P-256 Montgomery reduction | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2ec4p25616mont_reduce_into` @ 0x4f2b00 | 1086 | 296 | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| P-256 x86-64 multiply | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2ec4p25612wide_mul_x86` @ 0x4f28c0 | 396 | 112 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 0 |
| DH key agreement (driver) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2dh3key19ossl_dh_compute_key` @ 0x53ce70 | 1187 | 277 | 35 | 0 | 3 | 0 | 1 | 0 | 28 | 0 |
| EC wNAF multiply (verification / public-scalar core) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2ec4mult16ossl_ec_wNAF_mul` @ 0x53e3f0 | 6688 | 1433 | 194 | 4 | 18 | 3 | 2 | 0 | 114 | 0 |
| ML-KEM decapsulation (provider driver) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key17ossl_ml_kem_decap` @ 0x27c7a0 | 1023 | 212 | 17 | 0 | 1 | 0 | 0 | 0 | 14 | 0 |
| ML-KEM K-PKE decrypt | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith11decrypt_cpa` @ 0x5ac0e0 | 2864 | 683 | 37 | 0 | 0 | 6 | 0 | 0 | 10 | 0 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith11encrypt_cpa` @ 0x5acc10 | 8922 | 1844 | 44 | 0 | 6 | 46 | 2 | 0 | 16 | 0 |
| ML-KEM inverse NTT | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith18scalar_inverse_ntt` @ 0x5afe20 | 1366 | 295 | 12 | 0 | 13 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM inner product | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith13inner_product` @ 0x5af060 | 2209 | 455 | 11 | 0 | 2 | 12 | 1 | 0 | 1 | 0 |
| ML-KEM matrix transpose-multiply-add | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith25matrix_mult_transpose_add` @ 0x5b0380 | 2439 | 513 | 10 | 0 | 3 | 12 | 0 | 0 | 0 | 0 |
| ML-KEM matrix expansion (public) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith13matrix_expand` @ 0x5af910 | 584 | 134 | 16 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| ML-KEM vector decode 12-bit | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith16vector_decode_12` @ 0x5afc50 | 136 | 35 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ML-KEM vector encode | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith13vector_encode` @ 0x5afb60 | 237 | 71 | 10 | 0 | 0 | 0 | 0 | 0 | 5 | 0 |
| ML-KEM CBD sampling eta=2 | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith5cbd_2` @ 0x5b0e50 | 413 | 93 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD sampling eta=3 | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith5cbd_3` @ 0x5b0ff0 | 1021 | 239 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD vector sampling then NTT | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` @ 0x5afce0 | 312 | 83 | 3 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |
| ML-KEM hash H | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith6hash_h` @ 0x5b14b0 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM hash G | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith6hash_g` @ 0x5b13f0 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM public-key hash | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith13hash_h_pubkey` @ 0x5aeef0 | 358 | 104 | 7 | 0 | 0 | 2 | 0 | 0 | 6 | 0 |
| ML-KEM KDF | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith3kdf` @ 0x5b0d10 | 128 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM PRF | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith3prf` @ 0x5b0d90 | 177 | 60 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap` @ 0x27ec50 | 1570 | 340 | 15 | 0 | 1 | 1 | 0 | 0 | 9 | 0 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith10scalar_ntt.llvm.13984780985194089057` @ 0x5abcd0 | 1030 | 235 | 10 | 0 | 14 | 0 | 0 | 0 | 3 | 0 |
| Caller-supplied nonce-inverse limb staging (P-256) | **llvm-suffix-missing** (`stage_magnitude`: no defined .text symbol has the exact form <...15stage_magnitude>.llvm.<digits>) | | | | | | | | | | |

## Coverage

- expected targets: 32
- resolved uniquely and disassembled: 31
- of those, audited through a verified inline mapping: 1
  - Constant-time ladder core: intended `mod_exp_core_consttime_from_parts` -> carrier `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared`
- failed: 1
  - Caller-supplied nonce-inverse limb staging (P-256) (`stage_magnitude`): llvm-suffix-missing detail: no defined .text symbol has the exact form <...15stage_magnitude>.llvm.<digits>

## Inline mappings declared by the inventory

A mapping is admitted only when the audit re-establishes the name derivation (`resolves_to` is `symbol` + `suffix`), the carrier's extent, a direct call from the declared caller, the wrapper's constant argument at that site, and the producer string in this DSO. It does not prove the wrapper was inlined rather than source-edited away; those are the same instructions (see the module docstring).

| target | carrier | state | caller | call site | constant | carrier extent | producer |
|---|---|---|---|---|---|---:|---|
| `mod_exp_core_consttime_from_parts` | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith42mod_exp_core_consttime_from_parts_prepared` | **verified, audited** | `BN_mod_exp` | +0x1a3 | `push $0x0` | 1726 B | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **Constant-time ladder core** recorded check: mod_exp_core_consttime_from_parts(ad, pd, md, n) is the one-line forwarder to mod_exp_core_consttime_from_parts_prepared(ad, pd, md, n, None); in the release DSO its only non-test caller BN_mod_exp calls the prepared entry directly with the None tag, so no out-of-line body of the wrapper is emitted

## LLVM-suffixed local copies declared by the inventory

The exact-identifier rule is unchanged. A suffixed copy is admitted only when the whole symbol matches the v0 structural form with exact length prefixes, no alias shares its start address, the producer string is in this DSO, and a declared caller has a direct call to the copy. The call site is the witness that the reviewed path reaches this body; it does not prove source identity beyond those facts (see the module docstring).

| target | observed suffix | extent | caller | direct call sites | producer |
|---|---|---:|---|---|---|
| `arith::scalar_ntt` | `5arith10scalar_ntt.llvm.13984780985194089057` | 1030 B | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` | +0x65 | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **ML-KEM forward NTT (used by re-encryption on secret-derived data)** recorded check: src/ml_kem/arith.rs::scalar_ntt has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol of that identifier is the .llvm.<digits> local copy. gencbd_vector_ntt calls that entry directly, and the same single entry is the target of two further direct calls in the file (recorded in MLKEM-REJECTION.md). The loop bounds are fixed by the degree; the value-dependent reductions compile to cmovcc, which the per-function counts report.

## Detached-DWARF inlined extents

A target with no out-of-line symbol is resolved through its `DW_TAG_inlined_subroutine` address ranges in a companion DWARF file whose build-id is equal to the audited DSO's. Every range the compiler attributed is disassembled; the caller's extent is cross-checked against the shipped symbol table. The mapping does not cover a function inlined into more than one caller, a body split across compilation units in a way the DWARF does not name, or any artefact other than this one (see the module docstring).

| target | caller | ranges | bytes | build-id | debug file |
|---|---|---|---:|---|---|
| `arith::mont_mul_sos_into` | `_RNvNtNtCslddWxb5Ci21_10openssl_rs2bn5arith17mont_mul_fallible` | 0x164501..0x164534, 0x16478d..0x164882, 0x1648f5..0x164b44 | 887 | `7e285b704f387b644d3b4bcdb45d4e1d2bd8f9d6` | `/work/court/frc4/bw-mlkem/candidate/libcrypto.so.3.debug` |

- **Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects)** recorded check: src/bn/arith.rs:1916 mont_mul_sos_into is inlined into mont_mul_fallible (call at arith.rs:2275 through mont_mul_fallible_with); LADDER_SCHEDULE=Cios removes the ladder arm, so no out-of-line body survives. The extent is every DW_TAG_inlined_subroutine range the detached DWARF records for its abstract DIE.

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x27ef30..0x27ef5e: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x27ecf0` | `je 27edf6 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x27ecee: test %eax,%eax` | **public-bound** |
| jcc | `0x27ed09` | `je 27edf6 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x27ed07: test %eax,%eax` | **public-bound** |
| jcc | `0x27ed20` | `je 27edf6 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x27ed1e: test %eax,%eax` | **public-bound** |
| jcc | `0x27ed3b` | `je 27edf6 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x1a6>` | `0x27ed39: test %eax,%eax` | **public-bound** |
| jcc | `0x27eda5` | `je 27eed2 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x282>` | `0x27ed9b: test %eax,%eax` | **public-bound** |
| jcc | `0x27edc8` | `je 27eed2 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x282>` | `0x27edc6: test %eax,%eax` | **public-bound** |
| jcc | `0x27edd5` | `je 27eef4 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2a4>` | `0x27edd2: test %rax,%rax` | **public-bound** |
| jcc | `0x27eddf` | `jae 27ef03 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2b3>` | `0x27eddb: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x27ef07` | `jae 27ef1a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2ca>` | `0x27ef03: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x27ef5e` | `jne 27ef30 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2e0>` | `0x27ef5b: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x27ef9f` | `je 27f012 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3c2>` | `0x27ef94: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x27efa3` | `je 27effe <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x27efa1: test $0x1c,%al` | **public-bound** |
| jcc | `0x27efd6` | `jne 27efc0 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x370>` | `0x27efd3: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x27f010` | `jne 27effe <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3ae>` | `0x27f00d: cmp %rcx,%rax` | **public-bound** |
| setcc | `0x27f016` | `setne %al` | `0x27f014: test %dl,%dl` | **secret-derived** |
| cmov | `0x27f037` | `cmovne %rcx,%rdx` | `0x27f02a: cmpl $0x0,0xa0(%rsp)` | **public-bound** |
| jcc | `0x27f087` | `jne 27f050 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x400>` | `0x27f083: cmp $0x20,%rcx` | **public-bound** |

- secret-derived conditional jumps: 0
- undetermined conditions: 0

## Divisions

- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xd36` (0x59d896): `divq 0x80(%rsp)`
- **Montgomery ladder carrier (ladder multiplies inlined here)** `+0xd44` (0x59d8a4): `divl 0x80(%rsp)`
- **Constant-time ladder core** `+0x3a4` (0x5a1b54): `div %rcx`
- **Constant-time ladder core** `+0x3b1` (0x5a1b61): `div %ecx`
- **EC wNAF multiply (verification / public-scalar core)** `+0x6f1` (0x53eae1): `div %rsi`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdc2` (0x53f1b2): `div %rbx`
- **EC wNAF multiply (verification / public-scalar core)** `+0xdd1` (0x53f1c1): `div %esi`
- **EC wNAF multiply (verification / public-scalar core)** `+0x159d` (0x53f98d): `div %ebx`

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
| Constant-time inversion | 3 | 3 | 0 | 3 | 0 | 30 |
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
- first addresses: 0x16acd8, 0x16acf9, 0x16ad1a, 0x16ad31, 0x16ad83, 0x16ad9a, 0x16af25, 0x16b033, 0x16b0d9, 0x16b298, 0x661505, 0x66152b, 0x66154d, 0x661561, 0x66158c, 0x66159f

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x9 | jne | reg/arith | `0x164507: or %rax,%r14` | memory | 0x1645de | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x9 | jne | reg/arith | `0x164793: or %rax,%r14` | memory | 0x164882 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x7d | je | reg/arith | `0x164807: cmp %rbx,%r14` | memory | 0x1648d8 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x93 | je | reg/arith | `0x16481d: test %rax,%rax` | memory | 0x1647d8 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xe5 | jne | reg/arith | `0x16486f: cmp %r8,%r12` | arithmetic/control | 0x164830 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xea | jne | reg/arith | `0x164874: test $0x1,%bl` | arithmetic/control | 0x1647d8 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x4d | je | reg/arith | `0x16493f: cmp %rbx,%rdx` | memory | 0x1649ea | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x5d | je | mem | `0x16494d: cmp 0x8(%rsp),%r13` | memory | 0x164b29 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x8e | je | reg/arith | `0x164980: cmp %r9,%r12` | memory | 0x164b03 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xbb | jne | reg/arith | `0x1649ad: cmp %r9,%rbx` | memory | 0x164980 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xcc | je | mem | `0x1649b9: cmp 0x80(%rsp),%r13` | memory | 0x164920 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0xee | jne | reg/arith | `0x1649e0: cmp %rax,%rcx` | arithmetic/control | 0x1649d0 | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x105 | je | reg/arith | `0x1649f7: test %rax,%rax` | memory | 0x164a5d | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x15f | jne | reg/arith | `0x164a51: cmp %rdx,%r10` | arithmetic/control | 0x164a1c | back |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x164 | jne | reg/arith | `0x164a56: test $0x1,%bl` | arithmetic/control | 0x164a70 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x1d5 | ja | reg/arith | `0x164ac7: cmp %r14,%r9` | arithmetic/control | 0x164b33 | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x1da | je | reg/arith | `0x164acc: cmp %rsi,%rbx` | memory | 0x164b3c | fwd |
| Montgomery multiply (SOS kernel; the schedule LADDER_SCHEDULE selects) | +0x207 | jne | reg/arith | `0x164af8: add $0xfffffffffffffff8,%r10` | arithmetic/control | 0x164ac3 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x35 | jne | reg/arith | `0x59cb91: shr $0x3a,%rax` | memory | 0x59d0e0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8b | jbe | reg/arith | `0x59cbe3: cmp %r14,%rdx` | call+memory | 0x59ccdf | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaf | je | reg/arith | `0x59cc0b: cmp $0xffffffffffffffff,%r13` | call+memory | 0x59cddd | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe5 | je | reg/arith | `0x59cc41: cmp $0xffffffffffffffff,%rax` | memory | 0x59ce9f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11e | jne | reg/arith | `0x59cc7c: or %al,%cl` | memory | 0x59ccc0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x15e | jne | reg/arith | `0x59ccbb: cmp %rax,%rsi` | arithmetic/control | 0x59cc90 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x163 | je | reg/arith | `0x59ccc0: test %r13,%r13` | memory | 0x59ccd3 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x19d | je | reg/arith | `0x59ccf9: cmp $0xffffffffffffffff,%rbx` | memory | 0x59cdf0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1ec | jne | reg/arith | `0x59cd48: cmp $0xffffffffffffffff,%rbp` | memory | 0x59cf21 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x21e | jne | reg/arith | `0x59cd7c: or %al,%cl` | memory | 0x59cdc8 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x266 | jne | reg/arith | `0x59cdc3: cmp %rax,%rsi` | arithmetic/control | 0x59cd90 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x26b | je | reg/arith | `0x59cdc8: test %rbx,%rbx` | memory | 0x59ce06 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2c0 | jne | reg/arith | `0x59ce1e: or %cl,%dl` | memory | 0x59ce64 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x2fe | jne | reg/arith | `0x59ce5b: cmp %rdx,%rax` | memory | 0x59ce30 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x307 | je | reg/arith | `0x59ce64: test %rsi,%rsi` | memory | 0x59ce8d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x36b | jne | reg/arith | `0x59cec9: or %al,%cl` | memory | 0x59cf00 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x39e | jne | reg/arith | `0x59cefb: cmp %rax,%rsi` | memory | 0x59ced0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x3a8 | je | reg/arith | `0x59cf00: test %r13,%r13` | memory | 0x59ce06 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x409 | je | mem | `0x59cf5c: cmpb $0x0,0x38(%rsp)` | call | 0x59d024 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x41a | jne | mem | `0x59cf76: cmpq $0x0,(%rax)` | call+memory | 0x59cf94 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x468 | jne | reg/arith | `0x59cfc6: or %al,%cl` | memory | 0x59d008 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4a6 | jne | reg/arith | `0x59d003: cmp %rax,%rsi` | arithmetic/control | 0x59cfd0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4ab | je | reg/arith | `0x59d008: test %rbp,%rbp` | memory | 0x59cd5e | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x4d5 | je | reg/arith | `0x59d031: cmp $0x1,%r15` | memory | 0x59d05d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x52d | je | mem | `0x59d088: cmpb $0x0,0x38(%rsp)` | call | 0x59d0ec | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x53a | jne | mem | `0x59d096: cmpq $0x0,(%rax)` | call+memory | 0x59d0b4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x5ae | je | reg/arith | `0x59d10a: cmp $0x1,%rcx` | memory | 0x59d132 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x606 | je | mem | `0x59d161: cmpb $0x0,0x38(%rsp)` | call | 0x59d1f9 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x617 | jne | mem | `0x59d173: cmpq $0x0,(%rax)` | call+memory | 0x59d191 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x67a | jne | reg/arith | `0x59d1d7: cmp %rax,%rsi` | memory | 0x59d1ab | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x6f5 | je | mem | `0x59d250: cmpb $0x0,0x38(%rsp)` | call | 0x59d375 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x706 | jne | mem | `0x59d262: cmpq $0x0,(%rax)` | call+memory | 0x59d280 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x780 | jne | reg/arith | `0x59d2dd: cmp %rax,%rcx` | memory | 0x59d2b2 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7b5 | jne | reg/arith | `0x59d313: or %al,%cl` | memory | 0x59d34a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7e8 | jne | reg/arith | `0x59d345: cmp %rax,%rsi` | arithmetic/control | 0x59d319 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x7ed | je | reg/arith | `0x59d34a: test %rbx,%rbx` | memory | 0x59d35d | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x80a | je | reg/arith | `0x59d35d: test %r13b,%r13b` | arithmetic/control | 0x59cfa0 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x824 | je | mem | `0x59d37f: cmpq $0x1,(%rsp)` | memory | 0x59d3ad | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x87a | je | mem | `0x59d3d5: cmpb $0x0,0x38(%rsp)` | call | 0x59d426 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x887 | jne | mem | `0x59d3e3: cmpq $0x0,(%rax)` | call+memory | 0x59d401 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x8d8 | je | mem | `0x59d433: cmpq $0x1,(%rsp)` | memory | 0x59d461 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x91c | ja | mem | `0x59d477: cmpl $0x3f,0x30(%rsp)` | memory | 0x59d6b5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x942 | je | reg/arith | `0x59d4a0: test %esi,%esi` | memory | 0x59d6b5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x954 | jo | mem | `0x59d4b0: mulq (%rsp)` | call+memory | 0x59d6b5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x981 | je | reg/arith | `0x59d4dd: cmp $0xffffffffffffffff,%rax` | call+memory | 0x59d6b5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9c3 | je | reg/arith | `0x59d51f: cmp $0xffffffffffffffff,%rax` | memory | 0x59d779 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9d7 | ja | mem | `0x59d533: cmp %rax,(%rsp)` | memory | 0x59de22 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x9ef | ja | mem | `0x59d54b: cmp %rax,(%rsp)` | memory | 0x59de39 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa38 | ja | mem | `0x59d593: cmp 0x60(%rsp),%rbx` | memory | 0x59de5a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xa47 | jne | mem | `0x59d5a3: cmp %rax,(%rsp)` | memory | 0x59de72 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaaf | jb | reg/arith | `0x59d60b: sub $0x1,%r13` | memory | 0x59d782 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xabc | jo | mem | `0x59d618: mulq (%rsp)` | memory | 0x59dec3 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xacd | jb | reg/arith | `0x59d62a: sub %rax,%rcx` | memory | 0x59dc89 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xadb | jo | mem | `0x59d637: mulq (%rsp)` | arithmetic/control | 0x59deb4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xae7 | jb | reg/arith | `0x59d644: sub %rax,%rsi` | memory | 0x59dcb5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xaf1 | ja | mem | `0x59d64d: cmp %rcx,(%rsp)` | memory | 0x59dcbc | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xb46 | jne | reg/arith | `0x59d6a4: test %al,%al` | memory | 0x59d60b | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xba1 | jae | reg/arith | `0x59d6fd: cmp $0x7,%rcx` | arithmetic/control | 0x59d707 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbe5 | jne | reg/arith | `0x59d742: cmp %rcx,%rdx` | arithmetic/control | 0x59d717 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbea | je | reg/arith | `0x59d747: test %rax,%rax` | memory | 0x59d75f | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xbfd | jne | reg/arith | `0x59d75a: cmp %rdx,%rax` | memory | 0x59d753 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc3c | jb | reg/arith | `0x59d799: cmp %rax,%rbx` | memory | 0x59d6ac | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc4b | jne | mem | `0x59d7a7: cmp (%rsp),%rax` | memory | 0x59de84 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xc71 | jae | mem | `0x59d7c9: cmp 0x80(%rsp),%rbx` | memory | 0x59d888 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xcdc | je | reg/arith | `0x59d83a: test %al,%al` | call+memory | 0x59dd06 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xd2f | je | reg/arith | `0x59d88b: shr $0x20,%rax` | division | 0x59d8a0 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe28 | jo | mem | `0x59d980: mulq 0x80(%rsp)` | memory | 0x59dd06 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe56 | je | mem | `0x59d9ae: cmp %rcx,0x80(%rsp)` | arithmetic/control | 0x59d9fa | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe5e | jb | reg/arith | `0x59d9bb: add %rax,%rsi` | memory | 0x59dd06 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe6c | jae | mem | `0x59d9c4: cmp 0xf8(%rsp),%rsi` | memory | 0x59d99e | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xe7d | jae | mem | `0x59d9d5: cmp 0x108(%rsp),%rdi` | memory | 0x59dee1 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf17 | je | reg/arith | `0x59da75: test %al,%al` | memory | 0x59dd06 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf42 | jne | reg/arith | `0x59da9f: dec %r13` | memory | 0x59da16 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf51 | je | mem | `0x59daa8: cmpq $0x0,0xd8(%rsp)` | memory | 0x59dac6 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf8d | je | mem | `0x59dae5: cmp 0xe0(%rsp),%rcx` | memory | 0x59dbfa | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xf9a | jo | mem | `0x59daf6: mulq (%rsp)` | memory | 0x59df02 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfa7 | jb | mem | `0x59db03: add (%rsp),%rsi` | memory | 0x59df11 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfb2 | ja | mem | `0x59db0d: cmp 0x60(%rsp),%rsi` | memory | 0x59de08 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfc1 | je | mem | `0x59db18: cmpq $0x0,0xd8(%rsp)` | memory | 0x59dad7 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfcb | jne | mem | `0x59db23: cmp %rcx,0xa8(%rsp)` | memory | 0x59dad7 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0xfdc | je | reg/arith | `0x59db3a: test $0x1,%al` | arithmetic/control | 0x59db42 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1014 | jne | mem | `0x59db6f: cmp %rax,0x50(%rsp)` | memory | 0x59db44 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1026 | je | mem | `0x59db81: cmp %rax,0x68(%rsp)` | memory | 0x59dad7 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1038 | je | mem | `0x59db8f: cmpq $0x0,0x100(%rsp)` | memory | 0x59dbb5 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1053 | jne | reg/arith | `0x59dbb0: dec %rsi` | memory | 0x59dba5 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x105e | ja | reg/arith | `0x59dbba: cmp $0xfffffffffffffffc,%rdx` | memory | 0x59dad7 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1093 | jne | mem | `0x59dbee: cmp %rax,0x68(%rsp)` | arithmetic/control | 0x59dbc4 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x10e9 | je | reg/arith | `0x59dc47: test %al,%al` | memory | 0x59dcfc | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x111e | jne | mem | `0x59dc75: cmpq $0x0,0xc0(%rsp)` | arithmetic/control | 0x59d96d | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x11ce | jne | reg/arith | `0x59dd2c: or %al,%cl` | memory | 0x59dd6a | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1208 | jne | reg/arith | `0x59dd65: cmp %rax,%rsi` | memory | 0x59dd32 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1213 | je | mem | `0x59dd6a: cmpq $0x0,0xc8(%rsp)` | memory | 0x59dd83 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x124b | jne | reg/arith | `0x59dda9: or %al,%cl` | memory | 0x59dde4 | fwd |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x1282 | jne | reg/arith | `0x59dddf: cmp %rax,%rsi` | memory | 0x59ddb4 | back |
| Montgomery ladder carrier (ladder multiplies inlined here) | +0x128d | je | mem | `0x59dde4: cmpq $0x0,0xd0(%rsp)` | memory | 0x59d6b9 | back |
| Montgomery multiply (allocating wrapper) | +0x3a | jne | reg/arith | `0x1643c7: test %rbx,%rbx` | memory | 0x164458 | fwd |
| Montgomery multiply (allocating wrapper) | +0x83 | je | mem | `0x16440e: cmpb $0x0,0x40(%rsp)` | call | 0x1644b4 | fwd |
| Montgomery multiply (allocating wrapper) | +0x94 | jne | mem | `0x164420: cmpq $0x0,(%rax)` | call+memory | 0x16443e | fwd |
| Montgomery multiply (allocating wrapper) | +0xbd | jne | reg/arith | `0x16444a: test %rbx,%rbx` | arithmetic/control | 0x16464e | fwd |
| Montgomery multiply (allocating wrapper) | +0xed | je | mem | `0x164478: cmpb $0x0,0x40(%rsp)` | call | 0x164686 | fwd |
| Montgomery multiply (allocating wrapper) | +0xfe | jne | mem | `0x16448a: cmpq $0x0,(%rax)` | call+memory | 0x1644a8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x13a | je | reg/arith | `0x1644c6: cmp $0x1,%r12` | memory | 0x1644ec | fwd |
| Montgomery multiply (allocating wrapper) | +0x166 | jne | reg/arith | `0x1644f3: test %rbx,%rbx` | memory | 0x1646b8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x17a | jne | reg/arith | `0x164507: or %rax,%r14` | memory | 0x1645de | fwd |
| Montgomery multiply (allocating wrapper) | +0x1b7 | je | reg/arith | `0x164544: test %rbx,%rbx` | memory | 0x16458e | fwd |
| Montgomery multiply (allocating wrapper) | +0x1ee | jne | reg/arith | `0x16457b: cmp %rax,%r13` | memory | 0x164550 | back |
| Montgomery multiply (allocating wrapper) | +0x236 | jne | reg/arith | `0x1645c3: cmp %rax,%r12` | memory | 0x164590 | back |
| Montgomery multiply (allocating wrapper) | +0x2a6 | jne | reg/arith | `0x164633: cmp %rax,%r14` | memory | 0x164600 | back |
| Montgomery multiply (allocating wrapper) | +0x2bc | je | reg/arith | `0x164649: test %rbx,%rbx` | arithmetic/control | 0x164674 | fwd |
| Montgomery multiply (allocating wrapper) | +0x309 | jne | reg/arith | `0x164690: cmp $0x1,%rbx` | memory | 0x16471a | fwd |
| Montgomery multiply (allocating wrapper) | +0x34d | je | mem | `0x1646d8: cmpb $0x0,0x40(%rsp)` | call | 0x16474c | fwd |
| Montgomery multiply (allocating wrapper) | +0x35f | jne | mem | `0x1646e6: cmpq $0x0,(%rax)` | call+memory | 0x164709 | fwd |
| Montgomery multiply (allocating wrapper) | +0x3cd | je | reg/arith | `0x164754: cmp $0x1,%rbx` | memory | 0x164781 | fwd |
| Montgomery multiply (allocating wrapper) | +0x406 | jne | reg/arith | `0x164793: or %rax,%r14` | memory | 0x164882 | fwd |
| Montgomery multiply (allocating wrapper) | +0x47a | je | reg/arith | `0x164807: cmp %rbx,%r14` | memory | 0x1648d8 | fwd |
| Montgomery multiply (allocating wrapper) | +0x490 | je | reg/arith | `0x16481d: test %rax,%rax` | memory | 0x1647d8 | back |
| Montgomery multiply (allocating wrapper) | +0x4e2 | jne | reg/arith | `0x16486f: cmp %r8,%r12` | arithmetic/control | 0x164830 | back |
| Montgomery multiply (allocating wrapper) | +0x4e7 | jne | reg/arith | `0x164874: test $0x1,%bl` | arithmetic/control | 0x1647d8 | back |
| Montgomery multiply (allocating wrapper) | +0x536 | jne | reg/arith | `0x1648c3: cmp %rax,%rsi` | memory | 0x164898 | back |
| Montgomery multiply (allocating wrapper) | +0x5b2 | je | reg/arith | `0x16493f: cmp %rbx,%rdx` | memory | 0x1649ea | fwd |
| Montgomery multiply (allocating wrapper) | +0x5c2 | je | mem | `0x16494d: cmp 0x8(%rsp),%r13` | memory | 0x164b29 | fwd |
| Montgomery multiply (allocating wrapper) | +0x5f3 | je | reg/arith | `0x164980: cmp %r9,%r12` | memory | 0x164b03 | fwd |
| Montgomery multiply (allocating wrapper) | +0x620 | jne | reg/arith | `0x1649ad: cmp %r9,%rbx` | memory | 0x164980 | back |
| Montgomery multiply (allocating wrapper) | +0x631 | je | mem | `0x1649b9: cmp 0x80(%rsp),%r13` | memory | 0x164920 | back |
| Montgomery multiply (allocating wrapper) | +0x653 | jne | reg/arith | `0x1649e0: cmp %rax,%rcx` | arithmetic/control | 0x1649d0 | back |
| Montgomery multiply (allocating wrapper) | +0x66a | je | reg/arith | `0x1649f7: test %rax,%rax` | memory | 0x164a5d | fwd |
| Montgomery multiply (allocating wrapper) | +0x6c4 | jne | reg/arith | `0x164a51: cmp %rdx,%r10` | arithmetic/control | 0x164a1c | back |
| Montgomery multiply (allocating wrapper) | +0x6c9 | jne | reg/arith | `0x164a56: test $0x1,%bl` | arithmetic/control | 0x164a70 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73a | ja | reg/arith | `0x164ac7: cmp %r14,%r9` | arithmetic/control | 0x164b33 | fwd |
| Montgomery multiply (allocating wrapper) | +0x73f | je | reg/arith | `0x164acc: cmp %rsi,%rbx` | memory | 0x164b3c | fwd |
| Montgomery multiply (allocating wrapper) | +0x76c | jne | reg/arith | `0x164af8: add $0xfffffffffffffff8,%r10` | arithmetic/control | 0x164ac3 | back |
| Montgomery multiply (allocating wrapper) | +0x7de | je | reg/arith | `0x164b6b: test %rbx,%rbx` | memory | 0x164b87 | fwd |
| Constant-time ladder core | +0x34 | jb | reg/arith | `0x5a17e0: sub $0x1,%rax` | memory | 0x5a1840 | fwd |
| Constant-time ladder core | +0x3b | je | mem | `0x5a17e6: cmpq $0x0,(%r9,%rax,8)` | memory | 0x5a17e0 | back |
| Constant-time ladder core | +0x51 | jne | reg/arith | `0x5a17fe: or %r10,%r11` | memory | 0x5a181c | fwd |
| Constant-time ladder core | +0x6e | jne | reg/arith | `0x5a181c: test $0x1,%al` | call | 0x5a1834 | fwd |
| Constant-time ladder core | +0x8e | jbe | reg/arith | `0x5a183b: cmp %rbx,%r8` | memory | 0x5a1856 | fwd |
| Constant-time ladder core | +0xf0 | je | mem | `0x5a189b: cmpb $0x0,0x30(%rsp)` | call | 0x5a18d8 | fwd |
| Constant-time ladder core | +0xfd | jne | mem | `0x5a18a9: cmpq $0x0,(%rax)` | call+memory | 0x5a18c7 | fwd |
| Constant-time ladder core | +0x134 | je | reg/arith | `0x5a18e0: cmp $0x1,%rbx` | memory | 0x5a190f | fwd |
| Constant-time ladder core | +0x17e | jae | reg/arith | `0x5a192a: cmp $0x18,%rcx` | arithmetic/control | 0x5a1940 | fwd |
| Constant-time ladder core | +0x1b5 | je | reg/arith | `0x5a1962: cmp %r11,%r9` | arithmetic/control | 0x5a19cc | fwd |
| Constant-time ladder core | +0x1c0 | jae | reg/arith | `0x5a196d: cmp %rsi,%r9` | memory | 0x5a1996 | fwd |
| Constant-time ladder core | +0x1d0 | jb | reg/arith | `0x5a197d: cmp %rsi,%r9` | memory | 0x5a19a5 | fwd |
| Constant-time ladder core | +0x1df | jb | reg/arith | `0x5a198c: cmp %rsi,%r9` | arithmetic/control | 0x5a19b6 | fwd |
| Constant-time ladder core | +0x1f3 | jae | reg/arith | `0x5a19a0: cmp %rsi,%r9` | memory | 0x5a1982 | back |
| Constant-time ladder core | +0x204 | jae | reg/arith | `0x5a19b1: cmp %rsi,%r9` | memory | 0x5a1991 | back |
| Constant-time ladder core | +0x215 | jb | reg/arith | `0x5a19c2: cmp %rsi,%r9` | arithmetic/control | 0x5a1952 | back |
| Constant-time ladder core | +0x21f | je | reg/arith | `0x5a19cc: test %rax,%rax` | memory | 0x5a1a0a | fwd |
| Constant-time ladder core | +0x240 | je | reg/arith | `0x5a19ed: cmp %r8,%rax` | memory | 0x5a1a0a | fwd |
| Constant-time ladder core | +0x249 | jb | reg/arith | `0x5a19f6: cmp %rsi,%r9` | memory | 0x5a19e2 | back |
| Constant-time ladder core | +0x258 | jne | reg/arith | `0x5a1a05: cmp %r8,%rax` | arithmetic/control | 0x5a19f2 | back |
| Constant-time ladder core | +0x261 | jne | reg/arith | `0x5a1a0d: shr $0x3a,%rax` | arithmetic/control | 0x5a1e06 | fwd |
| Constant-time ladder core | +0x2a6 | jo | reg/arith | `0x5a1a4f: mul %rdx` | arithmetic/control | 0x5a1e12 | fwd |
| Constant-time ladder core | +0x2eb | je | reg/arith | `0x5a1a98: cmp $0x1,%dl` | arithmetic/control | 0x5a1e1e | fwd |
| Constant-time ladder core | +0x312 | je | reg/arith | `0x5a1ac0: cmp $0x1,%al` | arithmetic/control | 0x5a1e31 | fwd |
| Constant-time ladder core | +0x34e | je | reg/arith | `0x5a1afb: cmp $0x1,%cl` | memory | 0x5a1e44 | fwd |
| Constant-time ladder core | +0x39d | je | mem | `0x5a1b47: cmpq $0x0,0x48(%rsp)` | division | 0x5a1b5c | fwd |
| Constant-time ladder core | +0x3c7 | jo | reg/arith | `0x5a1b74: mul %rdx` | arithmetic/control | 0x5a1cac | fwd |
| Constant-time ladder core | +0x3e0 | jb | reg/arith | `0x5a1b8d: add %rax,%r8` | arithmetic/control | 0x5a1b95 | fwd |
| Constant-time ladder core | +0x418 | je | reg/arith | `0x5a1bc5: cmp $0x1,%dl` | arithmetic/control | 0x5a1cb8 | fwd |
| Constant-time ladder core | +0x43f | je | reg/arith | `0x5a1bed: cmp $0x1,%al` | arithmetic/control | 0x5a1ccb | fwd |
| Constant-time ladder core | +0x480 | je | reg/arith | `0x5a1c2d: cmp $0x1,%dl` | arithmetic/control | 0x5a1cde | fwd |
| Constant-time ladder core | +0x4a5 | je | reg/arith | `0x5a1c52: cmp $0x1,%dl` | memory | 0x5a1cf1 | fwd |
| Constant-time ladder core | +0x4c4 | jb | reg/arith | `0x5a1c63: adc %rbp,%r15` | memory | 0x5a1c7c | fwd |
| Constant-time ladder core | +0x4ef | je | reg/arith | `0x5a1c91: cmp $0x8,%rcx` | arithmetic/control | 0x5a1d04 | fwd |
| Constant-time ladder core | +0x4f4 | jb | reg/arith | `0x5a1ca1: cmp $0x9,%esi` | arithmetic/control | 0x5a1b3a | back |
| Constant-time ladder core | +0x55c | je | reg/arith | `0x5a1d09: test %rax,%rax` | call+memory | 0x5a1d82 | fwd |
| Constant-time ladder core | +0x58d | je | mem | `0x5a1d23: cmpq $0xffffffffffffffff,0x60(%rsp)` | memory | 0x5a1dad | fwd |
| Constant-time ladder core | +0x638 | jne | reg/arith | `0x5a1de5: cmp %rax,%r13` | memory | 0x5a1dba | back |
| Constant-time inversion | +0x17 | je | reg/arith | `0x196864: test %r8,%r8` | memory | 0x1968da | fwd |
| Constant-time inversion | +0x1f | je | mem | `0x19686c: testb $0x1,(%rcx)` | arithmetic/control | 0x1968da | fwd |
| Constant-time inversion | +0x32 | jne | reg/arith | `0x19687e: shr $0x39,%rax` | call+memory | 0x1968da | fwd |
| Constant-time inversion | +0x63 | je | mem | `0x1968ae: cmpb $0x0,0x18(%rsp)` | call | 0x1968f6 | fwd |
| Constant-time inversion | +0x70 | jne | mem | `0x1968bc: cmpq $0x0,(%rax)` | call+memory | 0x1968da | fwd |
| Constant-time inversion | +0xb2 | je | reg/arith | `0x1968fe: cmp $0x1,%rbx` | memory | 0x196922 | fwd |
| Constant-time inversion | +0x111 | je | mem | `0x19695c: cmpb $0x0,0x18(%rsp)` | call | 0x1969df | fwd |
| Constant-time inversion | +0x11e | jne | mem | `0x19696a: cmpq $0x0,(%rax)` | call+memory | 0x196988 | fwd |
| Constant-time inversion | +0x177 | jne | reg/arith | `0x1969c4: cmp %rax,%rbx` | memory | 0x196990 | back |
| Constant-time inversion | +0x19b | je | reg/arith | `0x1969e7: cmp $0x1,%rbx` | memory | 0x196a0b | fwd |
| Constant-time inversion | +0x204 | je | mem | `0x196a4f: cmpb $0x0,0x18(%rsp)` | call | 0x196ac9 | fwd |
| Constant-time inversion | +0x211 | jne | mem | `0x196a5d: cmpq $0x0,(%rax)` | call+memory | 0x196a7b | fwd |
| Constant-time inversion | +0x264 | jne | reg/arith | `0x196ab1: cmp %rax,%rsi` | memory | 0x196a85 | back |
| Constant-time inversion | +0x286 | je | mem | `0x196ad1: cmpq $0x1,(%rsp)` | memory | 0x196af8 | fwd |
| Constant-time inversion | +0x2e1 | je | mem | `0x196b2c: cmpb $0x0,0x18(%rsp)` | call | 0x196bec | fwd |
| Constant-time inversion | +0x2f2 | jne | mem | `0x196b3e: cmpq $0x0,(%rax)` | call+memory | 0x196b5c | fwd |
| Constant-time inversion | +0x33f | jne | reg/arith | `0x196b8d: or %cl,%dl` | memory | 0x196bca | fwd |
| Constant-time inversion | +0x374 | jne | reg/arith | `0x196bc1: cmp %rax,%rsi` | memory | 0x196b96 | back |
| Constant-time inversion | +0x37d | je | reg/arith | `0x196bca: test %rax,%rax` | memory | 0x196bdd | fwd |
| Constant-time inversion | +0x3ae | je | mem | `0x196bf9: cmpq $0x1,(%rsp)` | memory | 0x196c28 | fwd |
| Constant-time inversion | +0x404 | je | mem | `0x196c4f: cmpb $0x0,0x18(%rsp)` | call | 0x196d1e | fwd |
| Constant-time inversion | +0x415 | jne | mem | `0x196c61: cmpq $0x0,(%rax)` | call+memory | 0x196c7f | fwd |
| Constant-time inversion | +0x463 | jne | reg/arith | `0x196cb1: or %al,%cl` | memory | 0x196cf1 | fwd |
| Constant-time inversion | +0x49f | jne | mem | `0x196cea: cmp %rax,0x58(%rsp)` | memory | 0x196cbf | back |
| Constant-time inversion | +0x4a6 | je | mem | `0x196cf1: cmpq $0x0,(%rsp)` | memory | 0x196d10 | fwd |
| Constant-time inversion | +0x4dc | je | reg/arith | `0x196d28: cmp $0x1,%rbx` | memory | 0x196d4e | fwd |
| Constant-time inversion | +0x52a | je | mem | `0x196d75: cmpb $0x0,0x18(%rsp)` | call | 0x196dbe | fwd |
| Constant-time inversion | +0x537 | jne | mem | `0x196d83: cmpq $0x0,(%rax)` | call+memory | 0x196da1 | fwd |
| Constant-time inversion | +0x57f | je | reg/arith | `0x196dcb: cmp $0x1,%rbx` | memory | 0x196df4 | fwd |
| Constant-time inversion | +0x5d2 | je | reg/arith | `0x196e1e: cmp $0xffffffffffffffff,%rax` | call+memory | 0x197444 | fwd |
| Constant-time inversion | +0x619 | je | reg/arith | `0x196e65: cmp $0xffffffffffffffff,%rax` | call+memory | 0x197461 | fwd |
| Constant-time inversion | +0x660 | je | reg/arith | `0x196eac: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198ebe | fwd |
| Constant-time inversion | +0x6a7 | je | reg/arith | `0x196ef3: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198edb | fwd |
| Constant-time inversion | +0x6ef | je | reg/arith | `0x196f3b: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198ef8 | fwd |
| Constant-time inversion | +0x737 | je | reg/arith | `0x196f83: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198f15 | fwd |
| Constant-time inversion | +0x77f | je | reg/arith | `0x196fcb: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198f32 | fwd |
| Constant-time inversion | +0x7c7 | je | reg/arith | `0x197013: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198f4f | fwd |
| Constant-time inversion | +0x80c | je | reg/arith | `0x197058: cmp $0xffffffffffffffff,%rax` | call+memory | 0x198f6c | fwd |
| Constant-time inversion | +0x851 | je | reg/arith | `0x19709d: cmp $0xffffffffffffffff,%rax` | call+memory | 0x1991f0 | fwd |
| Constant-time inversion | +0x897 | je | reg/arith | `0x1970e3: cmp $0xffffffffffffffff,%rax` | memory | 0x19920d | fwd |
| Constant-time inversion | +0xcc5 | je | mem | `0x1974fd: cmp 0x300(%rsp),%rcx` | memory | 0x198f89 | fwd |
| Constant-time inversion | +0xd7d | je | mem | `0x1975c4: cmpq $0x0,0x1a0(%rsp)` | memory | 0x1975ec | fwd |
| Constant-time inversion | +0xd88 | jne | mem | `0x1975cf: cmpq $0x1,0x2f8(%rsp)` | memory | 0x1975f4 | fwd |
| Constant-time inversion | +0xdf7 | je | mem | `0x19763f: cmp 0x320(%rsp),%rax` | arithmetic/control | 0x197693 | fwd |
| Constant-time inversion | +0xe02 | jae | reg/arith | `0x19764f: cmp %rbx,%rax` | memory | 0x19766b | fwd |
| Constant-time inversion | +0xe36 | jb | reg/arith | `0x197683: cmp %rbx,%rax` | arithmetic/control | 0x197603 | back |
| Constant-time inversion | +0xe4b | je | mem | `0x197693: testb $0x1,0x2d8(%rsp)` | arithmetic/control | 0x1976da | fwd |
| Constant-time inversion | +0xe58 | jae | reg/arith | `0x1976a5: cmp %rbx,%rsi` | memory | 0x1976c1 | fwd |
| Constant-time inversion | +0xea3 | je | mem | `0x1976ea: cmpq $0x0,0x178(%rsp)` | memory | 0x1977f8 | fwd |
| Constant-time inversion | +0xeb2 | jne | mem | `0x1976f9: cmpq $0x1,0x2f0(%rsp)` | memory | 0x197715 | fwd |
| Constant-time inversion | +0xf16 | je | mem | `0x19775e: cmp 0x318(%rsp),%rax` | arithmetic/control | 0x1977b2 | fwd |
| Constant-time inversion | +0xf21 | jae | reg/arith | `0x19776e: cmp %rbx,%rax` | memory | 0x19778a | fwd |
| Constant-time inversion | +0xf55 | jb | reg/arith | `0x1977a2: cmp %rbx,%rax` | arithmetic/control | 0x197723 | back |
| Constant-time inversion | +0xf6a | je | mem | `0x1977b2: testb $0x1,0x2d0(%rsp)` | arithmetic/control | 0x1977e8 | fwd |
| Constant-time inversion | +0xf77 | jae | reg/arith | `0x1977c4: cmp %rbx,%rsi` | memory | 0x1977e0 | fwd |
| Constant-time inversion | +0x1005 | je | mem | `0x19784c: cmpq $0x0,0x188(%rsp)` | memory | 0x197966 | fwd |
| Constant-time inversion | +0x1014 | je | mem | `0x19785b: cmpq $0x0,0x2c0(%rsp)` | memory | 0x197929 | fwd |
| Constant-time inversion | +0x107b | je | reg/arith | `0x1978c7: add $0xfffffffffffffffe,%r9` | memory | 0x197915 | fwd |
| Constant-time inversion | +0x108f | jae | reg/arith | `0x1978dc: cmp %rbx,%r10` | memory | 0x1978ef | fwd |
| Constant-time inversion | +0x10bf | jb | reg/arith | `0x19790c: cmp %rbx,%rsi` | arithmetic/control | 0x197898 | back |
| Constant-time inversion | +0x10cd | je | mem | `0x197915: testb $0x1,0x2a0(%rsp)` | memory | 0x197966 | fwd |
| Constant-time inversion | +0x10fc | jae | reg/arith | `0x197949: cmp %rbx,%rdx` | memory | 0x19795c | fwd |
| Constant-time inversion | +0x111f | je | mem | `0x197966: cmpq $0x0,0x180(%rsp)` | memory | 0x197a8f | fwd |
| Constant-time inversion | +0x112e | je | mem | `0x197975: cmpq $0x0,0x2b8(%rsp)` | memory | 0x197a4d | fwd |
| Constant-time inversion | +0x1191 | je | reg/arith | `0x1979dd: add $0xfffffffffffffffe,%rdi` | memory | 0x197a39 | fwd |
| Constant-time inversion | +0x11aa | jae | mem | `0x1979f2: cmp 0x1a0(%rsp),%r9` | memory | 0x197a0a | fwd |
| Constant-time inversion | +0x11df | jb | mem | `0x197a27: cmp 0x1a0(%rsp),%rsi` | arithmetic/control | 0x1979ae | back |
| Constant-time inversion | +0x11f1 | je | mem | `0x197a39: testb $0x1,0x298(%rsp)` | memory | 0x197a8f | fwd |
| Constant-time inversion | +0x1225 | jae | mem | `0x197a6d: cmp 0x1a0(%rsp),%rdx` | memory | 0x197a85 | fwd |
| Constant-time inversion | +0x12c3 | je | reg/arith | `0x197b0f: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x197b5d | fwd |
| Constant-time inversion | +0x12c8 | jae | reg/arith | `0x197b15: cmp %rbx,%rcx` | memory | 0x197b28 | fwd |
| Constant-time inversion | +0x12e2 | jae | mem | `0x197b2a: cmp 0x188(%rsp),%rcx` | memory | 0x197b42 | fwd |
| Constant-time inversion | +0x1307 | jb | mem | `0x197b4f: cmp 0x180(%rsp),%rcx` | arithmetic/control | 0x197ae9 | back |
| Constant-time inversion | +0x1316 | je | mem | `0x197b5d: cmpq $0x0,0x188(%rsp)` | memory | 0x197c71 | fwd |
| Constant-time inversion | +0x1325 | je | mem | `0x197b6c: cmpq $0x0,0x2c0(%rsp)` | memory | 0x197c37 | fwd |
| Constant-time inversion | +0x1389 | je | reg/arith | `0x197bd5: add $0xfffffffffffffffe,%r8` | memory | 0x197c23 | fwd |
| Constant-time inversion | +0x139d | jae | reg/arith | `0x197bea: cmp %rbx,%r9` | memory | 0x197bfd | fwd |
| Constant-time inversion | +0x13cd | jb | reg/arith | `0x197c1a: cmp %rbx,%rsi` | arithmetic/control | 0x197ba6 | back |
| Constant-time inversion | +0x13db | je | mem | `0x197c23: testb $0x1,0x2a0(%rsp)` | memory | 0x197c71 | fwd |
| Constant-time inversion | +0x140a | jae | reg/arith | `0x197c57: cmp %rbx,%rdx` | memory | 0x197c67 | fwd |
| Constant-time inversion | +0x142a | je | mem | `0x197c71: cmpq $0x0,0x180(%rsp)` | memory | 0x197d9a | fwd |
| Constant-time inversion | +0x1439 | je | mem | `0x197c80: cmpq $0x0,0x2b8(%rsp)` | memory | 0x197d58 | fwd |
| Constant-time inversion | +0x149c | je | reg/arith | `0x197ce8: add $0xfffffffffffffffe,%rdi` | memory | 0x197d44 | fwd |
| Constant-time inversion | +0x14b5 | jae | mem | `0x197cfd: cmp 0x178(%rsp),%r9` | memory | 0x197d15 | fwd |
| Constant-time inversion | +0x14ea | jb | mem | `0x197d32: cmp 0x178(%rsp),%rsi` | arithmetic/control | 0x197cb9 | back |
| Constant-time inversion | +0x14fc | je | mem | `0x197d44: testb $0x1,0x298(%rsp)` | memory | 0x197d9a | fwd |
| Constant-time inversion | +0x1530 | jae | mem | `0x197d78: cmp 0x178(%rsp),%rdx` | memory | 0x197d90 | fwd |
| Constant-time inversion | +0x15bd | je | reg/arith | `0x197e09: add $0xfffffffffffffff8,%rax` | arithmetic/control | 0x197e54 | fwd |
| Constant-time inversion | +0x15c2 | jae | reg/arith | `0x197e0f: cmp %rbx,%rcx` | memory | 0x197e1f | fwd |
| Constant-time inversion | +0x15d9 | jae | mem | `0x197e21: cmp 0x188(%rsp),%rcx` | memory | 0x197e39 | fwd |
| Constant-time inversion | +0x15fe | jb | mem | `0x197e46: cmp 0x180(%rsp),%rcx` | arithmetic/control | 0x197de3 | back |
| Constant-time inversion | +0x160d | je | mem | `0x197e54: cmpq $0x0,0x100(%rsp)` | memory | 0x197e6c | fwd |
| Constant-time inversion | +0x1634 | je | mem | `0x197e7b: cmpq $0x0,0x118(%rsp)` | memory | 0x197f9c | fwd |
| Constant-time inversion | +0x1643 | je | mem | `0x197e8a: cmpq $0x0,0x1e8(%rsp)` | memory | 0x197f60 | fwd |
| Constant-time inversion | +0x16a4 | je | reg/arith | `0x197ef0: add $0xfffffffffffffffe,%r8` | memory | 0x197f4c | fwd |
| Constant-time inversion | +0x16bd | jae | mem | `0x197f05: cmp 0x100(%rsp),%r9` | memory | 0x197f1d | fwd |
| Constant-time inversion | +0x16f2 | jb | mem | `0x197f3a: cmp 0x100(%rsp),%rsi` | arithmetic/control | 0x197ec1 | back |
| Constant-time inversion | +0x1704 | je | mem | `0x197f4c: testb $0x1,0x1d0(%rsp)` | memory | 0x197f9c | fwd |
| Constant-time inversion | +0x1735 | jae | mem | `0x197f7d: cmp 0x100(%rsp),%rdx` | memory | 0x197f92 | fwd |
| Constant-time inversion | +0x1755 | je | mem | `0x197f9c: cmpq $0x0,0x1d8(%rsp)` | memory | 0x197fff | fwd |
| Constant-time inversion | +0x178c | je | reg/arith | `0x197fd8: add $0xfffffffffffffff8,%rax` | memory | 0x197fff | fwd |
| Constant-time inversion | +0x1796 | jae | mem | `0x197fde: cmp 0x100(%rsp),%rcx` | memory | 0x197ff3 | fwd |
| Constant-time inversion | +0x17a9 | jb | mem | `0x197ff5: cmp (%rsp),%rcx` | arithmetic/control | 0x197fb5 | back |
| Constant-time inversion | +0x17bb | ja | mem | `0x198007: cmp %rax,(%rsp)` | arithmetic/control | 0x199409 | fwd |
| Constant-time inversion | +0x17c1 | jae | unknown | `?` | memory | 0x1994c6 | fwd |
| Constant-time inversion | +0x17cd | je | mem | `0x198017: cmpq $0x0,0x50(%rsp)` | memory | 0x1980eb | fwd |
| Constant-time inversion | +0x17e8 | jne | mem | `0x198030: testb $0x8,0x88(%rsp)` | memory | 0x19805b | fwd |
| Constant-time inversion | +0x17f6 | jae | mem | `0x198042: cmp (%rsp),%rax` | memory | 0x198065 | fwd |
| Constant-time inversion | +0x1836 | je | mem | `0x19807d: cmpq $0x0,0x88(%rsp)` | memory | 0x1980eb | fwd |
| Constant-time inversion | +0x1864 | je | mem | `0x1980af: cmp 0x38(%rsp),%rax` | memory | 0x1980eb | fwd |
| Constant-time inversion | +0x1871 | jae | mem | `0x1980bd: cmp (%rsp),%rsi` | memory | 0x1980ce | fwd |
| Constant-time inversion | +0x1895 | jb | mem | `0x1980e1: cmp (%rsp),%rcx` | arithmetic/control | 0x198095 | back |
| Constant-time inversion | +0x18a4 | je | mem | `0x1980eb: cmpq $0x0,0x118(%rsp)` | memory | 0x1981ba | fwd |
| Constant-time inversion | +0x18b3 | je | mem | `0x1980fa: cmpq $0x0,0x1e8(%rsp)` | memory | 0x19818e | fwd |
| Constant-time inversion | +0x18ee | je | mem | `0x198136: cmp 0x200(%rsp),%rdx` | memory | 0x19817a | fwd |
| Constant-time inversion | +0x18fb | jae | mem | `0x198146: cmp 0x50(%rsp),%rdx` | memory | 0x198158 | fwd |
| Constant-time inversion | +0x1924 | jb | mem | `0x19816f: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x198112 | back |
| Constant-time inversion | +0x1932 | je | mem | `0x19817a: testb $0x1,0x1d0(%rsp)` | arithmetic/control | 0x1981ba | fwd |
| Constant-time inversion | +0x194a | jae | mem | `0x198195: cmp 0x50(%rsp),%rax` | memory | 0x1981a7 | fwd |
| Constant-time inversion | +0x1970 | je | mem | `0x1981ba: cmpq $0x0,0x50(%rsp)` | memory | 0x19822b | fwd |
| Constant-time inversion | +0x19af | je | reg/arith | `0x1981fb: add $0xfffffffffffffff8,%rax` | memory | 0x198226 | fwd |
| Constant-time inversion | +0x19b9 | jae | mem | `0x198201: cmp 0x100(%rsp),%rdx` | memory | 0x198216 | fwd |
| Constant-time inversion | +0x19d0 | jb | mem | `0x198218: cmp 0x108(%rsp),%rdx` | arithmetic/control | 0x1981d0 | back |
| Constant-time inversion | +0x19e6 | je | mem | `0x19822d: cmpq $0x0,0xc8(%rsp)` | memory | 0x1982a6 | fwd |
| Constant-time inversion | +0x1a27 | je | reg/arith | `0x198273: add $0xfffffffffffffff8,%rax` | memory | 0x198296 | fwd |
| Constant-time inversion | +0x1a2d | jae | mem | `0x198279: cmp (%rsp),%rdx` | memory | 0x198288 | fwd |
| Constant-time inversion | +0x1a3f | jb | mem | `0x19828a: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x198246 | back |
| Constant-time inversion | +0x1a6e | je | mem | `0x1982b5: cmpq $0x0,0x158(%rsp)` | memory | 0x1983d8 | fwd |
| Constant-time inversion | +0x1a7d | je | mem | `0x1982c4: cmpq $0x0,0x1e0(%rsp)` | memory | 0x198399 | fwd |
| Constant-time inversion | +0x1add | je | reg/arith | `0x198329: add $0xfffffffffffffffe,%rdi` | memory | 0x198385 | fwd |
| Constant-time inversion | +0x1af6 | jae | mem | `0x19833e: cmp 0xc8(%rsp),%r9` | memory | 0x198356 | fwd |
| Constant-time inversion | +0x1b2b | jb | mem | `0x198373: cmp 0xc8(%rsp),%rsi` | arithmetic/control | 0x1982fa | back |
| Constant-time inversion | +0x1b3d | je | mem | `0x198385: testb $0x1,0x1c8(%rsp)` | memory | 0x1983d8 | fwd |
| Constant-time inversion | +0x1b6e | jae | mem | `0x1983b6: cmp 0xc8(%rsp),%rdx` | memory | 0x1983ce | fwd |
| Constant-time inversion | +0x1bbd | je | reg/arith | `0x198409: add $0xfffffffffffffff8,%rax` | memory | 0x198433 | fwd |
| Constant-time inversion | +0x1bc7 | jae | mem | `0x19840f: cmp 0xc8(%rsp),%rcx` | memory | 0x198427 | fwd |
| Constant-time inversion | +0x1bdd | jb | mem | `0x198429: cmp (%rsp),%rcx` | arithmetic/control | 0x1983e6 | back |
| Constant-time inversion | +0x1be9 | je | mem | `0x198433: cmpq $0x0,0x50(%rsp)` | memory | 0x198507 | fwd |
| Constant-time inversion | +0x1c04 | jne | mem | `0x19844c: testb $0x8,0x88(%rsp)` | memory | 0x198477 | fwd |
| Constant-time inversion | +0x1c12 | jae | mem | `0x19845e: cmp (%rsp),%rax` | memory | 0x198481 | fwd |
| Constant-time inversion | +0x1c52 | je | mem | `0x198499: cmpq $0x0,0x88(%rsp)` | memory | 0x198507 | fwd |
| Constant-time inversion | +0x1c80 | je | mem | `0x1984cb: cmp 0x38(%rsp),%rax` | memory | 0x198507 | fwd |
| Constant-time inversion | +0x1c8d | jae | mem | `0x1984d9: cmp (%rsp),%rsi` | memory | 0x1984ea | fwd |
| Constant-time inversion | +0x1cb1 | jb | mem | `0x1984fd: cmp (%rsp),%rcx` | arithmetic/control | 0x1984b1 | back |
| Constant-time inversion | +0x1cc0 | je | mem | `0x198507: cmpq $0x0,0x158(%rsp)` | memory | 0x1985d6 | fwd |
| Constant-time inversion | +0x1ccf | je | mem | `0x198516: cmpq $0x0,0x1e0(%rsp)` | memory | 0x1985aa | fwd |
| Constant-time inversion | +0x1d0a | je | mem | `0x198552: cmp 0x1f8(%rsp),%rdx` | memory | 0x198596 | fwd |
| Constant-time inversion | +0x1d17 | jae | mem | `0x198562: cmp 0x50(%rsp),%rdx` | memory | 0x198574 | fwd |
| Constant-time inversion | +0x1d40 | jb | mem | `0x19858b: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x19852e | back |
| Constant-time inversion | +0x1d4e | je | mem | `0x198596: testb $0x1,0x1c8(%rsp)` | arithmetic/control | 0x1985d6 | fwd |
| Constant-time inversion | +0x1d66 | jae | mem | `0x1985b1: cmp 0x50(%rsp),%rax` | memory | 0x1985c3 | fwd |
| Constant-time inversion | +0x1db1 | je | mem | `0x1985f8: cmpq $0x0,0x248(%rsp)` | memory | 0x198682 | fwd |
| Constant-time inversion | +0x1df4 | je | reg/arith | `0x198640: add $0xfffffffffffffff8,%rax` | memory | 0x198682 | fwd |
| Constant-time inversion | +0x1dfe | jae | mem | `0x198646: cmp 0x100(%rsp),%rcx` | memory | 0x19865b | fwd |
| Constant-time inversion | +0x1e15 | jae | mem | `0x19865d: cmp 0x118(%rsp),%rcx` | memory | 0x198672 | fwd |
| Constant-time inversion | +0x1e2c | jb | mem | `0x198674: cmp 0x158(%rsp),%rcx` | arithmetic/control | 0x198617 | back |
| Constant-time inversion | +0x1e3b | je | mem | `0x198682: cmpq $0x0,0x108(%rsp)` | memory | 0x19869d | fwd |
| Constant-time inversion | +0x1e65 | je | mem | `0x1986ac: cmpq $0x0,0x118(%rsp)` | memory | 0x1987d3 | fwd |
| Constant-time inversion | +0x1e74 | je | mem | `0x1986bb: cmpq $0x0,0x1e8(%rsp)` | memory | 0x198794 | fwd |
| Constant-time inversion | +0x1ed8 | je | reg/arith | `0x198724: add $0xfffffffffffffffe,%r8` | memory | 0x198780 | fwd |
| Constant-time inversion | +0x1ef1 | jae | mem | `0x198739: cmp 0x108(%rsp),%r9` | memory | 0x198751 | fwd |
| Constant-time inversion | +0x1f26 | jb | mem | `0x19876e: cmp 0x108(%rsp),%rsi` | arithmetic/control | 0x1986f5 | back |
| Constant-time inversion | +0x1f38 | je | mem | `0x198780: testb $0x1,0x1d0(%rsp)` | memory | 0x1987d3 | fwd |
| Constant-time inversion | +0x1f69 | jae | mem | `0x1987b1: cmp 0x108(%rsp),%rdx` | memory | 0x1987c9 | fwd |
| Constant-time inversion | +0x1fb8 | je | reg/arith | `0x198804: add $0xfffffffffffffff8,%rax` | memory | 0x19882e | fwd |
| Constant-time inversion | +0x1fc2 | jae | mem | `0x19880a: cmp 0x108(%rsp),%rcx` | memory | 0x198822 | fwd |
| Constant-time inversion | +0x1fd8 | jb | mem | `0x198824: cmp (%rsp),%rcx` | arithmetic/control | 0x1987e1 | back |
| Constant-time inversion | +0x1fe4 | je | mem | `0x19882e: cmpq $0x0,0x50(%rsp)` | memory | 0x198902 | fwd |
| Constant-time inversion | +0x1fff | jne | mem | `0x198847: testb $0x8,0x88(%rsp)` | memory | 0x198872 | fwd |
| Constant-time inversion | +0x200d | jae | mem | `0x198859: cmp (%rsp),%rax` | memory | 0x19887c | fwd |
| Constant-time inversion | +0x204d | je | mem | `0x198894: cmpq $0x0,0x88(%rsp)` | memory | 0x198902 | fwd |
| Constant-time inversion | +0x207b | je | mem | `0x1988c6: cmp 0x38(%rsp),%rax` | memory | 0x198902 | fwd |
| Constant-time inversion | +0x2088 | jae | mem | `0x1988d4: cmp (%rsp),%rsi` | memory | 0x1988e5 | fwd |
| Constant-time inversion | +0x20ac | jb | mem | `0x1988f8: cmp (%rsp),%rcx` | arithmetic/control | 0x1988ac | back |
| Constant-time inversion | +0x20bb | je | mem | `0x198902: cmpq $0x0,0x118(%rsp)` | memory | 0x1989d1 | fwd |
| Constant-time inversion | +0x20ca | je | mem | `0x198911: cmpq $0x0,0x1e8(%rsp)` | memory | 0x1989a5 | fwd |
| Constant-time inversion | +0x2105 | je | mem | `0x19894d: cmp 0x200(%rsp),%rdx` | memory | 0x198991 | fwd |
| Constant-time inversion | +0x2112 | jae | mem | `0x19895d: cmp 0x50(%rsp),%rdx` | memory | 0x19896f | fwd |
| Constant-time inversion | +0x213b | jb | mem | `0x198986: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x198929 | back |
| Constant-time inversion | +0x2149 | je | mem | `0x198991: testb $0x1,0x1d0(%rsp)` | arithmetic/control | 0x1989d1 | fwd |
| Constant-time inversion | +0x2161 | jae | mem | `0x1989ac: cmp 0x50(%rsp),%rax` | memory | 0x1989be | fwd |
| Constant-time inversion | +0x2187 | je | mem | `0x1989d1: cmpq $0x0,0x50(%rsp)` | memory | 0x198a42 | fwd |
| Constant-time inversion | +0x21c3 | je | reg/arith | `0x198a0f: add $0xfffffffffffffff8,%rax` | memory | 0x198a3d | fwd |
| Constant-time inversion | +0x21cd | jae | mem | `0x198a15: cmp 0x108(%rsp),%rdx` | memory | 0x198a2d | fwd |
| Constant-time inversion | +0x21e7 | jb | mem | `0x198a2f: cmp 0x100(%rsp),%rdx` | arithmetic/control | 0x1989e7 | back |
| Constant-time inversion | +0x21fd | je | mem | `0x198a44: cmpq $0x0,0xc8(%rsp)` | memory | 0x198abd | fwd |
| Constant-time inversion | +0x223e | je | reg/arith | `0x198a8a: add $0xfffffffffffffff8,%rax` | memory | 0x198aad | fwd |
| Constant-time inversion | +0x2244 | jae | mem | `0x198a90: cmp (%rsp),%rdx` | memory | 0x198a9f | fwd |
| Constant-time inversion | +0x2256 | jb | mem | `0x198aa1: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x198a5d | back |
| Constant-time inversion | +0x2285 | je | mem | `0x198acc: cmpq $0x0,0x158(%rsp)` | memory | 0x198bef | fwd |
| Constant-time inversion | +0x2294 | je | mem | `0x198adb: cmpq $0x0,0x1e0(%rsp)` | memory | 0x198bb0 | fwd |
| Constant-time inversion | +0x22f4 | je | reg/arith | `0x198b40: add $0xfffffffffffffffe,%rdi` | memory | 0x198b9c | fwd |
| Constant-time inversion | +0x230d | jae | mem | `0x198b55: cmp 0xc8(%rsp),%r9` | memory | 0x198b6d | fwd |
| Constant-time inversion | +0x2342 | jb | mem | `0x198b8a: cmp 0xc8(%rsp),%rsi` | arithmetic/control | 0x198b11 | back |
| Constant-time inversion | +0x2354 | je | mem | `0x198b9c: testb $0x1,0x1c8(%rsp)` | memory | 0x198bef | fwd |
| Constant-time inversion | +0x2385 | jae | mem | `0x198bcd: cmp 0xc8(%rsp),%rdx` | memory | 0x198be5 | fwd |
| Constant-time inversion | +0x23d4 | je | reg/arith | `0x198c20: add $0xfffffffffffffff8,%rax` | memory | 0x198c4a | fwd |
| Constant-time inversion | +0x23de | jae | mem | `0x198c26: cmp 0xc8(%rsp),%rcx` | memory | 0x198c3e | fwd |
| Constant-time inversion | +0x23f4 | jb | mem | `0x198c40: cmp (%rsp),%rcx` | arithmetic/control | 0x198bfd | back |
| Constant-time inversion | +0x2400 | je | mem | `0x198c4a: cmpq $0x0,0x50(%rsp)` | memory | 0x198d1e | fwd |
| Constant-time inversion | +0x241b | jne | mem | `0x198c63: testb $0x8,0x88(%rsp)` | memory | 0x198c8e | fwd |
| Constant-time inversion | +0x2429 | jae | mem | `0x198c75: cmp (%rsp),%rax` | memory | 0x198c98 | fwd |
| Constant-time inversion | +0x2469 | je | mem | `0x198cb0: cmpq $0x0,0x88(%rsp)` | memory | 0x198d1e | fwd |
| Constant-time inversion | +0x2497 | je | mem | `0x198ce2: cmp 0x38(%rsp),%rax` | memory | 0x198d1e | fwd |
| Constant-time inversion | +0x24a4 | jae | mem | `0x198cf0: cmp (%rsp),%rsi` | memory | 0x198d01 | fwd |
| Constant-time inversion | +0x24c8 | jb | mem | `0x198d14: cmp (%rsp),%rcx` | arithmetic/control | 0x198cc8 | back |
| Constant-time inversion | +0x24d7 | je | mem | `0x198d1e: cmpq $0x0,0x158(%rsp)` | memory | 0x198ded | fwd |
| Constant-time inversion | +0x24e6 | je | mem | `0x198d2d: cmpq $0x0,0x1e0(%rsp)` | memory | 0x198dc1 | fwd |
| Constant-time inversion | +0x2521 | je | mem | `0x198d69: cmp 0x1f8(%rsp),%rdx` | memory | 0x198dad | fwd |
| Constant-time inversion | +0x252e | jae | mem | `0x198d79: cmp 0x50(%rsp),%rdx` | memory | 0x198d8b | fwd |
| Constant-time inversion | +0x2557 | jb | mem | `0x198da2: cmp 0x50(%rsp),%rdx` | arithmetic/control | 0x198d45 | back |
| Constant-time inversion | +0x2565 | je | mem | `0x198dad: testb $0x1,0x1c8(%rsp)` | arithmetic/control | 0x198ded | fwd |
| Constant-time inversion | +0x257d | jae | mem | `0x198dc8: cmp 0x50(%rsp),%rax` | memory | 0x198dda | fwd |
| Constant-time inversion | +0x25e2 | je | reg/arith | `0x198e2f: test %rax,%rax` | memory | 0x19747e | back |
| Constant-time inversion | +0x2629 | je | reg/arith | `0x198e75: add $0xfffffffffffffff8,%rax` | memory | 0x19747e | back |
| Constant-time inversion | +0x2637 | jae | mem | `0x198e7f: cmp 0x108(%rsp),%rcx` | memory | 0x198e97 | fwd |
| Constant-time inversion | +0x2651 | jae | mem | `0x198e99: cmp 0x118(%rsp),%rcx` | memory | 0x198eae | fwd |
| Constant-time inversion | +0x2668 | jb | mem | `0x198eb0: cmp 0x158(%rsp),%rcx` | arithmetic/control | 0x198e44 | back |
| Constant-time inversion | +0x2749 | je | reg/arith | `0x198f95: cmp $0x1,%rbx` | memory | 0x199031 | fwd |
| Constant-time inversion | +0x2768 | jb | reg/arith | `0x198fb4: cmp $0x18,%rdx` | memory | 0x199020 | fwd |
| Constant-time inversion | +0x27b7 | jne | reg/arith | `0x199004: cmp %rcx,%rsi` | arithmetic/control | 0x198fec | back |
| Constant-time inversion | +0x27ce | je | reg/arith | `0x19901b: cmp %rsi,%rdi` | memory | 0x199031 | fwd |
| Constant-time inversion | +0x27df | jne | mem | `0x199027: cmp 0x308(%rsp),%rax` | call+memory | 0x199020 | back |
| Constant-time inversion | +0x2801 | je | reg/arith | `0x19904d: cmp $0xffffffffffffffff,%r13` | memory | 0x19922a | fwd |
| Constant-time inversion | +0x281d | jne | mem | `0x199065: cmp 0x198(%rsp),%rdi` | memory | 0x1994ac | fwd |
| Constant-time inversion | +0x296f | je | reg/arith | `0x1991bc: test %rbp,%rbp` | memory | 0x1993ed | fwd |
| Constant-time inversion | +0x297f | je | reg/arith | `0x1991cc: test %r13,%r13` | memory | 0x1968e1 | back |
| Constant-time inversion | +0x2b75 | jne | reg/arith | `0x1993c2: cmp %rax,%rsi` | memory | 0x199397 | back |
| Constant-time inversion | +0x2de6 | je | reg/arith | `0x199633: test %r13,%r13` | memory | 0x199664 | fwd |
| ECDSA scalar ladder (driver) | +0x23 | je | reg/arith | `0x540100: test %rcx,%rcx` | memory | 0x540174 | fwd |
| ECDSA scalar ladder (driver) | +0x33 | je | reg/arith | `0x540110: test %rax,%rax` | memory | 0x540168 | fwd |
| ECDSA scalar ladder (driver) | +0x3f | jne | mem | `0x54011c: cmp (%r14),%rcx` | memory | 0x54016f | fwd |
| ECDSA scalar ladder (driver) | +0x47 | je | reg/arith | `0x540125: test %ecx,%ecx` | memory | 0x540135 | fwd |
| ECDSA scalar ladder (driver) | +0x4f | je | reg/arith | `0x54012d: test %edx,%edx` | arithmetic/control | 0x540135 | fwd |
| ECDSA scalar ladder (driver) | +0x53 | jne | reg/arith | `0x540131: cmp %edx,%ecx` | call | 0x54016f | fwd |
| ECDSA scalar ladder (driver) | +0x5f | je | reg/arith | `0x54013d: test %eax,%eax` | memory | 0x540174 | fwd |
| ECDSA scalar ladder (driver) | +0x6c | je | reg/arith | `0x540149: test %rax,%rax` | memory | 0x540474 | fwd |
| ECDSA scalar ladder (driver) | +0x76 | je | mem | `0x540152: cmp (%r12),%rcx` | memory | 0x5405c2 | fwd |
| ECDSA scalar ladder (driver) | +0xa2 | je | reg/arith | `0x54017f: test %rcx,%rcx` | memory | 0x54036c | fwd |
| ECDSA scalar ladder (driver) | +0xc3 | je | reg/arith | `0x5401a0: cmp %rdx,%rcx` | memory | 0x54036c | fwd |
| ECDSA scalar ladder (driver) | +0xd2 | je | mem | `0x5401a9: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x5401a0 | back |
| ECDSA scalar ladder (driver) | +0xe2 | je | reg/arith | `0x5401bf: test %rcx,%rcx` | memory | 0x54036c | fwd |
| ECDSA scalar ladder (driver) | +0x103 | je | reg/arith | `0x5401e0: cmp %rdx,%rcx` | memory | 0x54036c | fwd |
| ECDSA scalar ladder (driver) | +0x112 | je | mem | `0x5401e9: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x5401e0 | back |
| ECDSA scalar ladder (driver) | +0x140 | je | reg/arith | `0x54021d: test %rbx,%rbx` | arithmetic/control | 0x540385 | fwd |
| ECDSA scalar ladder (driver) | +0x149 | je | reg/arith | `0x540226: test %rax,%rax` | memory | 0x540385 | fwd |
| ECDSA scalar ladder (driver) | +0x157 | je | reg/arith | `0x540234: test %r14,%r14` | memory | 0x540485 | fwd |
| ECDSA scalar ladder (driver) | +0x174 | je | reg/arith | `0x54024c: test %rcx,%rcx` | memory | 0x54028f | fwd |
| ECDSA scalar ladder (driver) | +0x17d | je | reg/arith | `0x54025a: test %rax,%rax` | memory | 0x54028f | fwd |
| ECDSA scalar ladder (driver) | +0x189 | jne | mem | `0x540266: cmp (%r14),%rcx` | memory | 0x54028f | fwd |
| ECDSA scalar ladder (driver) | +0x191 | je | reg/arith | `0x54026f: test %ecx,%ecx` | memory | 0x540622 | fwd |
| ECDSA scalar ladder (driver) | +0x1a1 | je | reg/arith | `0x54027f: test %edx,%edx` | arithmetic/control | 0x540622 | fwd |
| ECDSA scalar ladder (driver) | +0x1a9 | je | reg/arith | `0x540287: cmp %ecx,%edx` | call | 0x540622 | fwd |
| ECDSA scalar ladder (driver) | +0x1d2 | je | reg/arith | `0x5402af: test %rax,%rax` | memory | 0x5402c2 | fwd |
| ECDSA scalar ladder (driver) | +0x1db | je | reg/arith | `0x5402b8: test %rax,%rax` | call | 0x5402c2 | fwd |
| ECDSA scalar ladder (driver) | +0x1f2 | je | mem | `0x5402cc: cmpq $0x0,0x58(%rsp)` | memory | 0x5402e7 | fwd |
| ECDSA scalar ladder (driver) | +0x200 | je | mem | `0x5402d9: cmp 0x3a9dd0(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x5402e7 | fwd |
| ECDSA scalar ladder (driver) | +0x205 | jne | reg/arith | `0x5402e2: test %rax,%rax` | call+memory | 0x5402fc | fwd |
| ECDSA scalar ladder (driver) | +0x23b | je | reg/arith | `0x540318: test %rbx,%rbx` | memory | 0x5405ba | fwd |
| ECDSA scalar ladder (driver) | +0x266 | jne | reg/arith | `0x540340: test %rdi,%rdi` | memory | 0x540440 | fwd |
| ECDSA scalar ladder (driver) | +0x273 | je | reg/arith | `0x540350: test %rcx,%rcx` | memory | 0x540373 | fwd |
| ECDSA scalar ladder (driver) | +0x2c1 | je | reg/arith | `0x54039e: test %r14,%r14` | memory | 0x540404 | fwd |
| ECDSA scalar ladder (driver) | +0x2c9 | je | reg/arith | `0x5403a6: test %rax,%rax` | memory | 0x5403b9 | fwd |
| ECDSA scalar ladder (driver) | +0x2d2 | je | reg/arith | `0x5403af: test %rax,%rax` | call | 0x5403b9 | fwd |
| ECDSA scalar ladder (driver) | +0x2e9 | je | mem | `0x5403c3: cmpq $0x0,0x58(%rsp)` | memory | 0x5403de | fwd |
| ECDSA scalar ladder (driver) | +0x2f7 | je | mem | `0x5403d0: cmp 0x3a9cd9(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x5403de | fwd |
| ECDSA scalar ladder (driver) | +0x2fc | jne | reg/arith | `0x5403d9: test %rax,%rax` | call+memory | 0x5403f3 | fwd |
| ECDSA scalar ladder (driver) | +0x332 | je | reg/arith | `0x54040f: test %rbx,%rbx` | memory | 0x540373 | back |
| ECDSA scalar ladder (driver) | +0x35a | je | reg/arith | `0x540437: test %rdi,%rdi` | memory | 0x5405db | fwd |
| ECDSA scalar ladder (driver) | +0x3be | je | reg/arith | `0x540497: test %eax,%eax` | memory | 0x5405fe | fwd |
| ECDSA scalar ladder (driver) | +0x3cb | je | reg/arith | `0x5404a8: test %rax,%rax` | memory | 0x5404b1 | fwd |
| ECDSA scalar ladder (driver) | +0x3dd | je | reg/arith | `0x5404ba: test %rax,%rax` | memory | 0x5404c3 | fwd |
| ECDSA scalar ladder (driver) | +0x3ef | je | reg/arith | `0x5404cc: test %rax,%rax` | memory | 0x5404d5 | fwd |
| ECDSA scalar ladder (driver) | +0x3fd | je | reg/arith | `0x5404da: test %rax,%rax` | memory | 0x5404e3 | fwd |
| ECDSA scalar ladder (driver) | +0x40b | je | reg/arith | `0x5404e8: test %rax,%rax` | memory | 0x5404f1 | fwd |
| ECDSA scalar ladder (driver) | +0x419 | je | reg/arith | `0x5404f6: test %rax,%rax` | memory | 0x5404ff | fwd |
| ECDSA scalar ladder (driver) | +0x42b | je | reg/arith | `0x540508: test %rax,%rax` | memory | 0x540511 | fwd |
| ECDSA scalar ladder (driver) | +0x43d | je | reg/arith | `0x54051a: test %rax,%rax` | memory | 0x540523 | fwd |
| ECDSA scalar ladder (driver) | +0x44f | je | reg/arith | `0x54052c: test %rax,%rax` | call+memory | 0x540535 | fwd |
| ECDSA scalar ladder (driver) | +0x479 | je | reg/arith | `0x540556: test %rax,%rax` | memory | 0x54060a | fwd |
| ECDSA scalar ladder (driver) | +0x498 | je | reg/arith | `0x540576: test %eax,%eax` | memory | 0x540616 | fwd |
| ECDSA scalar ladder (driver) | +0x4b3 | je | reg/arith | `0x540590: test %r14,%r14` | memory | 0x540645 | fwd |
| ECDSA scalar ladder (driver) | +0x4c3 | je | reg/arith | `0x54059d: test $0xffffffff80000000,%rax` | memory | 0x540653 | fwd |
| ECDSA scalar ladder (driver) | +0x502 | je | reg/arith | `0x5405df: test %rcx,%rcx` | memory | 0x540373 | back |
| ECDSA scalar ladder (driver) | +0x54a | je | reg/arith | `0x540627: cmp %r14,%r15` | call | 0x5404a4 | back |
| ECDSA scalar ladder (driver) | +0x55a | jne | reg/arith | `0x540638: test %eax,%eax` | arithmetic/control | 0x5404a4 | back |
| ECDSA scalar ladder (driver) | +0x580 | jne | reg/arith | `0x54065e: test $0x1,%al` | memory | 0x540cce | fwd |
| ECDSA scalar ladder (driver) | +0x58d | js | reg/arith | `0x54066b: test %eax,%eax` | memory | 0x540698 | fwd |
| ECDSA scalar ladder (driver) | +0x59a | jae | mem | `0x540677: cmp %r15,(%rdi)` | call | 0x5406a5 | fwd |
| ECDSA scalar ladder (driver) | +0x5b1 | jne | reg/arith | `0x54068f: test %al,%cl` | arithmetic/control | 0x5406b3 | fwd |
| ECDSA scalar ladder (driver) | +0x5be | jne | mem | `0x540698: cmpq $0x0,0x40(%rsp)` | arithmetic/control | 0x5406cd | fwd |
| ECDSA scalar ladder (driver) | +0x5cd | je | reg/arith | `0x5406aa: test %rdx,%rdx` | memory | 0x540780 | fwd |
| ECDSA scalar ladder (driver) | +0x5d6 | jae | mem | `0x5406b3: cmp %r15,(%rdx)` | call+memory | 0x5406cd | fwd |
| ECDSA scalar ladder (driver) | +0x5e7 | je | reg/arith | `0x5406c5: test %al,%al` | memory | 0x540780 | fwd |
| ECDSA scalar ladder (driver) | +0x601 | je | reg/arith | `0x5406de: test %rax,%rax` | memory | 0x54078c | fwd |
| ECDSA scalar ladder (driver) | +0x61b | jg | reg/arith | `0x5406f9: cmp %ebp,%eax` | memory | 0x540704 | fwd |
| ECDSA scalar ladder (driver) | +0x622 | je | mem | `0x5406fd: cmpl $0x0,0x18(%r15)` | memory | 0x54071a | fwd |
| ECDSA scalar ladder (driver) | +0x638 | je | reg/arith | `0x540716: test %eax,%eax` | memory | 0x540798 | fwd |
| ECDSA scalar ladder (driver) | +0x650 | je | reg/arith | `0x54072e: test %eax,%eax` | memory | 0x5407a4 | fwd |
| ECDSA scalar ladder (driver) | +0x667 | je | reg/arith | `0x540745: test %eax,%eax` | memory | 0x5407b0 | fwd |
| ECDSA scalar ladder (driver) | +0x672 | js | reg/arith | `0x540750: test %edx,%edx` | memory | 0x5407bc | fwd |
| ECDSA scalar ladder (driver) | +0x687 | jae | mem | `0x54075e: cmp 0x10(%rsi),%rax` | memory | 0x5407ca | fwd |
| ECDSA scalar ladder (driver) | +0x701 | je | reg/arith | `0x5407de: test %rax,%rax` | memory | 0x5407f7 | fwd |
| ECDSA scalar ladder (driver) | +0x72a | je | reg/arith | `0x540807: test %rdi,%rdi` | memory | 0x54029b | back |
| ECDSA scalar ladder (driver) | +0x736 | jae | mem | `0x540813: cmp %rsi,(%rdi)` | call+memory | 0x54082f | fwd |
| ECDSA scalar ladder (driver) | +0x749 | je | reg/arith | `0x540822: test %al,%al` | memory | 0x54029b | back |
| ECDSA scalar ladder (driver) | +0x75b | je | reg/arith | `0x540838: test %rdi,%rdi` | memory | 0x54029b | back |
| ECDSA scalar ladder (driver) | +0x764 | jae | mem | `0x540841: cmp %rsi,(%rdi)` | call+memory | 0x54085d | fwd |
| ECDSA scalar ladder (driver) | +0x777 | je | reg/arith | `0x540850: test %al,%al` | memory | 0x54029b | back |
| ECDSA scalar ladder (driver) | +0x78e | je | reg/arith | `0x54086b: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x79a | jae | mem | `0x540877: cmp %rsi,(%rdi)` | call | 0x54088c | fwd |
| ECDSA scalar ladder (driver) | +0x7a6 | je | reg/arith | `0x540884: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x7b4 | je | reg/arith | `0x540891: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x7bd | jae | mem | `0x54089a: cmp %r14,(%rdi)` | call | 0x5408af | fwd |
| ECDSA scalar ladder (driver) | +0x7c9 | je | reg/arith | `0x5408a7: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x7d7 | je | reg/arith | `0x5408b4: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x7e0 | jae | mem | `0x5408bd: cmp %r14,(%rdi)` | call | 0x5408d2 | fwd |
| ECDSA scalar ladder (driver) | +0x7ec | je | reg/arith | `0x5408ca: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x7fa | je | reg/arith | `0x5408d7: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x803 | jae | mem | `0x5408e0: cmp %r14,(%rdi)` | call | 0x5408f5 | fwd |
| ECDSA scalar ladder (driver) | +0x80f | je | reg/arith | `0x5408ed: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x821 | je | reg/arith | `0x5408fe: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x82a | jae | mem | `0x540907: cmp %r14,(%rdi)` | call | 0x54091c | fwd |
| ECDSA scalar ladder (driver) | +0x836 | je | reg/arith | `0x540914: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x848 | je | reg/arith | `0x540925: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x851 | jae | mem | `0x54092e: cmp %r14,(%rdi)` | call | 0x540943 | fwd |
| ECDSA scalar ladder (driver) | +0x85d | je | reg/arith | `0x54093b: test %al,%al` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x86f | je | reg/arith | `0x54094c: test %rdi,%rdi` | memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0x87d | jae | mem | `0x540955: cmp %r14,(%rdi)` | call | 0x54096f | fwd |
| ECDSA scalar ladder (driver) | +0x889 | je | reg/arith | `0x540967: test %al,%al` | memory | 0x54029b | back |
| ECDSA scalar ladder (driver) | +0x898 | je | mem | `0x540974: cmpl $0x0,0x28(%rax)` | memory | 0x540acd | fwd |
| ECDSA scalar ladder (driver) | +0x8a5 | je | reg/arith | `0x540982: test %r14,%r14` | call | 0x5409a6 | fwd |
| ECDSA scalar ladder (driver) | +0x8b1 | je | reg/arith | `0x54098f: test %al,%al` | memory | 0x5409a6 | fwd |
| ECDSA scalar ladder (driver) | +0x8d4 | jne | reg/arith | `0x5409b0: cmp $0x4,%rdx` | memory | 0x5409f9 | fwd |
| ECDSA scalar ladder (driver) | +0x90e | jne | reg/arith | `0x5409ea: cmp $0x1,%dil` | call | 0x5409fb | fwd |
| ECDSA scalar ladder (driver) | +0x920 | je | reg/arith | `0x5409fe: test %al,%al` | arithmetic/control | 0x540a6e | fwd |
| ECDSA scalar ladder (driver) | +0x925 | jne | reg/arith | `0x540a02: test %sil,%sil` | memory | 0x540a6e | fwd |
| ECDSA scalar ladder (driver) | +0x96b | je | mem | `0x540a45: cmpq $0xffffffffffffffff,0x58(%rsp)` | memory | 0x540b3f | fwd |
| ECDSA scalar ladder (driver) | +0x9b6 | je | reg/arith | `0x540a94: test %eax,%eax` | arithmetic/control | 0x540b0d | fwd |
| ECDSA scalar ladder (driver) | +0x9bf | jg | reg/arith | `0x540a9c: cmp $0x1,%eax` | arithmetic/control | 0x540b19 | fwd |
| ECDSA scalar ladder (driver) | +0x9c3 | jne | reg/arith | `0x540aa1: test %eax,%eax` | call+memory | 0x540b50 | fwd |
| ECDSA scalar ladder (driver) | +0xa02 | je | reg/arith | `0x540adf: test %rax,%rax` | call+memory | 0x540b03 | fwd |
| ECDSA scalar ladder (driver) | +0xa18 | jne | reg/arith | `0x540af6: test %eax,%eax` | arithmetic/control | 0x54097e | back |
| ECDSA scalar ladder (driver) | +0xa3c | jne | reg/arith | `0x540b19: cmp $0x2,%eax` | call+memory | 0x540b83 | fwd |
| ECDSA scalar ladder (driver) | +0xa91 | jne | reg/arith | `0x540b6f: test %eax,%eax` | memory | 0x540c53 | fwd |
| ECDSA scalar ladder (driver) | +0xaa7 | jo | mem | `0x540b83: decl 0x3c(%rsp)` | arithmetic/control | 0x540cdd | fwd |
| ECDSA scalar ladder (driver) | +0xaad | js | unknown | `?` | memory | 0x540c3a | fwd |
| ECDSA scalar ladder (driver) | +0xade | jae | mem | `0x540bba: cmp 0x10(%rcx),%rax` | memory | 0x540bd7 | fwd |
| ECDSA scalar ladder (driver) | +0xb14 | je | mem | `0x540beb: cmpq $0xffffffffffffffff,0x230(%rsp)` | call+memory | 0x540c0b | fwd |
| ECDSA scalar ladder (driver) | +0xb47 | je | reg/arith | `0x540c25: test %eax,%eax` | memory | 0x540c9a | fwd |
| ECDSA scalar ladder (driver) | +0xb52 | jg | reg/arith | `0x540c2b: test %r14,%r14` | arithmetic/control | 0x540bac | back |
| ECDSA scalar ladder (driver) | +0xb81 | je | reg/arith | `0x540c5e: test %rax,%rax` | call+memory | 0x540c7e | fwd |
| ECDSA scalar ladder (driver) | +0xb9c | je | reg/arith | `0x540c7a: test %eax,%eax` | call+memory | 0x540c93 | fwd |
| ECDSA scalar ladder (driver) | +0xbe3 | jne | reg/arith | `0x540cc0: test %rax,%rax` | arithmetic/control | 0x5402b4 | back |
| EC ladder step (secret core) | +0x7d | je | reg/arith | `0x3e96da: test %rax,%rax` | memory | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0x93 | je | reg/arith | `0x3e96f0: test %r15,%r15` | memory | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0xa3 | je | reg/arith | `0x3e9700: test %rax,%rax` | call+memory | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0xcf | je | reg/arith | `0x3e972d: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0xee | je | reg/arith | `0x3e974c: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x10d | je | reg/arith | `0x3e976b: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x12c | je | reg/arith | `0x3e978a: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x14e | je | reg/arith | `0x3e97ac: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x174 | je | reg/arith | `0x3e97cc: test %eax,%eax` | arithmetic/control | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0x182 | je | reg/arith | `0x3e97df: test %r12,%r12` | memory | 0x3e97f0 | fwd |
| EC ladder step (secret core) | +0x1a4 | je | reg/arith | `0x3e9801: test %rdx,%rdx` | memory | 0x3e9810 | fwd |
| EC ladder step (secret core) | +0x1c7 | jb | reg/arith | `0x3e9823: sub $0x1,%rsi` | memory | 0x3e9847 | fwd |
| EC ladder step (secret core) | +0x1ce | je | mem | `0x3e9829: cmpq $0x0,(%rcx,%rsi,8)` | arithmetic/control | 0x3e9820 | back |
| EC ladder step (secret core) | +0x1e5 | jne | mem | `0x3e9840: cmpq $0x0,(%rax,%rdi,8)` | arithmetic/control | 0x3e9850 | fwd |
| EC ladder step (secret core) | +0x1ee | jae | reg/arith | `0x3e984a: sub $0x1,%rdi` | arithmetic/control | 0x3e9840 | back |
| EC ladder step (secret core) | +0x1f3 | jne | reg/arith | `0x3e9850: cmp %rsi,%r8` | memory | 0x3e9870 | fwd |
| EC ladder step (secret core) | +0x204 | jb | reg/arith | `0x3e9860: sub $0x1,%r8` | memory | 0x3e9872 | fwd |
| EC ladder step (secret core) | +0x20e | je | mem | `0x3e986a: cmp %rsi,(%rcx,%r8,8)` | arithmetic/control | 0x3e9860 | back |
| EC ladder step (secret core) | +0x210 | jb | unknown | `?` | memory | 0x3e9888 | fwd |
| EC ladder step (secret core) | +0x222 | je | reg/arith | `0x3e9880: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x23f | je | reg/arith | `0x3e989d: test %eax,%eax` | arithmetic/control | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x248 | je | reg/arith | `0x3e98a5: test %r12,%r12` | memory | 0x3e98b6 | fwd |
| EC ladder step (secret core) | +0x277 | jb | reg/arith | `0x3e98d3: sub $0x1,%rdi` | memory | 0x3e98f7 | fwd |
| EC ladder step (secret core) | +0x27e | je | mem | `0x3e98d9: cmpq $0x0,(%rcx,%rdi,8)` | arithmetic/control | 0x3e98d0 | back |
| EC ladder step (secret core) | +0x295 | jne | mem | `0x3e98f0: cmpq $0x0,(%rax,%rsi,8)` | arithmetic/control | 0x3e9900 | fwd |
| EC ladder step (secret core) | +0x29e | jae | reg/arith | `0x3e98fa: sub $0x1,%rsi` | arithmetic/control | 0x3e98f0 | back |
| EC ladder step (secret core) | +0x2a3 | jne | reg/arith | `0x3e9900: cmp %rdi,%rdx` | arithmetic/control | 0x3e9915 | fwd |
| EC ladder step (secret core) | +0x2a9 | jb | reg/arith | `0x3e9905: sub $0x1,%rdx` | memory | 0x3e9917 | fwd |
| EC ladder step (secret core) | +0x2b3 | je | mem | `0x3e990f: cmp %rsi,(%rcx,%rdx,8)` | arithmetic/control | 0x3e9905 | back |
| EC ladder step (secret core) | +0x2b5 | jb | unknown | `?` | memory | 0x3e992e | fwd |
| EC ladder step (secret core) | +0x2c8 | je | reg/arith | `0x3e9926: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x2e7 | je | reg/arith | `0x3e9945: test %eax,%eax` | memory | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0x301 | je | reg/arith | `0x3e995f: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x324 | je | reg/arith | `0x3e9982: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x340 | je | reg/arith | `0x3e999e: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x35a | je | reg/arith | `0x3e99b8: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x37c | je | reg/arith | `0x3e99da: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x395 | je | reg/arith | `0x3e99f3: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x3b8 | je | reg/arith | `0x3e9a16: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x3da | je | reg/arith | `0x3e9a38: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x3fb | je | reg/arith | `0x3e9a59: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x41d | je | reg/arith | `0x3e9a7b: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x437 | je | reg/arith | `0x3e9a95: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x454 | je | reg/arith | `0x3e9ab2: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x478 | je | reg/arith | `0x3e9ad6: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x492 | je | reg/arith | `0x3e9af0: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x4b1 | je | reg/arith | `0x3e9b0f: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x4d0 | je | reg/arith | `0x3e9b2e: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x4ef | je | reg/arith | `0x3e9b4d: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x509 | je | reg/arith | `0x3e9b67: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x529 | je | reg/arith | `0x3e9b87: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x547 | je | reg/arith | `0x3e9ba5: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x56c | je | reg/arith | `0x3e9bca: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x58b | je | reg/arith | `0x3e9be9: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x5a7 | je | reg/arith | `0x3e9c05: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x5c1 | je | reg/arith | `0x3e9c1f: test %eax,%eax` | call+memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x5db | je | reg/arith | `0x3e9c39: test %eax,%eax` | memory | 0x3e9c7b | fwd |
| EC ladder step (secret core) | +0x5f7 | je | reg/arith | `0x3e9c4f: test %eax,%eax` | memory | 0x3e9c7e | fwd |
| EC ladder step (secret core) | +0x621 | je | reg/arith | `0x3e9c7e: test %rbx,%rbx` | memory | 0x3e9cf2 | fwd |
| EC ladder step (secret core) | +0x645 | je | reg/arith | `0x3e9ca2: test %rsi,%rsi` | memory | 0x3e9cd4 | fwd |
| EC ladder step (secret core) | +0x67b | je | reg/arith | `0x3e9cd8: test %rax,%rax` | memory | 0x3e9cf2 | fwd |
| RSA CRT arms | +0x4e | je | reg/arith | `0x545eeb: test %rax,%rax` | memory | 0x546958 | fwd |
| RSA CRT arms | +0x69 | jne | mem | `0x545f05: cmpl $0x1,0x10(%rbp)` | memory | 0x545f2d | fwd |
| RSA CRT arms | +0x78 | je | reg/arith | `0x545f15: test %rax,%rax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x87 | jb | reg/arith | `0x545f24: cmp $0xfffffffd,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x9c | jne | mem | `0x545f35: testb $0x4,0xa4(%rbp)` | memory | 0x545f55 | fwd |
| RSA CRT arms | +0xa5 | jne | mem | `0x545f3e: testb $0x2,0xa4(%rbp)` | arithmetic/control | 0x545fb6 | fwd |
| RSA CRT arms | +0xaa | jne | reg/arith | `0x545f47: test %r13b,%r13b` | arithmetic/control | 0x546090 | fwd |
| RSA CRT arms | +0xbe | je | reg/arith | `0x545f5b: test %rax,%rax` | memory | 0x546958 | fwd |
| RSA CRT arms | +0xec | jne | reg/arith | `0x545f89: test %rax,%rax` | arithmetic/control | 0x5464a0 | fwd |
| RSA CRT arms | +0xf5 | je | reg/arith | `0x545f92: test %r15,%r15` | memory | 0x545fa0 | fwd |
| RSA CRT arms | +0x10d | je | reg/arith | `0x545faa: test %rax,%rax` | arithmetic/control | 0x546018 | fwd |
| RSA CRT arms | +0x136 | jne | reg/arith | `0x545fd3: test %r15,%r15` | arithmetic/control | 0x546070 | fwd |
| RSA CRT arms | +0x13f | je | reg/arith | `0x545fdc: test %r14,%r14` | memory | 0x545fea | fwd |
| RSA CRT arms | +0x154 | jne | reg/arith | `0x545ff1: test %r15,%r15` | memory | 0x546062 | fwd |
| RSA CRT arms | +0x16d | je | reg/arith | `0x54600b: test %eax,%eax` | memory | 0x546056 | fwd |
| RSA CRT arms | +0x196 | je | reg/arith | `0x546034: test %eax,%eax` | memory | 0x546477 | fwd |
| RSA CRT arms | +0x1c5 | je | reg/arith | `0x546062: test %r14,%r14` | memory | 0x546070 | fwd |
| RSA CRT arms | +0x1e1 | je | reg/arith | `0x546076: or %r13b,%al` | arithmetic/control | 0x5462a2 | fwd |
| RSA CRT arms | +0x1ea | je | reg/arith | `0x546087: test %r15,%r15` | memory | 0x546958 | fwd |
| RSA CRT arms | +0x1f9 | je | reg/arith | `0x546096: test %rax,%rax` | memory | 0x546958 | fwd |
| RSA CRT arms | +0x23b | je | reg/arith | `0x5460d9: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0x24a | je | reg/arith | `0x5460e7: test %rax,%rax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0x270 | je | reg/arith | `0x54610d: test %rax,%rax` | call+memory | 0x546e53 | fwd |
| RSA CRT arms | +0x298 | je | reg/arith | `0x546136: test %eax,%eax` | call+memory | 0x546e53 | fwd |
| RSA CRT arms | +0x2ed | je | mem | `0x546184: test %al,0x38(%rsp)` | memory | 0x546203 | fwd |
| RSA CRT arms | +0x2f8 | je | reg/arith | `0x546195: test %rax,%rax` | memory | 0x546958 | fwd |
| RSA CRT arms | +0x31e | je | reg/arith | `0x5461bb: test %rax,%rax` | call+memory | 0x546852 | fwd |
| RSA CRT arms | +0x35d | je | reg/arith | `0x5461f5: test %ebp,%ebp` | arithmetic/control | 0x54695b | fwd |
| RSA CRT arms | +0x367 | jle | reg/arith | `0x546205: test %ebx,%ebx` | memory | 0x5466be | fwd |
| RSA CRT arms | +0x380 | jne | reg/arith | `0x546217: test %r15b,%r15b` | call+memory | 0x5466c8 | fwd |
| RSA CRT arms | +0x3a6 | je | reg/arith | `0x54623e: test %r13,%r13` | arithmetic/control | 0x546e4e | fwd |
| RSA CRT arms | +0x3af | je | reg/arith | `0x54624c: test %rax,%rax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0x3c1 | je | reg/arith | `0x54625e: test %rax,%rax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0x3e0 | je | reg/arith | `0x54626e: test %rcx,%rcx` | memory | 0x54685f | fwd |
| RSA CRT arms | +0x3f0 | je | mem | `0x546286: cmpq $0x0,0x10(%rcx)` | memory | 0x546869 | fwd |
| RSA CRT arms | +0x429 | je | reg/arith | `0x5462c7: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x447 | je | reg/arith | `0x5462e5: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x471 | je | reg/arith | `0x54630f: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x48f | je | reg/arith | `0x54632d: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x4c8 | je | reg/arith | `0x546366: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x4ea | je | reg/arith | `0x546388: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x503 | je | reg/arith | `0x5463a1: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x516 | je | reg/arith | `0x5463a9: test %rbx,%rbx` | memory | 0x5463f4 | fwd |
| RSA CRT arms | +0x51c | je | mem | `0x5463b8: cmpl $0x0,0x18(%rbx)` | memory | 0x5463f4 | fwd |
| RSA CRT arms | +0x530 | je | reg/arith | `0x5463ce: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x53a | je | mem | `0x5463d6: cmpl $0x0,0x18(%rbx)` | memory | 0x5463f4 | fwd |
| RSA CRT arms | +0x54e | je | reg/arith | `0x5463ec: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x56c | je | reg/arith | `0x54640a: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x58e | je | reg/arith | `0x54642c: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x5b0 | je | reg/arith | `0x546449: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x5ea | je | reg/arith | `0x546487: test %r15,%r15` | memory | 0x546495 | fwd |
| RSA CRT arms | +0x5fa | jne | reg/arith | `0x546495: test %bl,%bl` | memory | 0x546548 | fwd |
| RSA CRT arms | +0x625 | jne | reg/arith | `0x5464c2: test %rax,%rax` | arithmetic/control | 0x546550 | fwd |
| RSA CRT arms | +0x62e | je | reg/arith | `0x5464cb: test %r15,%r15` | memory | 0x5464d9 | fwd |
| RSA CRT arms | +0x646 | je | reg/arith | `0x5464e3: test %rax,%rax` | arithmetic/control | 0x5464ec | fwd |
| RSA CRT arms | +0x66a | je | reg/arith | `0x546508: test %eax,%eax` | memory | 0x546523 | fwd |
| RSA CRT arms | +0x696 | je | reg/arith | `0x546533: test %r15,%r15` | memory | 0x546541 | fwd |
| RSA CRT arms | +0x6a6 | je | reg/arith | `0x546541: test %bl,%bl` | arithmetic/control | 0x546550 | fwd |
| RSA CRT arms | +0x6c1 | je | reg/arith | `0x54655a: test %ebx,%ebx` | memory | 0x54664b | fwd |
| RSA CRT arms | +0x6eb | jne | reg/arith | `0x546589: test %bl,%bl` | arithmetic/control | 0x5466b1 | fwd |
| RSA CRT arms | +0x6f7 | je | reg/arith | `0x546594: cmp %r14,%r13` | memory | 0x54664b | fwd |
| RSA CRT arms | +0x72b | jne | reg/arith | `0x5465c8: test %rax,%rax` | arithmetic/control | 0x546591 | back |
| RSA CRT arms | +0x730 | je | reg/arith | `0x5465cd: test %r15,%r15` | memory | 0x5465db | fwd |
| RSA CRT arms | +0x742 | je | reg/arith | `0x5465df: test %rax,%rax` | arithmetic/control | 0x5465ed | fwd |
| RSA CRT arms | +0x749 | jne | reg/arith | `0x5465e6: test %r15,%r15` | arithmetic/control | 0x546580 | back |
| RSA CRT arms | +0x764 | je | reg/arith | `0x546602: test %eax,%eax` | memory | 0x546628 | fwd |
| RSA CRT arms | +0x77d | jne | reg/arith | `0x54661a: test %r15,%r15` | arithmetic/control | 0x546580 | back |
| RSA CRT arms | +0x7a0 | jne | reg/arith | `0x54663d: test %r15,%r15` | arithmetic/control | 0x546580 | back |
| RSA CRT arms | +0x7bb | jne | reg/arith | `0x546659: test %ebx,%ebx` | memory | 0x5466a4 | fwd |
| RSA CRT arms | +0x7d4 | jne | mem | `0x546665: cmp 0x3a2b14(%rip),%rax        # 8e9180 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x361e70>` | call+memory | 0x545f3e | back |
| RSA CRT arms | +0x830 | je | reg/arith | `0x5466cd: test %al,%r14b` | memory | 0x54694f | fwd |
| RSA CRT arms | +0x865 | je | reg/arith | `0x546703: test %eax,%eax` | arithmetic/control | 0x54695b | fwd |
| RSA CRT arms | +0x86e | je | reg/arith | `0x54670b: test %rbx,%rbx` | memory | 0x54672e | fwd |
| RSA CRT arms | +0x874 | je | mem | `0x546710: cmpl $0x0,0x18(%rbx)` | memory | 0x54672e | fwd |
| RSA CRT arms | +0x888 | je | reg/arith | `0x546726: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x8a5 | je | reg/arith | `0x546743: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x8b4 | je | reg/arith | `0x546751: test %rax,%rax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x8ff | je | reg/arith | `0x54679d: test %ebp,%ebp` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x90d | je | reg/arith | `0x5467a5: test %rbx,%rbx` | memory | 0x5467cd | fwd |
| RSA CRT arms | +0x913 | je | mem | `0x5467af: cmpl $0x0,0x18(%rbx)` | memory | 0x5467cd | fwd |
| RSA CRT arms | +0x927 | je | reg/arith | `0x5467c5: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x947 | je | reg/arith | `0x5467e5: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x960 | je | reg/arith | `0x5467fe: test %eax,%eax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x96b | jle | mem | `0x546806: cmpl $0x0,0x28(%rsp)` | memory | 0x546baf | fwd |
| RSA CRT arms | +0x97f | je | reg/arith | `0x54681c: test %rax,%rax` | memory | 0x54695b | fwd |
| RSA CRT arms | +0x995 | je | reg/arith | `0x546832: test %rax,%rax` | memory | 0x546abc | fwd |
| RSA CRT arms | +0x9a0 | je | mem | `0x54683b: cmpq $0x0,0x10(%rax)` | memory | 0x546abc | fwd |
| RSA CRT arms | +0xa0f | je | reg/arith | `0x5468ad: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xa25 | je | reg/arith | `0x5468c2: test %rax,%rax` | call+memory | 0x546e4e | fwd |
| RSA CRT arms | +0xa48 | je | reg/arith | `0x5468e6: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xa53 | jne | mem | `0x5468ee: cmpl $0x1,0x28(%rsp)` | call+memory | 0x5469e7 | fwd |
| RSA CRT arms | +0xaa9 | jne | reg/arith | `0x546946: test %al,%r14b` | arithmetic/control | 0x5466d6 | back |
| RSA CRT arms | +0xab2 | je | reg/arith | `0x54694f: test %r15b,%r15b` | arithmetic/control | 0x546baf | fwd |
| RSA CRT arms | +0xabe | je | reg/arith | `0x54695b: test %r12,%r12` | memory | 0x5469d5 | fwd |
| RSA CRT arms | +0xae4 | je | reg/arith | `0x546981: test %rsi,%rsi` | memory | 0x5469b3 | fwd |
| RSA CRT arms | +0xb1b | je | reg/arith | `0x5469b8: test %rax,%rax` | memory | 0x5469d5 | fwd |
| RSA CRT arms | +0xb53 | je | reg/arith | `0x5469f0: test %rax,%rax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xb6d | je | reg/arith | `0x546a0a: test %rax,%rax` | memory | 0x546a20 | fwd |
| RSA CRT arms | +0xb74 | jb | mem | `0x546a0f: cmpq $0x2,0x10(%rax)` | memory | 0x546a20 | fwd |
| RSA CRT arms | +0xbbf | je | reg/arith | `0x546a5d: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xbd5 | je | reg/arith | `0x546a72: test %rax,%rax` | call+memory | 0x546e4e | fwd |
| RSA CRT arms | +0xbf8 | je | reg/arith | `0x546a96: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xc03 | jne | mem | `0x546a9e: cmpl $0x2,0x28(%rsp)` | memory | 0x546d66 | fwd |
| RSA CRT arms | +0xc36 | je | reg/arith | `0x546ad4: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xc53 | je | reg/arith | `0x546af1: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xc8a | je | reg/arith | `0x546b28: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xc96 | je | mem | `0x546b30: cmpq $0x0,0x8(%rsp)` | memory | 0x546b5c | fwd |
| RSA CRT arms | +0xca1 | je | mem | `0x546b3d: cmpl $0x0,0x18(%rax)` | memory | 0x546b5c | fwd |
| RSA CRT arms | +0xcb6 | je | reg/arith | `0x546b54: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xcd3 | je | reg/arith | `0x546b71: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xcee | je | reg/arith | `0x546b8c: test %eax,%eax` | memory | 0x546e66 | fwd |
| RSA CRT arms | +0xcf9 | jne | mem | `0x546b94: cmpl $0x1,0x28(%rsp)` | memory | 0x546e7e | fwd |
| RSA CRT arms | +0xd16 | je | reg/arith | `0x546bb3: test %rdx,%rdx` | memory | 0x546d45 | fwd |
| RSA CRT arms | +0xd23 | je | reg/arith | `0x546bc0: test %rcx,%rcx` | memory | 0x546d45 | fwd |
| RSA CRT arms | +0xd38 | je | mem | `0x546bd1: cmp 0x3a25a8(%rip),%rax        # 8e9180 <BN_mod_exp_mont@@OPENSSL_3.0.0+0x361e70>` | memory | 0x546bfb | fwd |
| RSA CRT arms | +0xd47 | je | reg/arith | `0x546bda: test %rax,%rax` | call+memory | 0x546958 | back |
| RSA CRT arms | +0xd7a | je | reg/arith | `0x546c18: test %eax,%eax` | memory | 0x54695b | back |
| RSA CRT arms | +0xd95 | je | reg/arith | `0x546c33: test %eax,%eax` | memory | 0x54695b | back |
| RSA CRT arms | +0xdb6 | je | reg/arith | `0x546c53: cmp %rdx,%rcx` | memory | 0x546d45 | fwd |
| RSA CRT arms | +0xdc5 | je | mem | `0x546c5c: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x546c53 | back |
| RSA CRT arms | +0xde9 | je | reg/arith | `0x546c87: test %eax,%eax` | memory | 0x546d50 | fwd |
| RSA CRT arms | +0xdf8 | je | mem | `0x546c94: cmpl $0x0,0x18(%rax)` | memory | 0x546cb7 | fwd |
| RSA CRT arms | +0xe11 | je | reg/arith | `0x546caf: test %eax,%eax` | memory | 0x54695b | back |
| RSA CRT arms | +0xe2d | je | reg/arith | `0x546cca: cmp %rdx,%rcx` | memory | 0x546d58 | fwd |
| RSA CRT arms | +0xe3c | je | mem | `0x546cd3: cmpq $0x0,(%rax,%rdx,1)` | memory | 0x546cca | back |
| RSA CRT arms | +0xe4c | je | reg/arith | `0x546ce9: test %rax,%rax` | memory | 0x546d9f | fwd |
| RSA CRT arms | +0xe71 | je | reg/arith | `0x546d0e: test %rax,%rax` | call+memory | 0x546e76 | fwd |
| RSA CRT arms | +0xed7 | je | reg/arith | `0x546d74: test %rax,%rax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xeec | je | reg/arith | `0x546d89: test %rax,%rax` | memory | 0x546daa | fwd |
| RSA CRT arms | +0xef3 | jb | mem | `0x546d8e: cmpq $0x3,0x10(%rax)` | memory | 0x546daa | fwd |
| RSA CRT arms | +0xf49 | je | reg/arith | `0x546de7: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xf5b | je | reg/arith | `0x546df8: test %rax,%rax` | call+memory | 0x546e4e | fwd |
| RSA CRT arms | +0xf7a | je | reg/arith | `0x546e18: test %eax,%eax` | memory | 0x546e4e | fwd |
| RSA CRT arms | +0xf86 | je | mem | `0x546e1c: cmpl $0x3,0x28(%rsp)` | memory | 0x54690b | back |
| RSA CRT arms | +0xff0 | je | reg/arith | `0x546e8d: test %rax,%rax` | memory | 0x546ea3 | fwd |
| RSA CRT arms | +0xff7 | jb | mem | `0x546e92: cmpq $0x2,0x10(%rax)` | memory | 0x546ea3 | fwd |
| RSA CRT arms | +0x101d | je | reg/arith | `0x546ebb: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x1036 | je | reg/arith | `0x546ed4: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x1069 | je | reg/arith | `0x546f07: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x1075 | je | mem | `0x546f0f: cmpq $0x0,0x8(%rsp)` | memory | 0x546f3b | fwd |
| RSA CRT arms | +0x1080 | je | mem | `0x546f1c: cmpl $0x0,0x18(%rax)` | memory | 0x546f3b | fwd |
| RSA CRT arms | +0x1095 | je | reg/arith | `0x546f33: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x10b2 | je | reg/arith | `0x546f50: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x10cd | je | reg/arith | `0x546f6b: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x10d8 | je | mem | `0x546f73: cmpl $0x2,0x28(%rsp)` | memory | 0x546b9f | back |
| RSA CRT arms | +0x10f0 | je | reg/arith | `0x546f8d: test %rax,%rax` | memory | 0x546fa3 | fwd |
| RSA CRT arms | +0x10f7 | jb | mem | `0x546f92: cmpq $0x3,0x10(%rax)` | memory | 0x546fa3 | fwd |
| RSA CRT arms | +0x111d | je | reg/arith | `0x546fbb: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x113a | je | reg/arith | `0x546fd8: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x1171 | je | reg/arith | `0x54700f: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x117d | je | mem | `0x547017: cmpq $0x0,0x8(%rsp)` | memory | 0x547043 | fwd |
| RSA CRT arms | +0x1188 | je | mem | `0x547024: cmpl $0x0,0x18(%rax)` | memory | 0x547043 | fwd |
| RSA CRT arms | +0x119d | je | reg/arith | `0x54703b: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x11ba | je | reg/arith | `0x547058: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x11d5 | je | reg/arith | `0x547073: test %eax,%eax` | memory | 0x546e66 | back |
| RSA CRT arms | +0x11e0 | je | mem | `0x54707b: cmpl $0x3,0x28(%rsp)` | memory | 0x546b9f | back |
| P-256 Montgomery reduction | +0x2ed | je | reg/arith | `0x4f2dea: test %r8,%r8` | memory | 0x4f2f1b | fwd |
| P-256 Montgomery reduction | +0x415 | jne | reg/arith | `0x4f2f12: dec %r8` | memory | 0x4f2e00 | back |
| DH key agreement (driver) | +0x26 | jle | reg/arith | `0x53ce91: cmp $0x2710,%eax` | memory | 0x53cea1 | fwd |
| DH key agreement (driver) | +0x38 | je | reg/arith | `0x53cea5: test %rdi,%rdi` | memory | 0x53cecd | fwd |
| DH key agreement (driver) | +0x45 | jle | reg/arith | `0x53ceb0: cmp $0x2710,%eax` | call+memory | 0x53cecd | fwd |
| DH key agreement (driver) | +0x6c | jge | reg/arith | `0x53ced7: cmp $0x200,%eax` | call+memory | 0x53cef1 | fwd |
| DH key agreement (driver) | +0x96 | je | reg/arith | `0x53cf03: test %rax,%rax` | memory | 0x53d2ed | fwd |
| DH key agreement (driver) | +0xc3 | je | reg/arith | `0x53cf30: test %rax,%rax` | memory | 0x53d275 | fwd |
| DH key agreement (driver) | +0xd1 | je | mem | `0x53cf3c: cmpq $0x0,0x78(%r13)` | memory | 0x53cf54 | fwd |
| DH key agreement (driver) | +0xdb | jne | mem | `0x53cf43: testb $0x1,0x80(%r13)` | arithmetic/control | 0x53cf86 | fwd |
| DH key agreement (driver) | +0xf6 | je | reg/arith | `0x53cf63: test %rdx,%rdx` | memory | 0x53d260 | fwd |
| DH key agreement (driver) | +0x109 | jae | reg/arith | `0x53cf75: cmp $0x8,%rdx` | arithmetic/control | 0x53d002 | fwd |
| DH key agreement (driver) | +0x12b | jne | reg/arith | `0x53cf98: test %rdx,%rdx` | memory | 0x53d0ac | fwd |
| DH key agreement (driver) | +0x13e | je | reg/arith | `0x53cfa1: test %rdi,%rdi` | memory | 0x53cfc0 | fwd |
| DH key agreement (driver) | +0x15a | jne | reg/arith | `0x53cfc7: test %rdx,%rdx` | memory | 0x53d097 | fwd |
| DH key agreement (driver) | +0x17b | je | reg/arith | `0x53cfe9: test %eax,%eax` | memory | 0x53d085 | fwd |
| DH key agreement (driver) | +0x1ee | jne | reg/arith | `0x53d05b: cmp %rsi,%rdx` | arithmetic/control | 0x53d010 | back |
| DH key agreement (driver) | +0x1f3 | je | reg/arith | `0x53d060: test %rax,%rax` | memory | 0x53d260 | fwd |
| DH key agreement (driver) | +0x20e | jne | reg/arith | `0x53d07b: cmp %rdx,%rax` | arithmetic/control | 0x53d070 | back |
| DH key agreement (driver) | +0x22a | je | reg/arith | `0x53d097: test %rdi,%rdi` | memory | 0x53d0ac | fwd |
| DH key agreement (driver) | +0x243 | je | reg/arith | `0x53d0b0: test %rax,%rax` | memory | 0x53d0b9 | fwd |
| DH key agreement (driver) | +0x24c | je | reg/arith | `0x53d0b9: test %rdx,%rdx` | memory | 0x53d197 | fwd |
| DH key agreement (driver) | +0x261 | je | reg/arith | `0x53d0ce: test %rax,%rax` | memory | 0x53d1bc | fwd |
| DH key agreement (driver) | +0x26e | je | reg/arith | `0x53d0db: test %rax,%rax` | call+memory | 0x53d1bc | fwd |
| DH key agreement (driver) | +0x290 | je | reg/arith | `0x53d0fe: test %eax,%eax` | memory | 0x53d1a7 | fwd |
| DH key agreement (driver) | +0x2b2 | je | reg/arith | `0x53d11f: test %rax,%rax` | memory | 0x53d1b7 | fwd |
| DH key agreement (driver) | +0x2c8 | je | reg/arith | `0x53d136: test %eax,%eax` | memory | 0x53d1b0 | fwd |
| DH key agreement (driver) | +0x2de | jle | reg/arith | `0x53d14c: test %eax,%eax` | memory | 0x53d1b0 | fwd |
| DH key agreement (driver) | +0x2f7 | je | reg/arith | `0x53d15e: test %eax,%eax` | memory | 0x53d1b7 | fwd |
| DH key agreement (driver) | +0x306 | jo | reg/arith | `0x53d173: add $0x7,%eax` | memory | 0x53d2fe | fwd |
| DH key agreement (driver) | +0x352 | je | reg/arith | `0x53d1bf: test %rdx,%rdx` | memory | 0x53d260 | fwd |
| DH key agreement (driver) | +0x365 | jae | reg/arith | `0x53d1d1: cmp $0x8,%rdx` | arithmetic/control | 0x53d1db | fwd |
| DH key agreement (driver) | +0x3ce | jne | reg/arith | `0x53d23b: cmp %rsi,%rdx` | arithmetic/control | 0x53d1f0 | back |
| DH key agreement (driver) | +0x3d3 | je | reg/arith | `0x53d240: test %rax,%rax` | memory | 0x53d260 | fwd |
| DH key agreement (driver) | +0x3ee | jne | reg/arith | `0x53d25b: cmp %rdx,%rax` | memory | 0x53d250 | back |
| DH key agreement (driver) | +0x427 | je | reg/arith | `0x53d294: test %rsi,%rsi` | memory | 0x53d2c6 | fwd |
| DH key agreement (driver) | +0x45d | je | reg/arith | `0x53d2ca: test %rax,%rax` | memory | 0x53d2e4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x39 | je | reg/arith | `0x53e426: test %rax,%rax` | memory | 0x53e67d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x53 | je | reg/arith | `0x53e440: cmp %rsi,%rdx` | memory | 0x53e67d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x62 | je | mem | `0x53e449: cmpq $0x0,(%rcx,%rsi,1)` | memory | 0x53e440 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x6b | je | reg/arith | `0x53e458: test %rdx,%rdx` | memory | 0x53e67d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x83 | je | reg/arith | `0x53e470: cmp %rsi,%rdx` | memory | 0x53e67d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x92 | je | mem | `0x53e479: cmpq $0x0,(%rcx,%rsi,1)` | arithmetic/control | 0x53e470 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x97 | je | reg/arith | `0x53e484: cmp %rax,%r12` | arithmetic/control | 0x53e648 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xab | je | reg/arith | `0x53e499: test %dl,%cl` | memory | 0x53e648 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb9 | je | reg/arith | `0x53e4a6: test %r13,%r13` | call | 0x53e62e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc9 | je | reg/arith | `0x53e4b7: test %al,%al` | memory | 0x53e62e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd5 | jne | mem | `0x53e4bf: cmpl $0x0,0x18(%r12)` | memory | 0x53e62e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe4 | ja | reg/arith | `0x53e4d0: cmp $0x4,%rdx` | memory | 0x53e62e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x235 | je | reg/arith | `0x53e623: test %al,%al` | call | 0x53f714 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x262 | jne | reg/arith | `0x53e64f: or %r12,%rcx` | memory | 0x53e67d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x26f | je | reg/arith | `0x53e65c: cmp %rax,%rdx` | call+memory | 0x53e737 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x290 | je | reg/arith | `0x53e67d: test %r12,%r12` | memory | 0x53e737 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2a5 | je | reg/arith | `0x53e692: test %rcx,%rcx` | memory | 0x53e76a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2bf | je | reg/arith | `0x53e6ac: test %rax,%rax` | memory | 0x53e7d5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2ca | je | mem | `0x53e6b5: cmpq $0x0,0x10(%rax)` | memory | 0x53e7d5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2e2 | je | reg/arith | `0x53e6cf: test %rax,%rax` | memory | 0x53e77d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x2fa | jne | mem | `0x53e6e7: cmp (%rdx),%rcx` | memory | 0x53e784 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x312 | je | reg/arith | `0x53e700: test %esi,%esi` | memory | 0x53e7b8 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x327 | je | reg/arith | `0x53e714: test %r8d,%r8d` | arithmetic/control | 0x53e71e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x32c | jne | reg/arith | `0x53e719: cmp %r8d,%esi` | memory | 0x53e784 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x331 | jne | mem | `0x53e71e: cmp (%rdx),%rcx` | memory | 0x53e784 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x338 | je | reg/arith | `0x53e726: test %ecx,%ecx` | arithmetic/control | 0x53e7bd | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x340 | jne | reg/arith | `0x53e72e: cmp %ecx,%esi` | arithmetic/control | 0x53e784 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x3cb | jne | mem | `0x53e7b8: cmp (%rdx),%rcx` | call+memory | 0x53e784 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x3df | je | reg/arith | `0x53e7cd: test %eax,%eax` | memory | 0x53f177 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x434 | jb | reg/arith | `0x53e821: add %r13,%rdi` | call+memory | 0x53fcb5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x48b | je | reg/arith | `0x53e877: cmp $0xffffffffffffffff,%r12` | call+memory | 0x53fcbe | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4ca | je | reg/arith | `0x53e8b7: test %r15,%r15` | memory | 0x53eae9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4e7 | je | mem | `0x53e8c7: cmpq $0x0,0x10(%rsp)` | arithmetic/control | 0x53ebb0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4f0 | je | reg/arith | `0x53e8dd: test %r13,%r13` | arithmetic/control | 0x53ebb0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x4f9 | je | reg/arith | `0x53e8e6: test %r14,%r14` | memory | 0x53ebb0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x50c | jb | mem | `0x53e8f7: add 0x58(%rsp),%r12` | memory | 0x53fcc7 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x524 | je | unknown | `?` | memory | 0x53edb5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x55a | jae | mem | `0x53e945: cmp 0x58(%rsp),%rbx` | memory | 0x53e950 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x570 | ja | reg/arith | `0x53e95b: cmp $0x7cf,%eax` | arithmetic/control | 0x53e990 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x57c | ja | reg/arith | `0x53e967: cmp $0x31f,%eax` | arithmetic/control | 0x53e990 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x588 | ja | reg/arith | `0x53e973: cmp $0x12b,%eax` | arithmetic/control | 0x53e990 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x592 | ja | reg/arith | `0x53e97f: cmp $0x45,%eax` | memory | 0x53e990 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5bb | jb | mem | `0x53e9a3: add %rax,0x90(%rsp)` | memory | 0x53fcdc | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x5d4 | jae | mem | `0x53e9bf: cmp 0x58(%rsp),%rbx` | call+memory | 0x53e9cf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x605 | je | reg/arith | `0x53e9f2: test %rax,%rax` | memory | 0x53eddf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x629 | jne | reg/arith | `0x53ea0c: dec %r12` | memory | 0x53e940 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x63a | je | reg/arith | `0x53ea27: test %rbx,%rbx` | memory | 0x53edd5 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x64d | je | reg/arith | `0x53ea35: test %rax,%rax` | memory | 0x53ef1a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x664 | je | mem | `0x53ea4f: cmpb $0x0,0x30(%rsp)` | call+memory | 0x53ef39 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x696 | je | reg/arith | `0x53ea83: test %rax,%rax` | memory | 0x53f478 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6a7 | jbe | reg/arith | `0x53ea94: cmp %r14,%rcx` | memory | 0x53f129 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6bb | jo | reg/arith | `0x53eaa8: mul %rsi` | memory | 0x53fce9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6cd | jae | reg/arith | `0x53eaba: cmp %rax,%rcx` | arithmetic/control | 0x53f224 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6d6 | je | reg/arith | `0x53eac3: test %rsi,%rsi` | arithmetic/control | 0x53fcfb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6e6 | je | reg/arith | `0x53ead2: shr $0x20,%rax` | division | 0x53f1bd | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x6ff | je | mem | `0x53eae9: cmpq $0x0,0x10(%rsp)` | call+memory | 0x53eb47 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x717 | je | mem | `0x53eafe: cmpq $0x0,0xa0(%rsp)` | memory | 0x53eb1f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x728 | je | mem | `0x53eb11: cmp 0x3ab598(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53eb1f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x72d | jne | reg/arith | `0x53eb1a: test %rax,%rax` | call+memory | 0x53eb34 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x75a | je | reg/arith | `0x53eb47: test %r13,%r13` | call+memory | 0x53eba0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x772 | je | mem | `0x53eb59: cmpq $0x0,0xa0(%rsp)` | memory | 0x53eb7a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x783 | je | mem | `0x53eb6c: cmp 0x3ab53d(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53eb7a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x788 | jne | reg/arith | `0x53eb75: test %rax,%rax` | call+memory | 0x53eb8f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7b5 | jne | reg/arith | `0x53eba2: test %r14,%r14` | arithmetic/control | 0x53ed5c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7c6 | je | mem | `0x53ebb0: cmpq $0x0,0x10(%rsp)` | call+memory | 0x53ec0e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7de | je | mem | `0x53ebc5: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ebe6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7ef | je | mem | `0x53ebd8: cmp 0x3ab4d1(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ebe6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x7f4 | jne | reg/arith | `0x53ebe1: test %rax,%rax` | call+memory | 0x53ebfb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x821 | je | reg/arith | `0x53ec0e: test %r13,%r13` | call+memory | 0x53ec67 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x839 | je | mem | `0x53ec20: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ec41 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x84a | je | mem | `0x53ec33: cmp 0x3ab476(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ec41 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x84f | jne | reg/arith | `0x53ec3c: test %rax,%rax` | call+memory | 0x53ec56 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x87d | je | reg/arith | `0x53ec6a: test %rbx,%rbx` | memory | 0x53ecf6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8dd | je | reg/arith | `0x53ecca: test %rbx,%rbx` | call | 0x53ecf6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x8f0 | je | mem | `0x53ecd7: cmpq $0x0,0xa0(%rsp)` | memory | 0x53eca0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x8fd | je | reg/arith | `0x53ecea: cmp %r13,%rax` | arithmetic/control | 0x53eca0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x902 | jne | reg/arith | `0x53ecef: test %rax,%rax` | arithmetic/control | 0x53ecb5 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x91c | je | mem | `0x53ed03: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ed24 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x92d | je | mem | `0x53ed16: cmp 0x3ab393(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ed24 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x932 | jne | reg/arith | `0x53ed1f: test %rax,%rax` | call+memory | 0x53ed39 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x966 | je | reg/arith | `0x53ed53: test %r14,%r14` | call+memory | 0x53f4b3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x982 | je | mem | `0x53ed69: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ed8a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x993 | je | mem | `0x53ed7c: cmp 0x3ab32d(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ed8a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x998 | jne | reg/arith | `0x53ed85: test %rax,%rax` | call+memory | 0x53ed9f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x9df | jne | reg/arith | `0x53edcc: test %rbx,%rbx` | memory | 0x53ea30 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xa05 | je | mem | `0x53edec: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ee0d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa16 | je | mem | `0x53edff: cmp 0x3ab2aa(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ee0d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa1b | jne | reg/arith | `0x53ee08: test %rax,%rax` | call+memory | 0x53ee22 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa65 | je | mem | `0x53ee42: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ee6d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa76 | je | mem | `0x53ee5f: cmp 0x3ab24a(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ee6d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xa7b | jne | reg/arith | `0x53ee68: test %rax,%rax` | call+memory | 0x53ee82 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xaa6 | je | reg/arith | `0x53ee93: test %rbx,%rbx` | memory | 0x53f076 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xafd | je | reg/arith | `0x53eeea: test %rbx,%rbx` | call | 0x53f076 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb14 | je | mem | `0x53eefb: cmpq $0x0,0xa0(%rsp)` | memory | 0x53eec0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb21 | je | reg/arith | `0x53ef0e: cmp %r13,%rax` | arithmetic/control | 0x53eec0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb26 | jne | reg/arith | `0x53ef13: test %rax,%rax` | arithmetic/control | 0x53eed5 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xb32 | jne | mem | `0x53ef1a: cmpb $0x0,0x118(%rsp)` | call+memory | 0x53f34d | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb6b | je | mem | `0x53ef52: cmpq $0x0,0xa0(%rsp)` | memory | 0x53ef73 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb7c | je | mem | `0x53ef65: cmp 0x3ab144(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53ef73 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xb81 | jne | reg/arith | `0x53ef6e: test %rax,%rax` | call+memory | 0x53ef88 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbc6 | je | mem | `0x53efa8: cmpq $0x0,0xa0(%rsp)` | memory | 0x53efce | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbd7 | je | mem | `0x53efc0: cmp 0x3ab0e9(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53efce | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xbdc | jne | reg/arith | `0x53efc9: test %rax,%rax` | call+memory | 0x53efe3 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc07 | je | reg/arith | `0x53eff4: test %rbx,%rbx` | memory | 0x53f076 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc5d | je | reg/arith | `0x53f04a: test %rbx,%rbx` | call | 0x53f076 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xc70 | je | mem | `0x53f057: cmpq $0x0,0xa0(%rsp)` | memory | 0x53f020 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc7d | je | reg/arith | `0x53f06a: cmp %r13,%rax` | arithmetic/control | 0x53f020 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc82 | jne | reg/arith | `0x53f06f: test %rax,%rax` | arithmetic/control | 0x53f035 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xc9c | je | mem | `0x53f083: cmpq $0x0,0xa0(%rsp)` | memory | 0x53f0a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcad | je | mem | `0x53f096: cmp 0x3ab013(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53f0a4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcb2 | jne | reg/arith | `0x53f09f: test %rax,%rax` | call+memory | 0x53f0b9 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xcf7 | je | mem | `0x53f0d9: cmpq $0x0,0xa0(%rsp)` | memory | 0x53f0ff | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd08 | je | mem | `0x53f0f1: cmp 0x3aafb8(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x53f0ff | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd0d | jne | reg/arith | `0x53f0fa: test %rax,%rax` | call+memory | 0x53f114 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd42 | je | reg/arith | `0x53f12e: cmp $0xffffffffffffffff,%rdx` | memory | 0x53fcf2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xd9c | je | reg/arith | `0x53f189: test %rbx,%rbx` | memory | 0x53fd04 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xdb7 | je | reg/arith | `0x53f19b: shr $0x20,%rdx` | division | 0x53f98b | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xde4 | jbe | mem | `0x53f1d0: cmp 0x10(%rcx),%rax` | call+memory | 0x53f214 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe2e | jb | mem | `0x53f214: add 0x58(%rsp),%rax` | memory | 0x53fd63 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe41 | jae | reg/arith | `0x53f22e: cmp %rax,%rbx` | memory | 0x53f326 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe6a | jae | mem | `0x53f250: cmp 0x40(%rsp),%rbx` | memory | 0x53f288 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xe80 | jb | reg/arith | `0x53f26d: sub %rsi,%rax` | memory | 0x53fa13 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xed7 | je | reg/arith | `0x53f2c4: test %rax,%rax` | memory | 0x53f92f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xef1 | je | mem | `0x53f2dd: cmpq $0x0,(%r14)` | memory | 0x53f95f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf2e | jne | mem | `0x53f319: cmp %rbx,0x60(%rsp)` | arithmetic/control | 0x53f250 | back |
| EC wNAF multiply (verification / public-scalar core) | +0xf6e | je | reg/arith | `0x53f35a: cmp $0xffffffffffffffff,%rbx` | memory | 0x53fcd0 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xf92 | je | reg/arith | `0x53f37f: test %rax,%rax` | memory | 0x53f478 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xfb3 | je | reg/arith | `0x53f3a0: test %r14,%r14` | memory | 0x53f43e | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0xff4 | je | reg/arith | `0x53f3e1: test %rcx,%rcx` | memory | 0x53fd28 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1004 | ja | reg/arith | `0x53f3f0: cmp $0x40,%rcx` | arithmetic/control | 0x53fd44 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1015 | jne | reg/arith | `0x53f402: test %rax,%rax` | call+memory | 0x53f431 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1025 | je | reg/arith | `0x53f412: test %rax,%rax` | memory | 0x53f491 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x103a | jne | reg/arith | `0x53f427: test %rcx,%rcx` | arithmetic/control | 0x53f3f0 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x104c | jne | reg/arith | `0x53f434: cmp %r14,%r15` | memory | 0x53f3d3 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1062 | je | reg/arith | `0x53f44f: cmp %rax,%rbx` | call+memory | 0x53f4c4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x10e2 | je | reg/arith | `0x53f4cf: test %rax,%rax` | memory | 0x53f674 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x10f0 | je | reg/arith | `0x53f4dd: test %r14,%r14` | memory | 0x53f68c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x111c | je | reg/arith | `0x53f509: cmp %r14,%r15` | memory | 0x53f68c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x112f | jae | mem | `0x53f51a: cmp 0x58(%rsp),%r15` | memory | 0x53f52f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x114f | je | reg/arith | `0x53f53d: test %eax,%eax` | memory | 0x53f6ee | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x115f | jbe | mem | `0x53f54a: cmpq $0x1,(%rax,%r15,8)` | memory | 0x53f506 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x117f | je | reg/arith | `0x53f56d: test %eax,%eax` | memory | 0x53f6ee | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1191 | je | reg/arith | `0x53f57e: test %rcx,%rcx` | arithmetic/control | 0x53fd28 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11a0 | ja | reg/arith | `0x53f58c: cmp $0x40,%rcx` | arithmetic/control | 0x53fd44 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11b1 | jne | reg/arith | `0x53f59e: test %rax,%rax` | memory | 0x53f506 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x11c9 | je | reg/arith | `0x53f5b6: test %rax,%rax` | memory | 0x53fa5c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11db | jne | mem | `0x53f5c8: cmp (%rsi),%r9` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11f0 | je | reg/arith | `0x53f5de: test %edi,%edi` | memory | 0x53f630 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11f9 | je | reg/arith | `0x53f5e6: test %r8d,%r8d` | arithmetic/control | 0x53f5f4 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x11fe | jne | reg/arith | `0x53f5eb: cmp %r8d,%edi` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1207 | jne | mem | `0x53f5f4: cmp (%rdx),%r9` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1214 | je | reg/arith | `0x53f601: test %r8d,%r8d` | arithmetic/control | 0x53f60f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1219 | jne | reg/arith | `0x53f606: cmp %r8d,%edi` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1227 | jne | mem | `0x53f614: cmp (%rcx),%r9` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1234 | je | reg/arith | `0x53f621: test %r8d,%r8d` | arithmetic/control | 0x53f647 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1239 | je | reg/arith | `0x53f626: cmp %r8d,%edi` | arithmetic/control | 0x53f647 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1243 | jne | mem | `0x53f630: cmp (%rdx),%r9` | memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1251 | jne | mem | `0x53f63e: cmp (%rcx),%r9` | call+memory | 0x53f6e2 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1264 | je | reg/arith | `0x53f652: test %eax,%eax` | memory | 0x53f6ee | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1279 | jne | reg/arith | `0x53f666: test %rcx,%rcx` | arithmetic/control | 0x53f58c | back |
| EC wNAF multiply (verification / public-scalar core) | +0x12ae | je | reg/arith | `0x53f69b: test %rax,%rax` | call+memory | 0x53f6ee | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x12cb | je | reg/arith | `0x53f6b4: test %eax,%eax` | memory | 0x53f6ce | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x12d8 | jbe | reg/arith | `0x53f6c2: cmp $0x7fffffff,%rax` | memory | 0x53fa68 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x13d4 | jne | reg/arith | `0x53f7c2: test %eax,%eax` | call+memory | 0x53fc9f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1431 | je | reg/arith | `0x53f81e: test %rdi,%rdi` | memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x143c | je | mem | `0x53f827: cmpq $0x0,0x18(%r13)` | memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1447 | je | mem | `0x53f832: cmpq $0x0,0x20(%r13)` | call+memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1461 | je | reg/arith | `0x53f84f: test %al,%al` | call+memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x147b | je | reg/arith | `0x53f869: test %al,%al` | call+memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1495 | je | reg/arith | `0x53f883: test %al,%al` | call+memory | 0x53f8c6 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15aa | je | reg/arith | `0x53f996: cmp $0xffffffffffffffff,%rdi` | memory | 0x53fd13 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15c9 | jb | reg/arith | `0x53f9b5: sub $0x1,%rcx` | arithmetic/control | 0x53fd1c | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15d3 | jae | reg/arith | `0x53f9bf: cmp $0x41,%rdx` | memory | 0x53fd35 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15ec | jo | reg/arith | `0x53f9d9: mul %rdx` | memory | 0x53fd54 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x15fb | jne | mem | `0x53f9e7: cmp %rax,0x28(%rcx)` | memory | 0x53fa07 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x167b | je | reg/arith | `0x53fa68: test %rax,%rax` | memory | 0x53fd6f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16a8 | jle | mem | `0x53fa86: cmpl $0x1,0x90(%rsp)` | memory | 0x53fc1a | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16b5 | jne | reg/arith | `0x53faa3: test %edx,%edx` | memory | 0x53facf | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x16d9 | je | reg/arith | `0x53fac7: test %eax,%eax` | memory | 0x53f6ce | back |
| EC wNAF multiply (verification / public-scalar core) | +0x16f3 | je | reg/arith | `0x53fadb: test %rcx,%rcx` | arithmetic/control | 0x53fa86 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x171d | je | reg/arith | `0x53fb06: test %eax,%eax` | arithmetic/control | 0x53f6ee | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1729 | je | reg/arith | `0x53fb16: cmp %r15,%rcx` | memory | 0x53fa86 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1738 | jbe | mem | `0x53fb24: cmp %r14,(%rax,%r15,8)` | memory | 0x53fb13 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x174a | je | reg/arith | `0x53fb38: test %ebx,%ebx` | memory | 0x53fb13 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x1755 | je | mem | `0x53fb41: cmp %eax,0x58(%rsp)` | arithmetic/control | 0x53fb84 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1759 | jne | reg/arith | `0x53fb47: test %edx,%edx` | memory | 0x53fb75 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x177f | je | reg/arith | `0x53fb6d: test %eax,%eax` | memory | 0x53f6ee | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17ad | je | reg/arith | `0x53fb9b: test %edx,%edx` | memory | 0x53faed | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17c3 | je | reg/arith | `0x53fbb1: test %eax,%eax` | memory | 0x53f6ee | back |
| EC wNAF multiply (verification / public-scalar core) | +0x17dd | je | reg/arith | `0x53fbca: test %rax,%rax` | call+memory | 0x53fbeb | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x17f3 | jne | reg/arith | `0x53fbdc: test %eax,%eax` | arithmetic/control | 0x53fb13 | back |
| EC wNAF multiply (verification / public-scalar core) | +0x182c | je | reg/arith | `0x53fc1a: test %edx,%edx` | memory | 0x53fc30 | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x1845 | je | mem | `0x53fc30: cmpl $0x0,0x58(%rsp)` | memory | 0x53fc4f | fwd |
| EC wNAF multiply (verification / public-scalar core) | +0x185d | je | reg/arith | `0x53fc4b: test %eax,%eax` | call+memory | 0x53fc7c | fwd |
| ML-KEM decapsulation (provider driver) | +0x27 | je | mem | `0x27c7c2: cmpq $0x0,0x50(%rcx)` | memory | 0x27c93f | fwd |
| ML-KEM decapsulation (provider driver) | +0x36 | je | reg/arith | `0x27c7d3: test %rsi,%rsi` | memory | 0x27c929 | fwd |
| ML-KEM decapsulation (provider driver) | +0x40 | jne | mem | `0x27c7dc: cmp 0x28(%r15),%rdx` | memory | 0x27c929 | fwd |
| ML-KEM decapsulation (provider driver) | +0x6c | je | reg/arith | `0x27c809: test %rax,%rax` | memory | 0x27c929 | fwd |
| ML-KEM decapsulation (provider driver) | +0x7e | je | reg/arith | `0x27c819: cmp $0x5ae,%eax` | arithmetic/control | 0x27ca49 | fwd |
| ML-KEM decapsulation (provider driver) | +0x89 | je | reg/arith | `0x27c824: cmp $0x5af,%eax` | arithmetic/control | 0x27c953 | fwd |
| ML-KEM decapsulation (provider driver) | +0x96 | jne | reg/arith | `0x27c831: cmp $0x5b0,%eax` | call+memory | 0x27cb34 | fwd |
| ML-KEM decapsulation (provider driver) | +0x143 | jne | reg/arith | `0x27c8dc: cmp $0x1000,%r15` | memory | 0x27c890 | back |
| ML-KEM decapsulation (provider driver) | +0x182 | jne | reg/arith | `0x27c91c: cmp $0x627,%rax` | arithmetic/control | 0x27c8f0 | back |
| ML-KEM decapsulation (provider driver) | +0x25a | jne | reg/arith | `0x27c9f4: cmp $0xc07,%rax` | memory | 0x27c9b0 | back |
| ML-KEM decapsulation (provider driver) | +0x2a2 | jne | reg/arith | `0x27ca3c: cmp $0x447,%rax` | arithmetic/control | 0x27ca10 | back |
| ML-KEM decapsulation (provider driver) | +0x353 | jne | reg/arith | `0x27caec: cmp $0x800,%r15` | memory | 0x27caa0 | back |
| ML-KEM decapsulation (provider driver) | +0x392 | jne | reg/arith | `0x27cb2c: cmp $0x307,%rax` | arithmetic/control | 0x27cb00 | back |
| ML-KEM decapsulation (provider driver) | +0x397 | jne | reg/arith | `0x27cb34: test $0x7,%bl` | memory | 0x27c93f | back |
| ML-KEM decapsulation (provider driver) | +0x3bc | je | mem | `0x27cb53: cmpq $0x0,0x628(%rsp)` | memory | 0x27cb74 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3cd | je | mem | `0x27cb66: cmp 0x66d543(%rip),%rax        # 8ea0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x725040>` | arithmetic/control | 0x27cb74 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3d2 | jne | reg/arith | `0x27cb6f: test %rax,%rax` | call+memory | 0x27cb89 | fwd |
| ML-KEM K-PKE decrypt | +0x65 | js | reg/arith | `0x5ac142: test %r14,%r14` | memory | 0x5acb0b | fwd |
| ML-KEM K-PKE decrypt | +0x70 | jle | reg/arith | `0x5ac14e: test %ebp,%ebp` | arithmetic/control | 0x5ac365 | fwd |
| ML-KEM K-PKE decrypt | +0x84 | ja | reg/arith | `0x5ac160: cmp $0xf,%r14d` | memory | 0x5acafe | fwd |
| ML-KEM K-PKE decrypt | +0x9f | jae | reg/arith | `0x5ac177: cmp $0x20,%eax` | memory | 0x5acb18 | fwd |
| ML-KEM K-PKE decrypt | +0x140 | jae | reg/arith | `0x5ac219: cmp $0x100,%rdx` | arithmetic/control | 0x5ac2bb | fwd |
| ML-KEM K-PKE decrypt | +0x148 | jne | reg/arith | `0x5ac226: test %ecx,%ecx` | memory | 0x5ac236 | fwd |
| ML-KEM K-PKE decrypt | +0x169 | je | reg/arith | `0x5ac246: test %bl,%r11b` | memory | 0x5ac270 | fwd |
| ML-KEM K-PKE decrypt | +0x18b | jb | reg/arith | `0x5ac264: cmp $0x100,%rdx` | arithmetic/control | 0x5ac226 | back |
| ML-KEM K-PKE decrypt | +0x196 | jb | reg/arith | `0x5ac273: sub %eax,%r10d` | arithmetic/control | 0x5ac200 | back |
| ML-KEM K-PKE decrypt | +0x19d | jb | reg/arith | `0x5ac27b: sub %eax,%ecx` | arithmetic/control | 0x5acc03 | fwd |
| ML-KEM K-PKE decrypt | +0x1a6 | ja | reg/arith | `0x5ac283: cmp $0xf,%ecx` | memory | 0x5acbf6 | fwd |
| ML-KEM K-PKE decrypt | +0x1d5 | jb | reg/arith | `0x5ac2ae: cmp $0x100,%rdx` | memory | 0x5ac226 | back |
| ML-KEM K-PKE decrypt | +0x24e | jne | reg/arith | `0x5ac328: cmp $0x100,%rax` | call | 0x5ac2c0 | back |
| ML-KEM K-PKE decrypt | +0x27f | jg | reg/arith | `0x5ac35c: dec %r13d` | memory | 0x5ac1e0 | back |
| ML-KEM K-PKE decrypt | +0x28e | ja | reg/arith | `0x5ac36a: cmp $0xf,%r15d` | memory | 0x5acafe | fwd |
| ML-KEM K-PKE decrypt | +0x2ef | jbe | reg/arith | `0x5ac3c8: cmp $0xff,%rsi` | arithmetic/control | 0x5ac402 | fwd |
| ML-KEM K-PKE decrypt | +0x320 | ja | reg/arith | `0x5ac3f9: cmp $0xff,%rsi` | arithmetic/control | 0x5ac462 | fwd |
| ML-KEM K-PKE decrypt | +0x324 | jne | reg/arith | `0x5ac402: test %ecx,%ecx` | memory | 0x5ac412 | fwd |
| ML-KEM K-PKE decrypt | +0x345 | jne | reg/arith | `0x5ac422: test %bl,%r11b` | arithmetic/control | 0x5ac3e0 | back |
| ML-KEM K-PKE decrypt | +0x34d | jb | reg/arith | `0x5ac42a: sub %eax,%r10d` | arithmetic/control | 0x5ac3b0 | back |
| ML-KEM K-PKE decrypt | +0x354 | jb | reg/arith | `0x5ac432: sub %eax,%ecx` | arithmetic/control | 0x5acc03 | fwd |
| ML-KEM K-PKE decrypt | +0x35d | jae | reg/arith | `0x5ac43a: cmp $0x10,%ecx` | memory | 0x5acbf6 | fwd |
| ML-KEM K-PKE decrypt | +0x389 | ja | reg/arith | `0x5ac466: cmp $0x1f,%eax` | memory | 0x5acbe9 | fwd |
| ML-KEM K-PKE decrypt | +0x43e | jne | reg/arith | `0x5ac518: cmp $0x100,%rax` | call+memory | 0x5ac4b0 | back |
| ML-KEM K-PKE decrypt | +0x4fc | jne | reg/arith | `0x5ac5d6: cmp $0x100,%rax` | memory | 0x5ac560 | back |
| ML-KEM K-PKE decrypt | +0x614 | jne | reg/arith | `0x5ac6ee: cmp $0x100,%rax` | memory | 0x5ac620 | back |
| ML-KEM K-PKE decrypt | +0x96b | jne | reg/arith | `0x5aca47: cmp $0x20,%rcx` | memory | 0x5ac750 | back |
| ML-KEM K-PKE decrypt | +0x9b2 | jne | reg/arith | `0x5aca8c: cmp $0x200,%rax` | memory | 0x5aca60 | back |
| ML-KEM K-PKE decrypt | +0xa0a | jne | reg/arith | `0x5acae4: cmp $0x200,%rax` | arithmetic/control | 0x5acaa0 | back |
| ML-KEM K-PKE decrypt | +0xa66 | ja | reg/arith | `0x5acb3f: cmp $0xff,%rdx` | arithmetic/control | 0x5acbe9 | fwd |
| ML-KEM K-PKE decrypt | +0xa6e | jne | reg/arith | `0x5acb4c: test %ecx,%ecx` | memory | 0x5acb5c | fwd |
| ML-KEM K-PKE decrypt | +0xa90 | je | reg/arith | `0x5acb6d: test %r11b,%r10b` | memory | 0x5acba0 | fwd |
| ML-KEM K-PKE decrypt | +0xab5 | jbe | reg/arith | `0x5acb8e: cmp $0xff,%rdx` | arithmetic/control | 0x5acb4c | back |
| ML-KEM K-PKE decrypt | +0xac6 | jb | reg/arith | `0x5acba3: sub %eax,%r9d` | arithmetic/control | 0x5acb27 | back |
| ML-KEM K-PKE decrypt | +0xad1 | jb | reg/arith | `0x5acbaf: sub %eax,%ecx` | arithmetic/control | 0x5acc03 | fwd |
| ML-KEM K-PKE decrypt | +0xad6 | jae | reg/arith | `0x5acbb3: cmp $0x10,%ecx` | memory | 0x5acbf6 | fwd |
| ML-KEM K-PKE decrypt | +0xb03 | jbe | reg/arith | `0x5acbdc: cmp $0xff,%rdx` | memory | 0x5acb4c | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xc3 | jle | reg/arith | `0x5accc0: test %r12,%r12` | call+memory | 0x5acd34 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x103 | je | reg/arith | `0x5acd11: test %eax,%eax` | call | 0x5aec28 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x120 | jg | reg/arith | `0x5acd2d: cmp $0x1,%ebp` | arithmetic/control | 0x5accf0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x237 | jle | reg/arith | `0x5ace34: test %r14d,%r14d` | memory | 0x5adbad | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x47e | jle | reg/arith | `0x5ad07f: cmp $0x1,%r12d` | memory | 0x5ad99b | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x528 | je | reg/arith | `0x5ad12c: test $0x1,%sil` | memory | 0x5ad220 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x603 | jne | reg/arith | `0x5ad20c: cmp $0x100,%rcx` | arithmetic/control | 0x5ad140 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x856 | jne | reg/arith | `0x5ad45f: cmp $0x100,%rdx` | memory | 0x5ad230 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x867 | je | reg/arith | `0x5ad474: cmp $0x1,%edx` | memory | 0x5ad020 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa04 | jle | reg/arith | `0x5ad60e: cmp $0x2,%edx` | arithmetic/control | 0x5ad020 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa0e | je | reg/arith | `0x5ad61c: test $0x1,%al` | memory | 0x5ad730 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xb11 | jne | reg/arith | `0x5ad71a: cmp $0x100,%rsi` | arithmetic/control | 0x5ad630 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xd80 | jne | reg/arith | `0x5ad989: cmp $0x100,%rsi` | arithmetic/control | 0x5ad730 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xe57 | je | reg/arith | `0x5ada65: test %eax,%eax` | memory | 0x5adb45 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf2f | jne | reg/arith | `0x5adb38: cmp $0x80,%rcx` | memory | 0x5ada70 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf83 | jne | reg/arith | `0x5adb8c: cmp $0x80,%rcx` | arithmetic/control | 0x5adb60 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf87 | je | reg/arith | `0x5adb95: test %eax,%eax` | arithmetic/control | 0x5aecd5 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf97 | jg | reg/arith | `0x5adba4: dec %r14d` | memory | 0x5ad9e0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x10b2 | je | reg/arith | `0x5adcc0: test %al,%al` | memory | 0x5add50 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x112b | jne | reg/arith | `0x5add34: cmp $0x101,%r8` | arithmetic/control | 0x5adcd0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d5 | jne | reg/arith | `0x5addde: cmp $0x108,%r9` | arithmetic/control | 0x5add70 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d9 | jo | reg/arith | `0x5adde7: dec %edx` | arithmetic/control | 0x5aee8f | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11ef | jg | reg/arith | `0x5addfd: test %edx,%edx` | memory | 0x5adcc0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1206 | ja | reg/arith | `0x5ade13: cmp $0x1f,%ecx` | memory | 0x5aeedd | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13b9 | jne | reg/arith | `0x5adfc2: cmp $0x100,%rdx` | arithmetic/control | 0x5ade80 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13c1 | jo | reg/arith | `0x5adfcf: dec %eax` | arithmetic/control | 0x5aee9c | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13d0 | jg | reg/arith | `0x5adfde: test %eax,%eax` | call | 0x5ade70 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x147f | je | reg/arith | `0x5ae08d: test %eax,%eax` | memory | 0x5ae184 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x156e | jne | reg/arith | `0x5ae177: cmp $0x80,%rcx` | memory | 0x5ae0b0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c3 | jne | reg/arith | `0x5ae1cc: cmp $0x80,%rcx` | arithmetic/control | 0x5ae1a0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c7 | je | reg/arith | `0x5ae1d5: test %eax,%eax` | memory | 0x5aed82 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x165f | jne | reg/arith | `0x5ae269: cmp $0x100,%rax` | memory | 0x5ae1f0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dc8 | jne | reg/arith | `0x5ae9d4: cmp $0x20,%rax` | arithmetic/control | 0x5ae280 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dd1 | ja | reg/arith | `0x5ae9de: cmp $0x1f,%ebx` | arithmetic/control | 0x5aeedd | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1f70 | jne | reg/arith | `0x5aeb7a: cmp $0x100,%rax` | memory | 0x5aea30 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa2 | je | reg/arith | `0x5aebac: cmp $0x200,%rax` | arithmetic/control | 0x5aec1e | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa8 | jb | reg/arith | `0x5aebb6: add %ebx,%esi` | memory | 0x5aeea9 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fb9 | jb | reg/arith | `0x5aebc6: cmp $0x40,%esi` | arithmetic/control | 0x5aeba0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fbb | jne | unknown | `?` | arithmetic/control | 0x5aebf0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fc0 | jae | reg/arith | `0x5aebcd: cmp $0x40,%ecx` | memory | 0x5aeed0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fe3 | jae | reg/arith | `0x5aebf0: cmp $0x40,%ecx` | memory | 0x5aeeb6 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1ff7 | je | reg/arith | `0x5aec05: test %ecx,%ecx` | arithmetic/control | 0x5aeec3 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x216c | je | reg/arith | `0x5aed79: test %r14d,%r14d` | memory | 0x5adc51 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x226b | jne | reg/arith | `0x5aee74: cmp $0x200,%rcx` | arithmetic/control | 0x5aee30 | back |
| ML-KEM inverse NTT | +0x56 | jb | reg/arith | `0x5afe73: add %rsi,%rbx` | memory | 0x5b0354 | fwd |
| ML-KEM inverse NTT | +0x64 | ja | reg/arith | `0x5afe80: cmp $0x7e,%r8` | memory | 0x5b0361 | fwd |
| ML-KEM inverse NTT | +0xb8 | jbe | reg/arith | `0x5afed4: cmp $0x7,%r8` | memory | 0x5aff2f | fwd |
| ML-KEM inverse NTT | +0x101 | jae | reg/arith | `0x5aff1e: cmp %r13,%r14` | memory | 0x5aff40 | fwd |
| ML-KEM inverse NTT | +0x10d | jae | reg/arith | `0x5aff2a: cmp %r12,%r15` | arithmetic/control | 0x5aff40 | fwd |
| ML-KEM inverse NTT | +0x2fa | jne | reg/arith | `0x5b0117: cmp %r13,%r8` | memory | 0x5aff70 | back |
| ML-KEM inverse NTT | +0x317 | ja | reg/arith | `0x5b0130: cmp $0xff,%r8` | arithmetic/control | 0x5b033f | fwd |
| ML-KEM inverse NTT | +0x324 | jae | reg/arith | `0x5b013d: cmp $0x100,%rcx` | memory | 0x5b032a | fwd |
| ML-KEM inverse NTT | +0x3b4 | jb | reg/arith | `0x5b01d1: cmp %rbx,%r8` | arithmetic/control | 0x5b0130 | back |
| ML-KEM inverse NTT | +0x3c4 | jne | reg/arith | `0x5b01dd: cmp $0x100,%rcx` | arithmetic/control | 0x5afe70 | back |
| ML-KEM inverse NTT | +0x3d4 | jb | reg/arith | `0x5b01ed: cmp $0x100,%rsi` | memory | 0x5afe60 | back |
| ML-KEM inverse NTT | +0x4f5 | jne | reg/arith | `0x5b030f: cmp $0x100,%rax` | arithmetic/control | 0x5b0210 | back |
| ML-KEM inner product | +0x5b | jne | reg/arith | `0x5af0b8: test %r12b,%r15b` | arithmetic/control | 0x5af36b | fwd |
| ML-KEM inner product | +0x64 | jne | reg/arith | `0x5af0c1: and %bpl,%r8b` | arithmetic/control | 0x5af36b | fwd |
| ML-KEM inner product | +0x6d | jne | reg/arith | `0x5af0ca: and %r14b,%r10b` | memory | 0x5af36b | fwd |
| ML-KEM inner product | +0x300 | jne | reg/arith | `0x5af359: cmp $0x100,%r8` | arithmetic/control | 0x5af100 | back |
| ML-KEM inner product | +0x3fa | jne | reg/arith | `0x5af453: cmp $0x100,%r14` | arithmetic/control | 0x5af380 | back |
| ML-KEM inner product | +0x406 | jo | reg/arith | `0x5af463: dec %r8d` | arithmetic/control | 0x5af8f4 | fwd |
| ML-KEM inner product | +0x40f | jle | reg/arith | `0x5af46c: test %r8d,%r8d` | memory | 0x5af8e5 | fwd |
| ML-KEM inner product | +0x4c1 | jle | reg/arith | `0x5af51e: dec %r8d` | arithmetic/control | 0x5af8e5 | fwd |
| ML-KEM inner product | +0x4cc | je | reg/arith | `0x5af52a: test %cl,%cl` | memory | 0x5af650 | fwd |
| ML-KEM inner product | +0x5dc | jne | reg/arith | `0x5af635: cmp $0x100,%r10` | arithmetic/control | 0x5af540 | back |
| ML-KEM inner product | +0x87a | jne | reg/arith | `0x5af8d3: cmp $0x100,%r10` | arithmetic/control | 0x5af650 | back |
| ML-KEM matrix transpose-multiply-add | +0x1b | jle | reg/arith | `0x5b0399: test %ecx,%ecx` | memory | 0x5b0cfc | fwd |
| ML-KEM matrix transpose-multiply-add | +0x16f | jle | reg/arith | `0x5b04e1: cmp $0x1,%eax` | memory | 0x5b0cfc | fwd |
| ML-KEM matrix transpose-multiply-add | +0x17f | je | mem | `0x5b04fa: cmpb $0x0,-0x62(%rsp)` | memory | 0x5b0600 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x26e | jne | reg/arith | `0x5b05e7: cmp $0x100,%r11` | arithmetic/control | 0x5b0510 | back |
| ML-KEM matrix transpose-multiply-add | +0x510 | jne | reg/arith | `0x5b088a: cmp $0x100,%rax` | memory | 0x5b0610 | back |
| ML-KEM matrix transpose-multiply-add | +0x51b | je | mem | `0x5b0896: cmpl $0x1,-0x60(%rsp)` | memory | 0x5b04c0 | back |
| ML-KEM matrix transpose-multiply-add | +0x5c7 | jle | reg/arith | `0x5b093c: cmp $0x2,%r9d` | memory | 0x5b04c0 | back |
| ML-KEM matrix transpose-multiply-add | +0x5d2 | je | mem | `0x5b094d: cmpb $0x0,-0x61(%rsp)` | memory | 0x5b0a60 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x6d1 | jne | reg/arith | `0x5b0a4a: cmp $0x100,%rbp` | arithmetic/control | 0x5b0960 | back |
| ML-KEM matrix transpose-multiply-add | +0x971 | jne | reg/arith | `0x5b0cea: cmp $0x100,%rbp` | arithmetic/control | 0x5b0a70 | back |
| ML-KEM matrix expansion (public) | +0x3f | jle | reg/arith | `0x5af94d: test %ecx,%ecx` | memory | 0x5afb11 | fwd |
| ML-KEM matrix expansion (public) | +0x6c | je | mem | `0x5af977: cmp 0x4(%rsp),%r14d` | call+memory | 0x5afb02 | fwd |
| ML-KEM matrix expansion (public) | +0x92 | je | reg/arith | `0x5af9a0: test %eax,%eax` | memory | 0x5afb37 | fwd |
| ML-KEM matrix expansion (public) | +0xad | je | reg/arith | `0x5af9bb: test %eax,%eax` | memory | 0x5afb37 | fwd |
| ML-KEM matrix expansion (public) | +0x116 | je | reg/arith | `0x5afa23: test %rax,%rax` | memory | 0x5afb19 | fwd |
| ML-KEM matrix expansion (public) | +0x121 | je | mem | `0x5afa2c: cmpq $0x0,0x70(%rax)` | memory | 0x5afb22 | fwd |
| ML-KEM matrix expansion (public) | +0x131 | je | reg/arith | `0x5afa3e: test %rax,%rax` | memory | 0x5afb2b | fwd |
| ML-KEM matrix expansion (public) | +0x13e | je | reg/arith | `0x5afa4b: test %rdi,%rdi` | call+memory | 0x5afb37 | fwd |
| ML-KEM matrix expansion (public) | +0x160 | je | reg/arith | `0x5afa6e: test %eax,%eax` | arithmetic/control | 0x5afb37 | fwd |
| ML-KEM matrix expansion (public) | +0x17a | je | reg/arith | `0x5afa84: cmp $0xaa,%rax` | arithmetic/control | 0x5afaf0 | fwd |
| ML-KEM matrix expansion (public) | +0x183 | ja | reg/arith | `0x5afa8c: cmp $0xff,%r13` | memory | 0x5af970 | back |
| ML-KEM matrix expansion (public) | +0x1a9 | ja | reg/arith | `0x5afab3: cmp $0xd00,%esi` | memory | 0x5afad0 | fwd |
| ML-KEM matrix expansion (public) | +0x1b7 | je | reg/arith | `0x5afac0: cmp $0xff,%r13` | arithmetic/control | 0x5af970 | back |
| ML-KEM matrix expansion (public) | +0x1d4 | ja | reg/arith | `0x5afade: cmp $0xd00,%ecx` | memory | 0x5afa80 | back |
| ML-KEM matrix expansion (public) | +0x1e7 | jb | reg/arith | `0x5afaf0: cmp $0x100,%r13` | arithmetic/control | 0x5afa1f | back |
| ML-KEM matrix expansion (public) | +0x1fb | jne | mem | `0x5afb07: cmp 0x4(%rsp),%ebp` | arithmetic/control | 0x5af95a | back |
| ML-KEM vector decode 12-bit | +0x2 | jle | reg/arith | `0x5afc50: test %edx,%edx` | memory | 0x5afcd2 | fwd |
| ML-KEM vector decode 12-bit | +0x17 | je | reg/arith | `0x5afc60: cmp $0x80,%rcx` | memory | 0x5afcc0 | fwd |
| ML-KEM vector decode 12-bit | +0x54 | ja | reg/arith | `0x5afc9d: cmp $0xd00,%r11d` | arithmetic/control | 0x5afcd7 | fwd |
| ML-KEM vector decode 12-bit | +0x68 | jb | reg/arith | `0x5afcb1: cmp $0xd01,%r9d` | arithmetic/control | 0x5afc60 | back |
| ML-KEM vector decode 12-bit | +0x80 | jg | reg/arith | `0x5afcce: dec %edx` | arithmetic/control | 0x5afc54 | back |
| ML-KEM vector encode | +0x7 | js | reg/arith | `0x5afb65: test %edx,%edx` | arithmetic/control | 0x5afc40 | fwd |
| ML-KEM vector encode | +0x11 | jle | reg/arith | `0x5afb6f: test %ecx,%ecx` | arithmetic/control | 0x5afc06 | fwd |
| ML-KEM vector encode | +0x2c | jle | reg/arith | `0x5afb8a: dec %eax` | arithmetic/control | 0x5afc06 | fwd |
| ML-KEM vector encode | +0x53 | je | reg/arith | `0x5afbac: cmp $0x200,%r10` | arithmetic/control | 0x5afb80 | back |
| ML-KEM vector encode | +0x59 | jb | reg/arith | `0x5afbb7: add %edx,%ebx` | memory | 0x5afc0c | fwd |
| ML-KEM vector encode | +0x63 | jb | reg/arith | `0x5afbc0: cmp $0x40,%ebx` | arithmetic/control | 0x5afba0 | back |
| ML-KEM vector encode | +0x65 | jne | unknown | `?` | arithmetic/control | 0x5afbe0 | fwd |
| ML-KEM vector encode | +0x6a | jae | reg/arith | `0x5afbc7: cmp $0x40,%ecx` | memory | 0x5afc33 | fwd |
| ML-KEM vector encode | +0x83 | jae | reg/arith | `0x5afbe0: cmp $0x40,%ecx` | memory | 0x5afc19 | fwd |
| ML-KEM vector encode | +0x93 | je | reg/arith | `0x5afbf1: test %ecx,%ecx` | arithmetic/control | 0x5afc26 | fwd |
| ML-KEM CBD sampling eta=2 | +0x5a | je | reg/arith | `0x5b0ea8: test %eax,%eax` | memory | 0x5b0fa7 | fwd |
| ML-KEM CBD sampling eta=2 | +0x14a | jne | reg/arith | `0x5b0f94: cmp $0x80,%rax` | arithmetic/control | 0x5b0ed0 | back |
| ML-KEM CBD sampling eta=2 | +0x192 | jne | reg/arith | `0x5b0fdb: cmp $0x80,%rcx` | arithmetic/control | 0x5b0fb0 | back |
| ML-KEM CBD sampling eta=3 | +0x7e | je | reg/arith | `0x5b106c: test %eax,%eax` | memory | 0x5b13a7 | fwd |
| ML-KEM CBD sampling eta=3 | +0x3aa | jne | reg/arith | `0x5b1396: cmp $0x40,%rcx` | arithmetic/control | 0x5b1090 | back |
| ML-KEM CBD sampling eta=3 | +0x3f2 | jne | reg/arith | `0x5b13db: cmp $0xc7,%rcx` | arithmetic/control | 0x5b13b0 | back |
| ML-KEM CBD vector sampling then NTT | +0x21 | jle | reg/arith | `0x5afcfe: test %r8d,%r8d` | memory | 0x5afd60 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x60 | je | reg/arith | `0x5afd3e: test %eax,%eax` | call | 0x5afd57 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x73 | jg | reg/arith | `0x5afd51: dec %ebx` | arithmetic/control | 0x5afd20 | back |
| ML-KEM hash H | +0x2e | je | reg/arith | `0x5b14dc: test %eax,%eax` | memory | 0x5b154d | fwd |
| ML-KEM hash H | +0x49 | je | reg/arith | `0x5b14f7: test %eax,%eax` | arithmetic/control | 0x5b1534 | fwd |
| ML-KEM hash H | +0x4e | je | reg/arith | `0x5b14fb: test %rbx,%rbx` | memory | 0x5b150e | fwd |
| ML-KEM hash H | +0x56 | je | reg/arith | `0x5b1503: test %rax,%rax` | memory | 0x5b150e | fwd |
| ML-KEM hash H | +0x5c | jne | mem | `0x5b1508: testb $0x2,0x10(%rax)` | memory | 0x5b1539 | fwd |
| ML-KEM hash G | +0x2e | je | reg/arith | `0x5b141c: test %eax,%eax` | memory | 0x5b148d | fwd |
| ML-KEM hash G | +0x49 | je | reg/arith | `0x5b1437: test %eax,%eax` | arithmetic/control | 0x5b1474 | fwd |
| ML-KEM hash G | +0x4e | je | reg/arith | `0x5b143b: test %rbx,%rbx` | memory | 0x5b144e | fwd |
| ML-KEM hash G | +0x56 | je | reg/arith | `0x5b1443: test %rax,%rax` | memory | 0x5b144e | fwd |
| ML-KEM hash G | +0x5c | jne | mem | `0x5b1448: testb $0x2,0x10(%rax)` | memory | 0x5b1479 | fwd |
| ML-KEM public-key hash | +0x59 | je | reg/arith | `0x5aef47: test %eax,%eax` | memory | 0x5af03b | fwd |
| ML-KEM public-key hash | +0x96 | je | reg/arith | `0x5aef7f: cmp $0x200,%rsi` | memory | 0x5aefd0 | fwd |
| ML-KEM public-key hash | +0xa5 | jbe | reg/arith | `0x5aef92: cmp $0x33,%eax` | memory | 0x5aef70 | back |
| ML-KEM public-key hash | +0xb9 | je | reg/arith | `0x5aefa5: cmp $0x40,%r8d` | arithmetic/control | 0x5aefc1 | fwd |
| ML-KEM public-key hash | +0xf6 | je | reg/arith | `0x5aefe4: test %eax,%eax` | memory | 0x5af03b | fwd |
| ML-KEM public-key hash | +0x109 | jb | reg/arith | `0x5aeff6: cmp %rax,%rbp` | memory | 0x5aef60 | back |
| ML-KEM public-key hash | +0x123 | je | reg/arith | `0x5af011: test %eax,%eax` | memory | 0x5af03b | fwd |
| ML-KEM KDF | +0x2a | je | reg/arith | `0x5b0d38: test %eax,%eax` | memory | 0x5b0d7e | fwd |
| ML-KEM KDF | +0x3f | je | reg/arith | `0x5b0d4d: test %eax,%eax` | memory | 0x5b0d7e | fwd |
| ML-KEM KDF | +0x52 | je | reg/arith | `0x5b0d60: test %eax,%eax` | memory | 0x5b0d7e | fwd |
| ML-KEM PRF | +0x2d | je | reg/arith | `0x5b0dbb: test %eax,%eax` | memory | 0x5b0e2a | fwd |
| ML-KEM PRF | +0x46 | je | reg/arith | `0x5b0dd4: test %eax,%eax` | arithmetic/control | 0x5b0e13 | fwd |
| ML-KEM PRF | +0x4b | je | reg/arith | `0x5b0dd8: test %r14,%r14` | memory | 0x5b0deb | fwd |
| ML-KEM PRF | +0x53 | je | reg/arith | `0x5b0de0: test %rax,%rax` | memory | 0x5b0deb | fwd |
| ML-KEM PRF | +0x59 | jne | mem | `0x5b0de5: testb $0x2,0x10(%rax)` | memory | 0x5b0e18 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x27ecee: test %eax,%eax` | memory | 0x27edf6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x27ed07: test %eax,%eax` | memory | 0x27edf6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x27ed1e: test %eax,%eax` | memory | 0x27edf6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x27ed39: test %eax,%eax` | call+memory | 0x27edf6 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x27ed9b: test %eax,%eax` | call+memory | 0x27eed2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x27edc6: test %eax,%eax` | memory | 0x27eed2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x27edd2: test %rax,%rax` | arithmetic/control | 0x27eef4 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x27eddb: cmp $0x4,%rax` | memory | 0x27ef03 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2b7 | jae | reg/arith | `0x27ef03: cmp $0x20,%rax` | memory | 0x27ef1a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x30e | jne | reg/arith | `0x27ef5b: cmp %rdx,%rcx` | arithmetic/control | 0x27ef30 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x34f | je | reg/arith | `0x27ef94: cmp %rcx,%rax` | arithmetic/control | 0x27f012 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x353 | je | reg/arith | `0x27efa1: test $0x1c,%al` | memory | 0x27effe | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x386 | jne | reg/arith | `0x27efd3: cmp %rsi,%rcx` | arithmetic/control | 0x27efc0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3c0 | jne | reg/arith | `0x27f00d: cmp %rcx,%rax` | memory | 0x27effe | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x437 | jne | reg/arith | `0x27f083: cmp $0x20,%rcx` | memory | 0x27f050 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x58 | ja | reg/arith | `0x5abd20: cmp $0x7e,%rax` | memory | 0x5ac0c1 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xb0 | jbe | reg/arith | `0x5abd7c: cmp $0x7,%r8` | memory | 0x5abdd7 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xf9 | jae | reg/arith | `0x5abdc6: cmp %r13,%r14` | memory | 0x5abde0 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x105 | jae | reg/arith | `0x5abdd2: cmp %r12,%r15` | arithmetic/control | 0x5abde0 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2c0 | jne | reg/arith | `0x5abf8d: cmp %r13,%r8` | memory | 0x5abe20 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2d7 | ja | reg/arith | `0x5abfa0: cmp $0xff,%r8` | arithmetic/control | 0x5ac0ac | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2e4 | jae | reg/arith | `0x5abfad: cmp $0x100,%rcx` | memory | 0x5ac097 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x392 | jb | reg/arith | `0x5ac05f: cmp %rbx,%r8` | arithmetic/control | 0x5abfa0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x39f | jne | reg/arith | `0x5ac068: cmp $0x100,%rcx` | arithmetic/control | 0x5abd20 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x3b2 | ja | reg/arith | `0x5ac07b: cmp $0x3,%rsi` | arithmetic/control | 0x5abd10 | back |
