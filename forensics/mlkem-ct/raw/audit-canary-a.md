# Binary branch audit — review aid, not a proof

- DSO: `court/tmp/pqmlkem/canary-a/distribution/libcrypto.so.3`
- SHA-256: `e8ef51c8fdf8dde323528de64d8653fae53e6834b67dfe621ae8875a50a6cddf`
- `.text` SHA-256: `f9be644eb6f5fa98b2c0823dc38e8c7acb358db363d5615107281aec5713a499`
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
| ML-KEM decapsulation (provider driver) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key17ossl_ml_kem_decap` @ 0x43b3b0 | 1088 | 233 | 20 | 0 | 1 | 0 | 0 | 0 | 18 | 0 |
| ML-KEM K-PKE decrypt | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11decrypt_cpa` @ 0x4ab770 | 2864 | 683 | 37 | 0 | 0 | 6 | 0 | 0 | 10 | 0 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11encrypt_cpa` @ 0x4ac2a0 | 8922 | 1844 | 44 | 0 | 6 | 46 | 2 | 0 | 16 | 0 |
| ML-KEM inverse NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith18scalar_inverse_ntt` @ 0x4af4b0 | 1366 | 295 | 12 | 0 | 13 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM inner product | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13inner_product` @ 0x4ae6f0 | 2209 | 455 | 11 | 0 | 2 | 12 | 1 | 0 | 1 | 0 |
| ML-KEM matrix transpose-multiply-add | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith25matrix_mult_transpose_add` @ 0x4afa10 | 2439 | 513 | 10 | 0 | 3 | 12 | 0 | 0 | 0 | 0 |
| ML-KEM matrix expansion (public) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13matrix_expand` @ 0x4aefa0 | 584 | 134 | 16 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| ML-KEM vector decode 12-bit | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith16vector_decode_12` @ 0x4af2e0 | 136 | 35 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ML-KEM vector encode | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13vector_encode` @ 0x4af1f0 | 237 | 71 | 10 | 0 | 0 | 0 | 0 | 0 | 5 | 0 |
| ML-KEM CBD sampling eta=2 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_2` @ 0x4b04e0 | 413 | 93 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD sampling eta=3 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_3` @ 0x4b0680 | 1021 | 239 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD vector sampling then NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` @ 0x4af370 | 312 | 83 | 3 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |
| ML-KEM hash H | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_h` @ 0x4b0b40 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM hash G | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_g` @ 0x4b0a80 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM public-key hash | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13hash_h_pubkey` @ 0x4ae580 | 358 | 104 | 7 | 0 | 0 | 2 | 0 | 0 | 6 | 0 |
| ML-KEM KDF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3kdf` @ 0x4b03a0 | 128 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM PRF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3prf` @ 0x4b0420 | 177 | 60 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap` @ 0x43d7e0 | 1474 | 325 | 15 | 0 | 0 | 1 | 0 | 0 | 10 | 0 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith10scalar_ntt.llvm.14840482604232618635` @ 0x4ab360 | 1030 | 235 | 10 | 0 | 14 | 0 | 0 | 0 | 3 | 0 |

## Coverage

- expected targets: 19
- resolved uniquely and disassembled: 19
- failed: 0

## LLVM-suffixed local copies declared by the inventory

The exact-identifier rule is unchanged. A suffixed copy is admitted only when the whole symbol matches the v0 structural form with exact length prefixes, no alias shares its start address, the producer string is in this DSO, and a declared caller has a direct call to the copy. The call site is the witness that the reviewed path reaches this body; it does not prove source identity beyond those facts (see the module docstring).

| target | observed suffix | extent | caller | direct call sites | producer |
|---|---|---:|---|---|---|
| `arith::scalar_ntt` | `5arith10scalar_ntt.llvm.14840482604232618635` | 1030 B | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` | +0x65 | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **ML-KEM forward NTT (used by re-encryption on secret-derived data)** recorded check: src/ml_kem/arith.rs::scalar_ntt has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol of that identifier is the .llvm.<digits> local copy. gencbd_vector_ntt calls that entry directly, and the same single entry is the target of two further direct calls in the file (recorded in MLKEM-REJECTION.md). The loop bounds are fixed by the degree; the value-dependent reductions compile to cmovcc, which the per-function counts report.

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x43dab0..0x43dade: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x43d880` | `je 43d97e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x43d87e: test %eax,%eax` | **public-bound** |
| jcc | `0x43d899` | `je 43d97e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x43d897: test %eax,%eax` | **public-bound** |
| jcc | `0x43d8b0` | `je 43d97e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x43d8ae: test %eax,%eax` | **public-bound** |
| jcc | `0x43d8cb` | `je 43d97e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x43d8c9: test %eax,%eax` | **public-bound** |
| jcc | `0x43d935` | `je 43da5a <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x43d92b: test %eax,%eax` | **public-bound** |
| jcc | `0x43d958` | `je 43da5a <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x43d956: test %eax,%eax` | **public-bound** |
| jcc | `0x43d965` | `je 43da7c <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x29c>` | `0x43d962: test %rax,%rax` | **public-bound** |
| jcc | `0x43d96f` | `jae 43da83 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2a3>` | `0x43d96b: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x43da87` | `jae 43da92 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2b2>` | `0x43da83: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x43dade` | `jne 43dab0 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2d0>` | `0x43dadb: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x43db17` | `je 43db82 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3a2>` | `0x43db14: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x43db1b` | `je 43db6e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x43db19: test $0x1c,%al` | **public-bound** |
| jcc | `0x43db46` | `jne 43db30 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x350>` | `0x43db43: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x43db80` | `jne 43db6e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x43db7d: cmp %rcx,%rax` | **public-bound** |
| setcc | `0x43db86` | `setne %al` | `0x43db84: test %dl,%dl` | **secret-derived** |
| jcc | `0x43dba0` | `je 43dba9 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3c9>` | `0x43db98: cmpl $0x0,0xa4(%rsp)` | **public-bound** |

- secret-derived conditional jumps: 0
- undetermined conditions: 0

## Divisions

- none in any audited range.

## Dispatch-looking direct calls in the audited ranges

- none.

## cmov / setcc operand classes

Operand and address class only. `fixed` means a register or a stack/rip-based address; `register-based` means a memory operand addressed through an arbitrary register. Neither is a taint result.

| function | cmov | register | memory | fixed | register-based | setcc |
|---|---:|---:|---:|---:|---:|---:|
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
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | 0 | 0 | 0 | 0 | 0 | 1 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | 14 | 14 | 0 | 14 | 0 | 0 |

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x16ac78, 0x16ac99, 0x16acba, 0x16acd1, 0x16ad23, 0x16ad3a, 0x16aec5, 0x16afd3, 0x16b079, 0x16b238, 0x662d55, 0x662d7b, 0x662d9d, 0x662db1, 0x662ddc, 0x662def

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| ML-KEM decapsulation (provider driver) | +0x27 | je | mem | `0x43b3d2: cmpq $0x0,0x50(%rcx)` | memory | 0x43b7d6 | fwd |
| ML-KEM decapsulation (provider driver) | +0x36 | je | reg/arith | `0x43b3e3: test %rsi,%rsi` | memory | 0x43b539 | fwd |
| ML-KEM decapsulation (provider driver) | +0x40 | jne | mem | `0x43b3ec: cmp 0x28(%r13),%rdx` | memory | 0x43b539 | fwd |
| ML-KEM decapsulation (provider driver) | +0x6c | je | reg/arith | `0x43b419: test %rax,%rax` | memory | 0x43b539 | fwd |
| ML-KEM decapsulation (provider driver) | +0x7e | je | reg/arith | `0x43b429: cmp $0x5ae,%eax` | arithmetic/control | 0x43b689 | fwd |
| ML-KEM decapsulation (provider driver) | +0x89 | je | reg/arith | `0x43b434: cmp $0x5af,%eax` | arithmetic/control | 0x43b59d | fwd |
| ML-KEM decapsulation (provider driver) | +0x96 | jne | reg/arith | `0x43b441: cmp $0x5b0,%eax` | call+memory | 0x43b774 | fwd |
| ML-KEM decapsulation (provider driver) | +0x143 | jne | reg/arith | `0x43b4ec: cmp $0x1000,%r15` | memory | 0x43b4a0 | back |
| ML-KEM decapsulation (provider driver) | +0x182 | jne | reg/arith | `0x43b52c: cmp $0x627,%rax` | arithmetic/control | 0x43b500 | back |
| ML-KEM decapsulation (provider driver) | +0x19a | je | reg/arith | `0x43b547: test %rax,%rax` | memory | 0x43b570 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1a6 | je | reg/arith | `0x43b553: cmp %rcx,%rax` | memory | 0x43b570 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1af | je | reg/arith | `0x43b55c: test %rax,%rax` | call | 0x43b58c | fwd |
| ML-KEM decapsulation (provider driver) | +0x28a | jne | reg/arith | `0x43b634: cmp $0xc07,%rax` | memory | 0x43b5f0 | back |
| ML-KEM decapsulation (provider driver) | +0x2d2 | jne | reg/arith | `0x43b67c: cmp $0x447,%rax` | arithmetic/control | 0x43b650 | back |
| ML-KEM decapsulation (provider driver) | +0x383 | jne | reg/arith | `0x43b72c: cmp $0x800,%r15` | memory | 0x43b6e0 | back |
| ML-KEM decapsulation (provider driver) | +0x3c2 | jne | reg/arith | `0x43b76c: cmp $0x307,%rax` | arithmetic/control | 0x43b740 | back |
| ML-KEM decapsulation (provider driver) | +0x3c7 | jne | reg/arith | `0x43b774: test $0x7,%bl` | memory | 0x43b7d6 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3e8 | je | mem | `0x43b78f: cmpq $0x0,0x628(%rsp)` | memory | 0x43b7b0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3f9 | je | mem | `0x43b7a2: cmp 0x4b0907(%rip),%rax        # 8ec0b0 <CRYPTO_free@@OPENSSL_3.0.0+0x6fb670>` | arithmetic/control | 0x43b7b0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3fe | jne | reg/arith | `0x43b7ab: test %rax,%rax` | call+memory | 0x43b7c5 | fwd |
| ML-KEM K-PKE decrypt | +0x65 | js | reg/arith | `0x4ab7d2: test %r14,%r14` | memory | 0x4ac19b | fwd |
| ML-KEM K-PKE decrypt | +0x70 | jle | reg/arith | `0x4ab7de: test %ebp,%ebp` | arithmetic/control | 0x4ab9f5 | fwd |
| ML-KEM K-PKE decrypt | +0x84 | ja | reg/arith | `0x4ab7f0: cmp $0xf,%r14d` | memory | 0x4ac18e | fwd |
| ML-KEM K-PKE decrypt | +0x9f | jae | reg/arith | `0x4ab807: cmp $0x20,%eax` | memory | 0x4ac1a8 | fwd |
| ML-KEM K-PKE decrypt | +0x140 | jae | reg/arith | `0x4ab8a9: cmp $0x100,%rdx` | arithmetic/control | 0x4ab94b | fwd |
| ML-KEM K-PKE decrypt | +0x148 | jne | reg/arith | `0x4ab8b6: test %ecx,%ecx` | memory | 0x4ab8c6 | fwd |
| ML-KEM K-PKE decrypt | +0x169 | je | reg/arith | `0x4ab8d6: test %bl,%r11b` | memory | 0x4ab900 | fwd |
| ML-KEM K-PKE decrypt | +0x18b | jb | reg/arith | `0x4ab8f4: cmp $0x100,%rdx` | arithmetic/control | 0x4ab8b6 | back |
| ML-KEM K-PKE decrypt | +0x196 | jb | reg/arith | `0x4ab903: sub %eax,%r10d` | arithmetic/control | 0x4ab890 | back |
| ML-KEM K-PKE decrypt | +0x19d | jb | reg/arith | `0x4ab90b: sub %eax,%ecx` | arithmetic/control | 0x4ac293 | fwd |
| ML-KEM K-PKE decrypt | +0x1a6 | ja | reg/arith | `0x4ab913: cmp $0xf,%ecx` | memory | 0x4ac286 | fwd |
| ML-KEM K-PKE decrypt | +0x1d5 | jb | reg/arith | `0x4ab93e: cmp $0x100,%rdx` | memory | 0x4ab8b6 | back |
| ML-KEM K-PKE decrypt | +0x24e | jne | reg/arith | `0x4ab9b8: cmp $0x100,%rax` | call | 0x4ab950 | back |
| ML-KEM K-PKE decrypt | +0x27f | jg | reg/arith | `0x4ab9ec: dec %r13d` | memory | 0x4ab870 | back |
| ML-KEM K-PKE decrypt | +0x28e | ja | reg/arith | `0x4ab9fa: cmp $0xf,%r15d` | memory | 0x4ac18e | fwd |
| ML-KEM K-PKE decrypt | +0x2ef | jbe | reg/arith | `0x4aba58: cmp $0xff,%rsi` | arithmetic/control | 0x4aba92 | fwd |
| ML-KEM K-PKE decrypt | +0x320 | ja | reg/arith | `0x4aba89: cmp $0xff,%rsi` | arithmetic/control | 0x4abaf2 | fwd |
| ML-KEM K-PKE decrypt | +0x324 | jne | reg/arith | `0x4aba92: test %ecx,%ecx` | memory | 0x4abaa2 | fwd |
| ML-KEM K-PKE decrypt | +0x345 | jne | reg/arith | `0x4abab2: test %bl,%r11b` | arithmetic/control | 0x4aba70 | back |
| ML-KEM K-PKE decrypt | +0x34d | jb | reg/arith | `0x4ababa: sub %eax,%r10d` | arithmetic/control | 0x4aba40 | back |
| ML-KEM K-PKE decrypt | +0x354 | jb | reg/arith | `0x4abac2: sub %eax,%ecx` | arithmetic/control | 0x4ac293 | fwd |
| ML-KEM K-PKE decrypt | +0x35d | jae | reg/arith | `0x4abaca: cmp $0x10,%ecx` | memory | 0x4ac286 | fwd |
| ML-KEM K-PKE decrypt | +0x389 | ja | reg/arith | `0x4abaf6: cmp $0x1f,%eax` | memory | 0x4ac279 | fwd |
| ML-KEM K-PKE decrypt | +0x43e | jne | reg/arith | `0x4abba8: cmp $0x100,%rax` | call+memory | 0x4abb40 | back |
| ML-KEM K-PKE decrypt | +0x4fc | jne | reg/arith | `0x4abc66: cmp $0x100,%rax` | memory | 0x4abbf0 | back |
| ML-KEM K-PKE decrypt | +0x614 | jne | reg/arith | `0x4abd7e: cmp $0x100,%rax` | memory | 0x4abcb0 | back |
| ML-KEM K-PKE decrypt | +0x96b | jne | reg/arith | `0x4ac0d7: cmp $0x20,%rcx` | memory | 0x4abde0 | back |
| ML-KEM K-PKE decrypt | +0x9b2 | jne | reg/arith | `0x4ac11c: cmp $0x200,%rax` | memory | 0x4ac0f0 | back |
| ML-KEM K-PKE decrypt | +0xa0a | jne | reg/arith | `0x4ac174: cmp $0x200,%rax` | arithmetic/control | 0x4ac130 | back |
| ML-KEM K-PKE decrypt | +0xa66 | ja | reg/arith | `0x4ac1cf: cmp $0xff,%rdx` | arithmetic/control | 0x4ac279 | fwd |
| ML-KEM K-PKE decrypt | +0xa6e | jne | reg/arith | `0x4ac1dc: test %ecx,%ecx` | memory | 0x4ac1ec | fwd |
| ML-KEM K-PKE decrypt | +0xa90 | je | reg/arith | `0x4ac1fd: test %r11b,%r10b` | memory | 0x4ac230 | fwd |
| ML-KEM K-PKE decrypt | +0xab5 | jbe | reg/arith | `0x4ac21e: cmp $0xff,%rdx` | arithmetic/control | 0x4ac1dc | back |
| ML-KEM K-PKE decrypt | +0xac6 | jb | reg/arith | `0x4ac233: sub %eax,%r9d` | arithmetic/control | 0x4ac1b7 | back |
| ML-KEM K-PKE decrypt | +0xad1 | jb | reg/arith | `0x4ac23f: sub %eax,%ecx` | arithmetic/control | 0x4ac293 | fwd |
| ML-KEM K-PKE decrypt | +0xad6 | jae | reg/arith | `0x4ac243: cmp $0x10,%ecx` | memory | 0x4ac286 | fwd |
| ML-KEM K-PKE decrypt | +0xb03 | jbe | reg/arith | `0x4ac26c: cmp $0xff,%rdx` | memory | 0x4ac1dc | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xc3 | jle | reg/arith | `0x4ac350: test %r12,%r12` | call+memory | 0x4ac3c4 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x103 | je | reg/arith | `0x4ac3a1: test %eax,%eax` | call | 0x4ae2b8 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x120 | jg | reg/arith | `0x4ac3bd: cmp $0x1,%ebp` | arithmetic/control | 0x4ac380 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x237 | jle | reg/arith | `0x4ac4c4: test %r14d,%r14d` | memory | 0x4ad23d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x47e | jle | reg/arith | `0x4ac70f: cmp $0x1,%r12d` | memory | 0x4ad02b | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x528 | je | reg/arith | `0x4ac7bc: test $0x1,%sil` | memory | 0x4ac8b0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x603 | jne | reg/arith | `0x4ac89c: cmp $0x100,%rcx` | arithmetic/control | 0x4ac7d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x856 | jne | reg/arith | `0x4acaef: cmp $0x100,%rdx` | memory | 0x4ac8c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x867 | je | reg/arith | `0x4acb04: cmp $0x1,%edx` | memory | 0x4ac6b0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa04 | jle | reg/arith | `0x4acc9e: cmp $0x2,%edx` | arithmetic/control | 0x4ac6b0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa0e | je | reg/arith | `0x4accac: test $0x1,%al` | memory | 0x4acdc0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xb11 | jne | reg/arith | `0x4acdaa: cmp $0x100,%rsi` | arithmetic/control | 0x4accc0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xd80 | jne | reg/arith | `0x4ad019: cmp $0x100,%rsi` | arithmetic/control | 0x4acdc0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xe57 | je | reg/arith | `0x4ad0f5: test %eax,%eax` | memory | 0x4ad1d5 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf2f | jne | reg/arith | `0x4ad1c8: cmp $0x80,%rcx` | memory | 0x4ad100 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf83 | jne | reg/arith | `0x4ad21c: cmp $0x80,%rcx` | arithmetic/control | 0x4ad1f0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf87 | je | reg/arith | `0x4ad225: test %eax,%eax` | arithmetic/control | 0x4ae365 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf97 | jg | reg/arith | `0x4ad234: dec %r14d` | memory | 0x4ad070 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x10b2 | je | reg/arith | `0x4ad350: test %al,%al` | memory | 0x4ad3e0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x112b | jne | reg/arith | `0x4ad3c4: cmp $0x101,%r8` | arithmetic/control | 0x4ad360 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d5 | jne | reg/arith | `0x4ad46e: cmp $0x108,%r9` | arithmetic/control | 0x4ad400 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d9 | jo | reg/arith | `0x4ad477: dec %edx` | arithmetic/control | 0x4ae51f | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11ef | jg | reg/arith | `0x4ad48d: test %edx,%edx` | memory | 0x4ad350 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1206 | ja | reg/arith | `0x4ad4a3: cmp $0x1f,%ecx` | memory | 0x4ae56d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13b9 | jne | reg/arith | `0x4ad652: cmp $0x100,%rdx` | arithmetic/control | 0x4ad510 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13c1 | jo | reg/arith | `0x4ad65f: dec %eax` | arithmetic/control | 0x4ae52c | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13d0 | jg | reg/arith | `0x4ad66e: test %eax,%eax` | call | 0x4ad500 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x147f | je | reg/arith | `0x4ad71d: test %eax,%eax` | memory | 0x4ad814 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x156e | jne | reg/arith | `0x4ad807: cmp $0x80,%rcx` | memory | 0x4ad740 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c3 | jne | reg/arith | `0x4ad85c: cmp $0x80,%rcx` | arithmetic/control | 0x4ad830 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c7 | je | reg/arith | `0x4ad865: test %eax,%eax` | memory | 0x4ae412 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x165f | jne | reg/arith | `0x4ad8f9: cmp $0x100,%rax` | memory | 0x4ad880 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dc8 | jne | reg/arith | `0x4ae064: cmp $0x20,%rax` | arithmetic/control | 0x4ad910 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dd1 | ja | reg/arith | `0x4ae06e: cmp $0x1f,%ebx` | arithmetic/control | 0x4ae56d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1f70 | jne | reg/arith | `0x4ae20a: cmp $0x100,%rax` | memory | 0x4ae0c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa2 | je | reg/arith | `0x4ae23c: cmp $0x200,%rax` | arithmetic/control | 0x4ae2ae | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa8 | jb | reg/arith | `0x4ae246: add %ebx,%esi` | memory | 0x4ae539 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fb9 | jb | reg/arith | `0x4ae256: cmp $0x40,%esi` | arithmetic/control | 0x4ae230 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fbb | jne | unknown | `?` | arithmetic/control | 0x4ae280 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fc0 | jae | reg/arith | `0x4ae25d: cmp $0x40,%ecx` | memory | 0x4ae560 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fe3 | jae | reg/arith | `0x4ae280: cmp $0x40,%ecx` | memory | 0x4ae546 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1ff7 | je | reg/arith | `0x4ae295: test %ecx,%ecx` | arithmetic/control | 0x4ae553 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x216c | je | reg/arith | `0x4ae409: test %r14d,%r14d` | memory | 0x4ad2e1 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x226b | jne | reg/arith | `0x4ae504: cmp $0x200,%rcx` | arithmetic/control | 0x4ae4c0 | back |
| ML-KEM inverse NTT | +0x56 | jb | reg/arith | `0x4af503: add %rsi,%rbx` | memory | 0x4af9e4 | fwd |
| ML-KEM inverse NTT | +0x64 | ja | reg/arith | `0x4af510: cmp $0x7e,%r8` | memory | 0x4af9f1 | fwd |
| ML-KEM inverse NTT | +0xb8 | jbe | reg/arith | `0x4af564: cmp $0x7,%r8` | memory | 0x4af5bf | fwd |
| ML-KEM inverse NTT | +0x101 | jae | reg/arith | `0x4af5ae: cmp %r13,%r14` | memory | 0x4af5d0 | fwd |
| ML-KEM inverse NTT | +0x10d | jae | reg/arith | `0x4af5ba: cmp %r12,%r15` | arithmetic/control | 0x4af5d0 | fwd |
| ML-KEM inverse NTT | +0x2fa | jne | reg/arith | `0x4af7a7: cmp %r13,%r8` | memory | 0x4af600 | back |
| ML-KEM inverse NTT | +0x317 | ja | reg/arith | `0x4af7c0: cmp $0xff,%r8` | arithmetic/control | 0x4af9cf | fwd |
| ML-KEM inverse NTT | +0x324 | jae | reg/arith | `0x4af7cd: cmp $0x100,%rcx` | memory | 0x4af9ba | fwd |
| ML-KEM inverse NTT | +0x3b4 | jb | reg/arith | `0x4af861: cmp %rbx,%r8` | arithmetic/control | 0x4af7c0 | back |
| ML-KEM inverse NTT | +0x3c4 | jne | reg/arith | `0x4af86d: cmp $0x100,%rcx` | arithmetic/control | 0x4af500 | back |
| ML-KEM inverse NTT | +0x3d4 | jb | reg/arith | `0x4af87d: cmp $0x100,%rsi` | memory | 0x4af4f0 | back |
| ML-KEM inverse NTT | +0x4f5 | jne | reg/arith | `0x4af99f: cmp $0x100,%rax` | arithmetic/control | 0x4af8a0 | back |
| ML-KEM inner product | +0x5b | jne | reg/arith | `0x4ae748: test %r12b,%r15b` | arithmetic/control | 0x4ae9fb | fwd |
| ML-KEM inner product | +0x64 | jne | reg/arith | `0x4ae751: and %bpl,%r8b` | arithmetic/control | 0x4ae9fb | fwd |
| ML-KEM inner product | +0x6d | jne | reg/arith | `0x4ae75a: and %r14b,%r10b` | memory | 0x4ae9fb | fwd |
| ML-KEM inner product | +0x300 | jne | reg/arith | `0x4ae9e9: cmp $0x100,%r8` | arithmetic/control | 0x4ae790 | back |
| ML-KEM inner product | +0x3fa | jne | reg/arith | `0x4aeae3: cmp $0x100,%r14` | arithmetic/control | 0x4aea10 | back |
| ML-KEM inner product | +0x406 | jo | reg/arith | `0x4aeaf3: dec %r8d` | arithmetic/control | 0x4aef84 | fwd |
| ML-KEM inner product | +0x40f | jle | reg/arith | `0x4aeafc: test %r8d,%r8d` | memory | 0x4aef75 | fwd |
| ML-KEM inner product | +0x4c1 | jle | reg/arith | `0x4aebae: dec %r8d` | arithmetic/control | 0x4aef75 | fwd |
| ML-KEM inner product | +0x4cc | je | reg/arith | `0x4aebba: test %cl,%cl` | memory | 0x4aece0 | fwd |
| ML-KEM inner product | +0x5dc | jne | reg/arith | `0x4aecc5: cmp $0x100,%r10` | arithmetic/control | 0x4aebd0 | back |
| ML-KEM inner product | +0x87a | jne | reg/arith | `0x4aef63: cmp $0x100,%r10` | arithmetic/control | 0x4aece0 | back |
| ML-KEM matrix transpose-multiply-add | +0x1b | jle | reg/arith | `0x4afa29: test %ecx,%ecx` | memory | 0x4b038c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x16f | jle | reg/arith | `0x4afb71: cmp $0x1,%eax` | memory | 0x4b038c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x17f | je | mem | `0x4afb8a: cmpb $0x0,-0x62(%rsp)` | memory | 0x4afc90 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x26e | jne | reg/arith | `0x4afc77: cmp $0x100,%r11` | arithmetic/control | 0x4afba0 | back |
| ML-KEM matrix transpose-multiply-add | +0x510 | jne | reg/arith | `0x4aff1a: cmp $0x100,%rax` | memory | 0x4afca0 | back |
| ML-KEM matrix transpose-multiply-add | +0x51b | je | mem | `0x4aff26: cmpl $0x1,-0x60(%rsp)` | memory | 0x4afb50 | back |
| ML-KEM matrix transpose-multiply-add | +0x5c7 | jle | reg/arith | `0x4affcc: cmp $0x2,%r9d` | memory | 0x4afb50 | back |
| ML-KEM matrix transpose-multiply-add | +0x5d2 | je | mem | `0x4affdd: cmpb $0x0,-0x61(%rsp)` | memory | 0x4b00f0 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x6d1 | jne | reg/arith | `0x4b00da: cmp $0x100,%rbp` | arithmetic/control | 0x4afff0 | back |
| ML-KEM matrix transpose-multiply-add | +0x971 | jne | reg/arith | `0x4b037a: cmp $0x100,%rbp` | arithmetic/control | 0x4b0100 | back |
| ML-KEM matrix expansion (public) | +0x3f | jle | reg/arith | `0x4aefdd: test %ecx,%ecx` | memory | 0x4af1a1 | fwd |
| ML-KEM matrix expansion (public) | +0x6c | je | mem | `0x4af007: cmp 0x4(%rsp),%r14d` | call+memory | 0x4af192 | fwd |
| ML-KEM matrix expansion (public) | +0x92 | je | reg/arith | `0x4af030: test %eax,%eax` | memory | 0x4af1c7 | fwd |
| ML-KEM matrix expansion (public) | +0xad | je | reg/arith | `0x4af04b: test %eax,%eax` | memory | 0x4af1c7 | fwd |
| ML-KEM matrix expansion (public) | +0x116 | je | reg/arith | `0x4af0b3: test %rax,%rax` | memory | 0x4af1a9 | fwd |
| ML-KEM matrix expansion (public) | +0x121 | je | mem | `0x4af0bc: cmpq $0x0,0x70(%rax)` | memory | 0x4af1b2 | fwd |
| ML-KEM matrix expansion (public) | +0x131 | je | reg/arith | `0x4af0ce: test %rax,%rax` | memory | 0x4af1bb | fwd |
| ML-KEM matrix expansion (public) | +0x13e | je | reg/arith | `0x4af0db: test %rdi,%rdi` | call+memory | 0x4af1c7 | fwd |
| ML-KEM matrix expansion (public) | +0x160 | je | reg/arith | `0x4af0fe: test %eax,%eax` | arithmetic/control | 0x4af1c7 | fwd |
| ML-KEM matrix expansion (public) | +0x17a | je | reg/arith | `0x4af114: cmp $0xaa,%rax` | arithmetic/control | 0x4af180 | fwd |
| ML-KEM matrix expansion (public) | +0x183 | ja | reg/arith | `0x4af11c: cmp $0xff,%r13` | memory | 0x4af000 | back |
| ML-KEM matrix expansion (public) | +0x1a9 | ja | reg/arith | `0x4af143: cmp $0xd00,%esi` | memory | 0x4af160 | fwd |
| ML-KEM matrix expansion (public) | +0x1b7 | je | reg/arith | `0x4af150: cmp $0xff,%r13` | arithmetic/control | 0x4af000 | back |
| ML-KEM matrix expansion (public) | +0x1d4 | ja | reg/arith | `0x4af16e: cmp $0xd00,%ecx` | memory | 0x4af110 | back |
| ML-KEM matrix expansion (public) | +0x1e7 | jb | reg/arith | `0x4af180: cmp $0x100,%r13` | arithmetic/control | 0x4af0af | back |
| ML-KEM matrix expansion (public) | +0x1fb | jne | mem | `0x4af197: cmp 0x4(%rsp),%ebp` | arithmetic/control | 0x4aefea | back |
| ML-KEM vector decode 12-bit | +0x2 | jle | reg/arith | `0x4af2e0: test %edx,%edx` | memory | 0x4af362 | fwd |
| ML-KEM vector decode 12-bit | +0x17 | je | reg/arith | `0x4af2f0: cmp $0x80,%rcx` | memory | 0x4af350 | fwd |
| ML-KEM vector decode 12-bit | +0x54 | ja | reg/arith | `0x4af32d: cmp $0xd00,%r11d` | arithmetic/control | 0x4af367 | fwd |
| ML-KEM vector decode 12-bit | +0x68 | jb | reg/arith | `0x4af341: cmp $0xd01,%r9d` | arithmetic/control | 0x4af2f0 | back |
| ML-KEM vector decode 12-bit | +0x80 | jg | reg/arith | `0x4af35e: dec %edx` | arithmetic/control | 0x4af2e4 | back |
| ML-KEM vector encode | +0x7 | js | reg/arith | `0x4af1f5: test %edx,%edx` | arithmetic/control | 0x4af2d0 | fwd |
| ML-KEM vector encode | +0x11 | jle | reg/arith | `0x4af1ff: test %ecx,%ecx` | arithmetic/control | 0x4af296 | fwd |
| ML-KEM vector encode | +0x2c | jle | reg/arith | `0x4af21a: dec %eax` | arithmetic/control | 0x4af296 | fwd |
| ML-KEM vector encode | +0x53 | je | reg/arith | `0x4af23c: cmp $0x200,%r10` | arithmetic/control | 0x4af210 | back |
| ML-KEM vector encode | +0x59 | jb | reg/arith | `0x4af247: add %edx,%ebx` | memory | 0x4af29c | fwd |
| ML-KEM vector encode | +0x63 | jb | reg/arith | `0x4af250: cmp $0x40,%ebx` | arithmetic/control | 0x4af230 | back |
| ML-KEM vector encode | +0x65 | jne | unknown | `?` | arithmetic/control | 0x4af270 | fwd |
| ML-KEM vector encode | +0x6a | jae | reg/arith | `0x4af257: cmp $0x40,%ecx` | memory | 0x4af2c3 | fwd |
| ML-KEM vector encode | +0x83 | jae | reg/arith | `0x4af270: cmp $0x40,%ecx` | memory | 0x4af2a9 | fwd |
| ML-KEM vector encode | +0x93 | je | reg/arith | `0x4af281: test %ecx,%ecx` | arithmetic/control | 0x4af2b6 | fwd |
| ML-KEM CBD sampling eta=2 | +0x5a | je | reg/arith | `0x4b0538: test %eax,%eax` | memory | 0x4b0637 | fwd |
| ML-KEM CBD sampling eta=2 | +0x14a | jne | reg/arith | `0x4b0624: cmp $0x80,%rax` | arithmetic/control | 0x4b0560 | back |
| ML-KEM CBD sampling eta=2 | +0x192 | jne | reg/arith | `0x4b066b: cmp $0x80,%rcx` | arithmetic/control | 0x4b0640 | back |
| ML-KEM CBD sampling eta=3 | +0x7e | je | reg/arith | `0x4b06fc: test %eax,%eax` | memory | 0x4b0a37 | fwd |
| ML-KEM CBD sampling eta=3 | +0x3aa | jne | reg/arith | `0x4b0a26: cmp $0x40,%rcx` | arithmetic/control | 0x4b0720 | back |
| ML-KEM CBD sampling eta=3 | +0x3f2 | jne | reg/arith | `0x4b0a6b: cmp $0xc7,%rcx` | arithmetic/control | 0x4b0a40 | back |
| ML-KEM CBD vector sampling then NTT | +0x21 | jle | reg/arith | `0x4af38e: test %r8d,%r8d` | memory | 0x4af3f0 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x60 | je | reg/arith | `0x4af3ce: test %eax,%eax` | call | 0x4af3e7 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x73 | jg | reg/arith | `0x4af3e1: dec %ebx` | arithmetic/control | 0x4af3b0 | back |
| ML-KEM hash H | +0x2e | je | reg/arith | `0x4b0b6c: test %eax,%eax` | memory | 0x4b0bdd | fwd |
| ML-KEM hash H | +0x49 | je | reg/arith | `0x4b0b87: test %eax,%eax` | arithmetic/control | 0x4b0bc4 | fwd |
| ML-KEM hash H | +0x4e | je | reg/arith | `0x4b0b8b: test %rbx,%rbx` | memory | 0x4b0b9e | fwd |
| ML-KEM hash H | +0x56 | je | reg/arith | `0x4b0b93: test %rax,%rax` | memory | 0x4b0b9e | fwd |
| ML-KEM hash H | +0x5c | jne | mem | `0x4b0b98: testb $0x2,0x10(%rax)` | memory | 0x4b0bc9 | fwd |
| ML-KEM hash G | +0x2e | je | reg/arith | `0x4b0aac: test %eax,%eax` | memory | 0x4b0b1d | fwd |
| ML-KEM hash G | +0x49 | je | reg/arith | `0x4b0ac7: test %eax,%eax` | arithmetic/control | 0x4b0b04 | fwd |
| ML-KEM hash G | +0x4e | je | reg/arith | `0x4b0acb: test %rbx,%rbx` | memory | 0x4b0ade | fwd |
| ML-KEM hash G | +0x56 | je | reg/arith | `0x4b0ad3: test %rax,%rax` | memory | 0x4b0ade | fwd |
| ML-KEM hash G | +0x5c | jne | mem | `0x4b0ad8: testb $0x2,0x10(%rax)` | memory | 0x4b0b09 | fwd |
| ML-KEM public-key hash | +0x59 | je | reg/arith | `0x4ae5d7: test %eax,%eax` | memory | 0x4ae6cb | fwd |
| ML-KEM public-key hash | +0x96 | je | reg/arith | `0x4ae60f: cmp $0x200,%rsi` | memory | 0x4ae660 | fwd |
| ML-KEM public-key hash | +0xa5 | jbe | reg/arith | `0x4ae622: cmp $0x33,%eax` | memory | 0x4ae600 | back |
| ML-KEM public-key hash | +0xb9 | je | reg/arith | `0x4ae635: cmp $0x40,%r8d` | arithmetic/control | 0x4ae651 | fwd |
| ML-KEM public-key hash | +0xf6 | je | reg/arith | `0x4ae674: test %eax,%eax` | memory | 0x4ae6cb | fwd |
| ML-KEM public-key hash | +0x109 | jb | reg/arith | `0x4ae686: cmp %rax,%rbp` | memory | 0x4ae5f0 | back |
| ML-KEM public-key hash | +0x123 | je | reg/arith | `0x4ae6a1: test %eax,%eax` | memory | 0x4ae6cb | fwd |
| ML-KEM KDF | +0x2a | je | reg/arith | `0x4b03c8: test %eax,%eax` | memory | 0x4b040e | fwd |
| ML-KEM KDF | +0x3f | je | reg/arith | `0x4b03dd: test %eax,%eax` | memory | 0x4b040e | fwd |
| ML-KEM KDF | +0x52 | je | reg/arith | `0x4b03f0: test %eax,%eax` | memory | 0x4b040e | fwd |
| ML-KEM PRF | +0x2d | je | reg/arith | `0x4b044b: test %eax,%eax` | memory | 0x4b04ba | fwd |
| ML-KEM PRF | +0x46 | je | reg/arith | `0x4b0464: test %eax,%eax` | arithmetic/control | 0x4b04a3 | fwd |
| ML-KEM PRF | +0x4b | je | reg/arith | `0x4b0468: test %r14,%r14` | memory | 0x4b047b | fwd |
| ML-KEM PRF | +0x53 | je | reg/arith | `0x4b0470: test %rax,%rax` | memory | 0x4b047b | fwd |
| ML-KEM PRF | +0x59 | jne | mem | `0x4b0475: testb $0x2,0x10(%rax)` | memory | 0x4b04a8 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x43d87e: test %eax,%eax` | memory | 0x43d97e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x43d897: test %eax,%eax` | memory | 0x43d97e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x43d8ae: test %eax,%eax` | memory | 0x43d97e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x43d8c9: test %eax,%eax` | call+memory | 0x43d97e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x43d92b: test %eax,%eax` | call+memory | 0x43da5a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x43d956: test %eax,%eax` | memory | 0x43da5a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x43d962: test %rax,%rax` | arithmetic/control | 0x43da7c | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x43d96b: cmp $0x4,%rax` | arithmetic/control | 0x43da83 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2a7 | jae | reg/arith | `0x43da83: cmp $0x20,%rax` | arithmetic/control | 0x43da92 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2fe | jne | reg/arith | `0x43dadb: cmp %rdx,%rcx` | arithmetic/control | 0x43dab0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x337 | je | reg/arith | `0x43db14: cmp %rcx,%rax` | arithmetic/control | 0x43db82 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x33b | je | reg/arith | `0x43db19: test $0x1c,%al` | memory | 0x43db6e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x366 | jne | reg/arith | `0x43db43: cmp %rsi,%rcx` | arithmetic/control | 0x43db30 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3a0 | jne | reg/arith | `0x43db7d: cmp %rcx,%rax` | memory | 0x43db6e | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3c0 | je | mem | `0x43db98: cmpl $0x0,0xa4(%rsp)` | memory | 0x43dba9 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x58 | ja | reg/arith | `0x4ab3b0: cmp $0x7e,%rax` | memory | 0x4ab751 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xb0 | jbe | reg/arith | `0x4ab40c: cmp $0x7,%r8` | memory | 0x4ab467 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xf9 | jae | reg/arith | `0x4ab456: cmp %r13,%r14` | memory | 0x4ab470 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x105 | jae | reg/arith | `0x4ab462: cmp %r12,%r15` | arithmetic/control | 0x4ab470 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2c0 | jne | reg/arith | `0x4ab61d: cmp %r13,%r8` | memory | 0x4ab4b0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2d7 | ja | reg/arith | `0x4ab630: cmp $0xff,%r8` | arithmetic/control | 0x4ab73c | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2e4 | jae | reg/arith | `0x4ab63d: cmp $0x100,%rcx` | memory | 0x4ab727 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x392 | jb | reg/arith | `0x4ab6ef: cmp %rbx,%r8` | arithmetic/control | 0x4ab630 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x39f | jne | reg/arith | `0x4ab6f8: cmp $0x100,%rcx` | arithmetic/control | 0x4ab3b0 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x3b2 | ja | reg/arith | `0x4ab70b: cmp $0x3,%rsi` | arithmetic/control | 0x4ab3a0 | back |
