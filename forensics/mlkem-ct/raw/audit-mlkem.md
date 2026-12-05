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

- expected targets: 19
- resolved uniquely and disassembled: 19
- failed: 0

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
