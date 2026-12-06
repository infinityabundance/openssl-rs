# Binary branch audit — review aid, not a proof

- DSO: `court/tmp/pqmlkem/canary-b/distribution/libcrypto.so.3`
- SHA-256: `1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86`
- `.text` SHA-256: `96023b35ac79a2f57bed3e0a62d01ab2f66f8047d59b6000577fec6bddc98edb`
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
| ML-KEM decapsulation (provider driver) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key17ossl_ml_kem_decap` @ 0x4714e0 | 1088 | 233 | 20 | 0 | 1 | 0 | 0 | 0 | 18 | 0 |
| ML-KEM K-PKE decrypt | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11decrypt_cpa` @ 0x5ada40 | 2864 | 683 | 37 | 0 | 0 | 6 | 0 | 0 | 10 | 0 |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith11encrypt_cpa` @ 0x5ae570 | 8922 | 1844 | 44 | 0 | 6 | 46 | 2 | 0 | 16 | 0 |
| ML-KEM inverse NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith18scalar_inverse_ntt` @ 0x5b1780 | 1366 | 295 | 12 | 0 | 13 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM inner product | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13inner_product` @ 0x5b09c0 | 2209 | 455 | 11 | 0 | 2 | 12 | 1 | 0 | 1 | 0 |
| ML-KEM matrix transpose-multiply-add | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith25matrix_mult_transpose_add` @ 0x5b1ce0 | 2439 | 513 | 10 | 0 | 3 | 12 | 0 | 0 | 0 | 0 |
| ML-KEM matrix expansion (public) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13matrix_expand` @ 0x5b1270 | 584 | 134 | 16 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| ML-KEM vector decode 12-bit | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith16vector_decode_12` @ 0x5b15b0 | 136 | 35 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ML-KEM vector encode | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13vector_encode` @ 0x5b14c0 | 237 | 71 | 10 | 0 | 0 | 0 | 0 | 0 | 5 | 0 |
| ML-KEM CBD sampling eta=2 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_2` @ 0x5b27b0 | 413 | 93 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD sampling eta=3 | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith5cbd_3` @ 0x5b2950 | 1021 | 239 | 3 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| ML-KEM CBD vector sampling then NTT | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` @ 0x5b1640 | 312 | 83 | 3 | 0 | 0 | 1 | 0 | 0 | 2 | 0 |
| ML-KEM hash H | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_h` @ 0x5b2e10 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM hash G | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith6hash_g` @ 0x5b2d50 | 180 | 59 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM public-key hash | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith13hash_h_pubkey` @ 0x5b0850 | 358 | 104 | 7 | 0 | 0 | 2 | 0 | 0 | 6 | 0 |
| ML-KEM KDF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3kdf` @ 0x5b2670 | 128 | 46 | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| ML-KEM PRF | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith3prf` @ 0x5b26f0 | 177 | 60 | 5 | 0 | 0 | 2 | 0 | 0 | 5 | 0 |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap` @ 0x473910 | 1490 | 327 | 15 | 0 | 0 | 1 | 0 | 0 | 10 | 0 |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith10scalar_ntt.llvm.12744203211108749576` @ 0x5ad630 | 1030 | 235 | 10 | 0 | 14 | 0 | 0 | 0 | 3 | 0 |

## Coverage

- expected targets: 19
- resolved uniquely and disassembled: 19
- failed: 0

## LLVM-suffixed local copies declared by the inventory

The exact-identifier rule is unchanged. A suffixed copy is admitted only when the whole symbol matches the v0 structural form with exact length prefixes, no alias shares its start address, the producer string is in this DSO, and a declared caller has a direct call to the copy. The call site is the witness that the reviewed path reaches this body; it does not prove source identity beyond those facts (see the module docstring).

| target | observed suffix | extent | caller | direct call sites | producer |
|---|---|---:|---|---|---|
| `arith::scalar_ntt` | `5arith10scalar_ntt.llvm.12744203211108749576` | 1030 B | `_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem5arith17gencbd_vector_ntt` | +0x65 | `clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))` |

- **ML-KEM forward NTT (used by re-encryption on secret-derived data)** recorded check: src/ml_kem/arith.rs::scalar_ntt has no unsuffixed out-of-line body in the release DSO; its only defined .text symbol of that identifier is the .llvm.<digits> local copy. gencbd_vector_ntt calls that entry directly, and the same single entry is the target of two further direct calls in the file (recorded in MLKEM-REJECTION.md). The loop bounds are fixed by the degree; the value-dependent reductions compile to cmovcc, which the per-function counts report.

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x473be0..0x473c0e: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x4739b0` | `je 473ab5 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a5>` | `0x4739ae: test %eax,%eax` | **public-bound** |
| jcc | `0x4739c9` | `je 473ab5 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a5>` | `0x4739c7: test %eax,%eax` | **public-bound** |
| jcc | `0x4739e0` | `je 473ab5 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a5>` | `0x4739de: test %eax,%eax` | **public-bound** |
| jcc | `0x4739fb` | `je 473ab5 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x1a5>` | `0x4739f9: test %eax,%eax` | **public-bound** |
| jcc | `0x473a65` | `je 473b91 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x281>` | `0x473a5b: test %eax,%eax` | **public-bound** |
| jcc | `0x473a88` | `je 473b91 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x281>` | `0x473a86: test %eax,%eax` | **public-bound** |
| jcc | `0x473a9c` | `je 473cba <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3aa>` | `0x473a99: test %rcx,%rcx` | **public-bound** |
| jcc | `0x473aa6` | `jae 473bb3 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2a3>` | `0x473aa2: cmp $0x4,%rcx` | **public-bound** |
| jcc | `0x473bb7` | `jae 473bc2 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2b2>` | `0x473bb3: cmp $0x20,%rcx` | **public-bound** |
| jcc | `0x473c0e` | `jne 473be0 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x2d0>` | `0x473c0b: cmp %rsi,%rdx` | **public-bound** |
| jcc | `0x473c47` | `je 473cb2 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3a2>` | `0x473c44: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x473c4c` | `je 473c9e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x473c49: test $0x1c,%cl` | **public-bound** |
| jcc | `0x473c76` | `jne 473c60 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x350>` | `0x473c73: cmp %rdi,%rdx` | **public-bound** |
| jcc | `0x473cb0` | `jne 473c9e <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x473cad: cmp %rdx,%rcx` | **public-bound** |
| setcc | `0x473cb7` | `setne %dl` | `0x473cb4: test %sil,%sil` | **secret-derived** |
| jcc | `0x473ce0` | `je 473ce7 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key5decap+0x3d7>` | `0x473cd9: cmpb $0x0,0x48cfe8(%rip)        # 900cc8 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key11CANARY_MASK>` | **public-bound** |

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
- first addresses: 0x16ac78, 0x16ac99, 0x16acba, 0x16acd1, 0x16ad23, 0x16ad3a, 0x16aec5, 0x16afd3, 0x16b079, 0x16b238, 0x665975, 0x66599b, 0x6659bd, 0x6659d1, 0x6659fc, 0x665a0f

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| ML-KEM decapsulation (provider driver) | +0x27 | je | mem | `0x471502: cmpq $0x0,0x50(%rcx)` | memory | 0x471906 | fwd |
| ML-KEM decapsulation (provider driver) | +0x36 | je | reg/arith | `0x471513: test %rsi,%rsi` | memory | 0x471669 | fwd |
| ML-KEM decapsulation (provider driver) | +0x40 | jne | mem | `0x47151c: cmp 0x28(%r13),%rdx` | memory | 0x471669 | fwd |
| ML-KEM decapsulation (provider driver) | +0x6c | je | reg/arith | `0x471549: test %rax,%rax` | memory | 0x471669 | fwd |
| ML-KEM decapsulation (provider driver) | +0x7e | je | reg/arith | `0x471559: cmp $0x5ae,%eax` | arithmetic/control | 0x4717b9 | fwd |
| ML-KEM decapsulation (provider driver) | +0x89 | je | reg/arith | `0x471564: cmp $0x5af,%eax` | arithmetic/control | 0x4716cd | fwd |
| ML-KEM decapsulation (provider driver) | +0x96 | jne | reg/arith | `0x471571: cmp $0x5b0,%eax` | call+memory | 0x4718a4 | fwd |
| ML-KEM decapsulation (provider driver) | +0x143 | jne | reg/arith | `0x47161c: cmp $0x1000,%r15` | memory | 0x4715d0 | back |
| ML-KEM decapsulation (provider driver) | +0x182 | jne | reg/arith | `0x47165c: cmp $0x627,%rax` | arithmetic/control | 0x471630 | back |
| ML-KEM decapsulation (provider driver) | +0x19a | je | reg/arith | `0x471677: test %rax,%rax` | memory | 0x4716a0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1a6 | je | reg/arith | `0x471683: cmp %rcx,%rax` | memory | 0x4716a0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x1af | je | reg/arith | `0x47168c: test %rax,%rax` | call | 0x4716bc | fwd |
| ML-KEM decapsulation (provider driver) | +0x28a | jne | reg/arith | `0x471764: cmp $0xc07,%rax` | memory | 0x471720 | back |
| ML-KEM decapsulation (provider driver) | +0x2d2 | jne | reg/arith | `0x4717ac: cmp $0x447,%rax` | arithmetic/control | 0x471780 | back |
| ML-KEM decapsulation (provider driver) | +0x383 | jne | reg/arith | `0x47185c: cmp $0x800,%r15` | memory | 0x471810 | back |
| ML-KEM decapsulation (provider driver) | +0x3c2 | jne | reg/arith | `0x47189c: cmp $0x307,%rax` | arithmetic/control | 0x471870 | back |
| ML-KEM decapsulation (provider driver) | +0x3c7 | jne | reg/arith | `0x4718a4: test $0x7,%bl` | memory | 0x471906 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3e8 | je | mem | `0x4718bf: cmpq $0x0,0x628(%rsp)` | memory | 0x4718e0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3f9 | je | mem | `0x4718d2: cmp 0x47d7cf(%rip),%rax        # 8ef0a8 <CRYPTO_free@@OPENSSL_3.0.0+0x614df8>` | arithmetic/control | 0x4718e0 | fwd |
| ML-KEM decapsulation (provider driver) | +0x3fe | jne | reg/arith | `0x4718db: test %rax,%rax` | call+memory | 0x4718f5 | fwd |
| ML-KEM K-PKE decrypt | +0x65 | js | reg/arith | `0x5adaa2: test %r14,%r14` | memory | 0x5ae46b | fwd |
| ML-KEM K-PKE decrypt | +0x70 | jle | reg/arith | `0x5adaae: test %ebp,%ebp` | arithmetic/control | 0x5adcc5 | fwd |
| ML-KEM K-PKE decrypt | +0x84 | ja | reg/arith | `0x5adac0: cmp $0xf,%r14d` | memory | 0x5ae45e | fwd |
| ML-KEM K-PKE decrypt | +0x9f | jae | reg/arith | `0x5adad7: cmp $0x20,%eax` | memory | 0x5ae478 | fwd |
| ML-KEM K-PKE decrypt | +0x140 | jae | reg/arith | `0x5adb79: cmp $0x100,%rdx` | arithmetic/control | 0x5adc1b | fwd |
| ML-KEM K-PKE decrypt | +0x148 | jne | reg/arith | `0x5adb86: test %ecx,%ecx` | memory | 0x5adb96 | fwd |
| ML-KEM K-PKE decrypt | +0x169 | je | reg/arith | `0x5adba6: test %bl,%r11b` | memory | 0x5adbd0 | fwd |
| ML-KEM K-PKE decrypt | +0x18b | jb | reg/arith | `0x5adbc4: cmp $0x100,%rdx` | arithmetic/control | 0x5adb86 | back |
| ML-KEM K-PKE decrypt | +0x196 | jb | reg/arith | `0x5adbd3: sub %eax,%r10d` | arithmetic/control | 0x5adb60 | back |
| ML-KEM K-PKE decrypt | +0x19d | jb | reg/arith | `0x5adbdb: sub %eax,%ecx` | arithmetic/control | 0x5ae563 | fwd |
| ML-KEM K-PKE decrypt | +0x1a6 | ja | reg/arith | `0x5adbe3: cmp $0xf,%ecx` | memory | 0x5ae556 | fwd |
| ML-KEM K-PKE decrypt | +0x1d5 | jb | reg/arith | `0x5adc0e: cmp $0x100,%rdx` | memory | 0x5adb86 | back |
| ML-KEM K-PKE decrypt | +0x24e | jne | reg/arith | `0x5adc88: cmp $0x100,%rax` | call | 0x5adc20 | back |
| ML-KEM K-PKE decrypt | +0x27f | jg | reg/arith | `0x5adcbc: dec %r13d` | memory | 0x5adb40 | back |
| ML-KEM K-PKE decrypt | +0x28e | ja | reg/arith | `0x5adcca: cmp $0xf,%r15d` | memory | 0x5ae45e | fwd |
| ML-KEM K-PKE decrypt | +0x2ef | jbe | reg/arith | `0x5add28: cmp $0xff,%rsi` | arithmetic/control | 0x5add62 | fwd |
| ML-KEM K-PKE decrypt | +0x320 | ja | reg/arith | `0x5add59: cmp $0xff,%rsi` | arithmetic/control | 0x5addc2 | fwd |
| ML-KEM K-PKE decrypt | +0x324 | jne | reg/arith | `0x5add62: test %ecx,%ecx` | memory | 0x5add72 | fwd |
| ML-KEM K-PKE decrypt | +0x345 | jne | reg/arith | `0x5add82: test %bl,%r11b` | arithmetic/control | 0x5add40 | back |
| ML-KEM K-PKE decrypt | +0x34d | jb | reg/arith | `0x5add8a: sub %eax,%r10d` | arithmetic/control | 0x5add10 | back |
| ML-KEM K-PKE decrypt | +0x354 | jb | reg/arith | `0x5add92: sub %eax,%ecx` | arithmetic/control | 0x5ae563 | fwd |
| ML-KEM K-PKE decrypt | +0x35d | jae | reg/arith | `0x5add9a: cmp $0x10,%ecx` | memory | 0x5ae556 | fwd |
| ML-KEM K-PKE decrypt | +0x389 | ja | reg/arith | `0x5addc6: cmp $0x1f,%eax` | memory | 0x5ae549 | fwd |
| ML-KEM K-PKE decrypt | +0x43e | jne | reg/arith | `0x5ade78: cmp $0x100,%rax` | call+memory | 0x5ade10 | back |
| ML-KEM K-PKE decrypt | +0x4fc | jne | reg/arith | `0x5adf36: cmp $0x100,%rax` | memory | 0x5adec0 | back |
| ML-KEM K-PKE decrypt | +0x614 | jne | reg/arith | `0x5ae04e: cmp $0x100,%rax` | memory | 0x5adf80 | back |
| ML-KEM K-PKE decrypt | +0x96b | jne | reg/arith | `0x5ae3a7: cmp $0x20,%rcx` | memory | 0x5ae0b0 | back |
| ML-KEM K-PKE decrypt | +0x9b2 | jne | reg/arith | `0x5ae3ec: cmp $0x200,%rax` | memory | 0x5ae3c0 | back |
| ML-KEM K-PKE decrypt | +0xa0a | jne | reg/arith | `0x5ae444: cmp $0x200,%rax` | arithmetic/control | 0x5ae400 | back |
| ML-KEM K-PKE decrypt | +0xa66 | ja | reg/arith | `0x5ae49f: cmp $0xff,%rdx` | arithmetic/control | 0x5ae549 | fwd |
| ML-KEM K-PKE decrypt | +0xa6e | jne | reg/arith | `0x5ae4ac: test %ecx,%ecx` | memory | 0x5ae4bc | fwd |
| ML-KEM K-PKE decrypt | +0xa90 | je | reg/arith | `0x5ae4cd: test %r11b,%r10b` | memory | 0x5ae500 | fwd |
| ML-KEM K-PKE decrypt | +0xab5 | jbe | reg/arith | `0x5ae4ee: cmp $0xff,%rdx` | arithmetic/control | 0x5ae4ac | back |
| ML-KEM K-PKE decrypt | +0xac6 | jb | reg/arith | `0x5ae503: sub %eax,%r9d` | arithmetic/control | 0x5ae487 | back |
| ML-KEM K-PKE decrypt | +0xad1 | jb | reg/arith | `0x5ae50f: sub %eax,%ecx` | arithmetic/control | 0x5ae563 | fwd |
| ML-KEM K-PKE decrypt | +0xad6 | jae | reg/arith | `0x5ae513: cmp $0x10,%ecx` | memory | 0x5ae556 | fwd |
| ML-KEM K-PKE decrypt | +0xb03 | jbe | reg/arith | `0x5ae53c: cmp $0xff,%rdx` | memory | 0x5ae4ac | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xc3 | jle | reg/arith | `0x5ae620: test %r12,%r12` | call+memory | 0x5ae694 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x103 | je | reg/arith | `0x5ae671: test %eax,%eax` | call | 0x5b0588 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x120 | jg | reg/arith | `0x5ae68d: cmp $0x1,%ebp` | arithmetic/control | 0x5ae650 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x237 | jle | reg/arith | `0x5ae794: test %r14d,%r14d` | memory | 0x5af50d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x47e | jle | reg/arith | `0x5ae9df: cmp $0x1,%r12d` | memory | 0x5af2fb | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x528 | je | reg/arith | `0x5aea8c: test $0x1,%sil` | memory | 0x5aeb80 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x603 | jne | reg/arith | `0x5aeb6c: cmp $0x100,%rcx` | arithmetic/control | 0x5aeaa0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x856 | jne | reg/arith | `0x5aedbf: cmp $0x100,%rdx` | memory | 0x5aeb90 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x867 | je | reg/arith | `0x5aedd4: cmp $0x1,%edx` | memory | 0x5ae980 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa04 | jle | reg/arith | `0x5aef6e: cmp $0x2,%edx` | arithmetic/control | 0x5ae980 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xa0e | je | reg/arith | `0x5aef7c: test $0x1,%al` | memory | 0x5af090 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xb11 | jne | reg/arith | `0x5af07a: cmp $0x100,%rsi` | arithmetic/control | 0x5aef90 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xd80 | jne | reg/arith | `0x5af2e9: cmp $0x100,%rsi` | arithmetic/control | 0x5af090 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xe57 | je | reg/arith | `0x5af3c5: test %eax,%eax` | memory | 0x5af4a5 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf2f | jne | reg/arith | `0x5af498: cmp $0x80,%rcx` | memory | 0x5af3d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf83 | jne | reg/arith | `0x5af4ec: cmp $0x80,%rcx` | arithmetic/control | 0x5af4c0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf87 | je | reg/arith | `0x5af4f5: test %eax,%eax` | arithmetic/control | 0x5b0635 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0xf97 | jg | reg/arith | `0x5af504: dec %r14d` | memory | 0x5af340 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x10b2 | je | reg/arith | `0x5af620: test %al,%al` | memory | 0x5af6b0 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x112b | jne | reg/arith | `0x5af694: cmp $0x101,%r8` | arithmetic/control | 0x5af630 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d5 | jne | reg/arith | `0x5af73e: cmp $0x108,%r9` | arithmetic/control | 0x5af6d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11d9 | jo | reg/arith | `0x5af747: dec %edx` | arithmetic/control | 0x5b07ef | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x11ef | jg | reg/arith | `0x5af75d: test %edx,%edx` | memory | 0x5af620 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1206 | ja | reg/arith | `0x5af773: cmp $0x1f,%ecx` | memory | 0x5b083d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13b9 | jne | reg/arith | `0x5af922: cmp $0x100,%rdx` | arithmetic/control | 0x5af7e0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13c1 | jo | reg/arith | `0x5af92f: dec %eax` | arithmetic/control | 0x5b07fc | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x13d0 | jg | reg/arith | `0x5af93e: test %eax,%eax` | call | 0x5af7d0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x147f | je | reg/arith | `0x5af9ed: test %eax,%eax` | memory | 0x5afae4 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x156e | jne | reg/arith | `0x5afad7: cmp $0x80,%rcx` | memory | 0x5afa10 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c3 | jne | reg/arith | `0x5afb2c: cmp $0x80,%rcx` | arithmetic/control | 0x5afb00 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x15c7 | je | reg/arith | `0x5afb35: test %eax,%eax` | memory | 0x5b06e2 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x165f | jne | reg/arith | `0x5afbc9: cmp $0x100,%rax` | memory | 0x5afb50 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dc8 | jne | reg/arith | `0x5b0334: cmp $0x20,%rax` | arithmetic/control | 0x5afbe0 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1dd1 | ja | reg/arith | `0x5b033e: cmp $0x1f,%ebx` | arithmetic/control | 0x5b083d | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1f70 | jne | reg/arith | `0x5b04da: cmp $0x100,%rax` | memory | 0x5b0390 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa2 | je | reg/arith | `0x5b050c: cmp $0x200,%rax` | arithmetic/control | 0x5b057e | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fa8 | jb | reg/arith | `0x5b0516: add %ebx,%esi` | memory | 0x5b0809 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fb9 | jb | reg/arith | `0x5b0526: cmp $0x40,%esi` | arithmetic/control | 0x5b0500 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fbb | jne | unknown | `?` | arithmetic/control | 0x5b0550 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fc0 | jae | reg/arith | `0x5b052d: cmp $0x40,%ecx` | memory | 0x5b0830 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1fe3 | jae | reg/arith | `0x5b0550: cmp $0x40,%ecx` | memory | 0x5b0816 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x1ff7 | je | reg/arith | `0x5b0565: test %ecx,%ecx` | arithmetic/control | 0x5b0823 | fwd |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x216c | je | reg/arith | `0x5b06d9: test %r14d,%r14d` | memory | 0x5af5b1 | back |
| ML-KEM K-PKE encrypt (re-encryption / implicit reject) | +0x226b | jne | reg/arith | `0x5b07d4: cmp $0x200,%rcx` | arithmetic/control | 0x5b0790 | back |
| ML-KEM inverse NTT | +0x56 | jb | reg/arith | `0x5b17d3: add %rsi,%rbx` | memory | 0x5b1cb4 | fwd |
| ML-KEM inverse NTT | +0x64 | ja | reg/arith | `0x5b17e0: cmp $0x7e,%r8` | memory | 0x5b1cc1 | fwd |
| ML-KEM inverse NTT | +0xb8 | jbe | reg/arith | `0x5b1834: cmp $0x7,%r8` | memory | 0x5b188f | fwd |
| ML-KEM inverse NTT | +0x101 | jae | reg/arith | `0x5b187e: cmp %r13,%r14` | memory | 0x5b18a0 | fwd |
| ML-KEM inverse NTT | +0x10d | jae | reg/arith | `0x5b188a: cmp %r12,%r15` | arithmetic/control | 0x5b18a0 | fwd |
| ML-KEM inverse NTT | +0x2fa | jne | reg/arith | `0x5b1a77: cmp %r13,%r8` | memory | 0x5b18d0 | back |
| ML-KEM inverse NTT | +0x317 | ja | reg/arith | `0x5b1a90: cmp $0xff,%r8` | arithmetic/control | 0x5b1c9f | fwd |
| ML-KEM inverse NTT | +0x324 | jae | reg/arith | `0x5b1a9d: cmp $0x100,%rcx` | memory | 0x5b1c8a | fwd |
| ML-KEM inverse NTT | +0x3b4 | jb | reg/arith | `0x5b1b31: cmp %rbx,%r8` | arithmetic/control | 0x5b1a90 | back |
| ML-KEM inverse NTT | +0x3c4 | jne | reg/arith | `0x5b1b3d: cmp $0x100,%rcx` | arithmetic/control | 0x5b17d0 | back |
| ML-KEM inverse NTT | +0x3d4 | jb | reg/arith | `0x5b1b4d: cmp $0x100,%rsi` | memory | 0x5b17c0 | back |
| ML-KEM inverse NTT | +0x4f5 | jne | reg/arith | `0x5b1c6f: cmp $0x100,%rax` | arithmetic/control | 0x5b1b70 | back |
| ML-KEM inner product | +0x5b | jne | reg/arith | `0x5b0a18: test %r12b,%r15b` | arithmetic/control | 0x5b0ccb | fwd |
| ML-KEM inner product | +0x64 | jne | reg/arith | `0x5b0a21: and %bpl,%r8b` | arithmetic/control | 0x5b0ccb | fwd |
| ML-KEM inner product | +0x6d | jne | reg/arith | `0x5b0a2a: and %r14b,%r10b` | memory | 0x5b0ccb | fwd |
| ML-KEM inner product | +0x300 | jne | reg/arith | `0x5b0cb9: cmp $0x100,%r8` | arithmetic/control | 0x5b0a60 | back |
| ML-KEM inner product | +0x3fa | jne | reg/arith | `0x5b0db3: cmp $0x100,%r14` | arithmetic/control | 0x5b0ce0 | back |
| ML-KEM inner product | +0x406 | jo | reg/arith | `0x5b0dc3: dec %r8d` | arithmetic/control | 0x5b1254 | fwd |
| ML-KEM inner product | +0x40f | jle | reg/arith | `0x5b0dcc: test %r8d,%r8d` | memory | 0x5b1245 | fwd |
| ML-KEM inner product | +0x4c1 | jle | reg/arith | `0x5b0e7e: dec %r8d` | arithmetic/control | 0x5b1245 | fwd |
| ML-KEM inner product | +0x4cc | je | reg/arith | `0x5b0e8a: test %cl,%cl` | memory | 0x5b0fb0 | fwd |
| ML-KEM inner product | +0x5dc | jne | reg/arith | `0x5b0f95: cmp $0x100,%r10` | arithmetic/control | 0x5b0ea0 | back |
| ML-KEM inner product | +0x87a | jne | reg/arith | `0x5b1233: cmp $0x100,%r10` | arithmetic/control | 0x5b0fb0 | back |
| ML-KEM matrix transpose-multiply-add | +0x1b | jle | reg/arith | `0x5b1cf9: test %ecx,%ecx` | memory | 0x5b265c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x16f | jle | reg/arith | `0x5b1e41: cmp $0x1,%eax` | memory | 0x5b265c | fwd |
| ML-KEM matrix transpose-multiply-add | +0x17f | je | mem | `0x5b1e5a: cmpb $0x0,-0x62(%rsp)` | memory | 0x5b1f60 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x26e | jne | reg/arith | `0x5b1f47: cmp $0x100,%r11` | arithmetic/control | 0x5b1e70 | back |
| ML-KEM matrix transpose-multiply-add | +0x510 | jne | reg/arith | `0x5b21ea: cmp $0x100,%rax` | memory | 0x5b1f70 | back |
| ML-KEM matrix transpose-multiply-add | +0x51b | je | mem | `0x5b21f6: cmpl $0x1,-0x60(%rsp)` | memory | 0x5b1e20 | back |
| ML-KEM matrix transpose-multiply-add | +0x5c7 | jle | reg/arith | `0x5b229c: cmp $0x2,%r9d` | memory | 0x5b1e20 | back |
| ML-KEM matrix transpose-multiply-add | +0x5d2 | je | mem | `0x5b22ad: cmpb $0x0,-0x61(%rsp)` | memory | 0x5b23c0 | fwd |
| ML-KEM matrix transpose-multiply-add | +0x6d1 | jne | reg/arith | `0x5b23aa: cmp $0x100,%rbp` | arithmetic/control | 0x5b22c0 | back |
| ML-KEM matrix transpose-multiply-add | +0x971 | jne | reg/arith | `0x5b264a: cmp $0x100,%rbp` | arithmetic/control | 0x5b23d0 | back |
| ML-KEM matrix expansion (public) | +0x3f | jle | reg/arith | `0x5b12ad: test %ecx,%ecx` | memory | 0x5b1471 | fwd |
| ML-KEM matrix expansion (public) | +0x6c | je | mem | `0x5b12d7: cmp 0x4(%rsp),%r14d` | call+memory | 0x5b1462 | fwd |
| ML-KEM matrix expansion (public) | +0x92 | je | reg/arith | `0x5b1300: test %eax,%eax` | memory | 0x5b1497 | fwd |
| ML-KEM matrix expansion (public) | +0xad | je | reg/arith | `0x5b131b: test %eax,%eax` | memory | 0x5b1497 | fwd |
| ML-KEM matrix expansion (public) | +0x116 | je | reg/arith | `0x5b1383: test %rax,%rax` | memory | 0x5b1479 | fwd |
| ML-KEM matrix expansion (public) | +0x121 | je | mem | `0x5b138c: cmpq $0x0,0x70(%rax)` | memory | 0x5b1482 | fwd |
| ML-KEM matrix expansion (public) | +0x131 | je | reg/arith | `0x5b139e: test %rax,%rax` | memory | 0x5b148b | fwd |
| ML-KEM matrix expansion (public) | +0x13e | je | reg/arith | `0x5b13ab: test %rdi,%rdi` | call+memory | 0x5b1497 | fwd |
| ML-KEM matrix expansion (public) | +0x160 | je | reg/arith | `0x5b13ce: test %eax,%eax` | arithmetic/control | 0x5b1497 | fwd |
| ML-KEM matrix expansion (public) | +0x17a | je | reg/arith | `0x5b13e4: cmp $0xaa,%rax` | arithmetic/control | 0x5b1450 | fwd |
| ML-KEM matrix expansion (public) | +0x183 | ja | reg/arith | `0x5b13ec: cmp $0xff,%r13` | memory | 0x5b12d0 | back |
| ML-KEM matrix expansion (public) | +0x1a9 | ja | reg/arith | `0x5b1413: cmp $0xd00,%esi` | memory | 0x5b1430 | fwd |
| ML-KEM matrix expansion (public) | +0x1b7 | je | reg/arith | `0x5b1420: cmp $0xff,%r13` | arithmetic/control | 0x5b12d0 | back |
| ML-KEM matrix expansion (public) | +0x1d4 | ja | reg/arith | `0x5b143e: cmp $0xd00,%ecx` | memory | 0x5b13e0 | back |
| ML-KEM matrix expansion (public) | +0x1e7 | jb | reg/arith | `0x5b1450: cmp $0x100,%r13` | arithmetic/control | 0x5b137f | back |
| ML-KEM matrix expansion (public) | +0x1fb | jne | mem | `0x5b1467: cmp 0x4(%rsp),%ebp` | arithmetic/control | 0x5b12ba | back |
| ML-KEM vector decode 12-bit | +0x2 | jle | reg/arith | `0x5b15b0: test %edx,%edx` | memory | 0x5b1632 | fwd |
| ML-KEM vector decode 12-bit | +0x17 | je | reg/arith | `0x5b15c0: cmp $0x80,%rcx` | memory | 0x5b1620 | fwd |
| ML-KEM vector decode 12-bit | +0x54 | ja | reg/arith | `0x5b15fd: cmp $0xd00,%r11d` | arithmetic/control | 0x5b1637 | fwd |
| ML-KEM vector decode 12-bit | +0x68 | jb | reg/arith | `0x5b1611: cmp $0xd01,%r9d` | arithmetic/control | 0x5b15c0 | back |
| ML-KEM vector decode 12-bit | +0x80 | jg | reg/arith | `0x5b162e: dec %edx` | arithmetic/control | 0x5b15b4 | back |
| ML-KEM vector encode | +0x7 | js | reg/arith | `0x5b14c5: test %edx,%edx` | arithmetic/control | 0x5b15a0 | fwd |
| ML-KEM vector encode | +0x11 | jle | reg/arith | `0x5b14cf: test %ecx,%ecx` | arithmetic/control | 0x5b1566 | fwd |
| ML-KEM vector encode | +0x2c | jle | reg/arith | `0x5b14ea: dec %eax` | arithmetic/control | 0x5b1566 | fwd |
| ML-KEM vector encode | +0x53 | je | reg/arith | `0x5b150c: cmp $0x200,%r10` | arithmetic/control | 0x5b14e0 | back |
| ML-KEM vector encode | +0x59 | jb | reg/arith | `0x5b1517: add %edx,%ebx` | memory | 0x5b156c | fwd |
| ML-KEM vector encode | +0x63 | jb | reg/arith | `0x5b1520: cmp $0x40,%ebx` | arithmetic/control | 0x5b1500 | back |
| ML-KEM vector encode | +0x65 | jne | unknown | `?` | arithmetic/control | 0x5b1540 | fwd |
| ML-KEM vector encode | +0x6a | jae | reg/arith | `0x5b1527: cmp $0x40,%ecx` | memory | 0x5b1593 | fwd |
| ML-KEM vector encode | +0x83 | jae | reg/arith | `0x5b1540: cmp $0x40,%ecx` | memory | 0x5b1579 | fwd |
| ML-KEM vector encode | +0x93 | je | reg/arith | `0x5b1551: test %ecx,%ecx` | arithmetic/control | 0x5b1586 | fwd |
| ML-KEM CBD sampling eta=2 | +0x5a | je | reg/arith | `0x5b2808: test %eax,%eax` | memory | 0x5b2907 | fwd |
| ML-KEM CBD sampling eta=2 | +0x14a | jne | reg/arith | `0x5b28f4: cmp $0x80,%rax` | arithmetic/control | 0x5b2830 | back |
| ML-KEM CBD sampling eta=2 | +0x192 | jne | reg/arith | `0x5b293b: cmp $0x80,%rcx` | arithmetic/control | 0x5b2910 | back |
| ML-KEM CBD sampling eta=3 | +0x7e | je | reg/arith | `0x5b29cc: test %eax,%eax` | memory | 0x5b2d07 | fwd |
| ML-KEM CBD sampling eta=3 | +0x3aa | jne | reg/arith | `0x5b2cf6: cmp $0x40,%rcx` | arithmetic/control | 0x5b29f0 | back |
| ML-KEM CBD sampling eta=3 | +0x3f2 | jne | reg/arith | `0x5b2d3b: cmp $0xc7,%rcx` | arithmetic/control | 0x5b2d10 | back |
| ML-KEM CBD vector sampling then NTT | +0x21 | jle | reg/arith | `0x5b165e: test %r8d,%r8d` | memory | 0x5b16c0 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x60 | je | reg/arith | `0x5b169e: test %eax,%eax` | call | 0x5b16b7 | fwd |
| ML-KEM CBD vector sampling then NTT | +0x73 | jg | reg/arith | `0x5b16b1: dec %ebx` | arithmetic/control | 0x5b1680 | back |
| ML-KEM hash H | +0x2e | je | reg/arith | `0x5b2e3c: test %eax,%eax` | memory | 0x5b2ead | fwd |
| ML-KEM hash H | +0x49 | je | reg/arith | `0x5b2e57: test %eax,%eax` | arithmetic/control | 0x5b2e94 | fwd |
| ML-KEM hash H | +0x4e | je | reg/arith | `0x5b2e5b: test %rbx,%rbx` | memory | 0x5b2e6e | fwd |
| ML-KEM hash H | +0x56 | je | reg/arith | `0x5b2e63: test %rax,%rax` | memory | 0x5b2e6e | fwd |
| ML-KEM hash H | +0x5c | jne | mem | `0x5b2e68: testb $0x2,0x10(%rax)` | memory | 0x5b2e99 | fwd |
| ML-KEM hash G | +0x2e | je | reg/arith | `0x5b2d7c: test %eax,%eax` | memory | 0x5b2ded | fwd |
| ML-KEM hash G | +0x49 | je | reg/arith | `0x5b2d97: test %eax,%eax` | arithmetic/control | 0x5b2dd4 | fwd |
| ML-KEM hash G | +0x4e | je | reg/arith | `0x5b2d9b: test %rbx,%rbx` | memory | 0x5b2dae | fwd |
| ML-KEM hash G | +0x56 | je | reg/arith | `0x5b2da3: test %rax,%rax` | memory | 0x5b2dae | fwd |
| ML-KEM hash G | +0x5c | jne | mem | `0x5b2da8: testb $0x2,0x10(%rax)` | memory | 0x5b2dd9 | fwd |
| ML-KEM public-key hash | +0x59 | je | reg/arith | `0x5b08a7: test %eax,%eax` | memory | 0x5b099b | fwd |
| ML-KEM public-key hash | +0x96 | je | reg/arith | `0x5b08df: cmp $0x200,%rsi` | memory | 0x5b0930 | fwd |
| ML-KEM public-key hash | +0xa5 | jbe | reg/arith | `0x5b08f2: cmp $0x33,%eax` | memory | 0x5b08d0 | back |
| ML-KEM public-key hash | +0xb9 | je | reg/arith | `0x5b0905: cmp $0x40,%r8d` | arithmetic/control | 0x5b0921 | fwd |
| ML-KEM public-key hash | +0xf6 | je | reg/arith | `0x5b0944: test %eax,%eax` | memory | 0x5b099b | fwd |
| ML-KEM public-key hash | +0x109 | jb | reg/arith | `0x5b0956: cmp %rax,%rbp` | memory | 0x5b08c0 | back |
| ML-KEM public-key hash | +0x123 | je | reg/arith | `0x5b0971: test %eax,%eax` | memory | 0x5b099b | fwd |
| ML-KEM KDF | +0x2a | je | reg/arith | `0x5b2698: test %eax,%eax` | memory | 0x5b26de | fwd |
| ML-KEM KDF | +0x3f | je | reg/arith | `0x5b26ad: test %eax,%eax` | memory | 0x5b26de | fwd |
| ML-KEM KDF | +0x52 | je | reg/arith | `0x5b26c0: test %eax,%eax` | memory | 0x5b26de | fwd |
| ML-KEM PRF | +0x2d | je | reg/arith | `0x5b271b: test %eax,%eax` | memory | 0x5b278a | fwd |
| ML-KEM PRF | +0x46 | je | reg/arith | `0x5b2734: test %eax,%eax` | arithmetic/control | 0x5b2773 | fwd |
| ML-KEM PRF | +0x4b | je | reg/arith | `0x5b2738: test %r14,%r14` | memory | 0x5b274b | fwd |
| ML-KEM PRF | +0x53 | je | reg/arith | `0x5b2740: test %rax,%rax` | memory | 0x5b274b | fwd |
| ML-KEM PRF | +0x59 | jne | mem | `0x5b2745: testb $0x2,0x10(%rax)` | memory | 0x5b2778 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x4739ae: test %eax,%eax` | memory | 0x473ab5 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x4739c7: test %eax,%eax` | memory | 0x473ab5 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x4739de: test %eax,%eax` | memory | 0x473ab5 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x4739f9: test %eax,%eax` | call+memory | 0x473ab5 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x473a5b: test %eax,%eax` | call+memory | 0x473b91 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x473a86: test %eax,%eax` | memory | 0x473b91 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18c | je | reg/arith | `0x473a99: test %rcx,%rcx` | arithmetic/control | 0x473cba | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x196 | jae | reg/arith | `0x473aa2: cmp $0x4,%rcx` | arithmetic/control | 0x473bb3 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2a7 | jae | reg/arith | `0x473bb3: cmp $0x20,%rcx` | arithmetic/control | 0x473bc2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2fe | jne | reg/arith | `0x473c0b: cmp %rsi,%rdx` | arithmetic/control | 0x473be0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x337 | je | reg/arith | `0x473c44: cmp %rdx,%rcx` | arithmetic/control | 0x473cb2 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x33c | je | reg/arith | `0x473c49: test $0x1c,%cl` | memory | 0x473c9e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x366 | jne | reg/arith | `0x473c73: cmp %rdi,%rdx` | arithmetic/control | 0x473c60 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3a0 | jne | reg/arith | `0x473cad: cmp %rdx,%rcx` | memory | 0x473c9e | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3d0 | je | mem | `0x473cd9: cmpb $0x0,0x48cfe8(%rip)        # 900cc8 <_RNvNtNtCsl3RRw3JrgbE_10openssl_rs6ml_kem3key11CANARY_MASK>` | arithmetic/control | 0x473ce7 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x58 | ja | reg/arith | `0x5ad680: cmp $0x7e,%rax` | memory | 0x5ada21 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xb0 | jbe | reg/arith | `0x5ad6dc: cmp $0x7,%r8` | memory | 0x5ad737 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0xf9 | jae | reg/arith | `0x5ad726: cmp %r13,%r14` | memory | 0x5ad740 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x105 | jae | reg/arith | `0x5ad732: cmp %r12,%r15` | arithmetic/control | 0x5ad740 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2c0 | jne | reg/arith | `0x5ad8ed: cmp %r13,%r8` | memory | 0x5ad780 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2d7 | ja | reg/arith | `0x5ad900: cmp $0xff,%r8` | arithmetic/control | 0x5ada0c | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x2e4 | jae | reg/arith | `0x5ad90d: cmp $0x100,%rcx` | memory | 0x5ad9f7 | fwd |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x392 | jb | reg/arith | `0x5ad9bf: cmp %rbx,%r8` | arithmetic/control | 0x5ad900 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x39f | jne | reg/arith | `0x5ad9c8: cmp $0x100,%rcx` | arithmetic/control | 0x5ad680 | back |
| ML-KEM forward NTT (used by re-encryption on secret-derived data) | +0x3b2 | ja | reg/arith | `0x5ad9db: cmp $0x3,%rsi` | arithmetic/control | 0x5ad670 | back |
