# Binary branch audit — review aid, not a proof

- DSO: `/work/court/frc4/bw-mlkem-canary-accum/distribution/libcrypto.so.3`
- SHA-256: `72d0e2775a6611050f96416358c399dc019acbfc04d8d1cd18c3d6d7b34724c2`
- `.text` SHA-256: `9773073a71fbc99b9d9c4a98ae18aadded346d2e2eea9ecc34ab77055beeb45b`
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
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap` @ 0x34bdb0 | 1443 | 320 | 15 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |

## Coverage

- expected targets: 1
- resolved uniquely and disassembled: 1
- failed: 1
  - ML-KEM decapsulation carrier (implicit-rejection comparison + select) (`key::decap`): secret-derived-conditional-jump detail: 0x34c144 je 34c15a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3aa> condition from 0x34c142: test %dl,%dl

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x34c070..0x34c09e: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x34be50` | `je 34bf4e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x34be4e: test %eax,%eax` | **public-bound** |
| jcc | `0x34be69` | `je 34bf4e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x34be67: test %eax,%eax` | **public-bound** |
| jcc | `0x34be80` | `je 34bf4e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x34be7e: test %eax,%eax` | **public-bound** |
| jcc | `0x34be9b` | `je 34bf4e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x34be99: test %eax,%eax` | **public-bound** |
| jcc | `0x34bf05` | `je 34c02a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x34befb: test %eax,%eax` | **public-bound** |
| jcc | `0x34bf28` | `je 34c02a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x34bf26: test %eax,%eax` | **public-bound** |
| jcc | `0x34bf35` | `je 34c15a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3aa>` | `0x34bf32: test %rax,%rax` | **public-bound** |
| jcc | `0x34bf3f` | `jae 34c04c <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x29c>` | `0x34bf3b: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x34c050` | `jae 34c05b <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2ab>` | `0x34c04c: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x34c09e` | `jne 34c070 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2c0>` | `0x34c09b: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x34c0d7` | `je 34c142 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x392>` | `0x34c0d4: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x34c0db` | `je 34c12e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x37e>` | `0x34c0d9: test $0x1c,%al` | **public-bound** |
| jcc | `0x34c106` | `jne 34c0f0 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x340>` | `0x34c103: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x34c140` | `jne 34c12e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x37e>` | `0x34c13d: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x34c144` | `je 34c15a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3aa>` | `0x34c142: test %dl,%dl` | **secret-derived** |

- secret-derived conditional jumps: 1
- undetermined conditions: 0

## Divisions

- none in any audited range.

## Dispatch-looking direct calls in the audited ranges

- none.

## cmov / setcc operand classes

Operand and address class only. `fixed` means a register or a stack/rip-based address; `register-based` means a memory operand addressed through an arbitrary register. Neither is a taint result.

| function | cmov | register | memory | fixed | register-based | setcc |
|---|---:|---:|---:|---:|---:|---:|

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x16ace8, 0x16ad09, 0x16ad2a, 0x16ad41, 0x16ad93, 0x16adaa, 0x16af35, 0x16b043, 0x16b0e9, 0x16b2a8, 0x665425, 0x66544b, 0x66546d, 0x665481, 0x6654ac, 0x6654bf

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x34be4e: test %eax,%eax` | memory | 0x34bf4e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x34be67: test %eax,%eax` | memory | 0x34bf4e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x34be7e: test %eax,%eax` | memory | 0x34bf4e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x34be99: test %eax,%eax` | call+memory | 0x34bf4e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x34befb: test %eax,%eax` | call+memory | 0x34c02a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x34bf26: test %eax,%eax` | memory | 0x34c02a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x34bf32: test %rax,%rax` | arithmetic/control | 0x34c15a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x34bf3b: cmp $0x4,%rax` | arithmetic/control | 0x34c04c | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2a0 | jae | reg/arith | `0x34c04c: cmp $0x20,%rax` | arithmetic/control | 0x34c05b | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2ee | jne | reg/arith | `0x34c09b: cmp %rdx,%rcx` | arithmetic/control | 0x34c070 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x327 | je | reg/arith | `0x34c0d4: cmp %rcx,%rax` | arithmetic/control | 0x34c142 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x32b | je | reg/arith | `0x34c0d9: test $0x1c,%al` | memory | 0x34c12e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x356 | jne | reg/arith | `0x34c103: cmp %rsi,%rcx` | arithmetic/control | 0x34c0f0 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x390 | jne | reg/arith | `0x34c13d: cmp %rcx,%rax` | arithmetic/control | 0x34c12e | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x394 | je | reg/arith | `0x34c142: test %dl,%dl` | call+memory | 0x34c15a | fwd |
