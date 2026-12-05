# Binary branch audit — review aid, not a proof

- DSO: `/work/court/frc4/bw-mlkem-canary/distribution/libcrypto.so.3`
- SHA-256: `5c05e15d38d95da5d155cbe545c0389a5212c1f8dbf0e7cc35401a6d44f5a47b`
- `.text` SHA-256: `2575b5e2d0124869ae42de3e2e331ad0ef1c8d140570a48c24136e76f6cfd2dd`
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
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap` @ 0x39c5c0 | 1487 | 327 | 15 | 0 | 0 | 1 | 0 | 0 | 11 | 0 |

## Coverage

- expected targets: 1
- resolved uniquely and disassembled: 1
- failed: 0

## Comparison-result branch contract

Register taint is seeded on the XOR/OR comparison accumulation and propagated over the basic-block CFG. `public-bound` means no tracked comparison register reaches the condition, not that the branch is harmless. Memory and implicit flow are not modelled.

### ML-KEM decapsulation carrier (implicit-rejection comparison + select)

- accumulated registers: `xmm0`, `xmm1`
- accumulation loop 0x39c890..0x39c8be: `xmm0`, `xmm1`

| kind | addr | instruction | condition source | class |
|---|---|---|---|---|
| jcc | `0x39c660` | `je 39c75e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x39c65e: test %eax,%eax` | **public-bound** |
| jcc | `0x39c679` | `je 39c75e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x39c677: test %eax,%eax` | **public-bound** |
| jcc | `0x39c690` | `je 39c75e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x39c68e: test %eax,%eax` | **public-bound** |
| jcc | `0x39c6ab` | `je 39c75e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x19e>` | `0x39c6a9: test %eax,%eax` | **public-bound** |
| jcc | `0x39c715` | `je 39c83a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x39c70b: test %eax,%eax` | **public-bound** |
| jcc | `0x39c738` | `je 39c83a <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x27a>` | `0x39c736: test %eax,%eax` | **public-bound** |
| jcc | `0x39c745` | `je 39c85c <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x29c>` | `0x39c742: test %rax,%rax` | **public-bound** |
| jcc | `0x39c74f` | `jae 39c863 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2a3>` | `0x39c74b: cmp $0x4,%rax` | **public-bound** |
| jcc | `0x39c867` | `jae 39c872 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2b2>` | `0x39c863: cmp $0x20,%rax` | **public-bound** |
| jcc | `0x39c8be` | `jne 39c890 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x2d0>` | `0x39c8bb: cmp %rdx,%rcx` | **public-bound** |
| jcc | `0x39c8f7` | `je 39c962 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3a2>` | `0x39c8f4: cmp %rcx,%rax` | **public-bound** |
| jcc | `0x39c8fb` | `je 39c94e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x39c8f9: test $0x1c,%al` | **public-bound** |
| jcc | `0x39c926` | `jne 39c910 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x350>` | `0x39c923: cmp %rsi,%rcx` | **public-bound** |
| jcc | `0x39c960` | `jne 39c94e <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x38e>` | `0x39c95d: cmp %rcx,%rax` | **public-bound** |
| setcc | `0x39c966` | `setne %al` | `0x39c964: test %dl,%dl` | **secret-derived** |
| jcc | `0x39c980` | `je 39c996 <_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap+0x3d6>` | `0x39c978: cmpl $0x0,0xa4(%rsp)` | **public-bound** |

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
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | 0 | 0 | 0 | 0 | 0 | 1 |

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x16acd8, 0x16acf9, 0x16ad1a, 0x16ad31, 0x16ad83, 0x16ad9a, 0x16af25, 0x16b033, 0x16b0d9, 0x16b298, 0x666155, 0x66617b, 0x66619d, 0x6661b1, 0x6661dc, 0x6661ef

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xa0 | je | reg/arith | `0x39c65e: test %eax,%eax` | memory | 0x39c75e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xb9 | je | reg/arith | `0x39c677: test %eax,%eax` | memory | 0x39c75e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xd0 | je | reg/arith | `0x39c68e: test %eax,%eax` | memory | 0x39c75e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0xeb | je | reg/arith | `0x39c6a9: test %eax,%eax` | call+memory | 0x39c75e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x155 | je | reg/arith | `0x39c70b: test %eax,%eax` | call+memory | 0x39c83a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x178 | je | reg/arith | `0x39c736: test %eax,%eax` | memory | 0x39c83a | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x185 | je | reg/arith | `0x39c742: test %rax,%rax` | arithmetic/control | 0x39c85c | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x18f | jae | reg/arith | `0x39c74b: cmp $0x4,%rax` | arithmetic/control | 0x39c863 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2a7 | jae | reg/arith | `0x39c863: cmp $0x20,%rax` | arithmetic/control | 0x39c872 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x2fe | jne | reg/arith | `0x39c8bb: cmp %rdx,%rcx` | arithmetic/control | 0x39c890 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x337 | je | reg/arith | `0x39c8f4: cmp %rcx,%rax` | arithmetic/control | 0x39c962 | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x33b | je | reg/arith | `0x39c8f9: test $0x1c,%al` | memory | 0x39c94e | fwd |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x366 | jne | reg/arith | `0x39c923: cmp %rsi,%rcx` | arithmetic/control | 0x39c910 | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3a0 | jne | reg/arith | `0x39c95d: cmp %rcx,%rax` | memory | 0x39c94e | back |
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | +0x3c0 | je | mem | `0x39c978: cmpl $0x0,0xa4(%rsp)` | call+memory | 0x39c996 | fwd |
