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
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | `_RNvNtNtCslddWxb5Ci21_10openssl_rs6ml_kem3key5decap` @ 0x27ec50 | 1570 | 340 | 15 | 0 | 1 | 1 | 0 | 0 | 9 | 0 |

## Coverage

- expected targets: 1
- resolved uniquely and disassembled: 1
- failed: 0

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

- none in any audited range.

## Dispatch-looking direct calls in the audited ranges

- none.

## cmov / setcc operand classes

Operand and address class only. `fixed` means a register or a stack/rip-based address; `register-based` means a memory operand addressed through an arbitrary register. Neither is a taint result.

| function | cmov | register | memory | fixed | register-based | setcc |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM decapsulation carrier (implicit-rejection comparison + select) | 1 | 1 | 0 | 1 | 0 | 1 |

## Whole-DSO cpuid scan

- `cpuid` instructions in the DSO: **16**
- of those inside the audited ranges: **0**
- first addresses: 0x16acd8, 0x16acf9, 0x16ad1a, 0x16ad31, 0x16ad83, 0x16ad9a, 0x16af25, 0x16b033, 0x16b0d9, 0x16b298, 0x661505, 0x66152b, 0x66154d, 0x661561, 0x66158c, 0x66159f

## Conditional jumps, per branch

`src` is the nearest preceding flag-setting instruction's operand class (mem = the flags were computed against a memory operand); `guarded` is what the fall-through window touches before the next transfer. Neither is a secret-taint result.

| function | offset | jcc | src | setter | guarded | target | dir |
|---|---:|---|---|---|---|---:|---|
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
