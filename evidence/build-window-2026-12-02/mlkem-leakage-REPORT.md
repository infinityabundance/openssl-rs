# ML-KEM leakage — machine-code half (2026-12-03)

**Verdict: the site is branchless by direct disassembly, but the site-specific
negative control does not fire. The machine-code half of PQ-MLKEM-LEAKAGE is
NOT closed, and no constant-time claim is made.** No commit or push was
performed.

## Artefact

| item | value |
|---|---|
| source | `campaign/b-mlkem-leakage` @ `9e5b7df634b8bc76facfaa19e0a3ceffc93ad7b4`, tree `78ac38d1…` |
| profile | canonical release, `debug = 2`, `overflow-checks = true` (documented build) |
| stripped DSO | **`aa4f64f9dd55972eb1484b8d37842b819b6e33b77c0ec9d25c1a93b59e8d9455`** |
| build-id | `7e285b704f387b644d3b4bcdb45d4e1d2bd8f9d6` (unstripped / debug / stripped agree) |
| split | `SPLIT_VERIFIED`; `.text` byte-identical to the unstripped build |
| tooling | `courts/phase18/timing/binary_branch_audit.py` sha256 `8b07f7e9…`; 32-target inventory `evidence/frc4/branch-audit-2ec587d7/targets.json` |

Site `src/ml_kem/key.rs:633-638` (mask 633-636, select 637-638):
`mask = constant_time_eq_int_8(0, CRYPTO_memcmp(...))`,
`secret[i] = constant_time_select_8(mask, kr[i], failure_key[i])`.

## Disassembly at the site (candidate `aa4f64f9`)

```
27f014: 84 d2              test   %dl,%dl
27f016: 0f 95 c0           setne  %al              ; branchless normalisation
27f019: 89 84 24 a0 00 00  mov    %eax,0xa0(%rsp) ; value barrier
27f02a: 83 bc 24 a0 00 00  cmpl   $0x0,0xa0(%rsp) ; eq_int_8
27f032: ba ff 00 00 00     mov    $0xff,%edx
27f037: 48 0f 45 d1        cmovne %rcx,%rdx      ; mask, branchless
27f050..27f087             and/or + store loop, back edge cmp $0x20,%rcx; jne
```

No `jcc` is conditioned on the comparison result or the mask. The focused audit
(one target, `decap`) exits 0 with **0 secret-derived `jcc`**, one
secret-derived `setcc` (`setne`, branchless) and one `cmovne` (register
operands, fixed stack-slot compare). So the **control-flow shape at this site
is branchless in this binary/profile**.

## The negative control fails to fire (the finding)

A branchful variant of the *same site* (branch on `mask` after the barrier,
two `#[inline(never)]` sinks) compiles to `cmpl $0x0,0xa4(%rsp); je 0x39c980`.
The audit reports **exit 0**, classifying the condition `public-bound`, because
its comparison-taint model tracks registers only and this flag-setting
instruction reads memory. The PFP-31 repair's `value_barrier` is what puts the
mask in memory (`0xa4(%rsp)`), so the instrument cannot see a branch on the
repaired mask. This is a **demonstrated false negative at the exact consumption
site**.

A second control branching on the `CRYPTO_memcmp` accumulator (register-borne,
before any barrier) **does** fire: `secret-derived-conditional-jump` at
`0x34c144`, condition `test %dl,%dl`. The instrument works; it is blind to the
post-barrier memory-borne form.

Consequence: the audit's "0 secret-derived conditional jumps" at this site is
not self-validating. Under §16 and "deferred is never pass", it cannot be
promoted to a PASS for the machine-code half.

## Other observations

- The full 32-target inventory resolves 31/32 and exits 1: `stage_magnitude`
  (P-256) has no `.llvm.<digits>` symbol at this HEAD. Unrelated to ML-KEM;
  recorded as a stale coverage witness, not resolved here.
- **dudect: NOT_AVAILABLE** — no ML-KEM decapsulation harness exists, and the
  PFP-31 record states no dudect was run on this path.

## Required next step

A memory-modelling or dynamic detector at this site: BINSEC `-checkct` with a
validated SSE script, a ctgrind run in a court image that carries valgrind, or a
site-specific mechanical control that reads the `cmov`/branch instruction and
its operand address class directly. Until that control fires, the machine-code
half stays open.

## Venue / memory (AGENTS.md §6.1, §24.4)

Court `openssl-rs-court`, cgroup cap **4 GiB**, `RLIMIT_DATA` 4 GiB; cap rule
`min(4g, available−8g) = 4g`; one heavy command at a time. Host `available`
17 GiB (candidate build), 19 GiB (mask canary), 26 GiB (accum canary). Sampled
peaks: **3.09 GiB**, **3.857 GiB**, **3.598 GiB**. `memory.events` oom/oom_kill
stayed at 3/2 (delta 0) and no `RLIMIT_DATA` abort occurred.

## Evidence

`evidence/build-window-2026-12-02/`:
`mlkem-leakage-build.txt`, `mlkem-leakage-audit.txt`,
`mlkem-leakage-audit-decap-aa4f64f9.{md,stderr}`,
`mlkem-leakage-decap-aa4f64f9.disasm.txt`,
`mlkem-leakage-canary-audit.{md,stderr}`,
`mlkem-leakage-canary-accum-audit.{md,stderr}`,
`mlkem-leakage-canary-mask-digest.txt`,
`mlkem-leakage-canary-accum-digest.txt`,
`mlkem-leakage-canary.sh`, `mlkem-leakage-targets-decap.json`,
`CANDIDATE-aa4f64f9.{json,md}`.
