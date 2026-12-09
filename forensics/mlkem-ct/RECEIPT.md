# PQ-MLKEM-LEAKAGE — candidate-bound constant-time audit of ML-KEM decapsulation

Status: **CLOSED** (2026-12-03). The disassembly audit and the canary both produced
real output, and the canary is detected by a **memory-tracking** instrument
(ctgrind) that the register-only disassembly classifier is blind to. BINSEC
`-checkct` was attempted and is **NOT_RUN** with the precise blocker in §5; it is
not claimed as a pass, and the closure rests on disassembly + ctgrind.

## 1. Source and artefact identity

| item | value |
|---|---|
| source commit (`git rev-parse HEAD`) | `3752284f113a8b97346c5d0bc2be1969a636a079` |
| `src` tree fingerprint (900 `.rs`, `LC_ALL=C sort`) | `57ac325b17c9db9534bd26c76074a79a685ab3557d9ff9e241721b7235b3cf8d` |
| `src/ml_kem/key.rs` | `d6ddf75902b1fb7d7716e96e676cd51ccc82b039178f2748c238ea1c1fc27389` |
| `src/runtime/constant_time.rs` | `8f075bbf44490b0c24d9a72ef988e2a65d9ba003db244fa003a943f9a42101a5` |
| `Cargo.lock` | `5a9e8b9d2cfd1fd815306789df15cc55fa0d7b7abb95d97734c80306462a708e` |
| rustc / cargo | `1.98.1 (48a229cea 2026-09-01)` / `1.98.1 (797e8a9bc 2026-08-05)` |
| target / profile | `x86_64-unknown-linux-gnu`; `cargo build --release --lib --offline`, `[profile.release]` = `overflow-checks=true`, panic `unwind` |
| `libopenssl_rs.a` | `fe6ae299c00f8390065e2a89ce2d4ca938740cfdaa3395395181a23777f5ed90` |
| **distribution DSO** | **`b46e464251fa06e176d98c35c13772d78421c7ef207388ea2c8b551b5f932503`** (17,252,824 B, build-id `b7a0504f…`) |
| venue | court `openssl-rs-court:1`, cgroup `memory.max=4294967296` (4 GiB), `RLIMIT_DATA` raised to 6 GiB (`OPENSSL_RS_COURT_DATA=6291456`) because a 4 GiB `RLIMIT_DATA` has failed at link; `CARGO_BUILD_JOBS=4`; one heavy command at a time |

The build is the existing distribution link path (`artifacts/phase2/shell/libcrypto.shell.rs`
+ `artifacts/phase2/libcrypto.ld`), not a new harness:
`forensics/mlkem-ct/build_candidate.sh`. One clean build; reproducibility of the
*identical* digest was not re-run here (PFP-31's two-clean-build result is not
transferred).

## 2. Disassembly audit (mandatory)

`courts/phase18/timing/binary_branch_audit.py` on the candidate DSO.

* **ML-KEM-scoped inventory** (`forensics/mlkem-ct/targets-mlkem.json`, the 19
  ML-KEM entries of the PFP-31 inventory): **exit 0**, `19 expected targets
  resolved uniquely with complete disassembly; 1 resolved through a verified
  LLVM-suffix witness`. Raw output: `raw/audit-mlkem.md`, `.stderr`.
  * `key::decap` @ `0x41fc00`: **`secret-derived conditional jumps: 0`**.
  * one `setcc` `0x41ffc6 setne %al` from `0x41ffc4 test %dl,%dl`
    (secret-derived, consumed arithmetically);
  * one `cmov` `0x41ffe7 cmovne %rcx,%rdx` from `0x41ffda cmpl $0x0,0xa0(%rsp)`
    (classified `public-bound` only because the comparison reads memory).
* **Full PFP-31 inventory (31 targets)**: **exit 1 / FAIL-CLOSED**,
  `REFUSED target="…SOS kernel…" symbol="arith::mont_mul_sos_into" reason=missing`
  (30/31). This is the known `PFP-54`/`PFP-55` inlined-carrier coverage gap in a
  BIGNUM target, **unrelated to ML-KEM**; the decap target resolved. It is
  recorded, not hidden: `raw/audit-pfp31.md`, `.stderr`.

The relevant release code at the select (`raw/disasm-decap.txt`):

```
41ffae: movzbl (%rbx,%rcx,1),%esi        # CRYPTO_memcmp accumulation loop
41ffb2: xor    0x0(%rbp,%rcx,1),%sil
41ffb7: inc    %rcx
41ffba: or     %sil,%dl
41ffbd: cmp    %rcx,%rax
41ffc0: jne    41ffae                    # public-bound back edge
41ffc2: xor    %eax,%eax
41ffc4: test   %dl,%dl
41ffc6: setne  %al                       # secret-derived setcc
41ffc9: mov    %eax,0xa0(%rsp)           # mask spilled to memory
41ffda: cmpl   $0x0,0xa0(%rsp)           # compares the spilled mask
41ffe2: mov    $0xff,%edx
41ffe7: cmovne %rcx,%rdx                 # branchless mask select
...
420000: movzbl (%rsp,%rcx,1),%edi         # select store loop
420004: movzbl 0x40(%rsp,%rcx,1),%r8d
420012: and    0xa0(%rsp),%edi
420021: and    0xa0(%rsp),%r8d
420029: or     %edi,%r8d
42002c: mov    %r8b,(%r9,%rcx,1)
420033: cmp    $0x20,%rcx
420037: jne    420000                    # public-bound back edge
```

**Established:** no conditional *jump* in `key::decap` depends on the comparison
result; the select is `and`/`and`/`or`; the only loop transfers are fixed bounds.
**Not established by this alone:** the mask is memory-borne (`0xa0(%rsp)`), and
the classifier's taint model does not follow memory (`binary_branch_audit.py`
§"A within-function may-taint analysis over registers. Memory is not modelled").
So a `jcc` on that spilled mask would be misclassified `public-bound`. That is
the blocker this item had to discharge, and it is what §4 reproduces.

## 3. BINSEC `-checkct` — **NOT_RUN**

Command (from `binsec/decap-run.txt`; BINSEC 0.11.3, Z3 4.8.12 installed in the
tools court with the repo mounted at `/work`):

```
binsec -sse -checkct -checkct-leak-info instr \
  -smt-solver z3:smtlib -smt-timeout 10 -sse-depth 200000 -sse-timeout 420 \
  -sse-jump-enum 8 -sse-script decap.cfg <canary-b DSO>
```

Script `binsec/decap.cfg`: `starting from <…ml_kem3key5decap>` /
`with concrete stack pointer` / `explore all`.

Observed (quoted from `binsec/decap-run.txt`):

```
visited instructions (static)    839
branching points                 6
visited instructions (unrolled)  108
completed/cut paths              0
  - 7 SMT solver queries remain unsolved (-smt-timeout)
[checkct:result] Program status is : unknown (70.214)
```

A second attempt with `-smt-timeout 60` produced the same outcome
(`Program status is : unknown (420.568)`). The stall is at dynamic-call target
resolution inside a **shared object** (GOT-indirect calls in the decap body,
e.g. `call *0x…(%rip)`), which becomes a solver query Z3 4.8.12 does not
discharge; exploration never reaches the select. **No leak is reported and no
pass is claimed.** A statically linked executable (and a newer solver) would be
required; that is a follow-up, not evidence obtained here.

## 4. Canary / negative control (memory-borne branch)

Two canaries were built from a **scratch `git archive HEAD` copy** (never the
shipped tree), replacing the select in `src/ml_kem/key.rs` with a genuine
branch on the mask: `forensics/mlkem-ct/build_canary.sh`.

| | canary A (`register`) | canary B (`memory`) |
|---|---|---|
| DSO sha256 | `e8ef51c8fdf8dde323528de64d8653fae53e6834b67dfe621ae8875a50a6cddf` | `1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86` |
| emitted branch | `43db98: cmpl $0x0,0xa4(%rsp)` → `43dba0: je 43dba9` | `473cd9: cmpb $0x0,CANARY_MASK(%rip)` → `473ce0: je 473ce7` |
| register-only classifier | **0 secret-derived conditional jumps (MISS)** | **0 secret-derived conditional jumps (MISS)** |
| ctgrind | not run | **2 `key::decap` contexts** (all three params) |

Both canaries compile the comparison result to a **memory** compare (`0xa4(%rsp)`
/ `CANARY_MASK(%rip)`) followed by a real `je`, and
`binary_branch_audit.py` calls both `public-bound` — reproducing the ledger's
blocker exactly (`raw/audit-canary-a.md`, `raw/audit-canary-b.md`).

**ctgrind (Valgrind memcheck; taints the 64-byte FIPS-203 private seed at the
`EVP_PKEY_fromdata` boundary, as in PFP-31) is memory-tracking and does fire:**

| param | candidate errors / contexts | candidate `decap` | canary-B errors / contexts | canary-B `decap` |
|---|---|---|---|---|
| 512 | 1271 / 3 | **0** | 1273 / 5 | **2** |
| 768 | 2895 / 3 | **0** | 2897 / 5 | **2** |
| 1024 | 4990 / 3 | **0** | 4992 / 5 | **2** |

Canary-B context instruction: `at 0x52ADCE0: …key::decap` in every run; the
canary `je` is at file `0x473ce0`, and `0x52adce0 − 0x473ce0 = 0x4e3a000`
(the page-aligned DSO load base), so the reported transfer is the introduced
memory-borne branch. Logs: `ctgrind/*.out`, `ctgrind/*.stdout`.

The candidate's 1271/2895/4990 totals reproduce PFP-31's post-repair profile
byte-for-byte, so this is continuous with, not a new baseline.

## 5. What is established / NOT established

**Established**

* At `3752284f1`, the release `key::decap` has **no secret-derived conditional
  jump** in the ML-KEM-scoped inventory (exit 0), all three parameter sets run.
* The implicit-rejection mask derivation and select are branch-free in the
  release artefact (`setne` + `cmovne` + `and`/`and`/`or`); the only conditional
  transfers are public loop bounds.
* A memory-borne secret branch **is** a real defect class here, it **is** missed
  by the register-only disassembly classifier, and it **is** detected by a
  memory-tracking instrument (ctgrind) on the exact artefact.
* On the candidate, ctgrind reports **0** `key::decap` contexts for 512/768/1024.

**NOT established**

* BINSEC `-checkct` did not run to a verdict (`NOT_RUN`, §3). No BINSEC pass.
* ctgrind is a definedness-taint instrument: it reports conditional
  jumps/moves that depend on tainted data. It is not a dudect timing result, and
  it does not establish constant-time behaviour for the arithmetic on secret
  data outside `key::decap`; the 1271/2895/4990 non-decap contexts are the same
  PFP-31 baseline and are not classified here.
* No statistical timing measurement (dudect) was wired; it would take >1 h, so it
  is skipped and reported as `NOT_RUN`.

## 6. Residual obligation

`PQ-MLKEM-LEAKAGE` is closed on disassembly + ctgrind + a firing memory-borne
canary. Remaining, explicitly not claimed:

1. a BINSEC (or equivalent memory-taint, whole-entry) verdict on the decap
   entry — blocked on a **static** executable and a solver that discharges the
   dynamic-call queries;
2. classification of the non-`decap` taint contexts (PFP-33-style);
3. a statistical timing result (dudect) for the rejection path.

## 7. Files

* `forensics/mlkem-ct/build_candidate.sh`, `build_canary.sh`
* `forensics/mlkem-ct/targets-mlkem.json`
* `forensics/mlkem-ct/raw/audit-mlkem.md`, `audit-mlkem.stderr`
* `forensics/mlkem-ct/raw/audit-pfp31.md`, `audit-pfp31.stderr`
* `forensics/mlkem-ct/raw/audit-canary-{a,b}.md`, `*.stderr`
* `forensics/mlkem-ct/raw/disasm-decap.txt`
* `forensics/mlkem-ct/raw/build-inputs.txt`, `canary-{a,b}-build.txt`
* `forensics/mlkem-ct/binsec/decap.cfg`, `decap-run.txt`
* `forensics/mlkem-ct/ctgrind/{candidate,canary-b}-{512,768,1024}.{out,stdout}`
