# FRC-5 — candidate-bound inventory and OpenSSH-reachable adjudication at libcrypto `2ec587d7`

**Status: `PARTIAL`.** The 99-site FRC-5 inventory is now bound to the frozen
libcrypto artifact `2ec587d7` (object sites) and to its frozen source commit
`d6b0c395` (source sites). It remains **0 of 99 discharged**. Five FRC-5
mechanism groups reachable from the OpenSSH-executed entry points are
`BLOCKED_TECHNICAL`; two entry-point mechanisms carry no FRC-5 site and are
`EXCLUDED` as empty sets. No label here is a safety certificate.

## 1. Identity and supersession

| item | value |
|---|---|
| artifact | `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3` |
| sha256 / build-id | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` / `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` |
| source commit (source sites) | `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac` (tree `f6cf959b…`, from `INSTALL-IDENTITY.json`) |
| new inventory | `evidence/frc5/CALL-SITES-2ec587d7.json` |
| adjudication | `evidence/frc5/candidate-2ec587d7.json` |
| runner | `evidence/frc5/run_callsites_2ec587d7.py` (imports `forensics/tools/frc_callsites.py` unchanged; overrides identity only) |
| adjudicator | `evidence/frc5/adjudicate_2ec587d7.py` |
| superseded record | `evidence/frc/closure-reeval/CALL-SITES-642d3e74.json` (**not edited**) |

The historical `642d3e74` record remains the evidence for that artifact. This
record is its `2ec587d7`-bound successor: object sites are re-derived from the
frozen DSO, and source sites are now read from the frozen source commit instead
of the working tree (the open identity caveat in `evidence/frc/FRC5-RESOLVER.md`
§4.3). The shipped-DSO record `evidence/frc5/CALL-SITES.json` is untouched.

The resolver consumes only the DSO itself (`objdump -d`, `nm`,
`readelf -rW`); it does not consume a detached DWARF companion. The frozen
deployment DSO retains `.symtab` (no `.debug` sections), and all five kernel
symbols are present at new addresses.

## 2. Counts at `2ec587d7`

| disposition | object | source | total |
|---|---:|---:|---:|
| `DISCHARGED` | 0 | 0 | **0** |
| `EXCLUDED` | 0 | 36 | **36** |
| `BLOCKED` | 26 | 37 | **63** |
| **total** | **26** | **73** | **99** |

Object sites by resolution class: **13 direct + 2 register-reaching-def +
11 rip-relative-memory-slot = 26**. Indirect `call`/`jmp` instructions in the
artifact: **71,301**, of which **13** resolve to a kernel.

Address-reference census (the completeness statement of
`evidence/frc/FRC5-RESOLVER.md` §3.2 re-checked at this DSO): 13 direct
calls, 1 address materialisation, 1 data slot, **0 other**. The one data slot is
`0x8f3e28`, written by the single `R_X86_64_RELATIVE` relocation whose addend is
`0x3d6b40` (`mont_reduce_into`); `readelf -lW` places the slot inside
`GNU_RELRO` (`0x813fc8` + `0x0e1038`). The one materialisation is
`lea 0xad6c(%rip),%r12 # 3d6b40` at `0x3cbdcd`, feeding
`call *%r12` at `0x3cbded` and `0x3cc10c`.

## 3. Deltas

### 3.1 vs candidate `642d3e74` (superseded inventory)

- **Added: 0. Removed: 0. Reclassified: 0.**
- Two object sites differ only in the LLVM module-hash suffix of their
  enclosing symbol: `P256Scalar::from_canonical_reduced` and
  `P256Scalar::invert` moved from `.llvm.5460446486544162658` to
  `.llvm.4742558309013170001`. This is a **codegen identity change**, not a
  vanished site; the same functions still contain the same `mont_reduce_into`
  GOT-slot call.
- Addresses and layout moved (`mont_reduce_into` `0x2bca40 → 0x3d6b40`, GOT
  `0x8f3e20 → 0x8f3e28`, `to_affine` calls `0x2b275d/0x2b2a7c →
  0x3cbded/0x3cc10c`); the dispatch shape and every disposition are identical.
- Source sites are unchanged at `file:line` (36 `EXCLUDED` test-only,
  37 `BLOCKED` production), and are now positively bound to `d6b0c395`.

### 3.2 vs shipped DSO `6188dbdc`

Object census moves from 21 to 26: direct 13 → 13, register-reaching-def
1 → 2, rip-relative-memory-slot 7 → 11 (**+1 register, +4 GOT**). That is a
change in the artifact's inlining/dispatch shape, not in the obligation. The
naive key-set diff shows 18/23 "old/new" entries because every Rust symbol's
crate hash is different (`Cs9b9li1tRnxb` vs `Cs1uDuBDmqPpp`); by
`(caller function, callee, class)` the only meaningful difference is the +5
indirect edges. Per the superseded record's correction, the earlier 87/51
shipped figures were themselves short by seven object edges; the shipped
record is retained as-is and is not re-derived here.

No removal in either delta is attributable to the resolver failing to recognise
an instruction: the address-reference census above accounts for every
kernel-address reference in the frozen artifact.

## 4. OpenSSH-executed entry points → FRC-5 mechanism groups

Reachability axis: the executed entry points are those witnessed in
`evidence/safe-compatible/openssh/dynamic-reachability.md`; the path from an
entry point to a kernel group is a **source-level call chain** plus the recorded
dynamic call witness. The dynamic witness attributes executed exported calls; it
does **not** trace internal kernels, so per-kernel `EXECUTED` reachability is
`ABSENT` (the FRC-6 gate). This is recorded, not glossed.

| mechanism group | kernel | object sites | reachable from | adjudication |
|---|---|---:|---|---|
| `P256-MONT-REDUCE` | `mont_reduce_into` | 13 | ECDSA P-256 sign/verify (`EVP_DigestSign*`), ECDH P-256 | **`BLOCKED_TECHNICAL`** |
| `P256-WIDE-MUL` | `wide_mul_x86` | 2 | ECDSA P-256 sign/verify, ECDH P-256 | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MONT-MUL` | `mont_mul_fallible` | 5 | DH (`DH_compute_key` + `BN_mod_exp_mont_consttime`), ECDSA P-384/521, RSA, ECDH P-384/521 | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MONT-LADDER` | `mont_mul_ladder_into` | 4 | same generic modexp path | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MODEXP-STAGED` | `mod_exp_core_consttime_staged` | 2 | `BN_mod_exp_mont_consttime` (P-384 ECDH, RSA, DH) | **`BLOCKED_TECHNICAL`** |
| `BN-CTX` | — | 0 | `BN_CTX_*` | **`EXCLUDED`** (empty set) |
| `ECDSA-SIG-ASN1` | — | 0 | `d2i_ECDSA_SIG` / `i2d_ECDSA_SIG` | **`EXCLUDED`** (empty set) |

The deciding witness for every `BLOCKED_TECHNICAL` row is the same technical
dependency, stated once and carried per site in the JSON:
**FRC-1 (mathematical correctness) and FRC-2 (memory correctness) are `PARTIAL`
at this candidate**, so `Pre(c) ⇒ P` is not established; a per-call-site witness
that the call targets the kernel is not a discharge of the kernel precondition
(AGENTS.md §7, §22). FRC-4 source-to-binary correspondence is additionally
`PARTIAL` for the inlined helpers, and FRC-6 per-kernel `EXECUTED`
reachability is `ABSENT`.

Reachability citations per group:

- **P256 groups**: `src/ec/ecdsa_ossl.rs:619` `typed_base_mul_x` →
  `src/ec/p256/fixed_base.rs:1243` → `:426` `table_mul` → `:482` `to_affine` →
  `:492` `to_canonical`; `src/ec/p256/fixed_base.rs:128-138`
  `fmul`/`fsqr` → `FieldKernel::mul`/`sqr`; `src/ec/ecdh_ossl.rs:221`
  `EC_POINT_mul`; dynamic witnesses
  `call-witness/sign-id_ecdsa.counts.txt` (`EVP_DigestSign` consumer-direct)
  and `call-witness/kex-ecdh-sha2-nistp256.counts.txt` (`ECDH_compute_key`
  consumer-direct, rc=0).
- **Generic groups**: `src/dh/key.rs:248` `DH_compute_key` → `:129`
  `ossl_dh_compute_key` → `:189` `meth.bn_mod_exp` → `:411` `dh_bn_mod_exp` →
  `:438` `bn_mod_exp_mont_policy` → `src/bn/mont.rs:1112`
  `bn_mod_exp_mont_impl` → `:1187`/`:1189` → `src/bn/arith.rs:2675`
  `run_mont_ladder`; `src/bn/mont.rs:1238` `BN_mod_exp_mont_consttime` → `:1286`;
  `src/bn/mont.rs:326`/`:837`/`:951` `mont_mul_fallible`; dynamic witnesses
  `call-witness/kex-diffie-hellman-group14-sha256.counts.txt` (`DH_compute_key`
  consumer-direct), `call-witness/kex-ecdh-sha2-nistp384.counts.txt` and
  `call-witness/sign-id_rsa.counts.txt` (`BN_mod_exp_mont_consttime`
  in-process).
- **`BN-CTX`**: the resolver's address-reference census finds no kernel-address
  reference in any `BN_CTX_*` function; `BN_CTX_start/get/end` are workspace
  allocators. The separate BN_CTX poison-transition obligation is outside FRC-5
  and remains `NOT_RUN` (no allocation-failure injection).
- **`ECDSA-SIG-ASN1`**: `src/ec/asn1.rs:444` / `:500` perform DER
  (de)serialisation only; no kernel-address reference. The item-7.7
  serialisation divergence is a separate obligation (`FIXED` deliberate), not
  an FRC-5 kernel site.

Both `EXCLUDED` rows are **empty-set exclusions, not discharges**: they assert
that no FRC-5 site is reachable from that mechanism, not that any arithmetic
obligation is met.

## 5. Per-call-site witnesses

Every object site carries a witness in `candidate-2ec587d7.json` naming the
caller, the call instruction, the target symbol/address, and — for indirect
classes — the slot, where it is written, and by what. The classes are:

| class | sites | slot | written by |
|---|---:|---|---|
| `direct` | 13 | none | the call instruction encodes the target entry address |
| `register-reaching-def` | 2 | `%r12` | `lea 0xad6c(%rip),%r12 # 3d6b40` at `0x3cbdcd` in `fixed_base::to_affine<Mont<FieldDomain>>`; calls at `0x3cbded`, `0x3cc10c` |
| `rip-relative-memory-slot` | 11 | `0x8f3e28` (`.got`, RELRO) | the DSO's single `R_X86_64_RELATIVE` relocation with addend `0x3d6b40`, applied by the dynamic loader before RELRO; no runtime store |

**No contract class absorbs an unrelated internal callback.** None of the three
classes is an application-controlled function pointer: the GOT slot is filled
once by the loader from the artifact's own relocation, the register value is
compiler-materialised in the same basic block, and a direct call encodes its
target. A provider/ENGINE/ex_data callback would be `call *(%reg)` through a
runtime-written slot and is **not** resolved by this instrument; the resolver's
documented blind spots (`evidence/frc/FRC5-RESOLVER.md` §4.1) are unchanged.

The complete 26-row witness table (slot, writer, caller, target) is the
`groups[*].sites` array of `candidate-2ec587d7.json`. Source sites carry
`file:line` and caller, not an object witness; they are listed in
`CALL-SITES-2ec587d7.json`.

## 6. Why nothing is discharged

**The discharged count is 0 of 99, unchanged.** It rests on the current state of
the dependency, not on this run's effort:

- FRC-1 is `PARTIAL` (mathematical correctness of the Montgomery kernels is not
  established);
- FRC-2 is `PARTIAL` (per-boundary memory correctness is not established);
- FRC-4 is `PARTIAL` (no named extent for the inlined helpers, so source-to-
  binary correspondence is unresolved);
- FRC-6 has no per-kernel `EXECUTED` witness at this DSO.

A call-site inventory is the list an obligation is discharged *against*; it is
not a discharge. The five reachable groups therefore stay `BLOCKED_TECHNICAL`.
The two `EXCLUDED` rows remove no obligation because they contain no site.

## 7. Limits

- The reachability column is a source-path + dynamic-witness statement, not an
  executed per-kernel trace. FRC-6's candidate-bound direct-call run (below) is
  `NO_PATH` for every OpenSSH import, so per-kernel `EXECUTED` reachability
  remains `ABSENT` at this identity.
- The resolver still does not see non-RIP-relative indirect transfers (trait
  vtables, jump tables, stack/heap pointers), register values crossing a basic
  block, interprocedural pointer flow, or computed addresses. The completeness
  claim is limited to the enumerated artifact and the five kernels
  (`evidence/frc/FRC5-RESOLVER.md` §3.2, §4.1).
- The source-site test-only classification is conservative; a production site
  misread as test-only is not possible by construction, but an unrecognised
  test site would be `BLOCKED`, inflating the count rather than excluding it.
- `BN_CTX_*` and the signature (de)serialiser are excluded only from the FRC-5
  site set; their own obligations are unaffected.

## 8. Obligations

- **Discharged:** 0.
- **Retained:** FRC-5 (0/99); FRC-1, FRC-2, FRC-4 (`PARTIAL`); FRC-6
  (candidate-bound direct-call run: 187 `NO_PATH`, 0 `LINKED`, `EXECUTED`
  `ABSENT`); BN_CTX poison transition (`NOT_RUN`).
- **Newly introduced:** none in memory safety. One **evidence-identity**
  clarification: the historical `642d3e74` inventory is superseded for
  `2ec587d7` but retained as that artifact's evidence; the two are not
  interchangeable.
- **Hidden memory-safety obligations: 0.**

## 9. Reproduction

```text
python3 forensics/tools/frc_callsites.py --self-test
python3 -m unittest forensics.tools.tests.test_frc_callsites
python3 evidence/frc5/run_callsites_2ec587d7.py
python3 evidence/frc5/adjudicate_2ec587d7.py
```

Ad-hoc confirmation of the two indirect classes at the frozen artifact:

```text
readelf -rW artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3 | grep 3d6b40
readelf -lW artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3 | grep GNU_RELRO
objdump -d --no-show-raw-insn --start-address=0x3cbdc0 --stop-address=0x3cc120 \
  artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3
```

## 10. FRC-6 (optional bounded run, completed)

`evidence/frc5/run_frc6_2ec587d7.py` ran the established direct-call graph over
this DSO with imports taken from the exact `ssh`/`sshd`/`ssh-keygen` binaries
(sha256 matching `linked-identity.txt`). Result: **187 OpenSSL imports, 187
`NO_PATH`, 0 `LINKED`, 0 `UNRESOLVED`**. The 242 non-OpenSSL undefined symbols
are recorded as ignored. `executed_witness` remains `ABSENT`; an executed or
indirect-resolution witness is still the FRC-6 gate. Record:
`evidence/frc6/WITNESSES-2ec587d7.json`; prose:
`evidence/frc6/RECEIPT-2ec587d7.md`. The historical shipped-DSO record
`evidence/frc6/WITNESSES.json` is not edited.
