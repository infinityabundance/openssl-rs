# FRC-5 — cryptographic composition: the call-site inventory (status: PARTIAL)

```yaml
task:            FRC-5 (docs/FRC-TODO.md, docs/FORMAL-REFINEMENT-CERTIFICATION.md §2, §3)
obligation:      ∀ c ∈ ReachableCallSites(K) : Pre(c) ⇒ P, for every kernel K on the path
instrument:      forensics/tools/frc_callsites.py (objdump + nm + readelf + grep)
record:          evidence/frc5/CALL-SITES.json (schema openssl-rs.frc5.call-sites/v1)
dso_sha256:      6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52
dso_build_id:    929a451c16f821efeabe38bd17f06ccf96193b6c
counts:          87 sites — 0 DISCHARGED, 36 EXCLUDED, 51 BLOCKED (14 object, 73 source)
verdict:         PARTIAL — the inventory exists and every site is classified; no site
                 is DISCHARGED, so FRC-5 cannot be DONE.
date:            2026-11-28
```

## 1. What this slice establishes (and what it does not)

FRC-5 asks that the compositional obligation `Pre(c) ⇒ P` be discharged at every
reachable call site of every kernel. This slice builds the **inventory** those
sites are discharged *against*. It is a mechanically checked *list*, not a proof:

- the DSO identity is verified first (sha256 `6188dbdc…`, build-id `929a451c…`);
- the five kernels are confirmed as surviving symbols with `nm`;
- every direct `call`/`jmp` edge to a kernel entry is parsed from `objdump -d` and
  attributed to its enclosing DSO function (14 object sites), plus one indirect
  call resolved from an immediately preceding register load (`mont_reduce_into`);
- every source call to the five kernels and their inlined helpers is grepped from
  `src/` and classified test-only vs production (73 source sites).

**This discharges nothing.** `DISCHARGED` is never assigned, because FRC-1
(`evidence/frc1/RECEIPT.md`) and FRC-2 (`evidence/frc2/RECEIPT.md`) are both
`PARTIAL`: a kernel's `{P} K {Q}` theorem is not yet established, so no call site
can carry a discharged precondition.

## 2. The five kernels (surviving symbols, from `nm`)

| kernel | symbol | entry | size |
|---|---|---|---|
| `mont_mul_fallible` | `…2bn5arith17mont_mul_fallible` | `0x161120` | `0x717` |
| `mont_mul_ladder_into` | `…2bn5arith20mont_mul_ladder_into` | `0x192c30` | `0x2431` |
| `mod_exp_core_consttime_staged` | `…2bn5arith29mod_exp_core_consttime_staged` | `0x195360` | `0x38f` |
| `wide_mul_x86` | `…2ec4p25612wide_mul_x86` | `0x5095c0` | `0x18c` |
| `mont_reduce_into` | `…2ec4p25616mont_reduce_into` | `0x5097d0` | `0x43e` |

All five survive. `mont_n0`, `mul_add_carry` and the Montgomery schedule helpers
(`mont_mul_sos_into`, `mont_mul_cios_into`, `mont_mul_cios_fixed`,
`mont_mul_cios_dispatch`, `mont_mul_fallible_with`, `redc_into`) are inlined — no
`nm` entry — matching `evidence/frc4/INLINE-EXTENTS.json`; they appear only as
source sites.

## 3. Counts by disposition

| disposition | object | source | total |
|---|---:|---:|---:|
| `DISCHARGED` | 0 | 0 | **0** |
| `EXCLUDED` | 0 | 36 | **36** |
| `BLOCKED` | 14 | 37 | **51** |
| **total** | **14** | **73** | **87** |

The 14 object sites are all `BLOCKED` (reachable in the shipped DSO). The 36
`EXCLUDED` source sites are test-only (`#[cfg(test)]` / `#[cfg(kani)]` / inside a
`mod tests` block, not compiled into the DSO). The 37 `BLOCKED` source sites are
production calls, including the inlined helpers whose FRC-4 source↔binary
correspondence is additionally unresolved.

The object-code edges by callee: `mont_mul_fallible` 5, `mod_exp_core_consttime_staged` 2,
`mont_mul_ladder_into` 4, `wide_mul_x86` 2, `mont_reduce_into` 1 (indirect-resolved,
from `P256Scalar::invert`). The DSO also contains 71,691 indirect `call`/`jmp`
instructions, of which one resolves to a kernel; the rest are attributed to their
enclosing function but cannot be resolved to a kernel target and are counted, not
listed.

## 4. The explicit statement this receipt must make

**A `BLOCKED` site is not a discharged precondition.** `BLOCKED` means the site is
reachable and its `Pre(c) ⇒ P` obligation is not established; the record names the
FRC-1 / FRC-2 obligation (and, for inlined helpers, FRC-4) that would discharge it.
**FRC-5 cannot be DONE until every site is `DISCHARGED` or `EXCLUDED`.** As of this
receipt 51 sites are `BLOCKED` and none is `DISCHARGED`, so FRC-5 is `PARTIAL`.

## 5. Tool and controls

`forensics/tools/frc_callsites.py` (`--write` / `--check` / `--list` /
`--self-test`) derives the inventory mechanically and refuses on: a DSO digest
mismatch, a missing disposition, an unsupported `DISCHARGED`, an `EXCLUDED` without
a witness, a `BLOCKED` without an obligation, and a counts mismatch. `--check`
re-derives from the DSO and source and refuses drift.

`forensics/tools/tests/test_frc_callsites.py` holds 13 controls, including the
three required: parser correctness, a missing-disposition refusal, and determinism
(two runs byte-identical). `python3 -m unittest forensics.tools.tests.test_frc_callsites`
→ `OK` (13 tests); `python3 forensics/tools/frc_callsites.py --self-test` → `ok`.

## 6. Limits

- an indirect call is resolved to a kernel only from the immediately preceding
  instruction's register load of that kernel's address; other indirect dispatch is
  enumerated by count, not resolved;
- source test-only detection is conservative: a site is `EXCLUDED` only when
  positively inside `mod tests` / a `#[cfg(test)]` / `#[cfg(kani)]` item, so an
  unrecognised test site is `BLOCKED`, never falsely `EXCLUDED`;
- source and object site sets are not 1:1 (inlining and generic monomorphisation
  collapse several source calls into one indirect dispatch), so the object set is
  authoritative for the shipped DSO;
- only this DSO digest and these five kernels (plus their inlined helpers) are
  covered; `run_mont_ladder`, `mont_mul_into`, `mont_sqr_into` and the rest of the
  BN/EC surface are outside this slice.

## 7. Correction (2026-11-30): the indirect resolver was incomplete

The counts in §3 and the first bullet of §6 are superseded. The resolver required
an address load to be the *immediately preceding* instruction, so a
`lea …,%r12` six instructions before `call *%r12` was missed, and it did not
inspect memory operands at all, so a RIP-relative `.got` slot holding a kernel
entry was invisible. The instrument now resolves a same-basic-block
reaching-definition class and a `R_X86_64_RELATIVE` memory-slot class, each with a
per-call-site witness, and refuses an object site without one.

Re-derived at the same shipped DSO: **94 sites — 0 `DISCHARGED`, 36 `EXCLUDED`,
58 `BLOCKED`** (object 21 = 13 direct + 1 register-reaching-def + 7
rip-relative-memory-slot). The earlier 87/51 figures were a lower bound by seven
object edges. Nothing is discharged; FRC-5 remains `PARTIAL`.

The diagnosis, the fix, the candidate re-derivation (99 sites, object 26 = 13 +
2 + 11, 13 of 71,114 indirect instructions resolved), the coverage statement and
the explicit refusal to call this a closure are in
`evidence/frc/FRC5-RESOLVER.md`. Controls are now 21 in
`forensics/tools/tests/test_frc_callsites.py`.
