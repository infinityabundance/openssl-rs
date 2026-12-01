# FRC-5 — the indirect-call resolver: blind spot, fix, and census

**Status: `PARTIAL`.** This record fixes a defect in the FRC-5 inventory
instrument and re-derives the inventory. It discharges no call-site obligation.

The published FRC-5 count (`0 DISCHARGED, 36 EXCLUDED, 50 BLOCKED`, 86 sites at
candidate `642d3e74…`) was presented in a table as if it were a census. It was a
lower bound produced by a resolver that found **0 of 71,114** indirect
`call`/`jmp` instructions, while hand disassembly had already found one kernel
edge it missed. This document diagnoses that blind spot, fixes two classes of it,
proves the fix on the hand-found case, and states exactly what the new count does
and does not cover.

---

## 1. The blind spot

### 1.1 The failing rule

`forensics/tools/frc_callsites.py` resolved `call *%reg` only if the
**immediately preceding instruction** loaded a kernel address into the same
register. The predicate was adjacency of the definition to the use (an
`instructions[index - 1]` test), not a data-flow property.

The hand-found case in candidate DSO `642d3e74…`
(`court/frc4/canddf59/candidate/libcrypto.so.3.stripped`, build-id
`d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35`), inside
`fixed_base::to_affine<Mont<FieldDomain>>` at `0x2b1f30`, is:

```text
2b273d: lea    0xa2fc(%rip),%r12        # 2bca40 <…16mont_reduce_into>
2b2744: lea    0x150(%rsp),%rdi
2b274c: mov    %rsp,%rsi
2b274f: mov    $0x1,%ecx
2b2754: mov    $0x1,%r8d
2b275a: mov    %r15,%rdx
2b275d: call   *%r12
```

The instruction immediately before `call *%r12` is `mov %r15,%rdx`, so the
old rule returned `None`. The definition is six instructions earlier and no
intervening instruction writes `%r12`. A second call through the same
definition exists at `0x2b2a7c`. This is **not** a vtable slot: it is a
RIP-relative `lea` of a function entry followed later by a register-indirect
call — a distance-separated def–use pair.

### 1.2 A second class the old resolver could not represent

The same artifact takes the address of `mont_reduce_into` once through a data
slot. `readelf -rW` reports exactly one relocation to any kernel entry:

```text
00000000008f3e20  0000000000000008 R_X86_64_RELATIVE   2bca40
```

`0x8f3e20` lies in `.got` (`0x8f0448..0x8f4fe8`), inside the `GNU_RELRO`
segment (`0x814130`, size `0x0e0ed0`). The loader writes the kernel entry
address there before RELRO; no runtime store to the slot exists. Eleven call
instructions read that slot directly:

```text
2b65c2: call   *0x63d858(%rip)        # 8f3e20 <_DYNAMIC+0x3be8>
2b699d: call   *0x63d47d(%rip)        # 8f3e20
2b6b97: call   *0x63d283(%rip)        # 8f3e20
2b6f72: call   *0x63cea8(%rip)        # 8f3e20
2b732f: call   *0x63caeb(%rip)        # 8f3e20
2b76ed: call   *0x63c72d(%rip)        # 8f3e20
2e3a54: call   *0x6103c6(%rip)        # 8f3e20
2e582a: call   *0x60e5f0(%rip)        # 8f3e20
2e668e: call   *0x60d78c(%rip)        # 8f3e20
2ebc90: call   *0x60818a(%rip)        # 8f3e20
2ebfca: call   *0x607e50(%rip)        # 8f3e20
```

The old resolver did not inspect memory operands at all, so this class was not
merely unresolved; it was invisible. In the shipped DSO `6188dbdc…` the same
class exists at slot `0x8e26e0` with seven call sites.

**Consequence for the published count.** The hand count in
`CONSUMER-CLOSURE-REEVAL.md` §2.1 said “at least 14 object sites” (13 + the one
hand-found edge). The correct object count at the candidate is **26**: 13
direct, 2 register-reaching-def, 11 GOT-slot. The shipped object count is
**21**: 13 direct, 1 register-reaching-def, 7 GOT-slot. The 86/87 totals were
short by 13 and 7 object edges respectively.

---

## 2. The fix

`forensics/tools/frc_callsites.py` now resolves two indirect classes, each with
a per-call-site witness, and refuses to resolve outside them.

### 2.1 `register-reaching-def`

Within one function and one basic block, an abstract register state maps a
canonical 64-bit register to a kernel entry address. A definition is

* a RIP-relative `lea`/`mov`/`movabs` whose resolved target is a kernel entry
  (`materialised_via: "symbol-address"`), or
* a copy of a register already holding one (`copied_at` records the copies), or
* a RIP-relative load from a slot known to hold one
  (`materialised_via: "memory-slot"`).

The state is dropped at every block boundary — function entry, every direct
branch target, and the instruction after a transfer — and on any write model
that is not exact (`_OPAQUE`, unknown mnemonics). Sub-register aliases
(`%eax`/`%ax`/`%al`, `%r12d`/…) are canonicalised, so a partial write
invalidates the 64-bit value. Caller-saved registers are dropped across a
`call`. A `call *%reg` resolves only if the register has a reaching definition
in the *same* basic block. The definition therefore dominates the use; a value
that crosses a branch is refused.

### 2.2 `rip-relative-memory-slot`

`readelf -rW` is parsed for `R_X86_64_RELATIVE` rows (`parse_relocations`). A
slot whose addend is a kernel entry is a kernel pointer fixed by the loader.
A `call`/`jmp` whose operand is `*disp(%rip)` and whose objdump-resolved slot
address is in that map resolves to the kernel. A `mov slot(%rip),%reg` followed
by `call *%reg` also resolves through the register class.

### 2.3 Witness discipline

Every object site now carries a witness; `validate` refuses an object site
without one (`FRC5_OBJECT_SITE_WITHOUT_WITNESS`). A witness is not “an indirect
call to a known function”. It names:

| field | register class | GOT class |
|---|---|---|
| `slot` | the register | the slot virtual address |
| `slot_written_at` | the defining instruction address | — |
| `slot_written_by` | the defining instruction text | the single `R_X86_64_RELATIVE` relocation |
| `slot_written_in` | the enclosing function | the DSO relocation table |
| `caller` / `call_instruction` | enclosing function and the call | same |
| `target_symbol` / `target_address` | the kernel's `nm` symbol and entry | same |

Direct edges carry a `direct-call` witness (the call instruction encodes the
entry address; no slot is involved).

### 2.4 Proven on the hand-found case

The re-derived candidate record
`evidence/frc/closure-reeval/CALL-SITES-642d3e74.json` now reports both calls.
The `0x2b275d` site reads:

```json
{
 "class": "register-reaching-def",
 "slot": "%r12",
 "slot_written_at": "0x2b273d",
 "slot_written_by": "lea    0xa2fc(%rip),%r12        # 2bca40 <…16mont_reduce_into>",
 "slot_written_in": "…fixed_base9to_affineINtB4_4MontNtB4_11FieldDomainEEB8_",
 "caller": "…fixed_base9to_affineINtB4_4MontNtB4_11FieldDomainEEB8_",
 "call_instruction": "call   *%r12",
 "target": "mont_reduce_into",
 "target_address": "0x2bca40"
}
```

A GOT site (`0x2b65c2`, inside `P256Field<Mont<FieldDomain>>::to_canonical`)
names slot `0x8f3e20`, its `R_X86_64_RELATIVE` writer, and
`mont_reduce_into` at `0x2bca40`.

### 2.5 Controls

`forensics/tools/tests/test_frc_callsites.py` (21 tests, OK) adds:

* distance-separated register definition resolves (`0x20000f`);
* the same definition **across a branch is not resolved** — the negative control
  for dominance;
* a RIP-relative slot with a relative relocation resolves;
* `call *0x18(%rax)` and `call *(%rax,%rcx,8)` are not resolved;
* a narrow (`%r12d` -> `%eax`) copy does not carry an address, and one-operand
  `imul` clears the modelled registers it implicitly writes;
* `parse_relocations` extracts the addend and ignores non-relative rows;
* an object site without a witness is refused, and accepted once witnessed.

`--self-test` also exercises the distance-separated case.

---

## 3. The re-derived census

Both records regenerated by the same instrument. Counts are `sites`, not
proofs; `DISCHARGED` remains 0 because FRC-1 and FRC-2 are `PARTIAL`.

### 3.1 Totals

| | shipped `6188dbdc…` (`929a451c…`) | candidate `642d3e74…` (`d4d2ffc5…`) |
|---|---:|---:|
| `DISCHARGED` | 0 | 0 |
| `EXCLUDED` | 36 | 36 |
| `BLOCKED` | **58** | **63** |
| total | **94** | **99** |
| object / source | 21 / 73 | 26 / 73 |

Object sites by resolution class:

| class | shipped | candidate |
|---|---:|---:|
| `direct` | 13 | 13 |
| `register-reaching-def` | 1 | 2 |
| `rip-relative-memory-slot` | 7 | 11 |
| **total** | **21** | **26** |

By callee (candidate): `mont_mul_fallible` 5 direct; `mod_exp_core_consttime_staged`
2 direct; `wide_mul_x86` 2 direct; `mont_mul_ladder_into` 4 direct;
`mont_reduce_into` 13 indirect (2 register + 11 GOT). Shipped:
`mont_reduce_into` 8 indirect (1 register at `0x50129a` from `lea 0x501293`,
7 GOT).

Indirect instructions:

| | shipped | candidate |
|---|---:|---:|
| indirect `call`/`jmp` instructions | 71,691 | 71,114 |
| resolved to a kernel | **8** | **13** |
| enumerated but unresolved | 71,683 | 71,101 |

**Witness-backed resolved edges** are the 8 and 13 indirect sites above plus the
13 direct sites; the candidate record carries a witness object on all 26 object
sites. “Resolved” means the transfer target is the kernel entry, established
from the instruction and its definition/relocation. It does **not** mean
`Pre(c) ⇒ P` is discharged; every one of these sites remains `BLOCKED`.

### 3.2 Why the object census is complete for these artifacts

The instrument now also records every instruction that names a kernel entry
address (`address_references`):

| | shipped | candidate |
|---|---:|---:|
| direct `call`/`jmp` to an entry | 13 | 13 |
| address materialisation (`lea`/`mov` of an entry) | 1 | 1 |
| other instruction naming an entry | 0 | 0 |
| data slots (`R_X86_64_RELATIVE` to an entry) | 1 | 1 |

For both artifacts the one materialisation (`0x501293` / `0x2b273d`) and the one
data slot (`0x8e26e0` / `0x8f3e20`) account for all non-direct call sites. There
is no `other` reference. An independent raw-file scan for the 8-byte
little-endian entry address finds no relocated data store other than that one
slot — every other occurrence is a `.symtab` entry or the `.rela.dyn` addend
itself. Because the kernels are local symbols (`t`), no other module can name
them; because no instruction computes a kernel address arithmetically, every
in-artifact route to a kernel entry is one of the rows above. Under those
observations the **object** call-site inventory is complete for these two exact
artifacts, not a lower bound.

That is a statement about artifact coverage, not about the obligation. It does
not make FRC-5 complete.

---

## 4. What remains unresolved, and what the census does not cover

### 4.1 Still invisible to static resolution

Even with the fix, the resolver cannot see:

* indirect transfers through non-RIP-relative memory — trait-object vtables,
  jump tables (`call *(%rax,%rcx,8)`), stack/heap function pointers;
* a register whose kernel value crosses a basic block (the analysis clears at
  every branch target) or is spilled and reloaded;
* a kernel address passed interprocedurally as an argument and called later;
* relocation types other than a single `R_X86_64_RELATIVE`, or a slot with more
  than one writer;
* addresses computed from a kernel entry rather than loaded from it;
* a linear-disassembly misclassification (`objdump -d` decoding embedded data as
  instructions, or vice versa) that would hide a materialisation;
* any function whose code `objdump -d` does not disassemble, and any module
  outside the named DSO.

None of these routes is present in these two artifacts for these five kernels
(§3.2), but the resolver would not see them if they were.

### 4.2 The 63 blocked sites (candidate)

They split into two kinds, and only one is witness-backed:

* **26 object sites** — every one has a per-call-site witness in
  `CALL-SITES-642d3e74.json` (13 `direct-call`, 2 `register-reaching-def`,
  11 `rip-relative-memory-slot`). The witness establishes the *target and the
  slot's writer*; it does not establish `Pre(c) ⇒ P`. Each remains `BLOCKED` on
  FRC-1 (mathematical correctness) and FRC-2 (memory correctness).
* **37 source sites** — production source calls to the five kernels and their
  inlined helpers, listed with `file:line`, caller and callee. They are **not**
  object edges: the helpers are inlined (no symbol, no named extent), so FRC-4
  source-to-binary correspondence is additionally unresolved. They are not
  hand-audited beyond the mechanical list, and they are not claimed to be
  reachable at the candidate binary.

The 36 `EXCLUDED` source sites are test-only (`#[cfg(test)]` / `#[cfg(kani)]` /
inside `mod tests`) and are witnessed as outside `ReachableCallSites`.

### 4.3 Identity caveat on the source sites

The candidate object inventory is bound to DSO `642d3e74…`. The source-site list
is derived from the `src/` **working tree at `staging` `0217b1b7`**, not from the
candidate's source commit. Source sites are therefore not bound to the candidate
artifact; only the object sites are. Re-deriving source sites against the
candidate's source commit is open.

### 4.4 Reachability is not established here

The instrument enumerates call sites **present in the DSO**; it does not build a
call graph from an exported entry. A `BLOCKED` object site is therefore an
in-artifact site, not a proven member of `ReachableCallSites(K)` in the
obligation's sense. FRC-6's consumer reachability remains `ABSENT` (0 `EXECUTED`
witnesses), so the reachability half of FRC-5 is not supplied by this record
either.

### 4.5 Explicit refusal

This is **not a FRC-5 closure**, and it is not a `SAFE_COMPATIBLE` result:

* no site is `DISCHARGED`; 63 are `BLOCKED`;
* a witness that a call targets a kernel is not a discharge of that kernel's
  precondition (AGENTS.md §7, §22);
* the 37 source sites are neither discharged nor individually audited;
* FRC-1 and FRC-2 remain `PARTIAL`, and FRC-4 has no named extent for the
  inlined helpers.

What this record does claim is narrow and checkable: the previous totals were a
lower bound by 13 object edges at the candidate (7 at the shipped DSO), and the
re-derived object inventory now names every kernel-address reference in the
artifact with a per-site witness.

---

## 5. Reproduction

```text
python3 forensics/tools/frc_callsites.py --self-test
python3 -m unittest forensics.tools.tests.test_frc_callsites
python3 forensics/tools/frc_callsites.py --write
python3 forensics/tools/frc_callsites.py --check
python3 evidence/frc/closure-reeval/run_callsites.py
```

Ad-hoc disassembly confirmation (candidate):

```text
objdump -d --no-show-raw-insn court/frc4/canddf59/candidate/libcrypto.so.3.stripped \
  | grep -n -A3 -B6 '^ *2b275d:'
readelf -rW court/frc4/canddf59/candidate/libcrypto.so.3.stripped | grep 2bca40
objdump -d --no-show-raw-insn court/frc4/canddf59/candidate/libcrypto.so.3.stripped \
  | grep -c '8f3e20'
```

---

## 6. Identity

| item | value |
|---|---|
| candidate DSO | `court/frc4/canddf59/candidate/libcrypto.so.3.stripped` |
| candidate sha256 / build-id | `642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52` / `d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35` |
| shipped DSO | `artifacts/phase2/install/lib/libcrypto.so.3` |
| shipped sha256 / build-id | `6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52` / `929a451c16f821efeabe38bd17f06ccf96193b6c` |
| candidate record | `evidence/frc/closure-reeval/CALL-SITES-642d3e74.json` |
| shipped record | `evidence/frc5/CALL-SITES.json` |
| instrument | `forensics/tools/frc_callsites.py` |
| tests | `forensics/tools/tests/test_frc_callsites.py` (21, OK) |
| source identity for source sites | `staging` `0217b1b7` working tree |
