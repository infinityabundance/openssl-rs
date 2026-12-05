# FRC-1 / FRC-2 / FRC-4 — what "PARTIAL" actually means

Identity: `staging` `03a7bc3dc`. This document decomposes the three items the
FRC-5 adjudication names as the deciding reason for the five blocked arithmetic
groups (`evidence/frc5/candidate-2ec587d7.json`,
`evidence/frc5/candidate-libssl-adc238f3.json`): **FRC-1, FRC-2 and FRC-4 are
`PARTIAL`**, plus **FRC-6 `EXECUTED` is `ABSENT`**.

It records only statuses read from the cited evidence. Where two records
disagree, both are shown and the stricter reading governs (§4).

Status vocabulary:

| status | meaning |
|---|---|
| `ESTABLISHED` | the item's whole acceptance clause is met at a named identity |
| `ESTABLISHED_SCOPED` | the clause is met for a stated scope (a kernel, a width, a boundary); the scope is named and the remainder is listed |
| `NOT_RUN` | the method exists or is admitted, but was not executed |
| `BLOCKED_INFEASIBLE` | a named method was tried and produced no verdict, and the successor method is absent |
| `BLOCKED_ABSENT_INSTRUMENT` | the required instrument is not installed on the venue |

No row here upgrades an FRC verdict; an FRC item never upgrades an ETP verdict
by itself (`docs/FRC-TODO.md` header).

---

## 1. FRC-1 — mathematical correctness

Acceptance (`docs/FORMAL-REFINEMENT-CERTIFICATION.md` §3): proof artefact,
specification identity, bound argument, positive and negative controls, and a
statement of which inputs the domain excludes.

Sources: `evidence/frc1/RECEIPT.md`, `evidence/frc/P256-INVARIANTS.md`,
`evidence/frc/REDC-DECOMPOSITION.md`,
`evidence/performance-frontier/campaigns/PFP-53/RECEIPT.md`,
`docs/FRC-TODO.md` FRC-1 row. Source: `src/bn/arith.rs`, `src/ec/p256.rs` at
`03a7bc3dc`.

"Bears on" names the FRC-5 object sites (out of 26) the item is a prerequisite
for, not the number of sites it alone would discharge.

| # | item | status | evidence | what would move it |
|---|---|---|---|---|
| 1.1 | `mont_n0` base lemma: odd `m0 ⇒ m0² ≡ 1 (mod 2³)` | `ESTABLISHED_SCOPED` (u8 + symbolic) | `evidence/frc1/RECEIPT.md` §5 base (`0 of 1 failed`, `VERIFICATION SUCCESSFUL`, 0.52 s); `REDC-DECOMPOSITION.md` L1 base | nothing; source-level result stands |
| 1.2 | `mont_n0` Newton step, residual form `f(r)=r(2−r)` doubles precision | `ESTABLISHED_SCOPED` (5 instances `b=3,6,12,24,32`; mutant fails) | `frc1/RECEIPT.md` §5–§6 (`5/5`, mutant `VERIFICATION FAILED`) | nothing |
| 1.3 | residual↔nested connection `m·(x(2−mx)) = (mx)(2−mx)` | `ESTABLISHED_SCOPED` (all widths, polynomial) | `frc1/RECEIPT.md` §"decided symbolically"; `forensics/tools/ring_identity.py`; Lemma 1 structural | nothing |
| 1.4 | `mont_n0` composition to `−m0⁻¹ (mod 2⁶⁴)` | `ESTABLISHED_SCOPED` (source-level) | `frc1/RECEIPT.md` §7 | FRC-4 bridge (item 3.2) for artefact scope |
| 1.5 | `P256Scalar::add/sub` modular correctness, symbolic `m` | `ESTABLISHED_SCOPED` | `P256-INVARIANTS.md` I2 (`0 of 211 failed`, 15 s) | nothing |
| 1.6 | REDC per-limb identity `x·n0·m0+x ≡ 0 (mod 2⁶⁴)` | `ESTABLISHED_SCOPED` (all widths, symbolic) | `REDC-DECOMPOSITION.md` L1 | nothing |
| 1.7 | carry primitives + lane headroom at `u64` | `ESTABLISHED_SCOPED` | L2a/L2b/L2c (`0 of 28 failed`, 40 s) | nothing |
| 1.8 | REDC correction: `A<2M`/`A<3M ⇒ out<M, out≡A (mod M)` | `ESTABLISHED_SCOPED` (`u64`, both domains) | L4b (`0 of 226 failed`, 9 s) | nothing |
| 1.9 | `wide_mul_into` `u128` accumulator headroom | `ESTABLISHED_SCOPED` | `P256-INVARIANTS.md` I3 (`0 of 15 failed`, 29 s) | nothing |
| 1.10 | domain separation; `ORDER_MINUS_2 = n−2` | `ESTABLISHED_SCOPED` | I6 (4/4, 0 s); constants 17/17 | nothing |
| 1.11 | REDC loop accounting `R·A = T + Q·M`, `Q<R` at production width (L2d) | `BLOCKED_INFEASIBLE` (model at `B=2⁸, L=2`) | `REDC-DECOMPOSITION.md` L2d; `04_redc_smallwidth_full.rs` 4/4 `0 of 62 failed` | a machine theorem at `u64`/`L=4`: proof assistant with integer/`Z/2⁶⁴` tactics, non-bit-blasting SMT, or a verified bignum refined to the source — none installed |
| 1.12 | REDC exact divisibility `R \| (T+Q·M)` at production width (L3) | `BLOCKED_INFEASIBLE` (model width, all `T`) | L3; `04_…::model_redc_zeroes_low_limbs` | same as 1.11 |
| 1.13 | REDC bound `A<2M` / `A<3M` at production width (L4a) | `BLOCKED_INFEASIBLE` (model width) | L4a | same as 1.11 |
| 1.14 | REDC composition `out ≡ T·R⁻¹ (mod M)`, `out<M` (L5) | `BLOCKED_INFEASIBLE` (model width) | L5 | 1.11–1.13 |
| 1.15 | `wide_mul_into` exact 8-limb product (I3′) / `wide_mul_x86` value equivalence | `BLOCKED_INFEASIBLE` | `P256-INVARIANTS.md` I3′ | per-column decomposition (ring identity + carry bound) at `L=4`; not attempted |
| 1.16 | SOS multiply correctness (`mont_mul_sos_into` + `redc_into`, any `n`) — the kernel `mont_mul_fallible` uses (`MontSchedule::Sos`, `src/bn/arith.rs:2269`) | `NOT_RUN` | no harness: `#[kani::proof]` exists only for `cios4` and Lemma 1 (`src/bn/arith.rs:5860,5905`); the FRC-1 queue row does not name SOS | a theorem for SOS; 1.6–1.10 are its reduction half, 1.11–1.14 the missing composition |
| 1.17 | CIOS loop invariant, **4-limb** (`mont_mul_cios_fixed::<4,6>`) | `NOT_RUN` (harness committed, never executed) | `PFP-53/RECEIPT.md` §2; harness `cios4_equiv_full_width` at `src/bn/arith.rs:5860`; no verdict anywhere | run the harness (`cargo kani --harness cios4_equiv_full_width`) |
| 1.18 | CIOS loop invariant at **deployed widths** (6, 9, 16, 32, 48, 64, 128) | `NOT_RUN` | `mont_mul_cios_dispatch` (`src/bn/arith.rs:2153-2162`); the FRC-5-reachable operations are P-384 (6), P-521 (9), DH-2048/RSA-2048 (32), RSA-3072 (48), RSA-4096 (64), derived from the named curves/key sizes in the group `reachable_from` lists | a width-generic theorem; 1.17 at `N=4` is not it |
| 1.19 | ladder schedule correctness (`run_mont_ladder` computes `x^e`) | `ESTABLISHED_SCOPED` (model `B=2⁸`, `M=31`) | L6b; `07_fermat_ladder_model.rs` 2/2 `0 of 13 failed` | production-width proof |
| 1.20 | staged modexp composition (`mod_exp_core_consttime_staged` = base fold + ladder) | `NOT_RUN` | no theorem; depends on 1.16/1.18/1.19 | after 1.16 and 1.18 |
| 1.21 | Fermat (`x^{n−1}=1`, `n` prime) | `NOT_RUN` / `OPEN` (primality probable only) | L6c | primality certificate + Fermat theorem; **out of scope for the five FRC-5 kernels** (only `P256Scalar::invert` uses it) |

Counts: **11 `ESTABLISHED_SCOPED`, 5 `BLOCKED_INFEASIBLE`, 4 `NOT_RUN`, 1 `NOT_RUN`/`OPEN`** (21 items). None `ESTABLISHED` without scope.

**What PARTIAL means for FRC-1, in one sentence:** the reduction and inverse
*pieces* are machine-checked at production width (or symbolically at all
widths), but the *value congruence and range of a whole multiply* is only
model-checked at `B=2⁸, L=2`, and no deployed-width theorem exists for any of
the five kernels.

**The queue row under-specifies the obligation.** It names "the CIOS
loop-invariant lemmas for `mont_mul_cios_*`" as the remaining FRC-1 work. That
bear on `mont_mul_ladder_into` and `mod_exp_core_consttime_staged` only (6 object
sites). It does **not** name:
`mont_mul_fallible`, which uses **SOS**, not CIOS (item 1.16, 5 sites);
the P-256 REDC kernel `mont_reduce_into` (items 1.11–1.15, 13 sites);
`wide_mul_x86` (item 1.15, 2 sites).
So the row's single "remaining" item covers at most 6 of the 26 object sites, and
its only committed harness (`cios4`) is at a width (4) no FRC-5 site uses.

---

## 2. FRC-2 — Rust memory correctness

Acceptance: per-boundary contract, checked interior, and a refused negative
control for each contract class.

Sources: `evidence/frc2/RECEIPT.md`, `evidence/frc2/KERNEL-PATH-CONTRACT.md`,
`evidence/frc2/RECEIPT-KERNEL-SCOPE.md`, `evidence/frc2/KERNEL-SCOPE.json`,
`forensics/miri-tcb-suite.json`.

| # | item | status | evidence | what would move it |
|---|---|---|---|---|
| 2.1 | allocator/ownership TCB (`CRYPTO_*` seam under the Rust shim) | `ESTABLISHED_SCOPED` | `frc2/RECEIPT.md` §3: Miri `9 passed` | nothing for this slice |
| 2.2 | ASN.1 owned blocks | `ESTABLISHED_SCOPED` | `frc2/RECEIPT.md` §"coverage widened": 3 passed | nothing for this slice |
| 2.3 | BIO owned blocks | `ESTABLISHED_SCOPED` | same: 26 passed | nothing for this slice |
| 2.4 | **five-kernel path interiors are safe Rust (0 `unsafe`)** | `ESTABLISHED_SCOPED` **(closed 2026-12-01)** | `evidence/frc2/KERNEL-PATH-CONTRACT.md`; `KERNEL-SCOPE.json`; `kernel_scope_scan.py --self-test/--check` | nothing; source-level identity recorded |
| 2.5 | `wide_mul_x86` intrinsic boundary: `# Safety` + `target_feature` + `ArchProof` precondition | `ESTABLISHED_SCOPED` | `src/ec/p256.rs:1045-1056` (contract), `926-944` (`ArchProof`/`arch_supported`); `KERNEL-PATH-CONTRACT.md` §2 | nothing; caller precondition established |
| 2.6 | Miri corroboration of the kernel path + refused canaries | `ESTABLISHED_SCOPED` | `evidence/frc2/RECEIPT-KERNEL-SCOPE.md` §2–§3 (3 tests `ok`; 3 canaries refused) | nothing for this scope |
| 2.7 | per-boundary contract + refused control for the **whole crate's** boundary classes | `NOT_RUN` | `frc2/RECEIPT.md` §6 ("no per-boundary contract … no negative control") | enumerate boundary classes crate-wide; a contract and a refused control each |
| 2.8 | libc allocator branch, DSO/dlopen, `ucontext`, `getrandom`/`rdtsc`, `FILE*` BIO, `thread_arch` | `BLOCKED_ABSENT_INSTRUMENT` | `frc2/RECEIPT.md` §6; `forensics/miri-tcb-suite.json` `unsupported` | Miri support for those facilities (or a different instrument that models them) |
| 2.9 | full-crate interior check | `NOT_RUN` | `frc2/RECEIPT.md` §6 | extend Miri coverage across the crate |

Counts: **6 `ESTABLISHED_SCOPED`, 2 `NOT_RUN`, 1 `BLOCKED_ABSENT_INSTRUMENT`** (9 items). None `ESTABLISHED` without scope.

**What PARTIAL means for FRC-2, in one sentence:** the allocator TCB, the
ASN.1/BIO owned blocks and — as of this unit — the five kernel interiors have
recorded, scoped memory evidence, but the crate-wide per-boundary contract and
the FFI/intrinsic paths Miri cannot model are still absent.

---

## 3. FRC-4 — source-to-binary refinement

Acceptance: object-code correspondence for the exact artefact, and a check that
the shipped bytes are the proved bytes, including the reassembly question.

Sources: `evidence/frc4/RECEIPT.md`, `evidence/frc4/INLINE-EXTENTS.json`,
`evidence/frc/FRC10-REFINEMENT.md`, `evidence/frc/FRC10-EXTENTS.json`,
`forensics/frc/TOOLS.json`.

| # | item | status | evidence | what would move it |
|---|---|---|---|---|
| 3.1 | an admitted machine-code prover or translation validator | `BLOCKED_ABSENT_INSTRUMENT` | `frc4/RECEIPT.md` (13 probers `command -v` exit 1); `forensics/frc/TOOLS.json` | admit HOL Light / Isabelle/HOL / translation validation (pinned, ±controls) |
| 3.2 | object-code correspondence for the exact artefact | `BLOCKED_ABSENT_INSTRUMENT` | `frc4/RECEIPT.md` ("Correspondence `NOT_ESTABLISHED`") | item 3.1; then a refinement proof per kernel at the DSO digest |
| 3.3 | named instruction extents for the sign kernels | `ESTABLISHED_SCOPED` (**candidate `44ed26db` only**) | `FRC10-REFINEMENT.md` §3; `FRC10-EXTENTS.json` (`P256Scalar::invert` `0x583a50..0x583fca`, `mont_reduce_into` `0x589520..0x58995e`, …) | resolve extents at the FRC-5 DSO `2ec587d7` (its embedded DWARF has 0 `openssl_rs` CUs, `INLINE-EXTENTS.json`) |
| 3.4 | shipped bytes = proved bytes (reproducible packaging) | `BLOCKED_INFEASIBLE` / `PARTIAL` | `frc4/RECEIPT.md` "CORRECTED"; `CANDIDATE-2ec587d7.json` | build release at `debug=2`, split, strip, ship; confirm two same-config builds match |
| 3.5 | reassembly question: is any routine built outside the proved toolchain? | `ESTABLISHED_SCOPED` (five-kernel scope) | scan at `03a7bc3dc`: 0 `.s`/`.S`/`.asm` files; 0 `global_asm!`; all 12 `asm!` sites are inside `#[cfg(test)] mod tests` (valgrind client-request helpers); the kernels' only "assembly" is `core::arch` intrinsics lowered by the pinned rustc | nothing for the five kernels; a production `asm!` anywhere else would reopen it |
| 3.6 | source↔machine semantic refinement of `mont_n0` / `mul_add_carry` | `BLOCKED_ABSENT_INSTRUMENT` | `frc4/RECEIPT.md` extents-not-resolved note | item 3.1 |

Counts: **2 `ESTABLISHED_SCOPED`, 4 outstanding (3 `BLOCKED_ABSENT_INSTRUMENT`, 1 `BLOCKED_INFEASIBLE`/`PARTIAL`)** (6 items).

**What PARTIAL means for FRC-4, in one sentence:** instruction extents have been
named at one retained candidate and the five kernels contain no hand-written
assembly, but no translation-validation / machine-code proof instrument exists on
the venue, so no theorem names the shipped bytes and the shipped artefact is not
the stripped output of a debug build.

---

## 4. Records that disagree, and stale blockers

1. **The FRC-5 block is a constant, not a computation.**
   `evidence/frc5/adjudicate_2ec587d7.py:44-51` hardcodes
   `COMMON_DEPENDENCY` and writes it into every group; it never reads an FRC-1,
   FRC-2 or FRC-4 status. The "deciding reason" is therefore a *restatement*, not
   a consequence of the current evidence. Closing a scoped item does not change
   the candidate JSON until the adjudicator consumes per-kernel statuses.
2. **FRC-1's "remaining" item is narrower than the block implies.** See §1: it
   names CIOS only, but `mont_mul_fallible` is SOS, the P-256 kernel is REDC, and
   `wide_mul_x86` is separate. 6 of 26 object sites, not 26.
3. **`cios4_equiv_full_width` is unrun and its width is undeployed.** The harness
   exists (`src/bn/arith.rs:5860`) and no verdict is recorded anywhere. Even if
   it passes, it proves the `N=4` instantiation, and the FRC-5-reachable
   operations use 6/9/32/48/64 limbs; P-256 uses SOS+REDC, not CIOS. It would
   close a named FRC-1 sub-item at a production width but flip **0** deployed
   sites.
4. **FRC-1's queue field still reads `TODO`** while its dated notes say
   `PARTIAL`; the stricter reading (`PARTIAL`) governs, matching the
   `docs/FRC-TODO.md` footnote convention already used for FRC-11.
5. **FRC-4's "extents not resolved" is stale for `44ed26db`, live for
   `2ec587d7`.** `FRC10-EXTENTS.json` resolves the sign-kernel extents at
   `44ed26db`; the shipped `6188dbdc`/`2ec587d7` bytes still have 0 `openssl_rs`
   DWARF CUs (`INLINE-EXTENTS.json`). Both statements are true of different
   artefacts.
6. **Miri version drift.** `frc2/RECEIPT.md` cites `c82ce15637 2026-11-27`; this
   unit ran `75a3786afb 2026-11-30`. The scoped result is recorded against the
   binary that produced it.

---

## 5. Which single item flips the largest number of blocked kernel sites?

The object-site census is fixed: **P256-MONT-REDUCE 13, GENERIC-MONT-MUL 5,
GENERIC-MONT-LADDER 4, GENERIC-MODEXP-STAGED 2, P256-WIDE-MUL 2 = 26**
(+37 production source sites).

**Strictly, no single item flips any site to `DISCHARGED`**, because every site's
obligation is a conjunction: `FRC-1(kernel)` **and** `FRC-2(kernel)` **and** (for
inlined-helper source sites) `FRC-4` **and** reachability. Closing one conjunct
removes one blocking reason; it does not discharge the site.

Under that precise reading — *which single item removes its blocker from the
most sites* — the answer is **FRC-2, kernel-path scope**. It is the only item
that is not partitioned per kernel: one contract covers all five kernels, so it
removes the FRC-2 blocker from **all 26 object sites and all 37 production
source sites**. No FRC-1 item spans more than one kernel. It is also genuinely
closable here, and it was closed (`evidence/frc2/KERNEL-PATH-CONTRACT.md`).

Under the other reading — *which item, if it were the last one standing, would
leave the most sites dischargeable* — the answer is **FRC-1 item 1.11–1.15, the
P-256 REDC production-width value congruence**. `mont_reduce_into` is the kernel
at 13 sites (the largest group), and the same reduction is the second half of the
SOS multiply, so a width-generic version would also underlie GENERIC-MONT-MUL (5)
and GENERIC-MODEXP-STAGED (2) — up to 20. **It is not closable in this unit:**
the literal production harnesses `I1a`/`I1a′`/`I1a‴` ran to ≥340–700 s with no
verdict (`P256-INVARIANTS.md` §3), and `REDC-DECOMPOSITION.md` §6 records that
the production-width L2d/L3/L4a/L5 need a proof assistant with integer/`Z/2⁶⁴`
tactics (or a non-bit-blasting SMT encoding, or a verified bignum), none of which
is installed. Re-running full-width bit-blasting would repeat a strategy already
recorded as infeasible, which this unit was instructed not to do.

**Why FRC-2 was chosen and not `cios4`:** `cios4_equiv_full_width` is the
cheapest *unrun* item, but it covers only `N=4`, which no FRC-5 site uses (§4.3),
so it flips zero. FRC-2 covers every site and needed only the Rust type system
plus Miri, both present.

**Consequence for the FRC-5 adjudication:** after this unit, each of the 26
objects sites has exactly one remaining kernel-specific blocker, **FRC-1**, plus
`FRC-6 EXECUTED` reachability. The per-group next items are 1.11–1.15 (P256
REDC, 13 sites), 1.16 (SOS, 7), 1.18 (CIOS at deployed widths, 6) and 1.15
(wide-mul, 2). Everything else on the FRC-1 list is already established with
scope.

---

## 6. Effect and obligations

* Discharged this unit: FRC-2 kernel-path memory obligation (items 2.4–2.6).
* Retained: FRC-1 items 1.11–1.21; FRC-4 items 3.1, 3.2, 3.4, 3.6; FRC-2 items
  2.7–2.9; FRC-6 `EXECUTED`; BN_CTX poison transition.
* Newly introduced: 0.
* Hidden: 0.

Evidence paths introduced by this unit: this file,
`evidence/frc2/KERNEL-PATH-CONTRACT.md`,
`evidence/frc2/RECEIPT-KERNEL-SCOPE.md`,
`evidence/frc2/KERNEL-SCOPE.json`,
`evidence/frc2/kernel_scope_scan.py`,
`evidence/frc2/miri-canary.rs`.
