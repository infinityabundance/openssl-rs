# FRC-1 / FRC-2 / FRC-4 — per-site dependency derivation (follow-up)

Identity: `staging` `cfc7bed53`. Candidate source `d6b0c395` (the FRC-5
candidate source); FRC-5 artifacts `2ec587d7` (libcrypto) and `adc238f3`
(libssl). This is a follow-up to
`evidence/frc/FRC-1-2-4-DECOMPOSITION.md` (identity `03a7bc3dc`), which is
retained unchanged as the evidence for its own subject. It resolves two of the
five record disagreements that document recorded:

1. the FRC-5 adjudicator hardcoded its dependency string and never read an FRC
   status;
2. `cios4_equiv_full_width` was committed but never executed.

## 1. The defect

The v1 adjudicators wrote one constant string into every blocked group:

* `evidence/frc5/adjudicate_2ec587d7.py:44-51` — `COMMON_DEPENDENCY`;
* `evidence/frc5/adjudicate_libssl_adc238f3.py:55-68` — `KERNEL_DEPENDENCY`.

Neither read an FRC status. Every blocked site was therefore labelled
`BLOCKED_TECHNICAL` on the same "FRC-1 / FRC-2 / FRC-4 PARTIAL" restatement,
whether or not those FRCs applied to *that site's* kernel. Three consequences
followed:

* the P-256 REDC remainder (13 sites), the SOS multiply (5), the CIOS ladder
  (4), the staged modexp (2) and the wide multiply (2) all carried the same
  dependency;
* FRC-2 kernel-path was still printed as a blocker after it was closed
  (`evidence/frc2/KERNEL-PATH-CONTRACT.md`);
* two production source sites whose helper (`mont_mul_cios_into`) has **no
  FRC-1 item at all** were indistinguishable from sites blocked on a partial
  item.

That is the "generic contract class absorbing unrelated cases" defect
(AGENTS.md section 22): the fix is to require the per-site witness, not to
widen the class.

## 2. The fix

New machine record: `evidence/frc/FRC-ITEM-STATUS.json`. It is a
machine-readable projection of the decomposition's item statuses (FRC-1
1.1-1.21, FRC-2 2.1-2.9, FRC-4 3.1-3.6, FRC-6 EXECUTED) and of the
decomposition's per-kernel bearing (sections 1, 2, 3 and 5). It adds no
verdict; its one `supersessions` entry records the executed item 1.17 (section
6 below).

New derivation: `evidence/frc5/frc_status.py`. For each site it reads the
kernel the resolver established (the `callee`), the kernel's algorithm family
and its deployed widths, and derives:

It also loads the named machine records directly, so FRC-2 and FRC-4 are
corroborated rather than only asserted:

* `evidence/frc2/KERNEL-SCOPE.json` — the per-kernel 0-unsafe expectation. If a
  kernel is absent or `matches_expectation` is not true, FRC-2 item 2.4 is
  downgraded to `NOT_RUN` for that kernel (the stricter reading governs).
* `evidence/frc4/INLINE-EXTENTS.json` — the extent resolution (for `mont_n0` and
  `mul_add_carry`: `REFUSED_NO_DWARF`).
* `forensics/frc/TOOLS.json` — the admitted tools; no machine-code prover is
  admitted, corroborating FRC-4 3.1.

| condition | label |
|---|---|
| no FRC-1 item names the kernel | `BLOCKED_NO_FRC_COVERAGE` |
| at least one bearing item is `NOT_RUN` / `BLOCKED_*` | `BLOCKED_TECHNICAL` |
| every bearing item is `ESTABLISHED`/`ESTABLISHED_SCOPED` and FRC-6 EXECUTED | `DISCHARGED` |

`FRC-4` (source-to-binary) is a site blocker for an inlined-helper **source**
site, whose helper has no named object extent. For an **object** site the
decomposition's section 5 reading is FRC-1 + FRC-2 + FRC-6; FRC-4's crate-wide
item 3.2 remains outstanding and is recorded, but it is not the object site's
kernel-specific blocker. `FRC-2` items 2.4-2.6 are established for the
five-kernel path and no longer printed as blockers; crate-wide 2.7-2.9 are
retained but are not kernel-site blockers.

Both adjudicators now emit a v2 record to a **new** path; the v1 records are
not overwritten:

* `evidence/frc5/candidate-2ec587d7.per-site.json` (`.../v2`);
* `evidence/frc5/candidate-libssl-adc238f3.per-site.json` (`.../v2`).

The v2 schema keeps every v1 top-level field and group key, adds
`frc_dependency` / `adjudication` / `coverage` per group and per site, and adds
`source_sites.by_callee`, `source_sites.sites`, `source_sites.no_frc_coverage`
and a `migration` block. Field meanings are unchanged or explicitly versioned.

## 3. Migration table

Object sites are the 26 object call sites, grouped as P256-MONT-REDUCE 13,
P256-WIDE-MUL 2, GENERIC-MONT-MUL 5, GENERIC-MONT-LADDER 4,
GENERIC-MODEXP-STAGED 2.

| subject | category | before | after | sites |
|---|---|---|---|---|
| libcrypto `2ec587d7` | object kernel groups | `BLOCKED_TECHNICAL` | `BLOCKED_TECHNICAL` | 26 (0 move) |
| libcrypto `2ec587d7` | production source sites | `BLOCKED_TECHNICAL` (constant string) | 35 `BLOCKED_TECHNICAL` + 2 `BLOCKED_NO_FRC_COVERAGE` | 37 (2 move) |
| libcrypto `2ec587d7` | test-only source sites | `EXCLUDED` | `EXCLUDED` | 36 (0 move) |
| libcrypto `2ec587d7` | empty-set groups | `EXCLUDED` | `EXCLUDED` | 2 groups (0 sites) |
| libssl `adc238f3` | object kernel groups | `BLOCKED_TECHNICAL` | `BLOCKED_TECHNICAL` | 26 (0 move) |
| libssl `adc238f3` | non-kernel mechanism groups | `BLOCKED_TECHNICAL` | `BLOCKED_NO_FRC_COVERAGE` | 4 groups (0 inventory sites) |
| libssl `adc238f3` | production source sites | `BLOCKED_TECHNICAL` (constant string) | 35 `BLOCKED_TECHNICAL` + 2 `BLOCKED_NO_FRC_COVERAGE` | 37 (2 move) |
| libssl `adc238f3` | test-only source sites | `EXCLUDED` | `EXCLUDED` | 36 (0 move) |

**Category moves: 2 inventory call sites** (the two `mont_mul_cios_into`
sites, on both subjects) **and 4 libssl mechanism groups** (0 inventory sites
each). **0 object sites move; 0 sites discharge; 0 sites newly excluded.**
The dependency *strings* change for every blocked site; the *category* changes
only where a kernel has no FRC-1 item (the 2 sites) or where a mechanism is not
an FRC-5 kernel at all (the 4 curl groups).

## 4. Sites whose kernel has no FRC coverage

**2 production source sites**, both targeting `mont_mul_cios_into`:

| call site | caller | callee |
|---|---|---|
| `src/bn/arith.rs:2162` | `mont_mul_cios_dispatch` | `mont_mul_cios_into` |
| `src/bn/arith.rs:2287` | `mont_mul_fallible_with` | `mont_mul_cios_into` |

Why they have no coverage: FRC-1 item 1.17 names `mont_mul_cios_fixed::<4,6>`;
item 1.18 names `mont_mul_cios_dispatch` at the fixed widths
(6,9,16,32,48,64,128). The generic runtime-`n` `mont_mul_cios_into` — the
dispatch fallback and the CIOS arm of `mont_mul_fallible_with` — is named by
neither. The queue row's "CIOS loop-invariant lemmas for `mont_mul_cios_*`"
wildcard is a TODO, not an item with a status; treating it as coverage would be
the same generic-class defect this unit removes.

This is **more serious than a partial FRC**: there is no item to be partially
closed. The two sites are production code (the resolver's positive-scope
test-only witness did not exclude them). They were always blocked; the v1
constant string hid *why*.

**Plus 4 curl non-kernel mechanisms** (0 inventory call sites each):
`TLS-HANDSHAKE`, `TLS-RECORD`, `CERT-CHAIN-VERIFY`, `X509-PARSE`. They execute
libssl `adc238f3`'s embedded static crypto copy, not an FRC-5 kernel, and no
FRC-1/2/4 item names that code. `CERT-CHAIN-VERIFY` separately reaches the
generic Montgomery kernel groups, which keep their own per-kernel labels.

## 5. What the per-kernel derivation says

| group | family | kernel | deployed widths (limbs) | FRC-1 bearing items | outstanding | label |
|---|---|---|---|---|---|---|
| P256-MONT-REDUCE | REDC | `mont_reduce_into` | 4 | 1.5-1.15 | 1.11-1.15 `BLOCKED_INFEASIBLE` | `BLOCKED_TECHNICAL` |
| P256-WIDE-MUL | WIDE-MUL | `wide_mul_x86` | 4 | 1.7, 1.9, 1.15 | 1.15 `BLOCKED_INFEASIBLE` | `BLOCKED_TECHNICAL` |
| GENERIC-MONT-MUL | SOS | `mont_mul_fallible` | 4,6,9,32,48,64 | 1.6-1.8, 1.11-1.16 | 1.16 `NOT_RUN` (+1.11-1.14) | `BLOCKED_TECHNICAL` |
| GENERIC-MONT-LADDER | CIOS-LADDER | `mont_mul_ladder_into` | 6,9,32,48,64 | 1.18, 1.19 | 1.18 `NOT_RUN` | `BLOCKED_TECHNICAL` |
| GENERIC-MODEXP-STAGED | STAGED | `mod_exp_core_consttime_staged` | 6,9,32,48,64 | 1.16, 1.18, 1.19, 1.20 | 1.16/1.18/1.20 | `BLOCKED_TECHNICAL` |
| — | CIOS-GENERIC | `mont_mul_cios_into` | none | **none** | no item to close | `BLOCKED_NO_FRC_COVERAGE` |

FRC-2 items 2.4 and 2.6 are `ESTABLISHED_SCOPED` for all five kernels and
their helpers (`KERNEL-SCOPE.json` confirms every symbol with
`matches_expectation: true` and `unsafe_tokens_in_code: 0`); FRC-2 is not
printed as a site blocker. FRC-4 items 3.1, 3.2, 3.4 and 3.6 are outstanding
and block the 37 inlined-helper source sites; they are recorded crate-wide for
the object sites, and `TOOLS.json` admits no machine-code prover. FRC-6
`EXECUTED` is `ABSENT` everywhere.

## 6. Part B — `cios4_equiv_full_width` executed

The committed harness was executed on the venue. It did **not** establish the
`N=4` identity:

* Verdict: `VERIFICATION:- FAILED`, classification `BLOCKED_INFEASIBLE`.
* The only error is `kani_proofs::reduce_512.unwind.0` ("unwinding assertion
  loop 0"); the summary reports `0 of 618 failed (13 unreachable)` and no
  assertion in `mont_mul_cios_fixed` failed. This is **not** a counterexample
  to the identity: the oracle's 256-iteration `reduce_512` loop was not fully unwound
  by the harness's `#[kani::unwind(256)]` (the same callee-scope limitation
  recorded for Lemma 1 in `PFP-53/RECEIPT.md`).
* Command: `bash docker/openssl-rs-court.sh exec sh
  evidence/frc5/cios4-full-width/run.sh`; inner
  `kani-driver evidence/frc5/cios4-full-width/cios4_extract.rs --harness
  cios4_equiv_full_width`.
* Instrument: Kani 0.68.0 / CBMC 6.11.0 / rustc 1.100.0-nightly; the bundle has
  no `cargo-kani`, so the committed harness was extracted mechanically (three
  spelling/`black_box`/`core` substitutions; no `src/` change).
* Bound: 600 s, not extended; completed in 85 s.
* Court: 4 GiB cgroup cap, 4 GiB `RLIMIT_DATA`; sampled peak 4,283,785,216 B
  (3.99 GiB), cgroup `memory.max` reached three times, `oom`/`oom_kill` 0.
* Items flipped: **0**. No FRC-5-reachable operation uses `N=4` (P-256 uses
  SOS+REDC; the CIOS widths are 6/9/32/48/64), so even a pass would flip 0
  deployed sites. FRC-1 item 1.17 moves `NOT_RUN` → `BLOCKED_INFEASIBLE`; it is
  still outstanding and is not presented as production width.
* Record: `evidence/frc5/cios4-full-width/RECEIPT.md`,
  `evidence/frc5/cios4-full-width/RESULT.json`,
  `evidence/frc5/cios4-full-width/kani.log`.

## 7. Corrected labels (Part C)

**OpenSSH / libcrypto `2ec587d7`:**

* `P256-MONT-REDUCE` — `BLOCKED_TECHNICAL` on FRC-1 1.11-1.15
  (`BLOCKED_INFEASIBLE`), FRC-6 `ABSENT`; 13 object sites.
* `P256-WIDE-MUL` — `BLOCKED_TECHNICAL` on FRC-1 1.15; 2 sites.
* `GENERIC-MONT-MUL` — `BLOCKED_TECHNICAL` on FRC-1 1.16 (`NOT_RUN`) and
  1.11-1.14; 5 sites.
* `GENERIC-MONT-LADDER` — `BLOCKED_TECHNICAL` on FRC-1 1.18 (`NOT_RUN`);
  4 sites.
* `GENERIC-MODEXP-STAGED` — `BLOCKED_TECHNICAL` on FRC-1 1.20 (`NOT_RUN`) and
  1.16/1.18; 2 sites.
* No-coverage sites: the 2 `mont_mul_cios_into` source sites →
  `BLOCKED_NO_FRC_COVERAGE`.

**curl / libssl `adc238f3`:** the same five kernel-group labels and the same 2
no-coverage source sites, plus:

* `TLS-HANDSHAKE`, `TLS-RECORD`, `CERT-CHAIN-VERIFY`, `X509-PARSE` →
  `BLOCKED_NO_FRC_COVERAGE` (0 inventory sites each; embedded-copy mechanisms
  outside the five-kernel inventory).

**No site can be `DISCHARGED` now.** Every kernel group has at least one
outstanding FRC-1 item (or no item at all), the source sites additionally have
FRC-4 3.1/3.2/3.4/3.6 outstanding, and FRC-6 `EXECUTED` is `ABSENT`. The two
no-coverage sites have no FRC-1 item to discharge. Part B's failure removes no
blocker; even a pass would have removed only item 1.17, which is not the
blocking item for any deployed site.

## 8. Effect and obligations

* Discharged this unit: **none**. This unit is a verifier correction and an
  execution record, not a proof.
* Retained: FRC-1 items 1.11-1.21 (1.17 now `BLOCKED_INFEASIBLE`); FRC-4 items
  3.1, 3.2, 3.4, 3.6; FRC-2 items 2.7-2.9 (crate-wide, not kernel-site
  blockers); FRC-6 `EXECUTED`; BN_CTX poison transition; the 2
  `mont_mul_cios_into` no-coverage sites.
* Newly introduced: **0** (no `src/` change; no new obligation created).
* Hidden: **0**. The `mont_mul_cios_into` gap was hidden by the constant
  dependency; it is now reported as a retained obligation, not a new one.
* Compatibility: no source, ABI or behaviour change. The v1 records remain
  byte-identical; the v2 records are new files.

## 9. Files introduced

* `evidence/frc/FRC-ITEM-STATUS.json` — machine-readable status projection.
* `evidence/frc5/frc_status.py` — per-site derivation + self-test.
* `evidence/frc5/adjudicate_2ec587d7.py` — v2 emitter (rewritten).
* `evidence/frc5/adjudicate_libssl_adc238f3.py` — v2 emitter (rewritten).
* `evidence/frc5/candidate-2ec587d7.per-site.json` — v2 record.
* `evidence/frc5/candidate-libssl-adc238f3.per-site.json` — v2 record.
* `evidence/frc5/cios4-full-width/cios4_extract.rs` — mechanical extraction.
* `evidence/frc5/cios4-full-width/run.sh` — bounded runner.
* `evidence/frc5/cios4-full-width/RECEIPT.md` — execution receipt.
* `evidence/frc5/cios4-full-width/RESULT.json` — machine verdict.
* `evidence/frc5/cios4-full-width/kani.log` — 1.23 MB Kani log (cited, not
  returned as tool output).
* `docs/CHECKPOINT.json` — updated state.
