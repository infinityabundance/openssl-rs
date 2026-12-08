# Re-freeze plan (derived from `b83762398`)

Derived from: **`b83762398dee854b27708418168719e360b156f0`** on branch `staging`,
working tree clean (`git status --porcelain` empty), 2026-12-06.

Method: all 86 modules under `forensics/tools/tests/` were run **one at a time**
(`timeout 180 python3 -m unittest forensics.tools.tests.test_<module>`), Python
only, no Rust build and no court. Result: **55 modules green, 31 modules failing,
67 failing test cases.** Nothing in this document has been regenerated, edited or
marked passing.

Every `MECHANICAL` step below still requires re-running its module afterwards to
confirm the committed record reproduces; a producer that exits 0 is not evidence
that the record is right.

---

## 0. Genuine-defect findings (separate from freeze work — read these first)

These are not stale digests. Each is a property the code or a control now
asserts wrongly, and none may be cleared by regenerating a record.

| # | Where | Observation |
|---|-------|-------------|
| **G-1** | `spec_guard` | The committed registry check fails on current *documentation*: `SP_INTERNAL_IDENTIFIER: docs/PERFORMANCE-FRONTIER.md:199: 'wide_mul_x86' names an internal id`. The doc violates the guard as written. Either the doc must stop naming the internal id or the guard's rule is over-broad. Not a record defect. |
| **G-2** | `instrument_qualify` | `binsec-checkct` is absent (`command -v` → not found). The tool has a `NOT_RUN` status (`instrument_qualify.py:60`) but a missing instrument is reported as `IQ_VERSION_COMMAND` (`rc=127`) instead. That single refusal masks nine distinct control-detection tests, i.e. **the negative controls no longer fire**. Under "deferred is never pass", an absent instrument must be distinguishable from a broken one; today it is neither `NOT_RUN` nor a specific `IQ_INSTRUMENT_ABSENT`. |
| **G-3** | `binary_branch_audit` | A legitimate inlined target in the fixture is `REFUSED ... reason=dwarf-inline-caller-unverified`. A control that is supposed to *resolve* a DWARF inline caller now refuses. Either the resolver regressed or the host fixture (`cc 12.2.0`) emits DWARF the resolver cannot follow. |
| **G-4** | `frc_registers` | Committed `forensics/frc/TOOLS.json` (tracked) records **25 tools / 24 REFUSED / 1 ADMITTED**, while the module's invariants say **15 / 14 / Kani**. The inventory grew by ten entries and the tests were not updated. Separately, the *admitted* instrument Kani is **not installed on this host**, so "admitted" is a record claim, not an observed capability. Must be explained before any regeneration, since regenerating would silently bless the ten new entries. |
| **G-5** | `sarif_adapter`, `evidence_preservation` | `evidence/etp-t7/SECRETS.json` now contains **49** entries, the committed SARIF emission has **51** results, and preservation reports "the export emits 2 member(s) the natural store does not". Two secret-bearing records left the population without the downstream exports following. The direction of truth must be established: did two findings merge/disappear legitimately, or did the adapter double-count? Re-pinning 51→49 without an answer would silently shrink a security-relevant population. |
| **G-6** | `omission` / A15 | Re-running the A15 producer manifests as `produced: 0, digestMismatch: 5` with `digestMismatchIds: [a15-approvals, a15-domains, a15-evaluation, a15-thresholds, a15-controls]` and a **zero exit code**. All five frozen members mismatch while the producer still reports success — the builder's failure signal is a printed diagnostic, not a non-zero exit. Worth a tool-level fix independent of the re-freeze. |

---

## 1. Summary

| class | tests | modules |
|---|---|---|
| MECHANICAL | 28 | 14 |
| NEEDS-BUILD | 9 | 5 |
| ABSENT-TOOL | 12 | 2 |
| DECISION | 18 | 12 |
| UNKNOWN | 0 | 0 |
| **total failing** | **67** | **31** |

Anchors for the shared drift: `evidence/etp-t7/ERASURE-AUDIT.json` is pinned by
`evidence/a11/SCAN.json` and `evidence/a16/INVENTORY.json` but no longer matches
either; `evidence/etp-t7/SECRETS.json` changed 51→49; the A15 bundle's five
members no longer match the A17 forward freeze.

---

## 2. Per-module detail

Legend: `M` mechanical · `B` needs-build · `A` absent-tool · `D` decision.
Unless stated, the regenerator is the bundle producer, run as
`python3 evidence/<bundle>/build_evidence.py --out /tmp/refreeze/<bundle>` then
`--check`, and the emitted files copied into `evidence/<bundle>/`. That exact
invocation is what the failing tests themselves use.

### `adversarial_qualification` — M (2)
| test | class |
|---|---|
| `test_the_committed_records_are_the_live_records` (×2) | M |

```
python3 evidence/a22/build_evidence.py --out /tmp/refreeze/a22
python3 evidence/a22/build_evidence.py --check
```
> **A22 is consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): the producer writes a hardcoded `BASE_COMMIT 97bde6560` while hashing the working tree, so regeneration at HEAD would describe no single commit. No record was changed.

### `benchmark_trend` — B (4)
| test | class |
|---|---|
| `test_same_identity_is_comparable` (`Refusal: no 'workload_identity' block`) | B |
| `test_the_two_rows_really_share_the_label` (`KeyError: 'workload_identity'`) | B |
| `test_cli_returns_zero_for_the_same_row` | B |
| `test_pfp11_sign_verify_vs_ma1_sign_only_is_refused` (`..._IDENTITY_ABSENT` ≠ `..._MISMATCH`) | B |

The raw campaign records do not carry a `workload_identity` block:
`evidence/performance-frontier/campaigns/PFP-11/raw/phase2-three-arm.json`,
`.../M-A1/timing/raw/timing-summary.json`. These are **measurement outputs**; no
in-tree generator writes them. Requires rebuilding both arms and re-running the
campaign. *(If a normaliser exists outside the tree, this becomes mechanical.)*

### `binary_assurance` — D (1)
| test | class |
|---|---|
| `test_live_tcb_matches_the_committed_record` | D |

`evidence/etp-t6/TCB.json` pins digest `772445eb…` of host toolchain binaries
(`/usr/bin/x86_64-linux-gnu-gcc-12`, `rustup`, `ar`, `as`, …); the live digest is
`aa8fba…`. Regenerating re-pins whatever toolchain this host has — an assurance
claim about *which* toolchain is authoritative. Review, don't regenerate.

### `binary_branch_audit` — B (2), see **G-3**
| test | class |
|---|---|
| `test_inlined_target_resolves_through_detached_dwarf` | B |
| `test_wrong_caller_is_refused` | B |

Fixture compiled by `cc 12.2.0` must be rebuilt before the resolver can be
judged; if it still refuses after recompile, it is a code defect, not a record.

### `cbom` — M (1)
| test | class |
|---|---|
| `test_export_is_deterministic_and_matches_committed` | M |

```
python3 forensics/tools/cbom_export.py \
  --graph docs/CAMPAIGN-B/assumptions.json \
  --output docs/CAMPAIGN-B/cbom.cdx.json
```

### `completeness` — M (3)
| test | class |
|---|---|
| `test_a_declaration_that_drifted_from_its_record_exits_one` | M |
| `test_the_producer_reproduces_the_committed_files_byte_for_byte` | M |
| `test_the_real_inventory_matches_the_committed_record` | M |

```
python3 evidence/a5/build_evidence.py --out /tmp/refreeze/a5
python3 evidence/a5/build_evidence.py --check
```

### `continuous_enforcement` — M (2)
| test | class |
|---|---|
| `test_the_producer_check_exits_zero` | M |
| `test_the_producer_is_byte_identical_and_reproduces_the_records` | M |

```
python3 evidence/b8/build_evidence.py --out /tmp/refreeze/b8
python3 evidence/b8/build_evidence.py --check
```
> **B8 is consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): the producer writes a hardcoded `BASE_COMMIT 2ed2cd79f` while hashing the working tree, so regeneration at HEAD would describe no single commit. No record was changed.

### `corrections` — M (2)
| test | class |
|---|---|
| `test_propagate_exits_zero_and_prints_the_code` | M |
| `test_two_runs_are_byte_identical_and_match_committed` | M |

```
python3 evidence/a19/build_evidence.py --out /tmp/refreeze/a19
python3 evidence/a19/build_evidence.py --check
```
(The `artifacts/` mention in `a19/build_evidence.py:313` is a quoted court
result string, not a path read — still mechanical.)

### `etp_claims` — D (1)
| test | class |
|---|---|
| `test_committed_claims_validate_against_schema_and_tree` | D |

`EG_EVIDENCE_DIGEST_MISMATCH`: committed claims attest evidence digests that
have moved. Re-sealing changes *what the claim attests*; there is no generator
in `etp_claims.py`. Review which evidence the claims should bind, then re-seal.

### `evidence_preservation` — D (1), see **G-5**
| test | class |
|---|---|
| `test_real_reconciliation_covers_every_emitted_result` | D |

### `frc_registers` — D (2) + M (2), see **G-4**
| test | class |
|---|---|
| `test_exactly_one_tool_is_admitted` (`24 != 14`) | D |
| `test_summary_reproduces_the_declared_shape` (`25 != 15`) | D |
| `test_producer_check_exits_zero` | M (gated on D-1) |
| `test_producer_is_byte_identical_across_two_runs` | M (gated on D-1) |

```
python3 evidence/frc/build_evidence.py --out /tmp/refreeze/frc
python3 evidence/frc/build_evidence.py --check
```

### `harden` — M (3)
| test | class |
|---|---|
| `test_the_frozen_record_reproduces_at_head` | M |
| `test_the_frozen_scan_reports_growth_at_the_frozen_count` | M |
| `test_the_producer_is_deterministic_and_matches_the_committed_bytes` | M |

```
python3 evidence/a11/build_evidence.py --out /tmp/refreeze/a11
python3 evidence/a11/build_evidence.py --check
```
`a11/SCAN.json` pins `evidence/etp-t7/ERASURE-AUDIT.json`; the scan itself fixes
the pin, so no separate erasure re-freeze is needed.
> **A11 is consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): its frozen population is keyed on a different base, so it cannot be mechanically re-frozen at HEAD. No record was changed.

### `instrument_qualify` — A (10), see **G-2**
| test | class |
|---|---|
| `test_committed_register_validates` | A |
| `test_declared_justified_nonzero_version_probe_passes` | A |
| `test_declared_nonzero_probe_without_justification_is_refused` | A |
| `test_recorded_assertion_absence_is_refused` | A |
| `test_recorded_binding_change_is_refused` | A |
| `test_recorded_control_may_not_claim_pass` | A |
| `test_stale_case_table_is_refused` | A |
| `test_stale_version_is_refused` | A |
| `test_undeclared_nonzero_version_probe_is_refused` | A |
| `test_unknown_control_is_refused` | A |

Missing host tool: **`binsec-checkct`** (and `binsec`). All ten fail on the same
`IQ_VERSION_COMMAND … rc=127`. Two legitimate resolutions, both decisions:
install `binsec`, or make a missing instrument report `NOT_RUN`
(`IQ_INSTRUMENT_ABSENT`) and let the nine refusal controls run against the
instruments that *are* present. The current behaviour is neither.

### `intoto` — D (2)
| test | class |
|---|---|
| `test_the_committed_files_match_a_fresh_build` | D |
| `test_the_source_identity_is_supplied_not_read_live` | D |

The A9 bundle attests commit `f1c5047a5` with seven input digests; one input's
digest now differs (`2f937a19…` committed vs `ba41b329…` live). Re-attesting is
mechanically possible but changes the **attested candidate identity** (§22 S/E).
Choose the commit to attest first.

### `location_fidelity` — D (1)
| test | class |
|---|---|
| `test_verify_instances_reports_the_recorded_counts` | D |

`LF_REFUSED_PROVENANCE: src/cmp/cmp_ctx.rs does not have the recorded digest`
(`evidence/a4/INSTANCES.json`). Re-projecting instances changes recorded line
numbers; `location_fidelity.py project` has no write mode, and no `a4` producer
exists. Review the re-binding, then choose how the instance file is rewritten.

### `omission` — M (2), after A15 (see **G-6**)
| test | class |
|---|---|
| `test_two_runs_and_the_committed_bytes_are_identical` | M |
| `test_a_synthetic_member_moves_only_the_live_view` | M |

```
python3 evidence/a15/build_evidence.py --out /tmp/refreeze/a15   # prerequisite
python3 evidence/a17/build_evidence.py --out /tmp/refreeze/a17
python3 evidence/a17/build_evidence.py --check
```
Its current failure is `digestMismatch: 5` against A15, so A15 must land first.
> **A15 and A17 are consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): both were regenerated at HEAD earlier with the declared base left behind, so they cannot be mechanically re-frozen now. No record was changed.

### `performance_admission` — D (2)
| test | class |
|---|---|
| `test_the_cli_accepts_the_committed_register` | D |
| `test_the_committed_register_is_accepted` | D |

`PA_REFERENCE_DIGEST_MISMATCH forensics/performance/WORKLOADS.json: recorded
1d33143a…, actual 2b933c3f…`. `performance_admission.py` has only
`check|rules|self-test` — no writer. Re-pinning the reference is a judgment about
which workload definition the register admits.

> **Re-pinning is blocked on `PERF-WORKLOAD-TIMED-OPS-DECLARATION`** — see
> "Timed-operation declaration before any re-pin" below.

### `performance_classification` — D (2)
| test | class |
|---|---|
| `test_every_committed_record_is_accepted` | D |
| `test_the_committed_records_pass_the_cli` | D |

Same shape (`PF_REFERENCE_DIGEST_MISMATCH`), same absence of a writer.

> **Re-pinning is blocked on `PERF-WORKLOAD-TIMED-OPS-DECLARATION`** — see the
> subsection immediately below.

### Timed-operation declaration before any re-pin — `PERF-WORKLOAD-TIMED-OPS-DECLARATION`

Verified 2026-12-06 against `courts/performance-frontier/pfp5/bench_pfp5.c`: 8
of 9 registry workloads match the harness timed region (`mx_step` L391-395
`BN_mod_exp_mont_consttime`; `dh_step` L468-471 `DH_compute_key`; `rsa_step`
L771-775 `RSA_private_encrypt`). `ecdsa256` declares `["ECDSA_do_sign"]`, but
`ec_step` L927-935 also calls `api.ECDSA_SIG_free(s)` at L933, an exported
symbol loaded at L225; the registry's rule is "exported operations whose calls
are inside the timed region". PFP-11 declares
`["ECDSA_do_sign", "ECDSA_do_verify"]` from `phase2-three-arm`
(`bench_p256.c:104-121`), while `bench_pfp5.c` verifies nothing inside the timed
region (`ECDSA_do_verify` appears only at L1031/L1137).

Two honest resolutions: correct the registry to the harness's actual timed
region, or document result disposal as a deliberate, explicit exclusion. Which
is right is a measurement-semantics decision, not a mechanical edit.

The five reference pins must not be advanced until the declaration is settled
(all currently `1d33143a…`; the file is `2b933c3f…`):

- `evidence/performance-frontier/admission/ARMS.json` → `producer.inputs[5].sha256`
- `evidence/performance-frontier/claims/PFP-0.claim.json` → `producer.inputs[3].sha256`
- `evidence/performance-frontier/claims/PFP-0-refreeze-2e9c4c5cf.claim.json` → `producer.inputs[3].sha256`
- `evidence/performance-frontier/claims/PFP-1.claim.json` → `producer.inputs[3].sha256`
- `evidence/performance-frontier/claims/PFP-2.claim.json` → `producer.inputs[7].sha256`

Never replace `ARMS.json` `arms[6].measurement.identity.population` or
`arms[6].measurement.population.digest`: they are PFP-5's measurement-time
identity. Correcting the registry changes its digest again, so any pins must be
generated from the final file.

### `protocol_audit` — A (2) + D (1)
| test | class |
|---|---|
| `test_audit_exits_zero_and_reports_the_finding` (`pinned=14 installed=0`) | A |
| `test_claims_exits_zero_and_states_every_false_service_claim` (`established=False`) | A |
| `test_the_real_service_configuration_passes` (`PA_REFUSED_OBSERVATION_DRIFT`, A11) | D |

Missing host tools: all pinned protocol auditors (`binsec`, `saw`, `kani`, … are
absent; `installed=0`). The third failure is separate: the service configuration
pins A11 observations that drifted, so it follows the A11 re-freeze but changes
an adjudicated observation, hence decision.

### `quarantine` — D (1)
| test | class |
|---|---|
| `test_each_entry_still_matches_the_current_committed_record` | D |

Manifest digest `8c6beed4…` vs current record `b9e57edc…`; `quarantine.py` has
`report|check|explain` and no writer. A quarantine entry is a waiver; re-pinning
must be reviewed.

### `release_state` — B (1) and `render_docs` — B (1)
| test | class |
|---|---|
| `test_release_row_names_no_commit_and_no_checksum` | B |
| `setUpClass` | B |

Both stop at `RenderError: no build receipt for crate version 0.0.65 under
atlas-refresh/`. `Cargo.toml` is at `0.0.65`; the root `atlas-refresh/` directory
**does not exist and is not tracked**, while `render_docs.py:19` expects
`atlas-refresh/build-<version>.json`. Prerequisite: produce that receipt from a
real build (`atlas-refresh/publish-*.json` alongside), then
`python3 forensics/tools/render_docs.py --write`. If receipts are not meant to be
committed, the renderer's expectation is the defect.

### `reproducibility` — B (1)
| test | class |
|---|---|
| `test_the_producer_is_deterministic_and_matches_the_committed_bytes` | B |

`evidence/a13/build_evidence.py` pins
`artifacts/phase2/install/lib/libcrypto.so.3`; the committed record does not
match the present artifact. Requires two independent rebuilds of the same source
and:
```
python3 evidence/a13/build_evidence.py --out /tmp/refreeze/a13
```
> **A13 is consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): its records declare a base they no longer match, so it cannot be mechanically re-frozen at HEAD. No record was changed.

### `sarif_adapter` — D (1), see **G-5**
| test | class |
|---|---|
| `test_populations_match_the_known_totals` (`49 != 51`) | D |

### `sigstore_bundle` — M (4)
| test | class |
|---|---|
| `test_the_frozen_population_reproduces_at_this_tree` | M |
| `test_inventory_prints_zero_and_not_run` | M |
| `test_the_frozen_population_is_the_candidate_population` | M |
| `test_the_inventory_command_reports_growth_separately` | M |

```
python3 evidence/a16/build_evidence.py --out /tmp/refreeze/a16
python3 evidence/a16/build_evidence.py --check
```
(`INVENTORY.json` pins `evidence/etp-t7/ERASURE-AUDIT.json`; the inventory run
re-pins it. `cosign` is absent but these four failures do not require it.)
> **A16 is consolidated under `EVIDENCE-REBASE-DECISION`** (ledger, 2026-12-06): its frozen population is keyed on a different base, so it cannot be mechanically re-frozen at HEAD. No record was changed.

### `spec_guard` — D (3), see **G-1**
| test | class |
|---|---|
| `test_check_output_is_deterministic` | D |
| `test_committed_registry_passes` | D |
| `test_inventory_reproduces_the_measured_population` (`6 != 5`) | D |

### `thresholds` — M (2)
| test | class |
|---|---|
| `test_build_is_deterministic_in_process` | M |
| `test_builder_is_byte_identical_twice_and_matches_committed` | M |

```
python3 evidence/a15/build_evidence.py --out /tmp/refreeze/a15
python3 evidence/a15/build_evidence.py --check
```

### `timestamp` — M (1)
| test | class |
|---|---|
| `test_the_committed_records_are_the_current_build` | M |

```
python3 evidence/b2/build_evidence.py --out /tmp/refreeze/b2
python3 evidence/b2/build_evidence.py --check
```

### `traceability` — M (1)
| test | class |
|---|---|
| `test_seed_reproduces_the_committed_graph` | M |

```
python3 forensics/tools/etp_t1_seed.py --output evidence/etp-t1/TRACEABILITY.json
```

### `unsafe_obligations` — M (1), after traceability
| test | class |
|---|---|
| `test_committed_inventory_and_axioms_validate` (`ET4_SOURCE_DRIFT`) | M |

```
python3 forensics/tools/unsafe_obligations.py inventory
```
Derived from `evidence/etp-t1/TRACEABILITY.json` plus the source tree; confirm
the write target with `--help` before use.

### `verification_economics` — M (2)
| test | class |
|---|---|
| `test_a_not_run_record_has_nulls_and_a_reason` | M |
| `test_measure_records_a_real_command` | M |

```
python3 evidence/a26/build_evidence.py --out /tmp/refreeze/a26
python3 evidence/a26/build_evidence.py --check
```

---

## 3. Ordered sequence

Mechanical first, dependency-respecting. After **every** step, re-run that module
and record the actual output; a green producer is not a green module.

**Phase 1 — mechanical, no build**

1. `thresholds` (A15)
   `python3 evidence/a15/build_evidence.py --out /tmp/refreeze/a15` + `--check`,
   copy into `evidence/a15/`, then
   `python3 -m unittest forensics.tools.tests.test_thresholds`
2. `omission` (A17, requires step 1)
   `python3 evidence/a17/build_evidence.py --out /tmp/refreeze/a17` + `--check`,
   copy, then `…test_omission`
3. `completeness` (A5) — `evidence/a5/build_evidence.py --out …` + `--check`, then
   `…test_completeness`
4. `harden` (A11) — `evidence/a11/build_evidence.py --out …` + `--check`, then
   `…test_harden`
5. `sigstore_bundle` (A16) — `evidence/a16/build_evidence.py --out …` + `--check`,
   then `…test_sigstore_bundle`
6. `timestamp` (B2) — `evidence/b2/build_evidence.py --out …` + `--check`, then
   `…test_timestamp`
7. `corrections` (A19) — `evidence/a19/build_evidence.py --out …` + `--check`
8. `adversarial_qualification` (A22) — `evidence/a22/build_evidence.py --out …`
9. `verification_economics` (A26) — `evidence/a26/build_evidence.py --out …`
10. `continuous_enforcement` (B8) — `evidence/b8/build_evidence.py --out …`
11. `cbom` — `python3 forensics/tools/cbom_export.py --graph docs/CAMPAIGN-B/assumptions.json --output docs/CAMPAIGN-B/cbom.cdx.json`
12. `traceability` — `python3 forensics/tools/etp_t1_seed.py --output evidence/etp-t1/TRACEABILITY.json`
13. `unsafe_obligations` — `python3 forensics/tools/unsafe_obligations.py inventory`
14. `frc_registers` — **only after D-1**:
    `python3 evidence/frc/build_evidence.py --out /tmp/refreeze/frc` + `--check`

**Phase 2 — build-dependent**

15. `reproducibility` — rebuild `artifacts/phase2/install/lib/libcrypto.so.3`
    twice from the same commit, then `evidence/a13/build_evidence.py --out …`
16. `release_state` / `render_docs` — produce `atlas-refresh/build-0.0.65.json`
    (and `publish-*.json`) from a real build, then
    `python3 forensics/tools/render_docs.py --write`
17. `benchmark_trend` — rebuild both arms and re-run the PFP-11 and M-A1
    campaigns so the raw records carry `workload_identity`
18. `binary_branch_audit` — rebuild the DWARF fixture with the pinned
    `cc 12.2.0` fixture producer; if the refusal persists it is **G-3**

**Phase 3 — decisions, not regenerations** (see §4)

---

## 4. Decision queue (do not regenerate)

| id | item | question to settle |
|---|---|---|
| **D-1** | `frc_registers` inventory 15→25 | Which ten tools entered `TOOLS.json`, and is the admitted `Kani` actually available? (G-4) |
| **D-2** | `spec_guard` docs | Remove `wide_mul_x86` from `docs/PERFORMANCE-FRONTIER.md`, or narrow the guard. (G-1) |
| **D-3** | `instrument_qualify` | Install `binsec`, or introduce `NOT_RUN`/`IQ_INSTRUMENT_ABSENT` for a missing instrument. (G-2) |
| **D-4** | `sarif_adapter` + `evidence_preservation` | Explain 51→49 before changing any total. (G-5) |
| **D-5** | `protocol_audit` | Which external auditors are in scope for this host, and what does "established" mean without them? |
| **D-6** | `intoto` | Which commit (currently `f1c5047a5`) is the attested candidate now? |
| **D-7** | `etp_claims`, `quarantine`, `binary_assurance` | Re-seal / re-pin / host-toolchain binding: each changes a claim, not a copy of one. |
| **D-8** | `location_fidelity`, `performance_admission`, `performance_classification` | Re-projected line numbers, reference digests, and admitted registers — all encode judgments and have no in-tree writer. |

---

## 5. Not classified

None. Every failing test was assigned exactly one class. Two placements are
explicitly conditional and would move if a fact changes:

- `benchmark_trend` is `NEEDS-BUILD` on the assumption that no in-tree normaliser
  writes `workload_identity`; if one is found, it becomes `MECHANICAL`.
- `location_fidelity`, `etp_claims`, `quarantine`,
  `performance_admission/classification` are `DECISION` because no writer
  subcommand exists. If a writer is later added, the class becomes `MECHANICAL`
  but the judgment about *what* to pin remains a review item.

---

## 6. Limits of this plan

- No Rust build and no court was run, so no build-derived record was verified,
  and the `NEEDS-BUILD` commands are the build steps the producers require, not
  commands that were executed.
- All 31 failing modules were run individually; the 55 green modules were only
  observed green, not analysed.
- Refusal *codes* quoted above come from the failing runs at `b83762398`; after
  any Phase-1 step, codes for later steps may change because shared evidence
  (notably `evidence/etp-t7/ERASURE-AUDIT.json`) is re-pinned.
- This plan derives from the current tree. Any commit that touches `src/`,
  `Cargo.toml`, `Cargo.lock`, or `forensics/tools/` invalidates the
  `MECHANICAL`/`NEEDS-BUILD` split and requires a fresh derivation.

---

## 7. Atomic freeze, 2026-12-06

**Identity:** `249a97c7923dbafd9117903a6e51706464230799` (`staging`), clean
working tree at the start of the pass.

| record | command | outcome |
|---|---|---|
| A11 | `build_evidence.py --source-commit 249a97c79 --freeze-population 249a97c79` | **re-pinned, 1285 members** (1106 examined, 179 `SKIPPED_SIZE`, 0 refused); `harden.py scan --frozen` exit 0 |
| A16 | `build_evidence.py --source-commit 249a97c79 --freeze-population 249a97c79` | **refused before writing, 0 re-pinned**: `PH_REFUSED_POPULATION_DRIFT` on the certificate members |

A16's refusal is a genuine tooling defect, not drift. The old candidate
`e946294ff` carried **0** certificate files; this tree carries **42** (13 `.pem`,
29 `.der`). `sigstore_bundle.growth_report` hands the *whole* multi-suffix member
list to `population_growth` once per glob, so each glob reports the other
suffixes' members as "removed since the record". The mechanism has therefore
not yet accepted a clean tree with a non-empty multi-suffix certificate
population. No tool was edited: doing so would make the working tree differ from
the declared candidate and void the freeze.

**Modules green: none of the nine.** `test_harden` 69 (6F);
`test_sigstore_bundle` 58 (4F, 2E); `test_finding_identity` 47 (1F);
`test_location_fidelity` 58 (1F, 1E); `test_code_scanning_export` 28 (5F);
`test_intoto` 59 (8F, 4E); `test_baseline` 47 (6F, 3E); `test_traceability` 31
(1F); `test_unsafe_obligations` 18 (1F). All exit 1. The failures divide into
(a) test pins still naming the old identities (`ceef3c6f`, `e946294f`, and the
pre-retirement `a1` digest `5c0cfee`), and (b) derived records not regenerated
after the AES/SM4 retirement (`4245` vs `4243`). Both are `DECISION` items under
this plan; neither is repaired by this pass.

**Binding rule.** Any subsequent change to a population member invalidates the
freeze and requires a new atomic freeze at a single committed identity. Scoped
re-pins are hereby recorded as an approach that does not converge: they leave
the population bound to one identity and the verification re-bound to another,
and every downstream record regenerated in between re-opens the gap.

## Freeze driver pre-flight, 2026-12-06

A `freeze_all.py --commit 50350089b` write pass was run against a tree whose
producers pin **different** base commits. It rewrote A15 against `50350089b`
while A15's producer pins `BASE_COMMIT=b099cd5…`; A17 then reported the expected
five members against five digest mismatches (expected 5, produced 0), the run
stopped at record 2, and two previously green modules (`test_thresholds`,
`test_omission`) went red (green count 4/13 → 2/13). The damage was reverted
with `git checkout -- evidence/a15/`, after which both modules are green again
(54 and 48 tests).

The pins are not a single identity: A15 `b099cd5`, A17 `731b066`, B2 `ebc5398`,
A19 `f45cacb`, A22 `97bde65`, B8 `2ed2cd7`, A16 `e946294`, A11 `ceef3c6`, A13
`6b33f1c` (FRC `829483c` is a `DECISION` item; A5/A26/CBOM/UNSAFE/TRACE/RENDER
declare no base). **Rebasing a record onto another base changes the identity the
record describes.** That is a decision about which identity the evidence is
supposed to describe, not an engineering convenience, and it is not something a
driver may apply silently.

`freeze_all.py` now discovers each generator's pinned identity (a `BASE_COMMIT`
constant, a `--source-commit` default, or a record field) and refuses **before
the first write** when `--commit` disagrees, exiting 1 and naming the generator
and both values. `--dry-run` prints the pinned identity next to the requested
commit so the disagreement is visible without running anything. `--allow-rebase`
is the explicit opt-in: a write pass first records the rebase as a change of
identity for review, and never proceeds silently.

## Snapshot re-emission driver mode, 2026-12-08 (`--reemit`)

The canonical write path for a converted generator is now
`freeze_all.py --reemit`, not a bare producer invocation. It supersedes the
manual `--out <scratch>` + copy sequence for A19, A20, A21, A16 and A11: a
producer started in the working tree hashes the working tree, whatever
`--source-commit` says.

For each selected generator, in dependency order, the driver:

1. resolves `--identity` to a commit and requires it to be an ancestor of HEAD;
2. refuses a tracked working tree dirty outside the selected generators'
   declared output paths (`--out` and the record), naming every dirty path;
3. materialises a detached, read-only `git worktree` at the identity and runs
   the snapshot's own producer with `cwd=<snapshot>`, `--source-commit
   <identity>` and a writable `--out` outside the snapshot, twice;
4. byte-compares the two runs; a difference installs nothing and reports
   `NONDETERMINISTIC`;
5. installs only deterministic output into `evidence/<g>/` (`added`/`changed`/
   `unchanged`) and removes the worktree in a `finally`.

The `--only` order must be topological over `requires`; a reversed pair is
refused. For a **`clean`** generator (the default) independence is stricter than
order: **a generator and any generator it depends on, directly or transitively,
may not share an invocation**. A clean downstream producer binds its inputs to
`--identity`'s committed blobs (A16 reads them directly) and A11 records a
population that must agree with that identity, so an upstream re-emission
installed only in the working tree cannot be absorbed: the two records would
describe different bytes under one identity. The driver refuses such a selection
before creating a snapshot, naming the pair (and the intermediate generators of
a transitive chain) and instructing the caller to commit the upstream
re-emission and re-run at the new identity.

An **`overlay`** generator instead reads the snapshot working tree after the
driver has overlaid earlier selected output there, and corroborates
`--source-commit` against that output, so it may share one pass with its
dependencies. A21 is the declared overlay: its producer reads A20's overlaid
`DECISION` and requires `candidate.commit == --source-commit`, which the overlay
satisfies. A20, A16 and A11 remain `clean`, so `--only A19,A20`,
`--only A16,A11` and `--only B8,A16` are still refused; `--only A20,A21` is
allowed. Independent generators (for example `B8,A19`, which have no edge) and
any single generator remain valid in one invocation.

### Exact ordered re-emission (next)

`S` must be the commit that carries the converted producers and this driver.
Every **clean** generator's upstream re-emission must be committed before it
runs. That is one commit per clean dependency boundary; the overlay pair
A20+A21 is the one exception:

```sh
S=$(git rev-parse HEAD)            # the commit carrying this driver
# phase 1 — A19 (clean): commit before A20 runs
python3 forensics/tools/freeze_all.py --reemit --identity "$S" --only A19
# orchestrator commits evidence/a19 as S1, then
S1=$(git rev-parse HEAD)
# phase 2 — A20 is clean w.r.t. A19, so it runs at the commit carrying A19;
# A21 is overlay w.r.t. A20, so both share one snapshot in this pass.
python3 forensics/tools/freeze_all.py --reemit --identity "$S1" --only A20,A21
# orchestrator commits evidence/a20 and evidence/a21 as S2, then
S2=$(git rev-parse HEAD)
# phase 3 — A16 (clean): commit before A11 runs
python3 forensics/tools/freeze_all.py --reemit --identity "$S2" --only A16
# orchestrator commits evidence/a16 as S3, then
S3=$(git rev-parse HEAD)
# phase 4 — A11 (clean)
python3 forensics/tools/freeze_all.py --reemit --identity "$S3" --only A11
# orchestrator commits evidence/a11 as S4
```

`--only A19,A20` and `--only A19,A20,A21` are refused: A20 is clean w.r.t. A19
and would freeze the previous commit's bytes. `--only A20,A21` is the supported
overlay pair and is **not** refused. A20 may still be committed alone and A21
re-run afterwards; the one-pass overlay pair simply removes that extra boundary.

### Remaining corrective for the `5a62e28ee` phase-2 residual

The B8/A16/A11 pass at `5a62e28ee` was one uncommitted chain, so A16 froze
`5a62e28ee`'s pre-re-emission B8. Commit that pass's records first, then run the
terminal freezers one per commit:

```sh
S2=$(git rev-parse HEAD)           # commit carrying the B8/A16/A11 records
python3 forensics/tools/freeze_all.py --reemit --identity "$S2" --only A16
# orchestrator commits evidence/a16 as S3, then
S3=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S3" --only A11
```

The B8 demonstration at `c6de127b3` is recorded in
`forensics/REEMIT-DRIVER-RECEIPT.md`: `--only B8` installed only
`ENFORCEMENT.json`, `PENDING.json` and `SCHEMA.json` (`baseCommit`
`4c5bc67fa → c6de127b3`); `CONTROLS.json` was unchanged and the worktree was
removed. The Phase-1 bare invocations in steps 4, 5 and 7 above are superseded
by this mode.

## Currency classification, 2026-12-06

**Identity:** `f8653346f08a7938bfa1cd9a0a2de970f8e41769` (`staging`), clean
tracked tree. **Diagnostic:** `forensics/tools/evidence_currency.py` (Python
only; no Rust build, no record modified, no test changed). It re-reads every
recorded `{path, sha256}` pair from git at the commit the record declares and
classifies the record. A record that declares an identity and carries no
git-checkable digest is reported as `no-recorded-digests`, never as a pass.

Counts at this identity: **74** records declare a base/source commit (of 1253
evidence JSON files parsed). Identity fields in use: `baseCommit` 34,
`sourceIdentity.baseCommit` 25, `source_commit` 9, `baseCommitLong` 4,
`base_commit` 4, `baseCommitShort` 3, `recorded_at_commit` 2,
`base_commit_short` 1, `source_commit_full` 1; 25 producer files pin a
`BASE_COMMIT` constant.

| classification | count | meaning |
|---|---|---|
| `current-at-base` | 7 | digests match at the declared base and in the working tree |
| `drifted-at-head` | 4 | digests match at the declared base but differ at HEAD |
| `inconsistent-at-base` | **29** | at least one digest does not match at the declared base |
| `no-recorded-digests` | 32 | identity declared, nothing git can check |
| `unverifiable` | 2 | every recorded path is outside git |
| `unresolvable-base` | 0 | declared base does not resolve |

**`inconsistent-at-base` is the defect class. Drift at HEAD is expected**
whenever `HEAD` is not the declared base, and `--check` does not fail on it.
The disagreements inside the 29 inconsistent records are 26 `absent-at-base`
(recorded path did not exist at the declared base, e.g. a producer or sibling
record that landed in the same commit) and 58 `digest-mismatch-at-base`
(recorded bytes equal a later identity, not the declared base; the A15
`evidence/etp3/instruments.json` case matches `HEAD` exactly and not
`b099cd599`). First ten inconsistent records:

| record | identity field / base | first disagreeing path |
|---|---|---|
| `evidence/a12/VERIFICATION.json` | `sourceIdentity.baseCommit` / `1d571da35` | `forensics/tools/independent_verify.py` (absent-at-base) |
| `evidence/a13/ARTEFACT.json` | `sourceIdentity.baseCommit` / `6b33f1caa` | `forensics/tools/reproducibility.py` (absent-at-base) |
| `evidence/a13/CLASSIFICATION.json` | `sourceIdentity.baseCommit` / `6b33f1caa` | `evidence/a13/SIGNATURE.json` (absent-at-base) |
| `evidence/a13/CONTROLS.json` | `sourceIdentity.baseCommit` / `6b33f1caa` | `forensics/tools/reproducibility.py` (absent-at-base) |
| `evidence/a13/SIGNATURE.json` | `sourceIdentity.baseCommit` / `6b33f1caa` | `forensics/tools/reproducibility.py` (absent-at-base) |
| `evidence/a14/AUTHORISATION.json` | `sourceIdentity.baseCommit` / `4e9262bf3` | `forensics/tools/authorisation.py` (absent-at-base) |
| `evidence/a14/CONTROLS.json` | `sourceIdentity.baseCommit` / `4e9262bf3` | `forensics/tools/authorisation.py` (absent-at-base) |
| `evidence/a14/ROLES.json` | `sourceIdentity.baseCommit` / `4e9262bf3` | `forensics/tools/authorisation.py` (absent-at-base) |
| `evidence/a15/APPROVALS.json` | `sourceIdentity.baseCommit` / `b099cd599` | `evidence/etp3/instruments.json` (digest-mismatch-at-base) |
| `evidence/a15/CONTROLS.json` | `sourceIdentity.baseCommit` / `b099cd599` | `evidence/etp3/instruments.json` (digest-mismatch-at-base) |

`--check` exits **1** at this identity (29 inconsistent records); expected drift
does not fail. `--negative-control` perturbs one recorded digest in memory and
reports `inconsistent-at-base` / `check_would_fail=True`: **PASS**. The tool is
the diagnostic only. **It classifies; it does not repair, and it does not
decide the rebase question.** Whether the suite should verify records at their
declared base commit or be rebased onto one identity remains **undecided**; the
tool makes the two outcomes separately observable without choosing between them.

### Correction — the earlier "mechanical re-freeze" caused part of this

Commit `5d0b41066` ("mechanical re-freeze, first tranche") regenerated A15, A17,
A5 and CBOM **at the working tree** and reported four modules green. Those
producers do not advance their declared `baseCommit`, so the records came to hold
bytes from `HEAD` while still declaring an older base. That is exactly the
`digest-mismatch-at-base` class above, and A15 is the worked example: its
recorded digest equals `HEAD` and not its declared `b099cd599`.

So the four greens were earned by making the records match `HEAD`, which is what
`test_thresholds` and friends assert, while the identity each record declares
became false. The tests were right about bytes and silent about identity, and
the regeneration passed the first and broke the second.

This is a correction to that receipt, not a defence of it: a regeneration that
leaves the declared identity behind produces a record that describes no single
commit. The two honest repairs are to advance the declared base (a rebase
**decision**, since it changes what the record claims about the code) or to make
the tests verify at the declared base instead of at `HEAD`. Neither is taken
here.

---

## Consolidation, 2026-12-06

Attempted at `a93cd4253` (working tree clean) to finish the remaining
"mechanical" re-freeze steps. The attempt read each producer and ran it without
committing; **no record was changed by the attempt**.

| generator | declared base | attempt result |
|---|---|---|
| A19 (`evidence/a19`) | `f45cacbd2` | cannot be regenerated honestly at HEAD: the producer hashes the working tree while writing `BASE_COMMIT = f45cacbd2…` |
| A22 (`evidence/a22`, via `forensics/tools/adversarial_qualification.py`) | `97bde6560` | same: hardcoded `BASE_COMMIT` against working-tree hashes |
| B8 (`evidence/b8`) | `2ed2cd79f` | same: hardcoded `BASE_COMMIT` against working-tree hashes |
| A26 (`evidence/a26`) | no hardcoded base | reproduced byte-identically at HEAD, no change |

Regenerating A19/A22/B8 at HEAD would write HEAD bytes under an older declared
identity — exactly the `inconsistent-at-base` class. Earlier attempts had the
same shape: A15/A17/A5/CBOM were regenerated at HEAD with the declared identity
left behind (`5d0b41066`), and A16/A11 have frozen populations keyed on a
different base. The backlog is therefore **one decision**, not a list of
independent repairs. Two further instances were found and refused on
2026-12-06: `evidence/b2` (hardcoded `BASE_COMMIT = ebc539869` while counting the
working tree, and `git cat-file -e ebc539869:evidence/b2/TOKENS.json` reports the
path absent at the declared base, so its declared identity cannot be the one it
was written at) and `docs/CI-QUARANTINE.json` (no producer exists at all, only a
read-only `quarantine.py report`, and two of its entries are stale because the
quarantined courts have since resolved).

**Option A — re-base every record onto one identity.** Each record then claims
to describe that commit, and whatever the earlier base was evidence for must be
re-earned at the new identity.

**Option B — verify at the declared base.** Change the harness to check each
record at the commit it declares (`git show` at that base) and keep the records
as they are.

`forensics/tools/evidence_currency.py` makes both outcomes observable without
choosing between them. At this HEAD it reports **7** current-at-base, **4**
drifted-at-head, **29** inconsistent-at-base, **32** no-recorded-digests and
**2** unverifiable (`--check` exit 1). The 29 inconsistent records include some
created by this session's own early regenerations, so the item is not
blame-free. Tracked as `EVIDENCE-REBASE-DECISION` in `docs/TODO-LEDGER.json`;
the affected per-module sections above carry a cross-reference.

## Executed base-reproduction experiment — 2026-12-06

The identity question was tested rather than argued: each producer was run in a
git worktree checked out at its record's **declared base commit**, and the
result compared with the record. This changes the option analysis.

| record | result at its declared base |
|---|---|
| `a15` | neither the record nor its producer exists at the base; the base predates the whole work |
| `a17` | same: record and producer absent at the base |
| `b8` | same: record and producer absent at the base |
| `a19` | runs at its base but does **not** reproduce; it also hardcodes a third commit, `ed2143d5a` |
| `a22` | unknown: its producer invokes `cc`, so the experiment could not be concluded |

For `a15`/`a17`/`b8` the declared `baseCommit` is therefore a **pre-work HEAD
marker**, not the identity the record describes: there is nothing at that
commit to reproduce, and comparing digests there measures the wrong identity.
`a19` is a genuine identity defect — a record that exists at its base but does
not reproduce, under a hardcoded third commit. `a22` remains unknown because
its producer compiles.

**Consequence for the options.** Option B as written — "verify at the declared
base" — is **not viable**: for `a15`/`a17`/`b8` there is no record at the base
to verify, so a harness that compares there reports a defect that does not
exist. The viable options are:

- **A — re-base onto one identity.** Re-earn each record at the identity it is
  re-based to.
- **C — verify at the record's own introducing commit.** Use the commit from
  `git log --diff-filter=A --format=%H -- <record path>`, and rename/document
  `baseCommit` so it states what it means (a pre-work marker) rather than
  implying the record was written there.

`forensics/tools/evidence_currency.py` now applies the same distinction: a
record that did not exist at its declared base is `base-predates-record`,
reported separately and excluded from `inconsistent-at-base` (and from
`--check`). At this HEAD that is **2** current-at-base, **3** drifted-at-head,
**63** base-predates-record, **5** inconsistent-at-base, **1**
no-recorded-digests, **0** unverifiable (`--check` exit 1). Of the previous 29
`inconsistent-at-base`, 24 moved to `base-predates-record`; the 5 that remain
are `evidence/a16/INVENTORY.json`, `evidence/a19/EVENTS.json` and
`evidence/a22/{CONTROLS,EXPERIMENTS,RESULTS}.json`. A negative control builds a
throwaway repository in which one record existed at its base with a wrong
digest and one was added later: the first still classifies
`inconsistent-at-base` and still fails `--check`, the second classifies
`base-predates-record` and does not.

## Executed introducing-identity experiment — 2026-12-06

Option C was measured rather than argued. `forensics/tools/evidence_currency.py`
gained a selectable identity: `--identity=base` (default, semantics unchanged)
and `--identity=introducing`, which takes each record's identity from the commit
that first added it (`git log --diff-filter=A -- <path>`) and compares each
recorded digest against the file at that commit. The default `--check` meaning
did not shift; the introducing result is informational.

At `d9c60478a`, across the **74** identity-declaring records:

| identity mode | current-at-base | drifted-at-head | base-predates-record | inconsistent-at-base | no-recorded-digests | unverifiable |
|---|---|---|---|---|---|---|
| `base` (default) | 2 | 3 | 63 | 5 | 1 | 0 |
| `introducing` (C) | 19 | 2 | 0 | **19** | 32 | 2 |

Under C, **21 of the 74 are consistent** (19 `current-at-base` + 2
`drifted-at-head`, where drift from HEAD is expected) and **53 are not**
(19 `inconsistent-at-base`, 32 `no-recorded-digests`, 2 `unverifiable`). No
record is `base-predates-record`, because a record always exists at its own
introducing commit.

The **19 that C does not rescue** — digests that disagree with the files at the
commit that introduced the record:

`evidence/a11/{CONTROLS,DIFFERENTIAL,SCAN}.json`,
`evidence/a15/{APPROVALS,CONTROLS,DOMAINS,EVALUATION,THRESHOLDS}.json`,
`evidence/a16/{CONTROLS,INVENTORY,PROFILE}.json`,
`evidence/a17/STATUS.json`, `evidence/a19/EVENTS.json`,
`evidence/a22/{CONTROLS,EXPERIMENTS,RESULTS}.json`,
`evidence/b3/CAMPAIGNS.json`, `evidence/b4/{CLASSIFICATION,PUBLICATION}.json`.

**C is therefore not a clean fix.** It removes the `base-predates-record`
ambiguity and makes every record checkable at a real identity, but it leaves a
residue of **19** records that do not reproduce even at their introducing
commit; those would still fail a C-based gate and would need regeneration or
correction. The 32 `no-recorded-digests` and 2 `unverifiable` remain
unestablished under either mode and are not passes.

A negative control builds a throwaway repository with two records added after
their declared base: the one whose digest agrees with the file at its
introducing commit classifies `current-at-base`, the one whose digest is wrong
classifies `inconsistent-at-base`, and both are `base-predates-record` under the
default mode. `--negative-control` passes for both modes.

## Why independent bounded passes do not converge — 2026-12-06

> **Correction (later 2026-12-06).** This section originally said "no bounded
> pass terminates" and described the corpus as an infinite regress. That is too
> strong. A finite acyclic dependency graph can be regenerated in topological
> order, and high fan-out does not imply nontermination. The narrower finding is
> that independent local repairs do not reliably produce a coherent root: each
> repair invalidates its consumers, and the repairer has no ordering. Whether
> this corpus is acyclic is now measured, not assumed
> (`forensics/tools/evidence_graph.py`).

The 2026-12-06 cascade diagnosis is decisive: the stale fields are not
independent repairs, and an unordered pass does not clear them.

**Upstream grouping.** The stale fields trace to two upstream events —
`evidence/etp-t4/SAFETY-SITES.json` regenerated in `ec5367166` and
`evidence/a5/ADMISSION.json` in `512089eb4` — plus `evidence/a1/SARIF.json` and
the A5 consumers never being re-emitted.

**Producer classes.** Of the eight producers, four are `regen-safe`: the
`a1/SARIF` adapter, A5, A9 and A27. Four are identity-stale with hardcoded
bases: A12 (`BASE_COMMIT=1d571da35`), A20 (`a1c3fa61b`), A21 (`ad49d33f2`) and
B4 (`dc5855733`).

**Why independent bounded regeneration does not converge.** Each `regen-safe`
output is itself quoted 9–76 times:

| record | quotations |
|---|---:|
| `evidence/a1/SARIF.json` | 76 |
| `evidence/etp-t4/SAFETY-SITES.json` | 59 |
| `evidence/a5/ADMISSION.json` | 51 |
| `evidence/a9/STATEMENTS/a1-sarif.json` | 21 |
| `evidence/a27/SLICE.json` | 9 |

Regenerating any one of them changes a digest that re-enters the same cascade,
so a bounded pass that regenerates one record without re-emitting its consumers
creates a new stale consumer. That is an ordering failure, not a proof of
nontermination: a finite acyclic graph can be regenerated in topological order.
Whether this graph is acyclic is a measured property, not an assumption
(`forensics/tools/evidence_graph.py`).

**The terminating unit.** The smallest honest unit is one ordered whole-chain
re-emission: `SAFETY-SITES` → A5 → `a1/SARIF` → A9 statements →
A12/A13/A2/A8/A11 → A20 → A21 → A27 → B4, including the digest tables in
`docs/` and the RECEIPTs. Nothing smaller closes.

**The B8 hazard.** Before any re-emission, each record's identity field must be
classified as **generated-at** or **observed-at**. B8 is the known
`observed-at` case: its field records `2ed2cd79f` as the commit where its
before-state gate counts were *observed*, not where the record was generated.
Re-stamping B8 to a new commit would falsely claim the before-state was observed
there, so a blanket identity rewrite is unsafe even though it would make the
digests agree. The four identity-stale producers above must settle their
hardcoded bases before the ordered pass starts.

This section records a measurement, not a repair: no record was changed.

---

## Identity fields mean "observed at", not "describes these bytes" — 2026-12-06

The sixteen records in the re-emission chain were classified by what their
identity field actually means. They are not one kind of claim:

| class | count | records |
|---|---:|---|
| generated-at | 1 | `evidence/etp-t4/SAFETY-SITES.json` |
| observed-at | 12 | `A1/SARIF`, `A2`, `A9`, `A11`, `A17`, `A20`, `A21`, `A27`, `B4`, `B8`, plus `A5` and `A8` (which carry no commit field) |
| pre-work-marker | 3 | `A12`, `A13`, `A15` |
| ambiguous | 0 | — |

**Consequence.** Re-stamping the identity to a new commit would be **false for
fifteen of the sixteen**. Only `etp-t4/SAFETY-SITES.json` actually declares the
commit it was generated at; a single-identity rebase would turn twelve
observation points and three pre-work markers into a generation claim they do
not support. It is therefore not a mechanical operation on this population.

This also explains the earlier `inconsistent-at-base` population: those records
were never claiming to describe their base, so the check was measuring a field
that means something else. The check is not wrong about the digests; it is
asking the identity field a question the field was not answering.

**The two-field design (Option D).** Do not pick an identity; carry two. Keep
each record's observed identity as it is, and add a `generated_at` field
recording the clean tree its *contents* were produced from. Currency is then
verified at `generated_at`; the existing field keeps documenting what it always
documented — where a measurement was taken, or the marker the work started
from. The two fields are allowed to differ, and the difference is information
rather than drift.

**Producer changes.** The change is small and mostly additive — one added
`generated_at` field per producer:

- thirteen producers take only the added field;
- `A12`, `A13`, `A15` are the three non-additive changes: their `baseCommit` is
  today a pre-work marker, so it is renamed to say what it is, and a
  `generated_at` field is added alongside it;
- `B8` is additive but must leave `before.observedAt` untouched while gaining
  `generated_at` (its `2ed2cd79f` is an observation point, not a generation
  point).

No record is regenerated by this section: it records the classification and the
design question, not a repair.

---

## Derivation-vs-coverage edge classification — 2026-12-06 (HEAD `39dc826eb`)

Whether an ordered regeneration exists is decided by **derivation** edges, not by
all declared references. `forensics/tools/evidence_graph.py` now classifies
every edge by the JSON field that produced it:

- **derivation** — the field says `A` consumes `B`'s content, so re-emitting `B`
  obliges re-emitting `A` (`inputs`, `producer`, `sources`,
  `reconstructedFrom`, `observed`, `subject`, `evidence`, and clear synonyms
  such as `derived_from` / `depends_on`);
- **coverage** — the field merely enumerates `B` (`population` / `members`,
  `files`, `results`, `inventory`, `included`); a coverage field scopes its
  whole subtree, so coverage wins when a key path touches both sets;
- **unclassified** — the key path touches neither set; it is reported, not
  guessed into a side.

Measured at `39dc826eb` (1,291 records):

| quantity | value |
|---|---:|
| all edges | 5,567 |
| digest-only edges (unconditional) | 4,059, **0 cycles** |
| derivation edges | 1,163, **0 cycles** |
| coverage edges | 3,397 |
| unclassified edges | 1,007 |
| full-graph cycles | 6 components / 52 nodes |
| non-coverage cycles (derivation + unclassified) | 5 components / 19 nodes |

**Acyclicity.** The classified derivation subgraph is acyclic: 1,163 edges, 0
cycles. This is the strongest statement the classification supports unaided.
It is **not** a proof that the complete derivation graph is acyclic: 1,007
edges remain unclassified, and five non-coverage cycles (19 nodes) are built
from derivation and unclassified edges (`rebind/freeze`, `freeze`,
`ledger_source`, `policy/rules.path`, `identity/supersedes`, `settled_by`,
`hazard_register`, `graph`, `execution_witness/record`,
`boundary_contract_review/review`). Unless those fields are classified, an
unconditional topological order for the whole corpus is **not established**.
The digest-only graph (4,059 edges, 0 cycles) is the part that is
unconditionally acyclic.

Top unclassified fields (edges): `artefacts.path` 153,
`runs.artefacts.records.path` 126,
`defect_1_acceptance_predicate.receipts_whose_verdict_changes.now_refused_receipts`
111, `artefacts.sha256` 85, `runs.refusals.where` 76,
`runs.artefacts.records.dependency.id` 65, `steps.evidence_identity.path` 21,
`rebind.ledger_source` 19, `ledger_record.ledger_source` 19,
`policy.rules.path` 18.

**Widest re-emission if regenerated** (derivation in-degree, the records the
most others derive from): `closure-ssh-b51-baseline.json` 47,
`inventory-sshd-b51-baseline.json` 44, `closure-ssh-b76c.json` 33,
`closure-sshd-b76c.json` 30, `closure-ssh-b78c.json` 29,
`closure-sshd-b78c.json` 26, `etp0/CLAIMS.json` 21,
`SAFE-COMPATIBLE-openssh-b85c.json` 19, `etp0/TRUST-GAPS.json` 19,
`etp/claims.json` 18.

**Controls.** `--negative-control` passes: a synthetic derivation cycle is
reported as a derivation cycle; a synthetic coverage cycle is reported in the
full graph but not as a derivation cycle; an acyclic derivation DAG passes; a
dangling reference is reported and fails. No record was changed and nothing was
compiled (Python only).

### Five non-coverage cycles classified — 2026-12-06 (HEAD `b8740c1ae`)

Re-measured at `b8740c1ae`: 1,291 records, 5,567 edges (derivation 1,163,
coverage 3,397, unclassified 1,007), derivation subgraph 0 cycles. The five
non-coverage SCCs on derivation + unclassified edges cover 19 nodes. The sixth
full-graph cycle (`etp-t9/DEPENDENCIES.json` <-> `etp-t9/HISTORY-RUNS.json`) is
coverage-only (`excluded/path`) and is outside the 19.

| component | nodes | edge(s) closing it | classification |
|---|---:|---|---|
| ETP | 8 | `etp/claims -> RECONCILIATION` (`reconciliation.superseding_record.sha256`, current); `RECONCILIATION -> TRACEABILITY` (`sha256_after`, stale); `TRACEABILITY -> claims` (`nodes[].source.sha256`, stale); also `TRACEABILITY <-> HAZARDS` (`hazard_register.sha256` current; `identity.graph` back-reference) | **genuine**: a claim is settled by a record derived from it, and HAZARDS registers against TRACEABILITY node ids while TRACEABILITY pins HAZARDS' digest |
| b85c ledgers | 5 | `FREEZE -> ledgers/rebinds` (current digests); `ledger -> FREEZE` (`freeze_sha256`, stale); `rebind -> FREEZE` (`rebind.freeze`, path only) | **mixed**: the freeze-to-ledger direction is current content; the reverse is an identity reference plus a stale digest, but refreshing it would make the binding a true two-way cycle |
| b82 | 2 | `safety-argument -> boundary-contracts` (`boundary_contract_review.review_sha256`, current); `boundary-contracts -> safety-argument` (`identity.supersedes.prior_sha256`, prior version) | **mixed, not a cycle**: supersession is one-way (only the boundary-contract record supersedes, and it names the version it replaced) |
| FRC-6 | 2 | `WITNESSES -> executed` (`execution_witness.record`); `executed -> WITNESSES` (`binary_identity.verified_against`) | **mixed, not a cycle**: the first is a derivation, the second a verification reference with no content consumed |
| B4 | 2 | both directions via `policy.rules.path` (the same 83-entry publication-rule population, naming every evidence file including each other) | **not a dependency**: coverage enumeration |

**ETP detail.** `evidence/etp/claims.json` embeds the current digest of
`evidence/etp-t15/RECONCILIATION.json` as the record that supersedes it;
`RECONCILIATION` records the traceability graph's before/after digests;
`TRACEABILITY` sources the claims. The two digests that would complete that loop
on current bytes are stale (`T -> C` 65d8105b vs current e11c2e4e; `R -> T`
8ce6881f vs current 84d65171), so it is currently a declared-reference loop and
the stale digests are data errors. Independently, `HAZARDS` references 16
obligation ids defined in `TRACEABILITY`, while `TRACEABILITY.hazard_register`
embeds the current `HAZARDS` digest: that cycle is current content. Smallest
correct fix (not applied): record edit plus producer fix — drop
`reconciliation.superseding_record.sha256` from the claim record and record
settlement only in `RECONCILIATION`; drop the `sha256` from
`TRACEABILITY.hazard_register` so the register is a forward reference; then
refresh the stale digests in the order claims -> TRACEABILITY -> RECONCILIATION.

**b85c ledger detail.** `FREEZE-b85c.json` pins both ledgers and both rebind
receipts by current digest; each rebind copies its ledger record; each ledger
pins `FREEZE` by `freeze_sha256`, which is stale (63169cd1 vs current b08131b1),
and each rebind names it by path only. Refreshing that digest would make the
binding a true two-way content cycle. Smallest correct fix (not applied):
producer fix — drop `freeze_sha256` from both ledgers, keeping the `freeze` path
as an identity reference, so the freeze remains the sole parent. The stale
digest is already recorded in `evidence/etp-t9/IDENTITY-TRIAGE.json`.

**Classifier tightening (not applied).** Not dependencies, so they belong in
coverage: `identity/supersedes` (a prior-version enumeration; `superseded` is
already in `COVERAGE_FIELDS`), `binary_identity/verified_against`,
`policy.rules.path` (add `rules`), and — only after the compound digest is
removed — `settled_by` and `freeze`. Genuine derivations currently left
unclassified, so they belong in `DERIVATION_FIELDS`: `hazard_register`,
`boundary_contract_review/review`, `execution_witness/record`,
`rebind.ledger_source` / `ledger_record.ledger_source`, and
`identity.graph` / `t1_projection.graph` (projection references). Do not add
`settled_by` or `freeze` to coverage while a live digest sits under the same
edge: coverage precedence would hide a genuine content dependency.

**Order statement.** An unconditional topological order for the corpus as
committed is **not established**. The blockers are genuine: the ETP self-settling
claim and `TRACEABILITY <-> HAZARDS`, and the b85c freeze/ledger two-way binding
(latent behind a stale digest). The b82, FRC-6 and B4 cycles are classifier gaps,
not dependencies. After the two ETP record edits, the ledger producer fix, and a
refresh of the stale digests in dependency order, only the classified derivation
DAG remains and a topological order exists.

Node counts: genuine 13 (ETP 8, b85c 5); mixed but not a cycle 4 (b82 2, FRC-6
2); not a dependency 2 (B4); total 19.

*(The "Classifier tightening" note and the "Order statement" above are
superseded by the path-precise measurement below; the historical text is kept
because it records what was believed at `b8740c1ae`.)*

### Path-precise edge classification — 2026-12-06 (HEAD `05d6adb3d`)

Classification is now by **full field path**, matched as a contiguous key-path
window (`PATH_CLASSIFICATION_RULES` in `forensics/tools/evidence_graph.py`),
never by the last component of the path. A bare `supersedes` token is not used:
`identity.supersedes` and `reconciliation.superseding_record` are opposite
relationships, and collapsing them would hide the self-settling record.

| field path | class | why |
|---|---|---|
| `identity.supersedes` | coverage | prior-version reference; the prior record's bytes are not read to regenerate this record |
| `reconciliation.superseding_record` | derivation | forward supersession: the record that supersedes this one is derived from it, and the edge can be self-referential |
| `binary_identity.verified_against` | coverage | an execution witness naming the witness record it was checked against; no content consumed |
| `policy.rules` | coverage | an 83-entry publication-rule population |

**Trap controls.** `--negative-control` now proves the two `supersedes` paths are
distinguished: a synthetic `identity.supersedes.prior_sha256` cycle is reported
in the full graph but **not** as a derivation cycle, while a synthetic
`reconciliation.superseding_record.sha256` cycle **is** reported as a derivation
cycle. Either control failing would mean the classifier collapsed the two
meanings.

**Measured at `05d6adb3d`:** 1,291 records, 5,567 edges — derivation **1,165**,
coverage **3,417**, unclassified **985**. The four rules moved 22 edges out of
unclassified: `policy.rules` 18 → coverage (of 28 edges it touches; 10 were
already coverage), `identity.supersedes` 1 → coverage,
`binary_identity.verified_against` 1 → coverage, and
`reconciliation.superseding_record` 2 → derivation.

The classified derivation subgraph remains acyclic (1,165 edges, 0 cycles). The
full graph still has 6 cyclic components / 52 nodes because it includes coverage
edges. On derivation + unclassified edges only **2** non-coverage components
remain, 13 nodes:

| component | nodes | status |
|---|---:|---|
| ETP | 8 | **genuine**, unchanged: the self-settling claim and `TRACEABILITY <-> HAZARDS` |
| b85c ledgers | 5 | **latent** two-way content cycle behind a stale digest, unchanged |

B4, b82 and FRC-6 have left the non-coverage set: in each the forward edge is now
coverage, which breaks the two-node non-coverage cycle even though the reverse
edge remains unclassified. They remain full-graph cycles (through coverage
edges), which is expected and is not a regeneration dependency.

**Order statement (corrected).** An unconditional topological order for the
whole corpus is still **not established**. The blockers are the two genuine
non-coverage cycles above (ETP, b85c), plus the 985 unclassified edges, whose
derivation status is unproven; the digest-only graph remains the
unconditionally acyclic part. The b82, FRC-6 and B4 components no longer block
the non-coverage order, but they are not a licence to regenerate anything:
their reverse edges (`boundary_contract_review.review`,
`execution_witness.record`) are still unclassified.

**Controls.** `--negative-control` passes, including both trap controls above;
no record was changed and nothing was compiled (Python only).

### Bounded unclassified-edge classification — 2026-12-06 (HEAD `6dc7938a8`)

Sixteen full-field-path rules were added for the highest-count unclassified
paths (the top 15 plus the tie at 10). No bare-component rule was added: every
new rule is a multi-component key-path window, so `artefacts.path` is not
`path` and `records.citedBy` is not `citedBy`.

| field path | count (pairs) | class | why |
|---|---:|---|---|
| `artefacts.path` | 153 | derivation | the record measured the artefact's digest/identity; record targets are consumed bytes, not a population. Non-record artefacts are external references (367). |
| `runs.artefacts.records.path` | 126 | coverage | per-run artefact population; the verdict comes from the change set, not the artefact's content (171 non-record artefacts are external). |
| `defect_1_acceptance_predicate.receipts_whose_verdict_changes.now_refused_receipts` | 111 | derivation | the repair recomputed each receipt's verdict from that receipt's content. |
| `artefacts.sha256` | 85 | derivation | artefact digest is a measurement; unmatched non-record digests remain in `digest_tokens_unmatched`. |
| `runs.refusals.where` | 76 | derivation | `where` names the record whose state produced the refusal; re-emitting requires re-evaluating it. |
| `runs.artefacts.records.dependency.id` | 65 | derivation | names a content input of the artefact the run analysed (106 non-record dependencies are external). |
| `steps.evidence_identity.path` | 21 | derivation | the evidence a step consumed; replay requires its bytes. |
| `rebind.ledger_source` | 19 | derivation | the rebind record reproduces/rebinds records derived from that source ledger. |
| `ledger_record.ledger_source` | 19 | derivation | same source-ledger content dependency. |
| `steps.evidence_identity.sha256` | 17 | derivation | digest half of the step's consumed evidence. |
| `leaves.sha256` | 14 | derivation | Merkle leaf digest; the enclosing fixture/statement root is computed from it. |
| `conditions.artefacts` | 13 | coverage | a static refusal condition enumerates the artefacts it ranges over; the condition text is not derived from them (12 non-record artefacts are external). |
| `conditions.probes.document` | 12 | derivation | the condition is evaluated against that probe document. |
| `probes.document` | 12 | derivation | the probe result is produced from that document. |
| `perArtefact.path` | 10 | derivation | per-artefact measurement table; each row's counts are measured from that artefact. |
| `records.citedBy` | 10 | coverage | reverse citation list (consumers); the cost measurement is not derived from the citer (24 non-record citers are external). |

**Trap handled.** `artefacts.path`/`artefacts.sha256` are not coverage. Record
targets are derivation (measured bytes); the `artefacts.path` values that name
non-record artefacts (367) are counted as **external** references, and the
`artefacts.sha256` values that match no record (201) remain
`digest_tokens_unmatched`. Neither is silently promoted to a population list.

**Measured after the batch:** 1,291 records, 5,567 edges — derivation **1,531**,
coverage **3,566**, unclassified **470**, external references **130,833**
(18,930 unmatched digest tokens). The 470 residual edges span 425 distinct
full field paths, mostly singletons; the largest are `records.record` 9,
`scan.referenceScan.absolutePathExamples` 8, `gaps.artefacts` 8,
`records.producedSha256` 8, `records.expectedSha256` 8, `aggregates.path` 7,
`aggregates.sha256` 7 and `change_sets.by_class.paths` 7.

**Cycles.** The derivation subgraph remains **0 cycles**. The full graph remains
6 components / 52 nodes. On derivation + unclassified the non-coverage set is
unchanged: **2 components / 13 nodes** — ETP (8) and b85c ledgers (5). The new
rules moved the b85c `rebind.ledger_source` / `ledger_record.ledger_source`
edges into derivation, but the completing direction (`freeze`, `rebind.freeze`)
remains unclassified, so the component is still a non-coverage cycle. No cycle
count increased.

**External control.** `--negative-control` now proves that a record referencing a
non-record file (`src/lib.rs`, `Cargo.toml` in a synthetic repo) is reported as
an external reference, is **not** recorded as an edge, does not become dangling,
and does not change the exit code. External references are therefore reported
rather than lost as "an edge to nothing".

**Order statement.** An unconditional topological order still does **not** exist.
The blockers are the two genuine non-coverage cycles above (ETP, b85c) and the
470 residual unclassified edges, whose derivation status remains unproven. This
batch removed 515 edge-classifications from unclassified (985 → 470); it did not
resolve the cycles and did not zero the tail. No record was changed and nothing
was compiled (Python only).

## Cycles are controlled by a known-deviation baseline — 2026-12-06 (HEAD `73b0de291`)

`forensics/tools/evidence_graph.py` still exits 1 on the committed corpus:
6 cyclic components / 52 nodes and 38 dangling edges. A diagnostic that always
fails cannot be a gate, so the enforceable property is now **no new cycle and no
new dangling edge**, using the same known-deviation pattern as the spec guard.

`forensics/evidence-graph-baseline.json` is generated from the graph (it is not
hand-written): each cycle carries its records, size, the ledger id
(`EVIDENCE-CIRCULAR-DEPENDENCY-ETP`, `EVIDENCE-LATENT-CYCLE-B85C`, or
`EVIDENCE-REBASE-DECISION`) and a reason; each dangling edge carries its
source/reference, ledger id and reason. `--write-baseline PATH` regenerates it.
`--check-baseline PATH` passes only when no cycle or dangling edge is absent
from the baseline (exit 0), names any new one and exits 1, and exits 2 when it
cannot run. Baseline cycles are reported as **accepted-known**, never as passes;
an entry that no longer occurs is printed as `STALE-BASELINE`, so a baseline
cannot silently outlive its defect. `--baseline-control` proves both directions
on synthetic corpora: a new cycle fails and is named; a removed cycle is
reported stale.

At `73b0de291` the check reports **6 accepted-known cycles / 38 accepted-known
dangling edges / 0 stale / 0 new, exit 0**. `docs_consistency.py` runs it as a
subprocess and fails on any nonzero exit, so the new-deviation property now
participates in the gate. **The baseline is a record of known defects, not a
certificate**: it does not make the corpus acyclic, does not prove the remaining
cycles are harmless, and must be regenerated (not hand-edited) when a known
defect is repaired or a new one is accepted with its ledger id.

## Hash domains, 2026-12-06

The 18,930 "unmatched digest tokens" are not one population. `evidence_graph.py`
now tags each token before counting: content-digest, fingerprint, span/section,
ephemeral and unknown. At `f1ec6d612` the counts are 70,224 content-digest
occurrences (6,612 unique), 42,346 fingerprint (9,254 unique), 275,169
span/section (737 unique), 3,107 ephemeral (2,598 unique) and 161,800 unknown
(7,164 unique). Only the content digests make a claim about a file's bytes:
5,223 matched, **797 stale** (789 distinct tokens) and 1,715 absent.

**Where the stale content digests concentrate.** The 797 stale claims are almost
all record-input pins: `inputs.sha256` (578) and `families.inputs.sha256` (424)
are the two dominant field paths, with `artefacts.sha256` (53),
`nodes.source.sha256` (50) and `tool.sha256` (41) far behind (a claim can appear
under more than one field path, so these sum above 797). The dominant stale
paths are build/test inputs such as `forensics/tools/consumer_closure.py` (43
claims) and `evidence/a16/INVENTORY.json` (15). This is the population that
`EVIDENCE-REBASE-DECISION` governs; the other four domains are not stale claims
and must not be re-emitted in its name. `--domain-control` proves one token per
bucket on a synthetic four-bucket record. Nothing was compiled.

---

## Verification economics, 2026-12-06 (HEAD `07fcb5658`)

Measured on this tree, Python-only, no build or court. Three no-behaviour-change
changes to the evidence tools:

- `evidence_graph.py`: the edge loop's `(root / reference).is_file()` test is
  memoised by reference string, collapsing 21,711,087 `stat` calls over 521,018
  distinct strings to at most one per string (the tree is fixed during a run).
- `evidence_graph.py`: the hash-domain census is skipped on `--check-baseline`
  (`build_graph(..., digest_census=False)`); that path reads only cycles and
  dangling edges. The reporting paths keep the census.
- `evidence_currency.py`: `classify` hands its already-parsed records to
  `_collect_other_commit_fields`, so the corpus is parsed once instead of twice.

| command | before | after | ratio |
|---|---|---|---|
| `evidence_graph.py --check-baseline` | 107.95 s | 37.90 s | 2.85x |
| `evidence_graph.py --json` (report) | 108.92 s | 49.47 s | 2.20x |
| `evidence_currency.py --check` | 31.63 s | 26.36 s | 1.20x |
| `docs_consistency.py` | 113.25 s | 42.85 s | 2.64x |

Outputs are unchanged: `--check-baseline` stdout/stderr are byte-identical;
`docs_consistency.py` stdout is byte-identical; the currency stdout, stderr and
receipt are identical except the `generated_at` wall-clock stamp. The `--json`
report's `unknown_fields` top-15 ties depend on `PYTHONHASHSEED` (pre-existing,
not introduced here); under `PYTHONHASHSEED=0` HEAD and the edited tool emit
byte-identical stdout, JSON and stderr. Controls still fire: `--check-baseline`
(exit 0, 6 accepted-known cycles, 38 dangling), `--baseline-control`,
`--domain-control`, `--negative-control` (all PASS), and `evidence_currency.py
--check` (exit 1, 5 inconsistent-at-base).

Peak RSS did **not** drop: 4.09-4.15 GB before, 4.08-4.11 GB after (ratios
1.00-1.02x). The resident set is dominated by holding every parsed evidence
record plus the edge metadata until the report is emitted, not by the removed
census or the repeated `stat` calls; that peak is a separate item.

### Memory: streaming build, 2026-12-06 (HEAD `b73730aca`)

The "separate item" above is now done, and the prior RSS conclusion is kept as
history: it was true of that candidate. `evidence_graph.py` no longer holds the
parsed corpus. `build_graph` reads one record, folds it into a `_DigestCensus`
accumulator and the edge accumulators, and drops it before opening the next;
only compact tuples survive. `Graph.records` (the whole parsed corpus) is gone,
replaced by `claims_pairs` — per-record `(path, sha256)` tuples, collected only
when `--claims-at-head` asks for them. `--check-baseline` also passes
`keep_fields=False`, because that path reads only cycles and dangling edges.
The one whole-corpus pass that remains is the genuinely required
`digest -> record path` index, built by hashing each file without parsing it.

Nothing that was retained before is needed once a record has been walked: the
parsed object was used only by the census and `claims_at_head`, both of which
now consume the record in the same streaming pass.

| command | before | after | ratio |
|---|---|---|---|
| `evidence_graph.py --check-baseline` | 37.52 s / 4108 MB | 34.34 s / 199 MB | 1.09x faster / 20.6x less RSS |
| `evidence_graph.py --json` (report) | 49.39 s / 4113 MB | 47.72 s / 251 MB | 1.03x faster / 16.4x less RSS |
| `docs_consistency.py` | not re-measured before (its `--check-baseline` child peaked at 4.11 GB) | 39.20 s / 199 MB | peak tracks the child |

Outputs are unchanged: `--check-baseline` stdout is byte-identical; the
`--json` report is byte-identical under `PYTHONHASHSEED=0` (both with and
without `--claims-at-head`); the only stdout difference is the echoed `--json`
output path. Controls still fire: `--check-baseline` exit 0 with 6
accepted-known cycles and 38 dangling; `--baseline-control`, `--domain-control`
and `--negative-control` all PASS. `docs_consistency.py` exits 0. Nothing was
compiled; no build or court was started.

### Memory: currency streaming, 2026-12-06 (HEAD `c78af3e8c`)

The remaining half of the same disease, one size down. `evidence_currency.py`
held every parsed evidence record (`loaded`, then `with_identity`) for the whole
1,255-file corpus in order to answer a question about 74 records that declare
an identity, of which 42 reference a digest. Classification needs only a
record's identity declarations, its `{path, sha256}` references and its path;
the parsed object is dead once those are extracted. `classify` now streams: it
parses one record, folds its identity fields into `identity_field_counts` and
its commit-like fields into `other_commit_field_counts`, builds a `_RecordFacts`
(path, identity field, declared base, declarations, digest refs) for the 74 and
then drops the object before opening the next file. No second pass was needed;
`other_commit_fields_observed` is an aggregate, so it is counted inline rather
than by revisiting retained records. `_collect_other_commit_fields` is gone.

| command | before | after | ratio |
|---|---|---|---|
| `evidence_currency.py --check --list --receipt` | 25.95 s / 4,079 MB | 20.30 s / 256 MB | 1.28x faster / 15.9x less RSS |

Outputs are unchanged: stdout is byte-identical and the receipt is identical
except the `generated_at` wall-clock stamp, compared between the original tool
and the streamed one on the same pristine `HEAD` worktree (so `tree_clean` was
identical too). Both classification sets match: base mode
`current-at-base=2, drifted-at-head=3, base-predates-record=63,
inconsistent-at-base=5, no-recorded-digests=1, unverifiable=0,
unresolvable-base=0`, exit 1; `--identity=introducing` gives
`current-at-base=19, drifted-at-head=2, base-predates-record=0,
inconsistent-at-base=19, no-recorded-digests=32, unverifiable=2,
unresolvable-base=0`, exit 1. `--negative-control` exits 0 and both embedded
controls PASS. After streaming, the peak is dominated by the largest single
record and the git subprocesses, not the corpus; the wall time is now mostly
`git cat-file`/`ls-tree` work. Nothing was compiled; no build or court was
started.

## Claims without an observation at HEAD — 2026-12-06 (HEAD `afdf9a227`)

The currency question is now answered per claim, not per red record.
`python3 forensics/tools/evidence_graph.py --claims-at-head` reports 437
records with embedded digests: **76 fully current, 192 partly stale, 169 with
no observation at HEAD**, and 284 naming at least one unresolvable path (854
records embed no digests). The grouped, actionable inventory is
`forensics/CLAIMS-WITHOUT-OBSERVATION.md`: 28 no-observation families, 49
partly-stale families, the top unresolvable-path prefixes, and a three-class
split of **323 historical by design, 38 needing a new observation, 0
undecided**. "No observation" means no embedded digest matches HEAD, not that
the record embeds none; ephemeral `court/`, `subject/`, `current/`, `bridge/`
and `paired-main/` subjects are unverifiable at any identity. Python only;
nothing compiled, no court.
