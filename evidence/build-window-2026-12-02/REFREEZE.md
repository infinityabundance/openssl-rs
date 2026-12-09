# Evidence re-freeze after the Phase-24 downstream re-measurement (2026-12-02)

Scope: the 25.8 reduction plane's frozen downstream baseline, plus the two stale
atlases and one cleaner false positive that `evidence_determinism.py` surfaced
once `ms_reduction.py` stopped failing. No commit, no push. No check weakened,
no verdict hand-edited.

## 1. The frozen baseline (the reported failure)

`forensics/memory-safety/unsafe-reconstruction.json` -> `downstream_baseline`
(read by `ms_reduction.py`'s `_derive_downstream` / `reconstruction_findings`).

CURRENT committed Phase-24 measurement: `forensics/downstream/p1000-run.json`
sha256 `7fdd7bc293d31c1c564386102967d675b71a0ac79021081114b5dd76f8d4d2ba`,
body_hash `47e4f277016e1f5fbe5b0ef2f4948b317d58a2b227911ca1cadbc785a4bb0b83`,
candidate identity `e7ca50c4686d2ccb2408ebf84f76bbf0be9522d6de403cd538b4cf4d5fd8b3c1`
(Phase-24 re-measurement commit `688133407`).

| field | old (stale) | new (committed p1000-run.json) |
|---|---|---|
| `drop_in_pass` | 164 | **203** |
| `measurable_families` | 181 | **226** |
| `families` | 1000 | 1000 (unchanged) |
| `functional_workloads` | 8 | 8 (historical Phase-24 cohort, never edited) |
| `p1000_ladder_levels` | L2 202, L3 189, L4 181, L5 162, L6 150, L7 149 | L2 260, L3 233, L4 225, L5 202, L6 186, L7 184 |
| `verdicts` | FAIL 1, N/A 819, PARTIAL 16, PASS 164, UNKNOWN 0 | FAIL 3, N/A 774, PARTIAL 20, PASS 203, UNKNOWN 0 |

No separate re-freeze tool exists for this declaration, so the baseline was
updated with an explicit `downstream_baseline.re_freeze` record naming the
reason, the Phase-24 measurement commit, the p1000-run path/sha256/body_hash/
identity_hash, the previous values, and the unchanged values. The values are the
copy of `ms_reduction.py --measure`'s derivation, so a later drift is still a
finding; the four verdict/ladder checks are untouched.

## 2. Regenerated

* `artifacts/phase25/unsafe-reduction.json` via
  `python3 forensics/tools/ms_reduction.py --measure`
  -> `all_pass=True (findings=3, residuals=11)`, sha256
  `727ff7b227a3e1fc78177ddb8b8779d6297ce060e91c1750fb0e61bdd67e9b21`,
  byte-stable across two runs. `--check` and `--self-test` both pass.
* `forensics/atlas/prototype-court.json`: stale, and the macro plane treated a
  `pub(crate) fn` helper macro (`impl_cs_width` in `src/bn/carry_save.rs`, no
  `#[no_mangle]`) as an exported symbol, then refused its type-position
  parameter as UNREADABLE. `MACRO_FN_RE_TEMPLATE` now matches only a
  `#[no_mangle]` C-ABI declaration; a macro-generated *export* that fills a type
  position is still refused (the self-test control still fires). Exit 0,
  unreadable=0, checked 5834, type-plane 5859, mismatches 0.
* `forensics/atlas/dispatch-court.json`: 9 new crate aliases adjudicated through
  the court's own exemption table: 4 `LibCtx*Fn` (`src/runtime/dso_shared.rs`)
  as `DLSYM_PROTOTYPE` (same family as the already-exempted `InitCryptoFn`),
  `BnModExpFn` (`src/bn/blinding.rs`) as the test-only bare spelling of the
  `BN_BLINDING_create_param` parameter already exempted for `BnModExp`, and
  `WordOp`/`ModBinOp`/`NistFn` (`src/bn/invariance.rs`, which is `#![cfg(test)]`)
  and `It@src/x509/v3_prn.rs` under the new `TEST_ONLY_EXPORT_SHAPE`. Exit 0,
  unlinked=0, exempted=276, mismatches 0, controls all detected.
* `forensics/atlas/prerequisite-gate.json`: see §3 (regenerated, still a
  finding).

## 3. Remaining genuine blocker (not a stale baseline)

`python3 forensics/tools/evidence_determinism.py` -> **exit 1**, stopping at
`forensics/tools/prerequisite_gate.py`: 846
`unwired_function_in_the_current_stratum` findings, all owned by strata that are
`in-progress` (phase 14: 674, phase 17: 111, phase 5: 53, phase 3: 5, phase 16: 2,
phase 4: 1), plus 1 informational blocking dependency (`OSSL_provider_init` ->
phase 13). The findings are not stale evidence: the committed
`forensics/phase-state.json` records every one of those strata as `in-progress`
for one reason, the FRF chain entry's candidate identity:

    covering claim d12f64cf... records version_or_commit='0.0.46'
    current candidate is version_or_commit='0.0.54' (identity_hash e4f60d8b... matches)

`forensics/tools/phase20_courts.py` already documents this state verbatim
("the FRF store's covering claim records `version_or_commit` 0.0.46 while
`Cargo.toml` names 0.0.54 ... Closing it requires a re-freeze at the current
source and a re-run of the FRF store in the FRF tooling container"). A stratum
that is `complete` moves these names to the non-failing `sealed_stratum_census`,
so the same 846 names would not be findings. Resolving it therefore needs the
FRF tooling container to re-run and re-bind the chain at the current candidate,
or 846 individually justified `forensics/prerequisites.json` divergence records.
Neither is a baseline re-freeze, and neither was done here: re-labelling the
claim or bulk-authoring divergence records would be a verdict edit, which the
task forbids.

A related, separate defect was fixed on the way: `prerequisite_gate.py`'s
cleaner aborted on the legitimate raw string holding the T13 probe source in
`src/runtime/constant_time.rs` (`_CODE_MARKERS` false positive). Raw strings are
lexically exact, so they are now exempt from the marker heuristic, and an
*unterminated* raw string is reported explicitly instead of silently blanking
the rest of the file.

## Evidence files

* `evidence-refreeze-ms-reduction-measure.txt`
* `evidence-refreeze-ms-reduction-check.txt`
* `evidence-refreeze-prototype-court.txt`
* `evidence-refreeze-dispatch-court.txt`
* `evidence-refreeze-prerequisite-gate.txt`
* `evidence-refreeze-determinism.txt` (final exit 1, blocker above)
