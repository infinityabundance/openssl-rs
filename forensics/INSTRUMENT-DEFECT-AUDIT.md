# Instrument-defect audit — known classes applied prospectively

Read-only audit of `forensics/tools/` against the fourteen classes in
`forensics/INSTRUMENT-DEFECTS.md`. No source, tool or record was modified; no
compilation, test or court was run.

- Repository: `/home/user/openssl-rs`
- Branch: `staging`
- HEAD: `8f587a626d4894fdba1ea9b5372a84680087dc6d`
- Tree: clean at audit time (`git status --short` empty)
- Method: non-recursive shell globs over `forensics/tools/*.py|*.sh|*.c`, plus
  bounded `sed -n` windows. Counts below are grep-hit counts, not a census of
  every semantic use.

A class is "live" only where the code shape was read and the defect is
reachable. "Candidate" means the signature matched but the site was not proven
defective.

---

## Per-class table

| class | searchable signature | candidate sites | live instances |
|---|---|---|---|
| `ID-GLOB-NARROW` | `**/` in a glob, `Path.glob` with no top-level alternative, `rglob` used as the only enumerator | 0 literal `**/` in tools; `rglob` used by 30+ tools for whole trees | **0**. `spec_guard.rust_sources` (`spec_guard.py:126`) unions `src/**/*.rs` with `src/*.rs`; `test_rust_sources_include_a_top_level_leaf` exists. |
| `ID-NAME-NORMALISE` | `split("::")[-1]`, `rsplit("::",1)[-1]`, `basename()` applied to a type/symbol identity | 34 sites in 10 files | **0 confirmed**. `consumer_closure.py:10480,10486` falls back from a qualified type to its leaf; `_s1_type_alias` (`:7587-7591`) returns a leaf only when exactly one definition exists and `_s1_decl_layout` requires a unique definition, so it does not collapse two modules. `abi_signature_manifest.py:207` returns `(leaf, full_path)` together; the comparison uses the full path. Worth a focused test, not a defect. |
| `ID-ALIAS-UNEXPANDED` | a single global alias dict, alias table not keyed by declaring module, `hits.pop()` over multiple files | `AliasResolver` in `abi_signature_manifest.py:533-558` is per-module (`_aliases_for(module)`) | **0**. Fix D13 present; alias tests exist (`test_cross_module_alias_matches_expansion`). |
| `ID-MACRO-INVISIBLE` | resolver scans literal `\bfn\s` and never the `macro_rules!` table | 9 literal-`fn` scanners; `unsafe_footprint.py` has no macro mention | **0 confirmed**. `abi_signature_manifest` parses `macro_rules!` arms and returns `unresolved` for repetitions. `unsafe_obligations.py:256` uses literal `RE_FN`, but its scan is textual over whole files (`:841`), so `unsafe {` inside a macro body is counted; invocations are over-approximated by `RE_CALL`. `ms_census.py:1179` is a nearest-enclosing-`fn` helper only. |
| `ID-DIGEST-WITNESS` | gate witness selected by `dso_sha256`/artifact digest, with no explicit unbound/`UNCLASSIFIED` return | 2 (`ct_release_gate.py`, `ct_witness_record.py`) | **0**. `witness_for` (`ct_release_gate.py:4276+`) returns `None` on a digest mismatch; caller emits `UNCLASSIFIED`/exit 3. The positive control being unable to fire is the documented refusal, not a pass. |
| `ID-STALE-PRODUCER` | hardcoded commit/count constant used as the expected identity; producer output not byte-compared to its record | 6 hardcoded-commit constants; 35 files mentioning `RECEIPT` | **1 candidate** (see below): `vertical_slice.py:86-87,1696-1698` and `verifier_formalisation.py:1402,1419` stamp a fixed `baseCommit`/`recordedAt` on every run. FRC and generated-table producers are byte-compared; these are not. |
| `ID-ABSENT-TOOL` | `subprocess(..., check=True)` / `check_output` with no `rc==127` or `FileNotFoundError` path | 8 files match (several are fixtures or `git`) | **1 live**: `frc_callsites.py:136,148,154,1839-1841`. `_run` uses `check=True` for `readelf`/`objdump`/`nm`; an absent tool raises, it is never `NOT_RUN`. |
| `ID-PROBE-INCOMPILE` | generated C calls `dlvsym` without `#define _GNU_SOURCE`; compile failure mapped to skip/pass | 3 files contain `dlvsym` without `_GNU_SOURCE`, all word-lists/docstrings (`ms_non_rust_tcb.py:131`, `phase20_courts.py:208,2347,2703`, `unsafe_footprint.py:136`) | **0**. `court_abi_load` emits `#define _GNU_SOURCE` first (`phase2_courts.py:461`) and maps compile failure to `fail` (`:486-488`). `probe_hygiene.py:151` compiles with `-D_GNU_SOURCE` and reports `compile-failed`. |
| `ID-BASE-MARKER` | a checker compares digests/diff at a record's `baseCommit` with no `base-predates-record` class | 11 files mention `baseCommit`/`base_commit`; `evidence_currency.py` and `callback_enumeration_gate.py` classify | **0**. `callback_enumeration_gate.py` now reports `SOURCE_PREDATES_RECORD` (commit `c88711d7a0fd`; controls `test_record_absent_at_base_is_source_predates_record`, `test_record_present_at_base_with_moved_src_is_source_changed`). |
| `ID-SPLIT-WITNESS` | symbol dereferenced at a file offset with no `.symtab`/applicability check | 0 offset-dereference witnesses in tools; `split_artifact_check.py` uses `.symtab` | **0 in tools**. `split_artifact_check.py:282,428` fails closed when `.symtab` is absent. The C witness control lives in `forensics/rt-split/` (outside this audit's scope). |
| `ID-LINK-PERMISSIVE` | `--allow-multiple-definition` (or equivalent) in a link recipe | 5 live sites + 1 counter-tool | **5 live** (see below). Duplicate-definition detection is now wired post-link in the four libssl link paths (2026-12-06); flag removal remains `OPEN` under `SPLIT-LINK-NO-MULTIPLE-DEFINITION`. |
| `ID-RECEIPT-OVERSHOOT` | receipt/record written from in-memory intent, then not re-read from the committed tree; no byte compare | 35 receipt-writing files; only FRC/generated-table/PFP producers are byte-compared | **1 candidate** (same `vertical_slice` fixed-identity record; plus any receipt whose values are computed before the transform). No generic control exists. |
| `ID-CONSUMER-CASCADE` | records embed other records' digests; regeneration ordered but consumers not re-derived/verified | `freeze_all.py` declares order (`:105,269`); `evidence_graph.py` exits 1 on cycle/dangling (`:76-78`) | **0 check**. Document itself says control pending; the corpus is not acyclic. |
| `ID-HASH-DOMAIN-CONFLATION` | every 64-hex token matched against one evidence index, counted in one aggregate | 1 tool | **1 live** (see below): `evidence_graph.py:637,674,712,956`. |

---

## Live instances, ranked by severity

### 1. `ID-LINK-PERMISSIVE` — a permissive link flag on the measured artifact (wrong-pass risk)

- `forensics/tools/frc_canonical_build.sh:237` — the **canonical** build that
  produces the artifact whose hashes all FRC-4 receipts quote links `libssl.so.3`
  with `-Wl,--allow-multiple-definition`.
- `forensics/tools/build_phase2_asan.sh:87` — the ASan court's DSO uses the same
  flag, so a genuine duplicate-definition collision inside the instrumented
  artifact is accepted and the sanitizer court can still report `pass`.
- `forensics/tools/build_phase2.sh:91` — the already-tracked
  `SPLIT-LINK-NO-MULTIPLE-DEFINITION` (`OPEN`).
- `forensics/tools/split_build.sh:156` — reproduces the flagged link "verbatim";
  it does run `split_artifact_check.py` (`:203`), which counts duplicate
  definitions, but only that script is guarded.
- `forensics/tools/downstream_build_link.py:4857` — `nbase` recipe; lower risk
  because a third-party downstream recipe, but it is the same class.

What goes wrong: the linker silently chooses one of two definitions. Before
2026-12-06 `frc_canonical_build.sh` did **not** invoke `split_artifact_check.py`,
so no duplicate-definition count was taken on the canonical artifact, and every
downstream measurement inherited a binary whose collision was never diagnosed.
This is the class the document calls the worst kind of defect — a clean-looking
build.

**Status (2026-12-06): detection is now at the point of production.**
`split_artifact_check.py` exposes `--duplicate-baseline N|recorded` and
`--assertion ID`, and `forensics/tools/post_link_duplicate_check.sh` invokes it
on the freshly linked DSO in all four libssl link paths —
`frc_canonical_build.sh`, `build_phase2_asan.sh`, `build_phase2.sh` and
`split_build.sh`. A split build requires zero duplicates; a monolithic build
reports the count and fails only when it grows beyond the recorded baseline
(5910, taken from `artifacts/phase2`). Inability to run (no `nm`, missing
artifact) prints `NOT_RUN` and a warning naming what was skipped and aborts the
build — never a pass. **The permissive flag itself is not removed**: that
remains `OPEN` under `SPLIT-LINK-NO-MULTIPLE-DEFINITION` (`docs/TODO-LEDGER.md`)
because removing it requires a relink. The fifth site,
`downstream_build_link.py:4857`, is an ncrack `make` recipe that does not link
`libssl.so.3` itself, so the DSO-level check does not apply to it.

How it presents: a **wrong pass** on the link, and any FRC receipt bound to that
artifact carries the wrong confidence. It does not fail or hang.

### 2. `ID-HASH-DOMAIN-CONFLATION` — the legacy aggregate survives beside the domain census (misleading figure)

- `forensics/tools/evidence_graph.py:637` `unmatched: set[str]`; `:674`
  `unmatched.add(token)` for **every** `HEX64` token not in `digest_index`;
  `:712` `digest_unmatched=len(unmatched)`; `:956` printed as
  `unmatched-digest-tokens=...`.

The newer `_DigestCensus` (`:440-533`) tags domains and prints per-domain
matched/stale/absent claims, and `--domain-control` tests it. The legacy
aggregate is computed by a separate loop with **no domain filter**, so the
headline number still mixes fingerprints, span/section hashes and ephemeral-path
digests with genuine stale content claims. The `--domain-control` does not
assert anything about this number.

What goes wrong: the same 18,930-style figure the document describes can still
be read as "the corpus is stale", hiding the low-hundreds real stale-claim set.
If any triage threshold consumes `digest_tokens_unmatched`, real stale claims are
suppressed by noise.

Presents as a **misleading failure/noise**; a wrong pass only if the aggregate is
used as a gate.

### 3. `ID-BASE-MARKER` — `src_tree_status` compares at the declared head with no pre-work class (misleading failure)

- `forensics/tools/callback_enumeration_gate.py:1703-1779` classifies
  `SOURCE_UNCHANGED` / `SOURCE_CHANGED` by `git diff --quiet <inventory_source_head>`;
  `:1935-1943` turns `SOURCE_CHANGED` into a gate finding.

It distinguishes *unavailable* and *comparison-failed* honestly, but it has no
`base-predates-record` equivalent. For any inventory whose `inventory_source_head`
is a pre-work marker (the exact shape the document measured in 63 of 74
records), `src/` necessarily differs and the gate reports `SOURCE_CHANGED` — a
drift finding for a record that was never wrong.

Presents as a **misleading failure**, repeated once per inventory.

**Fixed (commit `c88711d7a0fd`).** `src_tree_status` now takes the declaring
record's path and asks `git log --diff-filter=A` for its add commit; when that
commit is not an ancestor of `inventory_source_head`, it returns
`SOURCE_PREDATES_RECORD` (carrying `first_added`) instead of `SOURCE_CHANGED`.
That verdict is excluded from gate enforcement, exactly as
`evidence_currency`'s `base-predates-record` is excluded from `--check`. For
this corpus the closure (`evidence/closure-ssh-b52-applied.json`, first added
`3df962c4`, not an ancestor of declared head `a8716b4f`) now reports the marker,
not drift. Controls pin both directions: a record absent at its declared head
reports `SOURCE_PREDATES_RECORD`, while a record present at the head with a
moved `src/` still reports `SOURCE_CHANGED`.

### 4. `ID-ABSENT-TOOL` — `frc_callsites` treats a missing binary as an exception (misleading failure)

- `forensics/tools/frc_callsites.py:136` `_run(...)` uses `check=True`;
  `:148` `readelf`, `:154` `tool --version`, `:1839-1841`
  `objdump`/`nm`/`readelf`.

There is no `rc==127` or `FileNotFoundError` path. On a host without `readelf`,
`objdump` or `nm` the tool aborts with a Python traceback (or
`CalledProcessError`) instead of recording `NOT_RUN` naming the command, and
none of the remaining checks run.

Presents as a **misleading failure** / aborted register. `instrument_qualify.py`
has the correct control, but it is not shared with this caller.

### 5. `ID-STALE-PRODUCER` / `ID-RECEIPT-OVERSHOOT` — records stamped with a fixed identity (misleading identity)

- `forensics/tools/vertical_slice.py:86-87,1696-1698` emits
  `candidate.baseCommit = 8354cf346…`, `recordedAt = "2026-11-24"` on every run.
- `forensics/tools/verifier_formalisation.py:1402,1419` emits
  `baseCommit = 7c2b5f25…` likewise.
- `forensics/tools/adversarial_lab.py:93`, `adversarial_qualification.py:115`
  hold fixed base commits; `ms_census.py:1301` falls back to
  `_CANDIDATE_COMMIT = "unknown"` if resolution fails (`:1305,1918-1919`).

These are producers, not checks, so they do not fabricate a pass by themselves.
But the record they emit states an identity the run did not measure, and a
consumer that treats `baseCommit` as current evidence inherits a wrong identity.
The `"unknown"` fallback in `ms_census` is the sharper variant: a census can be
written with every site stamped `candidate_commit: "unknown"`, and a comparison
of `"unknown" == "unknown"` would agree.

Presents as a **misleading record**; a wrong pass only where a currency check
reads the declared base as the measured identity.

---

## Classes with no proactive check

- **No check at all:** `ID-LINK-PERMISSIVE` (the flag is still present in five
  recipes; `split_artifact_check.py` counts duplicates but is not wired into the
  canonical/ASan builds), `ID-CONSUMER-CASCADE` (ordering exists; no consumer
  re-derivation check), `ID-RECEIPT-OVERSHOOT` (only three specific producers are
  byte-compared; receipt prose generally is not).
- **Partial / confined:** `ID-ABSENT-TOOL` (only `instrument_qualify`),
  `ID-STALE-PRODUCER` (only FRC/generated-table producers),
  `ID-NAME-NORMALISE`/`ID-ALIAS-UNEXPANDED`/`ID-MACRO-INVISIBLE` (only the ABI
  manifest; `consumer_closure`'s qualified→leaf fallback has no test),
  `ID-HASH-DOMAIN-CONFLATION` (the domain control does not cover the legacy
  aggregate).
- **Represented:** `ID-GLOB-NARROW`, `ID-DIGEST-WITNESS`, `ID-PROBE-INCOMPILE`,
  `ID-BASE-MARKER` (`evidence_currency`), `ID-SPLIT-WITNESS` (in `forensics/rt-split/`,
  not in `tools/`).

## Recommended controls (not implemented in this dispatch)

1. **Link:** make `frc_canonical_build.sh`, `build_phase2.sh` and
   `build_phase2_asan.sh` run `split_artifact_check.py` on the produced DSO and
   fail on a nonzero duplicate count; then drop the flag. A canary should link
   two definitions and confirm the check fires.
2. **Digest domains:** delete `digest_tokens_unmatched` or derive it solely from
   `DOMAIN_CONTENT`; extend `--domain-control` to assert the headline equals the
   content-domain bucket.
3. **Base markers:** give `src_tree_status` a `SOURCE_BASE_PREDATES_RECORD`
   result (e.g. `git merge-base --is-ancestor` plus file-introduction check) and
   require `evidence_currency`-style classification.
4. **Absent tools:** factor `instrument_qualify`'s `rc==127`/`FileNotFoundError`
   detection into a shared helper and use it in `frc_callsites._run` and the
   other `check=True` call sites.
5. **Producers:** derive `baseCommit`/`recordedAt` from `git rev-parse` and the
   clock at generation time, or state explicitly that they are frozen model
   constants; reject `"unknown"` as a written identity.
6. **Receipts:** add one generic post-write check — regenerate the producer in a
   clean worktree and byte-compare the committed record, as the FRC producer
   already does.

---

## Gate

`python3 forensics/tools/docs_consistency.py` → **exit 0** (30 hand-written
claims agree; 5 kernel subjects declared unavailable, not passes).

No `cargo`, `rustc`, `docker`, court or build command was run. Nothing was
compiled. No repository file was modified except this audit document.
