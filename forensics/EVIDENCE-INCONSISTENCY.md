# Evidence Inconsistency Triage

**Scope.** Read-only analysis of the `INCONSISTENT` and `DRIFTED` records
reported by `forensics/tools/evidence_currency.py --freshness` at source
`6c66151e5` (`staging`, tree clean). **No evidence record was modified, added,
re-stamped or superseded by this analysis.**

## Correction (2026-12-07): lineage is now separated from inconsistency

`evidence_currency.py --freshness` no longer treats a non-ancestor
`observed_at` as `INCONSISTENT`. It adds a distinct class
**`OBSERVED_ON_OTHER_LINEAGE`**: `observed_at` resolves to a real commit that is
neither `HEAD` nor an ancestor of it, `record_identity.validate` reports no
reasons, no recorded input contradicts the observation
(`digest-mismatch-at-observed` / `absent-at-observed`), and the observation is
not wholly unattested (it records no input, or at least one recorded input
resolves and matches at `observed_at`). Ancestry of `HEAD` is not part of an
observation's validity under Option D.

`INCONSISTENT` is now reserved for an unresolvable `observed_at`, a digest
mismatch or absent input at `observed_at`, every declared input being
unverifiable there, or a `record_identity.validate` failure. Non-ancestry alone
is never an inconsistency.

Re-run read-only at `b233925e5` (1255 records scanned; no record edited): the 52
`INCONSISTENT` records separate as **`INCONSISTENT 30`** (17
`absent-at-observed`, 12 `digest-mismatch-at-observed`, 1
`inputs-unverifiable-at-observed`: `evidence/b6/ARCHIVE.json`) and
**`OBSERVED_ON_OTHER_LINEAGE 22`**. The 22 are exactly the records §1 below
bucket as `history-divergence`; the single `alias-path` record remains
`INCONSISTENT` because none of its inputs resolves. Counts overall:
`CURRENT 0 / DRIFTED 22 / OBSERVED_ON_OTHER_LINEAGE 22 / NO_OBSERVATION 1181 /
INCONSISTENT 30`.

The historical classification below is unchanged and remains the record of what
was believed under the former single-`INCONSISTENT` vocabulary.

### The lineage population can no longer grow

The 22 `OBSERVED_ON_OTHER_LINEAGE` records came from one event: `staging` was
rewritten and records were re-emitted against the new tree while retaining old
base commits. On 2026-12-07 a repository ruleset (`protect-staging-history`, id
`28945261`, enforcement `active`, rule `non_fast_forward`, target
`refs/heads/staging`, no bypass actors) was created. `staging` now rejects
force-pushes and deletion while still accepting ordinary fast-forward pushes,
so this class cannot grow from another rewrite. This is a GitHub state change,
not a record edit; the 22 historical observations remain valid and untouched.

## 0. Admission and reproduction

- Host admission: `free -g` → `available = 33` GiB (≥ 8, so Python tooling was
  permitted; no `cargo`, `rustc`, `docker` or court was run).
- Classification reproduced exactly: `CURRENT 0 / DRIFTED 22 /
  NO_OBSERVATION 1181 / INCONSISTENT 52`, 1255 records scanned, 74 with an
  observation, 252 declaring `generated_at` only.

The full per-record finding list (not reproduced here) was written to
`/tmp/freshness_full.json` and can be regenerated read-only with:

```sh
python3 - <<'PY'
import sys, json
sys.path.insert(0, "forensics/tools")
import evidence_currency as ec
results, metadata = ec.freshness_report(".")
json.dump({"metadata": metadata, "results": [r.to_json() for r in results]},
          open("/tmp/freshness_full.json", "w"), indent=1, sort_keys=True)
PY
```

Root-cause bucketing uses the new pure classifier
`forensics/tools/evidence_inconsistency.py::classify`; its synthetic suite is
`forensics/tools/tests/test_evidence_inconsistency.py` (14 tests, all pass).
The classifier never returns `CURRENT`; an ambiguous fact set is `UNCLASSIFIED`.

### `observed_at` and `generated_at` are different quantities

- `observed_at` is the commit whose bytes were actually read. A **new
  observation** is required to describe a different commit; `observed_at` is
  never rewritten.
- `generated_at` is when the JSON file was written, and is **not** evidence of
  what was measured. 252 records declare only `generated_at`; the freshness
  query correctly reports them as `NO_OBSERVATION`, never current. None of the
  52 `INCONSISTENT` records relies on `generated_at` as the observation time
  (no `generated-as-observed` rejection fired).
- Every remediation below changes what a **new** record observes; it does not
  re-stamp the old record's `observed_at`.

## 1. INCONSISTENT — 52 records, primary bucket per record

| bucket | count | systemic cause | Option-D remediation |
|---|---:|---|---|
| `producer-pinned-base` | **25** | Producer declared an old `observed_at` but hashed a later/working tree. **22** have ≥1 input absent at `observed_at`; **21** record a digest equal to `HEAD`'s blob; **3** (a22) record the content of a *descendant* commit. | **New observation** at the commit actually hashed, with `supersedes` → old observation. Tooling fix: producers must derive `observed_at` from the hashed tree and fail closed if a recorded digest does not resolve there. |
| `history-divergence` | **22** | `observed_at` resolves but is not an ancestor of `HEAD`. All lie on an abandoned line off `6eb619dfb` (2026-09-15), 2591 commits long, reachable only via reflog. Inputs that resolve still match at `observed_at`; the only inconsistency is lineage. | **Not a record defect.** Old observation is valid for the candidate it measured. Re-observation at the current candidate is a separate decision; tooling should not call this “inconsistent” (see §4). |
| `digest-uncommitted` | **2** | `evidence/b4/{CLASSIFICATION,PUBLICATION}.json`: the recorded `README.md` digest matches **no** commit (the producer hashed an uncommitted working-tree state). | **New observation** at a committed identity; retain the old one as evidence of a working-tree run. Producer must refuse a digest that does not resolve at `observed_at`. |
| `nested-history-flattening` | **2** | `evidence/a16/INVENTORY.json`, `evidence/a19/EVENTS.json`: the record preserves prior snapshots under `superseded[].recordDigests` / `oldValue`/`newValue`. `record_identity._derive_input_digests` walks the whole JSON, so those historical digests become “conflicting simultaneous inputs”. | **Tooling fix only** (see §4). These records are not self-contradictory and need no new observation. |
| `alias-path` | **1** | `evidence/b6/ARCHIVE.json`: all 9 declared inputs are bundle-relative (`members/...`) and resolve at neither identity. | Tooling: resolve against the bundle root or require repo-relative paths. Then **new observation** with corrected paths (old retained). |
| `malformed` | 0 | — | — |
| `output-in-inputs` | 0 | No record declares its own path as a top-level input. (a16's self-path appears only inside historical `superseded` snapshots and is covered by `nested-history-flattening`.) | — |
| `digest-stale` | 0 | Genuine content drift classifies as `DRIFTED`, not `INCONSISTENT`. | — |

**Dominant bucket:** `producer-pinned-base` (25). It and
`history-divergence` (22) are **two faces of one event**, not 52 one-offs: the
`staging` line was rewritten/abandoned off `6eb619dfb`, and records were
re-emitted against the new tree while retaining their old
`baseCommit`/`sourceIdentity.baseCommit` values. The producer tooling was
re-landed onto the current line at `2026-11-25 02:30:21`, after the 2026-11-24
observation commits. 45 of the 52 declare an `observed_at` on the abandoned
line; 25 of those also recorded bytes that only exist on the current line.
*(This migration is inferred from commit ancestry, the re-land timestamp and
recorded digests; the rewrite operation itself was not located.)* The remaining
5 records are two tooling artefacts and one alias-only record.

### Contribution, not primary bucket: `input-absent-at-observed`

`input-absent-at-observed` is the dominant **signature** of
`producer-pinned-base` (22 of 25), not a separate primary bucket, so it is not
double-counted. The five `a15` records show both signatures (the tool input was
added later *and* `evidence/etp3/instruments.json` was recorded at its `HEAD`
content, not its content at `observed_at`); the three `a22` records show the
descendant-commit signature.

### Latent defect: `alias-path` (masked as “unverifiable”)

Six `INCONSISTENT` records carry **32** inputs that resolve at neither
identity, so the tool counts them as `inputs_unverifiable` rather than
`differing_inputs`; alias paths therefore never *cause* an `INCONSISTENT`
classification. Counts: `b6/ARCHIVE` 9/9, `b4/{CLASSIFICATION,PUBLICATION}`
7/8 each, `b1/FIXTURE` 4/8, `a15/CONTROLS` 4/11, `a12/VERIFICATION` 1/3. These
are bundle-relative names (`members/…`, `tile/…`) or bare filenames
(`TRUST-ROOTS.json`), not absolute paths.

## 2. DRIFTED — 22 records

DRIFTED means `observed_at` is an ancestor of `HEAD` and the recorded inputs
still match at `observed_at`; it is the *normal* class for “HEAD moved”.

| bucket | count | detail | expected? |
|---|---:|---|---|
| changed inputs (downstream evidence) | 1 | `evidence/a11/SCAN.json`: 10 of 1286 inputs changed (`a16`, `a23`, `a5`, `b0`, `etp-t4`, `etp/claims`, timing summary). These inputs were themselves re-observed after the scan. | Yes — HEAD advanced. |
| changed inputs (tool) | 2 | `evidence/a16/{CONTROLS,PROFILE}.json`: `forensics/tools/sigstore_bundle.py` changed after observation. | Yes — tool evolved. |
| checkable input unchanged | 2 | `evidence/a11/{CONTROLS,DIFFERENTIAL}.json`: 1 input each, still matches at HEAD; drift is temporal only. | Yes — no content change. |
| no recorded inputs | 16 | `frc*`, `b3`, `b8`, `a19/PROPAGATION`, `abi-surface`, `safe-compatible/*`, … | Vacuous drift: stale observation with nothing measured to compare. |
| `alias-path` | 1 | `evidence/frc3/ALLOC-FAILURE-2ec587d7.json`: 3 inputs are absolute court paths (`/work/court/…`, `/work/forensics/…`), so 0 of 3 are checked. | No content defect; a verifiability defect. Remediation: resolve/record repo-relative or declare them `subject_artifact`; then new observation. |

**No DRIFTED record is a genuine content defect.** The three with changed
inputs are exactly the expected consequence of `HEAD` moving past
`observed_at`; they should be re-observed at the current candidate only if
currency is required.

## 3. Representative records investigated (≤10)

| record | bucket | evidence |
|---|---|---|
| `evidence/a15/THRESHOLDS.json` | producer-pinned-base | `instruments.json` mismatch@obs, **matches HEAD**; `thresholds.py` absent@obs, matches HEAD. |
| `evidence/a22/CONTROLS.json` | producer-pinned-base | recorded digest = content at `efb456776` (12:24), a **descendant** of observed `97bde6560` (12:16). |
| `evidence/a12/VERIFICATION.json` | producer-pinned-base | `independent_verify.py` absent@obs, matches HEAD; also 1 alias input. |
| `evidence/b8/PENDING.json` | producer-pinned-base | 3 patch files absent@obs, all match HEAD. |
| `evidence/b6/ARCHIVE.json` | alias-path | 9/9 inputs are `members/…`; recorded digest of `members/statements/a9-a8-shard-000.json` equals the repo blob `evidence/a9/STATEMENTS/a8-shard-000.json`. |
| `evidence/b4/CLASSIFICATION.json` | digest-uncommitted | `README.md` recorded digest matches no commit and not HEAD; 7 alias `members/…` inputs. |
| `evidence/a16/INVENTORY.json` | nested-history-flattening | 1330 flattened descriptors; duplicate digests live under `superseded[].recordDigests`; self-path only in that history. |
| `evidence/a19/EVENTS.json` | nested-history-flattening | duplicate digests live under `oldValue`/`newValue` event pairs. |
| `evidence/etp-t9/DEPENDENCIES.json` | history-divergence | 331 inputs match at abandoned `observed_at`; 55 differ at HEAD; lineage is the only inconsistency. |
| `evidence/frc3/ALLOC-FAILURE-2ec587d7.json` | DRIFTED / alias-path | 3 absolute court paths, 0 checked. |

## 4. Remediation summary (Option D)

**Tooling fixes (no record change):**

1. `record_identity._derive_input_digests` must read only *declared* input
   fields, not walk `superseded`, `oldValue`/`newValue`, event or history
   containers. This removes the two `nested-history-flattening` false positives
   and prevents the same class in future records.
2. `evidence_currency.--freshness` should distinguish **lineage staleness**
   (observed commit is a real commit that is no longer an ancestor of `HEAD`)
   from **identity inconsistency**. The 22 `history-divergence` records are
   internally consistent; conflating them with self-contradictory records
   overstates the repair set.
3. `_normalise_path`/producers should resolve bundle-relative and absolute
   paths, or fail closed with `alias-path`; a path that resolves nowhere must
   not be silently reported as merely “unverifiable”.
4. Producers must derive `observed_at` from the tree they hash, and refuse to
   write a digest that does not resolve at that commit (would eliminate
   `producer-pinned-base` and `digest-uncommitted` at source).

**New observation (Option D, old record retained unchanged):**

- All 25 `producer-pinned-base` records: emit a new observation at the commit
  actually hashed, carrying `supersedes` with the old digest and
  `observed_at`.
- The 2 `digest-uncommitted` records (`b4`): re-observe at a committed
  identity; retain the old object as the record of the uncommitted run.
- The 1 alias-only record (`b6/ARCHIVE`) and the DRIFTED alias record
  (`frc3/ALLOC-FAILURE`): re-observe with corrected paths.
- Re-observation is **optional** for `history-divergence` and DRIFTED records;
  their old `observed_at` remains truthful for the candidate they measured.

No record was edited, and no producer or ledger completion state was changed.

## 5. Verification run

```sh
python3 -m unittest forensics.tools.tests.test_evidence_inconsistency -v
# Ran 14 tests ... OK
```

The classifier independently reproduces the bucket partition on the real
corpus: `producer-pinned-base 25 · history-divergence 22 ·
digest-uncommitted 2 · nested-history-flattening 2 · alias-path 1` (= 52).
