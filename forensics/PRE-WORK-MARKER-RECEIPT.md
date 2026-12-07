# Pre-work-marker treatment receipt — A15, A17, B2, B4, A13 + `candidate.commit`

**Status:** bounded tooling/config/test/decision change. **No commit or push.**
No evidence record was rewritten. No Rust build was run.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `c5185b085da9be11feccfbc3e87b4f122c54075d` |
| work tree | **dirty by design** at measurement time: the bounded edits below are uncommitted; `git status --porcelain` shows only the files listed under "Changes"; `git diff --name-only -- evidence` is empty |
| toolchain | no `cargo`/`rustc`/docker/court invoked; Python only |
| Python | `command -v python3` → `/usr/bin/python3` (Python 3.14.10). The memguard wrapper at `~/.cargo/bin/python3` is **not installed**; recorded, not silently assumed. No heavy build ran, so the §6.1/§24.4 cap was immaterial; `free -g` reported 48–50 GiB available before every command and one heavy scan ran at a time |
| scratch | `/home/user/DEV/openssl-rs-verification/` (outside the repository); no repository or `/tmp` scratch |

## Correction: the convention as actually recorded (material difference)

The brief described an "A12/A21 `NO_OBSERVATION` pre-work-marker decision". The
repository's recorded form is **slightly different, and I followed the
repository**:

- `forensics/EVIDENCE-MIGRATION-PREFLIGHT.md` §2 records the A12/A21 verdict as
  **"pre-work marker"** with the fix **"NO_OBSERVATION; add `generated_at` where a
  unique full-digest-set commit is found; do not rewrite the record"**. That
  document is **analysis-only** ("no record was written"), so the fix is a
  documented decision, not an applied record edit.
- The **applied** pre-work verdict already in the tree is
  `evidence_currency.py`'s **`base-predates-record`**: the record did not exist
  at the base it declares, so a digest comparison there is meaningless; the
  status is explicit and excluded from `--check`.
- `generated_at` was **not** determined for the five (the exhaustive unique-commit
  search was not run), so it is recorded as `null` with a `NOT_RUN` status. No
  identity was invented.
- A12 is cited as the precedent but **not re-treated** here (its fix remains the
  separate owner decision the preflight names); A21 already carries no identity
  field and is already `NO_OBSERVATION`.

I therefore made the same verdict explicit rather than inferred: a decision
registry (`forensics/PRE-WORK-MARKERS.json` + `.md`), consulted by the freshness
query and the freeze pre-flight, with `NO_OBSERVATION` and no record rewrite.

## Changes

| file | change |
|---|---|
| `forensics/tools/pre_work_markers.py` | **new.** Loader/validator for the explicit registry. A missing registry means "no markers"; a present-but-malformed registry raises `RegistryError` (fail closed). A non-null `generatedAt` must be a commit, so an identity cannot be invented. |
| `forensics/PRE-WORK-MARKERS.json` | **new.** Machine decision record for A15/A17/B2/B4/A13: declared base, declared field, first-added commit, producer/record presence, ancestor-of-HEAD, verdict, `observation: NO_OBSERVATION`, `generatedAt: null`, `generatedAtStatus: NOT_RUN`, and the A12/A21 precedent. |
| `forensics/PRE-WORK-MARKERS.md` | **new.** Human decision record with the same verdict/fix table shape as preflight §2. |
| `forensics/tools/record_identity.py` | add `candidate.commit` to `OBSERVED_AT_FIELDS`. |
| `forensics/tools/evidence_currency.py` | add `candidate.commit` to `BASE_IDENTITY_FIELDS`; read nested `candidate.commit` in `_identity_declarations`; apply the pre-work registry in `--freshness` (declared field preserved, `observed_at=None`, reason `pre-work-marker`); report the marker count and mark the listing. |
| `forensics/tools/freeze_all.py` | load the registry; report `PRE_WORK_MARKER` for the five; render no write/verify command for them; withhold them from a write/verify pass. |
| `forensics/tools/pin_manifest.json` | per-entry `identityVerdict`, `observation`, `declaredField`, `generatedAt`, `generatedAtStatus`, `decisionRecord` for the five; top-level registry/decision pointers. |
| `forensics/tools/tests/test_evidence_currency.py` | `candidate.commit` recognised as a base; an unknown nested field is not a base. |
| `forensics/tools/tests/test_record_identity.py` | `candidate.commit` recognised; unknown/absent nested field is `NO_OBSERVATION`; registry forces `NO_OBSERVATION`; malformed registry fails closed; freshness recognises `candidate.commit`. |
| `forensics/tools/tests/test_freeze_observed_at.py` | real-registry counts updated to 5 `match` / 5 `PRE_WORK_MARKER` / 7 `WITHHELD` / 2 `SKIP-DECISION`; the five producers are not rendered as write commands. |

**No `evidence/**` file changed.** `git diff --name-only -- evidence` is empty.

## Before / after (observed output)

### 1. Freeze pre-flight — `python3 forensics/tools/freeze_all.py --dry-run --commit HEAD`

Exit `0` before and after.

| status | before | after |
|---|---:|---:|
| `match` | 10 | 5 |
| `PRE_WORK_MARKER` | — | 5 |
| `WITHHELD` | 7 | 7 |
| `SKIP-DECISION` | 2 | 2 |

The five rows now read `PRE_WORK_MARKER` (was `match`), e.g.:

```
A15  pinned=b099cd599b6728a7b7686a76b515ff0b67a7acc1  effective=b099cd599 (observed_at) PRE_WORK_MARKER
A17  pinned=731b066e261ebc64cf8acb909df18d23b9b11883  effective=731b066e2 (observed_at) PRE_WORK_MARKER
B2   pinned=ebc539869                                 effective=ebc539869 (observed_at) PRE_WORK_MARKER
B4   pinned=dc5855733d6c98095425b4f1a36655afaec866ce  effective=dc5855733 (observed_at) PRE_WORK_MARKER
A13  pinned=6b33f1caa                                 effective=6b33f1caa (observed_at) PRE_WORK_MARKER
```

Their plan entries now read `write: PRE_WORK_MARKER (...)` (and `verify:
PRE_WORK_MARKER` for A15/B2/B4), instead of a `build_evidence.py` command at the
pre-work base. No refusal is raised (`MISMATCH` is 0).

### 2. Freshness — `python3 forensics/tools/evidence_currency.py --freshness --list`

| quantity | before | after |
|---|---:|---:|
| records scanned | 1255 | 1255 |
| records with an observation | 74 | 79 |
| pre-work markers (NO_OBSERVATION, not observations) | — | 16 |
| `CURRENT` | 0 | 0 |
| `DRIFTED` | 22 | 24 |
| `OBSERVED_ON_OTHER_LINEAGE` | 17 | 25 |
| `NO_OBSERVATION` | 1181 | 1176 |
| `INCONSISTENT` | 35 | 30 |

(The before scan reported `tree=clean`; the after scan reports `tree=dirty`
because the bounded edits are uncommitted. No evidence record changed, so the
classifications are a function of the tooling/registry, not of record drift.)

**37 records changed class**, exactly two groups:

**(a) the 16 explicit pre-work markers → `NO_OBSERVATION` with reason
`pre-work-marker`, declared field preserved (12 from `INCONSISTENT`, 4 from
`OBSERVED_ON_OTHER_LINEAGE`):**

| record(s) | before | after |
|---|---|---|
| `evidence/a13/{ARTEFACT,CLASSIFICATION,CONTROLS,SIGNATURE}.json` | 4 × `INCONSISTENT` | `NO_OBSERVATION` (`sourceIdentity.baseCommit`) |
| `evidence/a15/{APPROVALS,CONTROLS,DOMAINS,EVALUATION,THRESHOLDS}.json` | 5 × `INCONSISTENT` | `NO_OBSERVATION` (`sourceIdentity.baseCommit`) |
| `evidence/a17/STATUS.json` | `INCONSISTENT` | `NO_OBSERVATION` (`sourceIdentity.baseCommit`) |
| `evidence/b2/{CONTROLS,TIMES,TOKENS,VERIFICATION}.json` | 4 × `OBSERVED_ON_OTHER_LINEAGE` | `NO_OBSERVATION` (`baseCommit`) |
| `evidence/b4/{CLASSIFICATION,PUBLICATION}.json` | 2 × `INCONSISTENT` | `NO_OBSERVATION` (`baseCommit`) |

Their listing line reads, for example:
`NO_OBSERVATION evidence/a15/APPROVALS.json [observed_at=None via sourceIdentity.baseCommit] pre-work-marker`.
The other A17 records carry no identity and were already `NO_OBSERVATION`.

**(b) 21 records now recognised through `candidate.commit`** (the field was
previously invisible, so all were `NO_OBSERVATION`): 12 → `OBSERVED_ON_OTHER_LINEAGE`,
2 → `DRIFTED`, 7 → `INCONSISTENT`.

| classification | record(s) | observed at / reason |
|---|---|---|
| `DRIFTED` | `evidence/a20/DECISION.json`, `evidence/a20/POLICY-PIN.json` | `observed_at=a1c3fa61b via candidate.commit`; no checkable `{path,sha256}` input, so an older observation with nothing to re-hash |
| `OBSERVED_ON_OTHER_LINEAGE` | `evidence/a0/FINDINGS.json`, `evidence/a0/INVENTORY.json`, `evidence/a24/{CONTROLS,STATUS}.json`, `evidence/etp-t13/{ARCHIVAL,DIGESTS,FORMATS,IDENTITY-SYSTEMS}.json`, `evidence/etp-t7/{ERASURE-AUDIT,PREREGISTRATION,SECRETS}.json`, `evidence/etp6/MANIFEST.json` | declared candidate commit is a real non-ancestor with matching/absent inputs |
| `INCONSISTENT` | `evidence/a24/PACKAGE/PACKAGE-MANIFEST.json` (`README.md` digest-mismatch), `evidence/a24/RUN.json` (`build_evidence.py` absent-at-observed), `evidence/etp-t12/RUN.json` (vector digest-mismatch), `evidence/etp-t6/CLAIM-MATRIX.json` (`closure-curl-049.json` digest-mismatch), `evidence/frc4/branch-audit-2ec587d7/audit-record.json` (`targets.json` absent-at-observed), `evidence/performance-frontier/campaigns/PFP-34/audit-record.json` and `.../PFP-54/raw/audit-record.json` (`binary_branch_audit.py` digest-mismatch) | reported, not repaired |

This is a wider blast radius than A20 alone: the task said to add
`candidate.commit` to the identity fields, and the tool now recognises every
record that declares it. Every change is listed above as observed output.

### 3. Pin guard — `python3 forensics/tools/pin_resolvability.py [--strict]`

| run | before | after |
|---|---|---|
| development | `resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0` | same, exit `0` |
| `--strict` | `resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0` | same, exit `0` |

The manifest gained verdict fields but the registry/guard relationship is
unchanged.

### 4. Informational: base-mode `--check` (not one of the required re-runs)

`python3 forensics/tools/evidence_currency.py --identity=base --check` exits `2`
with `CHECK: CANNOT-RUN (7 declared base(s) do not resolve)`, unchanged from
before (the before summary also reported `unresolvable-base=7`). This is the
pre-existing fail-closed condition, not a new failure and not a claimed gate.

## Tests (actual counts, one named module at a time — no discovery)

| module | result |
|---|---|
| `forensics.tools.tests.test_evidence_currency` | **5 ran, 5 passed, 0 failed** (was 3; +2) |
| `forensics.tools.tests.test_record_identity` | **17 ran, 17 passed, 0 failed** (was 12; +5) |
| `forensics.tools.tests.test_freeze_observed_at` | **14 ran, 14 passed, 0 failed** (was 13; +1) |
| `forensics.tools.tests.test_freeze_all` | **10 ran, 10 passed, 0 failed** (unchanged) |
| `forensics.tools.tests.test_pin_resolvability` | **17 ran, 17 passed, 0 failed** (unchanged) |

## Residuals and NOT_RUN

1. **`generated_at` for the five is NOT_RUN.** The unique full-digest-set commit
   search was not performed; `generatedAt` is `null` with an explicit `NOT_RUN`
   status. No identity was invented.
2. **A12 was not re-treated.** It remains `INCONSISTENT` (`observed_at=1d571da35`);
   the A12/A21 fix is the cited precedent, and applying it to A12 is the separate
   owner decision the preflight names. A21 is already `NO_OBSERVATION`.
3. **The 21 `candidate.commit` records are recognised, not repaired.** Seven are
   now `INCONSISTENT` at their declared candidate commit (digest mismatch or an
   input absent there). That is the tool's honest classification; no record was
   edited.
4. **B4's `BUNDLE/` payload copies are excluded from the B4 marker.** They are
   copies of other generators' records and carry their own declared base
   (`54fb5085b`), so `BUNDLE/members/b1-publication.json` remains
   `OBSERVED_ON_OTHER_LINEAGE` and is listed in the change set rather than
   silently folded into B4.
5. **The A17 marker lists only `STATUS.json`.** The other five A17 records carry
   no identity field and are already `NO_OBSERVATION`.
6. **Rust library gate NOT_RUN.** No `cargo`/`rustc` was permitted by the brief;
   this is a Python-only change, so the Rust test floor was not exercised.
7. **Full unittest discovery NOT_RUN** (AGENTS.md §24.3); only the five named
   modules above ran.
8. **No commit, push or branch change.**
9. **`freeze_all --reproduce` was not re-run.** The five remain `NOT_RUN` at their
   declared pins (producer absent); this batch did not claim otherwise.

## Exact commands run

```sh
free -g
python3 forensics/tools/pin_resolvability.py                 # before/after, dev
python3 forensics/tools/pin_resolvability.py --strict        # before/after
python3 forensics/tools/freeze_all.py --dry-run --commit HEAD # before/after
python3 forensics/tools/evidence_currency.py --freshness --list
python3 forensics/tools/evidence_currency.py --identity=base --check   # informational
python3 -m unittest forensics.tools.tests.test_evidence_currency
python3 -m unittest forensics.tools.tests.test_record_identity
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_pin_resolvability
git --no-optional-locks status --porcelain
git --no-optional-locks diff --name-only -- evidence
```
