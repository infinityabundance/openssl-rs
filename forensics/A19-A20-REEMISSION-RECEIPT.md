# A19 → A20 re-emission receipt — bounded, at S = `157ffc0cd`

**Status:** bounded re-emission of A19 and A20 at the frozen source candidate
`S`. **No commit, no push, no branch change.** Only deterministic producer
output was written; no record was hand-edited and no identity was hardcoded.
Python/git only; **no Rust build**, no Docker, no full unittest discovery
(AGENTS.md §24.3; named modules only). `docker/` untouched.

This closes the transitional `test_corrections.Determinism` drift and the A20
source-digest drift (root cause C) that the pin correction and the propagation
identity-binding repair deliberately left open. It does **not** re-emit the
downstream chain (A21 → A16 → A11); that remains `NOT_RUN` and is stated
explicitly in §F.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD | `157ffc0cd04dd92a45980924a2d8f633a0e5f201` (`157ffc0cd`) |
| **S** (evidence identity) | `157ffc0cd04dd92a45980924a2d8f633a0e5f201` |
| work tree | modified by design: 6 emitted records + `freeze_all.py` + `pin_manifest.json` + one A20 test fixture; no unrelated file |
| Python | `/usr/bin/python3` (3.14.10); the `~/.cargo/bin/python3` memguard wrapper is **absent** — recorded, not assumed. No build ran, so no §6.1/§24.4 cap was required |
| memory | `free -g` → 62 total, 14 used, **48 GiB available** |
| scratch | `/tmp/reemit/` (outside the repository) |

Determinism protocol: each producer ran twice into separate scratch
directories; the two runs were byte-compared (`diff -r`) before the verified
scratch bytes were copied into `evidence/`. The written files were then
re-compared to the scratch output (all `OK`).

---

## A. A19 — deterministic re-emission at `157ffc0cd`

```sh
python3 evidence/a19/build_evidence.py --out /tmp/reemit/a19r1 --source-commit 157ffc0cd   # rc=0
python3 evidence/a19/build_evidence.py --out /tmp/reemit/a19r2 --source-commit 157ffc0cd   # rc=0
diff -r /tmp/reemit/a19r1 /tmp/reemit/a19r2                                                # IDENTICAL
```

Both runs printed:

```
a19: subjects=11 events=22 corrected=6 retracted=5 disputed=0 unknown=0 \
     authenticated=0 proseOnly=7 machineReadableUnsigned=4 dependents=14 \
     invalidated=14 stale=0 spurious=0 controls=16 codes=16 commit=157ffc0cd
```

### PROPAGATION is `CR_OK` with 14 dependents, no mldsa false positive

`evidence/a19/PROPAGATION.json` (after write):

```
codes = []                          # CR_OK (no refusal)
summary = {corrections: 11, dependents: 14, invalidated: 14,
           spurious: 0, stale: 0, valid: 0}
candidate.baseCommit = 157ffc0cd
```

The 14 dependent paths are **exactly** the committed set (set equality
verified: no additions, no removals); `evidence/build-window-2026-12-02/mldsa-rng-cleanup.md`
is **absent**. Independent CLI confirmation:

```sh
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json
# propagate: code=CR_OK dependents=14 invalidated=14 valid=0 supersededDigests=15   (rc=0)
```

### Emitted files, sizes and deltas (committed → emitted)

| file | committed | emitted | delta |
|---|---:|---:|---:|
| `evidence/a19/EVENTS.json` | 807,886 | 807,811 | −75 |
| `evidence/a19/PROPAGATION.json` | 41,948 | 41,886 | −62 |
| `evidence/a19/STATUS.json` | 14,269 | 14,238 | −31 |
| `evidence/a19/CONTROLS.json` | 6,408 | 6,377 | −31 |

`RECEIPT.md` and `build_evidence.py` were not touched (the producer writes only
the four JSON records).

### What changed (field-level)

`EVENTS.json` — **15 changed leaves**:

- `events[21]` (`A19-E22`) `newValue.citation` and `newValue.digest`:
  `bac28d0a… → f03d038a…` (the corrected `ETP0-CLM-032` pin);
- `events[21].newValue.value.evidence[1].sha256`: `8affeac4… → 879f91aa…`;
- derived `events[21].signature.{payload,signatures[0].sig}`, `history[21].digest`,
  `logDigest`, `logEnvelope.{payload,signatures[0].sig}`;
- generation identity `sourceIdentity.baseCommit` (`f45cacbd2… → 157ffc0cd`),
  `baseCommitShort`, `inputs[3].sha256` (`a11/RECEIPT.md`),
  `inputs[4].sha256` (`a16/RECEIPT.md`), `inputs[8].sha256`
  (`etp/claims.json`), and `sourceIdentity.tool.sha256` (the re-emitted live
  `corrections.py`).

`PROPAGATION.json` — **3 changed leaves**: `candidate.baseCommit`,
`candidate.baseCommitShort`, `sourceIdentity.baseCommit`. The `dependents`
array is byte-for-byte the committed set.

`STATUS.json` / `CONTROLS.json` — **2 changed leaves each**:
`candidate.baseCommit` and `candidate.baseCommitShort` only.

---

## B. A20 — deterministic re-emission at `157ffc0cd` (after A19)

```sh
python3 evidence/a20/build_evidence.py --out /tmp/reemit/a20r1 --source-commit 157ffc0cd   # rc=0
python3 evidence/a20/build_evidence.py --out /tmp/reemit/a20r2 --source-commit 157ffc0cd   # rc=0
diff -r /tmp/reemit/a20r1 /tmp/reemit/a20r2                                                # IDENTICAL
```

Both runs printed:

```
a20: policy=release-policy digest=a3fcce8f195216c7 version=1 default=deny scores=false \
     obligations=8 pin=a3fcce8f195216c7 candidate=157ffc0cd decision=DENY codes=NONE \
     met=3 unmet=5 unknown=0 notApplicable=0 controls=19 codesCovered=16/16 positives=1 commit=157ffc0cd
a20: unmet = A06.suppression-member-identities,A12.independent-attestation,A14.release-authorised,A15.release-threshold-met,A17.forward-freeze-closed
```

Self-consistency guards after write:

```
policy_engine.py verify-pin        → pinCheck=PE_OK, problems=[]
policy_engine.py verify-decision   → decision-check: code=PE_OK decision=DENY order=8
```

### DECISION source digests match live records (root cause C closed)

Every obligation's `recordSha256` was recomputed from the live source file and
compared to the emitted value — **all 8 match**:

| obligation | source record | committed (stale) | emitted = live |
|---|---|---|---|
| A05.populations-admitted | `evidence/a5/ADMISSION.json` | `d4871ec9…` | **`333141b2…`** |
| A06.suppression-member-identities | `evidence/a6/SUPPRESSIONS.json` | `236dc220…` | `236dc220…` |
| A07.delta-resolution-conditions | `evidence/a7/DELTA.json` | `0444a879…` | `0444a879…` |
| A12.independent-attestation | `evidence/a12/VERIFICATION.json` | `7cbdcdae…` | `7cbdcdae…` |
| A14.release-authorised | `evidence/a14/AUTHORISATION.json` | `1c1ca4fb…` | `1c1ca4fb…` |
| A15.release-threshold-met | `evidence/a15/EVALUATION.json` | `05984f5a…` | **`24e9ed02…`** |
| A17.forward-freeze-closed | `evidence/a17/STATUS.json` | `afffb2fd…` | **`d439297c…`** |
| A19.retraction-propagated | `evidence/a19/PROPAGATION.json` | `bc476f73…` | **`4fb17ea9…`** |

**Root cause C** was the committed DECISION embedding a stale A5 digest
(`d4871ec9…`); the emitted DECISION now embeds the live A5 digest
(`333141b2…`). The A15/A17/A19 digests also moved to the live records (A19
moved because A19 was just re-emitted, as the chain requires).

### Emitted files, sizes and deltas

| file | committed | emitted | delta |
|---|---:|---:|---:|
| `evidence/a20/POLICY.json` | 6,868 | 6,868 | 0 (identical) |
| `evidence/a20/POLICY-PIN.json` | 699 | 668 | −31 |
| `evidence/a20/DECISION.json` | 8,032 | 8,001 | −31 |
| `evidence/a20/CONTROLS.json` | 8,747 | 8,747 | 0 (identical) |

`POLICY.json` and `CONTROLS.json` are byte-identical, so only `DECISION.json`
and `POLICY-PIN.json` are modified. `DECISION.json` has **6 changed leaves**:
`candidate.commit`; `obligations[0].recordSha256` (A5); `obligations[5]` (A15);
`obligations[6]` (A17); `obligations[7]` (A19); and `pinDigest`.
`POLICY-PIN.json` has **1 changed leaf**: `candidate.commit`.

---

## C. Pins advanced to S (with witness)

`forensics/tools/freeze_all.py` — A19 and A20 only:

```diff
-        observed_at="f45cacbd2ccd3b7804e16cdbc804c2cb9b373060",
-        declared_pin="f45cacbd2ccd3b7804e16cdbc804c2cb9b373060",
+        observed_at="157ffc0cd",
+        declared_pin="157ffc0cd",
...
-        observed_at="a1c3fa61b4c225ea002e321e0ab50937253101e0",
-        declared_pin="a1c3fa61b4c225ea002e321e0ab50937253101e0",
+        observed_at="157ffc0cd",
+        declared_pin="157ffc0cd",
```

`forensics/tools/pin_manifest.json` — A19/A20 `declared` → `157ffc0cd`,
`full` → `157ffc0cd04dd92a45980924a2d8f633a0e5f201` (the traceable S), plus
provenance/reproduction text naming this receipt. The declared value is the
short SHA each record itself carries (`candidate.baseCommit` /
`candidate.commit`), so the registry, the manifest and the records agree; the
full SHA makes S traceable. **No other pin was changed.**

### Strict pin guard — before / after

```
before: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
after : resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
after row: A19  157ffc0cd  RESOLVED  present present yes
after row: A20  157ffc0cd  RESOLVED  present present yes
```

### Freeze pre-flight (`--commit 157ffc0cd --dry-run`)

The pre-flight status is per generator (`_matches(observed_at, declared_pin)`),
so the matched set is unchanged; the effective identities advance:

| generator | before effective | after effective | status |
|---|---|---|---|
| A19 | `f45cacbd2` | `157ffc0cd` | match |
| A20 | `a1c3fa61b` | `157ffc0cd` | match |
| B8 | `4c5bc67fa` | `4c5bc67fa` | match |
| A16 | `e946294ff` | `e946294ff` | match |
| A11 | `ceef3c6f3` | `ceef3c6f3` | match |

`match=5`, `PRE_WORK_MARKER=5`, `WITHHELD=7`, `SKIP-DECISION=2` — unchanged.

---

## D. Tests (actual counts; named modules only)

| module | before | after |
|---|---|---|
| `test_corrections` | **58 ran, 1 failed** | **58 ran, 0 failed** |
| `test_policy_engine` | **40 ran, 3 failed** | **40 ran, 0 failed** |
| `test_a19_identity` | 9 ran, OK | 9 ran, OK |
| `test_a19_pin` | 5 ran, OK | 5 ran, OK |
| `test_a20_identity` | 8 ran, OK | 8 ran, OK |
| `test_continuous_enforcement` | 43 ran, OK | 43 ran, OK |
| `test_freeze_all` | 10 ran, OK | 10 ran, OK |
| `test_freeze_observed_at` | 14 ran, OK | 14 ran, OK |
| `test_freeze_order` | 11 ran, OK | 11 ran, OK |
| `test_freeze_snapshot` | 18 ran, OK | 18 ran, OK |
| `test_pin_resolvability` | 17 ran, OK | 17 ran, OK |
| `test_evidence_currency` | 5 ran, OK | 5 ran, OK |
| `test_record_identity` | 17 ran, OK | 17 ran, OK |
| **total** | **255 ran, 4 failed** | **255 ran, 0 failed** |

"before" was measured by stashing only the changed paths back to HEAD content
(patch backed up and restored byte-identically; stash list empty afterwards).

### Failures that the re-emission closed (named)

`test_corrections` before (1):
`Determinism.test_two_runs_are_byte_identical_and_match_committed` — generated
EVENTS carried `f03d038a…`, the committed file carried `bac28d0a…`. Now the
committed file carries `f03d038a…`; green.

`test_policy_engine` before (3):
`Determinism.test_the_committed_decision_matches_a_live_evaluation`,
`Determinism.test_two_processes_are_byte_identical`,
`Producer.test_the_producer_reproduces_the_committed_bytes[name='DECISION.json']`
— committed DECISION drifted from the live evaluation. Now the committed bytes
equal the live evaluation; all three green.

### The one test-fixture advance (genuine stale identity, not a producer change)

After the records were re-emitted, two `test_policy_engine` assertions still
compared against the **hardcoded** `BASE_COMMIT = "a1c3fa61b…"`:

- `Determinism.test_the_committed_decision_matches_a_live_evaluation`
  (evaluates at `BASE_COMMIT`, compares bytes to the committed DECISION);
- `RealPolicy.test_the_pin_records_the_policy_and_verifies`
  (asserts `POLICY-PIN.candidate.commit == BASE_COMMIT`).

This is a genuine stale fixture: it pins A20's identity to the pre-re-emission
commit, so it cannot be green after any legitimate A20 re-emission. Advancing it
is the established convention — commit `8354cf346` (`A20: rebind to the
regenerated A19 propagation record`) advanced exactly this constant
`f34e429f… → a1c3fa61b…` alongside the A20 re-emission at that time. The fixture
was advanced `a1c3fa61b… → 157ffc0cd` (one line, no assertion weakened). No
producer was edited.

### Still-failing tests: none in the named set

All 255 named tests pass. **Downstream staleness (A21/A16/A11) is not a test
failure and is `NOT_RUN`/expected — see §F.** No green result is claimed for the
downstream chain.

---

## E. Freshness and pre-flight — exact before / after

`python3 forensics/tools/evidence_currency.py --freshness`

| classification | before | after |
|---|---:|---:|
| CURRENT | **0** | **3** |
| DRIFTED | 25 | 22 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 29 | 29 |
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |

The three records now **CURRENT at `157ffc0cd`**:

```
CURRENT  evidence/a19/PROPAGATION.json  [observed_at=157ffc0cd via sourceIdentity.baseCommit]
CURRENT  evidence/a20/DECISION.json     [observed_at=157ffc0cd via candidate.commit]
CURRENT  evidence/a20/POLICY-PIN.json   [observed_at=157ffc0cd via candidate.commit]
```

`evidence/a19/EVENTS.json` remains `INCONSISTENT` with reason
`input-digest-conflict`, **before and after** (the INCONSISTENT count is 29 in
both). This is `record_identity` observing that one path is recorded with two
different digests — inherent to a corrections log that carries both the
`oldValue` and `newValue` digest of the same artifact. It is not introduced by
this re-emission, and all 14 recorded inputs and the tool digest match the live
bytes. `STATUS.json`/`CONTROLS.json` remain `NO_OBSERVATION` (their
`candidate.baseCommit` field is not an identity the reader maps), also
pre-existing.

Freeze pre-flight: see §C (`match=5` before and after; A19/A20 effective
identity advanced to `157ffc0cd`).

---

## F. Downstream staleness — explicit `NOT_RUN` / expected

Only A19 and A20 were re-emitted. The ordered chain from
`forensics/IDENTITY-CONVERSION-RECEIPT.md` §D is **A19 → A20 → A21 → A16 → A11**;
A21/A16/A11 are **not** re-emitted here and are **not** claimed green. Measured
stale bindings:

- **A21** `SUMMARY.json.decisionDigest = af852679…` (the digest of the *old*
  DECISION); `sha256(evidence/a20/DECISION.json)` is now `45d4ebbc…`.
- **A16** `INVENTORY.json` and **A11** `SCAN.json` still declare the
  pre-re-emission digests for the changed members:

| member | A16/A11 declared | live | |
|---|---|---|---|
| `evidence/a19/CONTROLS.json` | `3b24f73b…` | `8e76feb9…` | stale |
| `evidence/a19/EVENTS.json` | `d779168c…` | `420dd5be…` | stale |
| `evidence/a19/PROPAGATION.json` | `bc476f73…` | `4fb17ea9…` | stale |
| `evidence/a19/STATUS.json` | `03388057…` | `5825cf13…` | stale |
| `evidence/a20/DECISION.json` | `af852679…` | `45d4ebbc…` | stale |
| `evidence/a20/POLICY-PIN.json` | `54bd7da3…` | `a31806f8…` | stale |
| `evidence/a20/POLICY.json` | `2575ca0e…` | `2575ca0e…` | unchanged |
| `evidence/a20/CONTROLS.json` | `e310ea2b…` | `e310ea2b…` | unchanged |

**Next ordered step:** re-emit **A21** (`SUMMARY.decisionDigest` ←
`sha256(evidence/a20/DECISION.json)`), then **A16** (`INVENTORY.members`), then
**A11** (`SCAN.members`), then any `docs/` digest tables named in
`docs/RE-FREEZE-PLAN.md`. A21's producer (`evidence/a21/build_evidence.py`) is not
registered in `freeze_all`, so it must be run explicitly after A20.

---

## Files changed (working tree)

```
 M evidence/a19/CONTROLS.json                6,408 → 6,377
 M evidence/a19/EVENTS.json                807,886 → 807,811
 M evidence/a19/PROPAGATION.json            41,948 → 41,886
 M evidence/a19/STATUS.json                 14,269 → 14,238
 M evidence/a20/DECISION.json                8,032 → 8,001
 M evidence/a20/POLICY-PIN.json                699 →   668
 M forensics/tools/freeze_all.py              A19/A20 observed_at+declared_pin
 M forensics/tools/pin_manifest.json          A19/A20 declared/full+provenance
 M forensics/tools/tests/test_policy_engine.py  BASE_COMMIT a1c3fa61b → 157ffc0cd
?? forensics/A19-A20-REEMISSION-RECEIPT.md    (this record)
```

No other file was changed. `evidence/a19/RECEIPT.md`, `evidence/a20/RECEIPT.md`,
`evidence/a20/POLICY.json`, `evidence/a20/CONTROLS.json` are byte-unchanged.
`__pycache__/` directories are ignored, not tracked.

## Commands run (selection)

```sh
free -g
git --no-pager rev-parse HEAD; git --no-optional-locks status --porcelain=v1
python3 evidence/a19/build_evidence.py --out /tmp/reemit/a19r1 --source-commit 157ffc0cd
python3 evidence/a19/build_evidence.py --out /tmp/reemit/a19r2 --source-commit 157ffc0cd
diff -r /tmp/reemit/a19r1 /tmp/reemit/a19r2
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json
python3 evidence/a20/build_evidence.py --out /tmp/reemit/a20r1 --source-commit 157ffc0cd
python3 evidence/a20/build_evidence.py --out /tmp/reemit/a20r2 --source-commit 157ffc0cd
diff -r /tmp/reemit/a20r1 /tmp/reemit/a20r2
python3 forensics/tools/policy_engine.py verify-pin
python3 forensics/tools/policy_engine.py verify-decision
python3 forensics/tools/pin_resolvability.py --strict
python3 forensics/tools/freeze_all.py --commit 157ffc0cd --dry-run
python3 forensics/tools/evidence_currency.py --freshness [--list]
git stash push -m reemit-before-measure -- <changed paths>; git stash pop
python3 (per-module named unittest driver, 13 modules, before and after)
```

## NOT_RUN

- **A21 → A16 → A11 re-emission** (the ordered downstream chain; measured stale
  in §F, explicitly not green).
- Broader `docs/` digest-table refresh and full forensic regeneration (seal-point
  work).
- Full unittest discovery (AGENTS.md §24.3); only the 13 named modules ran.
- Rust build / `fmt` / `clippy` / `cargo test` — no Rust source changed.
- `docker/` — out of scope.

## Acceptance checklist

- [x] Only deterministic output written; two scratch runs byte-identical; no
      hand-edited record; no hardcoded identity in a producer.
- [x] A19 `PROPAGATION` is `CR_OK` (`codes=[]`) with 14 dependents; the committed
      14 are preserved; mldsa false positive absent.
- [x] A20 `DECISION` source digests all match live records, including live A5
      (`333141b2…`); root cause C closed.
- [x] A19/A20 pins advanced to S with witness; `pin_resolvability --strict`
      green (`resolved=10 missing=0 drift=0 manifest_problems=0`).
- [x] Downstream staleness (A21/A16/A11) stated explicitly as `NOT_RUN`/expected,
      never claimed green.
- [x] Diff bounded to emitted records, freeze pin/manifest, this receipt, and the
      one genuinely-stale A20 test fixture.
