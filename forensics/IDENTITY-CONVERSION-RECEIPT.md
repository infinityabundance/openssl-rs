# Identity-conversion receipt — B8 pin advance, A19/A20 explicit identity, ordered chain

**Status:** bounded, source-only mechanism change. **No commit, no push, no branch
change.** No evidence record was written or modified. No pre-work marker and no
withheld generator was touched. No Rust build was run.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `81ca3efdd4a748f8e7ba829f14f1cc62302b5545` (`81ca3efdd`) |
| work tree | **dirty by design**: 4 modified source/tooling files + 2 new test modules; no `evidence/**/*.json` is modified |
| toolchain | Python/git only; no `cargo`, `rustc`, docker, court or Rust build |
| Python | `command -v python3` → `/usr/bin/python3` (3.14.10). The memguard wrapper at `~/.cargo/bin/python3` is **not installed**; recorded, not assumed. No build ran, so the §6.1/§24.4 cap was immaterial; `free -g` reported **48 GiB available** |
| scratch | `tempfile.TemporaryDirectory()` only; the tests never write under `evidence/` |

## A. Why `81ca3efdd` is the correct source identity (`S`) for B8

The task premise "the producer is unchanged between `ca0dae55e` and
`81ca3efdd`" is **false and is corrected here with evidence**. `81ca3efdd` is a
direct child of `ca0dae55e` (`git merge-base --is-ancestor ca0dae55e
81ca3efdd` → yes; `ca0dae55e..81ca3efdd` is one commit).

| fact | witness |
|---|---|
| producer at `ca0dae55e` (pre-conversion, hardcoded `BASE_COMMIT`) | `git rev-parse ca0dae55e:evidence/b8/build_evidence.py` → `8a7870a907ad1d6d9f2b5b93373a29fc4f8d73c8` |
| producer at `81ca3efdd` (flag-aware, accepts `--source-commit`) | `git rev-parse 81ca3efdd:evidence/b8/build_evidence.py` → `69298989cc5368f892fb72d90f4c624abc8d1161` |
| work-tree producer | `git hash-object evidence/b8/build_evidence.py` → `69298989cc5368f892fb72d90f4c624abc8d1161` (equals `81ca3efdd`) |
| the committed records can only have been produced by the flag-aware producer | `ENFORCEMENT.json` declares `baseCommit = ca0dae55e60e…`, which the pre-conversion producer could not emit (it hardcoded `2ed2cd79f`) |

Therefore `ca0dae55e` does **not** contain the executed producer; `81ca3efdd`
does. Under the S/E rule the declared source identity must be a commit that
contains the executed producer, so **`S = 81ca3efdd`**. This is the commit the
records were committed by; their declared `baseCommit` (`ca0dae55e`) is the
identity they claim and will be corrected by the ordered re-emission below (not
in this task).

### Changes (A)

- `forensics/tools/freeze_all.py`
  - B8 `observed_at` advanced `2ed2cd79f` → `81ca3efdd`.
  - B8 write/verify argv now pass `--source-commit {commit}` (so the ordered
    re-emission stamps the declared identity; `{commit}` renders from
    `observed_at`).
  - New `Generator.declared_pin`: the static identity a converted producer no
    longer hardcodes. `_discover_pin` returns it first. This is required because
    B8's producer retains `BASE_COMMIT = "2ed2cd79f"` as **before-count
    provenance**, so the pre-flight can no longer read the record identity from
    the producer constant. Set for B8 (`81ca3efdd`), A19 (`f45cacbd2…`) and A20
    (`a1c3fa61b…`).
- `forensics/tools/pin_manifest.json`
  - B8 `declared`/`full` → `81ca3efdd` /
    `81ca3efdd4a748f8e7ba829f14f1cc62302b5545`; `producerPresent`/
    `recordPresent`/`ancestorOfHead` → `true`; provenance records that the
    flag-aware producer is committed at this pin and that `ca0dae55e` holds the
    pre-conversion producer. The before-counts remain observed at `2ed2cd79f`
    and are not re-stamped.

`B8/build_evidence.py` was **not** edited (it is the executed producer that `S`
is anchored to; editing it now would move the executed producer past `S`).

## B. A19 / A20 explicit identity (no hardcoded fallback)

Both producers were converted exactly like B8, and the identity constants were
removed (there is now nothing to fall back to):

| producer | before | after |
|---|---|---|
| `evidence/a19/build_evidence.py` | `BASE_COMMIT`/`BASE_COMMIT_SHORT` stamped into `EVENTS`, `PROPAGATION`, `STATUS`, `CONTROLS`; `--out` only | `--source-commit` (7–40 hex) stamped through `candidate_record()` into all four records; absent flag reads `evidence/a19/CONTROLS.json` → `candidate.baseCommit`; missing/invalid record is `SystemExit`; `BASE_COMMIT*` removed |
| `evidence/a20/build_evidence.py` | `BASE_COMMIT` stamped into `POLICY-PIN.candidate.commit` and used by `resolve_candidate`; `--out` only | `--source-commit` (7–40 hex) stamped through `build_pin`/`build_decision`; absent flag reads `evidence/a20/POLICY-PIN.json` → `candidate.commit`; missing/invalid record is `SystemExit`; `BASE_COMMIT` removed |

`A19`'s `CANDIDATE` block became `candidate_record(source_commit)`; `baseCommitShort`
is derived as `source_commit[:9]`. The historical provenance that matters (the
identity the committed records were observed at) remains **in the committed
records themselves**, not in a producer constant. Other historical commit
literals in A19's event list are untouched.

No other semantic change was made; the producers still write only to `--out`,
and no record was regenerated in this task.

## C. Tests (actual counts; named modules only — no discovery)

| module | result | note |
|---|---|---|
| `test_a19_identity` (new) | **9 ran, 9 passed** | flag honoured; absent flag reads the record; missing/invalid record refuses; no `BASE_COMMIT` exists; an injected record with a different identity is followed |
| `test_a20_identity` (new) | **8 ran, 8 passed** | flag honoured; absent flag reads the record; missing/invalid record refuses; no `BASE_COMMIT` exists; an injected record with a different identity is followed |
| `test_b8_identity` | 5 ran, 5 passed | unchanged guard for the pattern |
| `test_freeze_observed_at` | 14 ran, 14 passed | pre-flight match counts preserved |
| `test_freeze_all` | 10 ran, 10 passed | |
| `test_freeze_order` | 11 ran, 11 passed | declared order still consistent |
| `test_freeze_snapshot` | 18 ran, 18 passed | |
| `test_pin_resolvability` | 17 ran, 17 passed | |
| `test_evidence_currency` | 5 ran, 5 passed | not re-run with `--freshness` |
| `test_record_identity` | 17 ran, 17 passed | |
| `test_corrections` | 51 ran, **2 failed** | **pre-existing**, unchanged before/after: live `ETP0-CLM-032` digest drift and `propagate` invalidation-not-propagated |
| `test_policy_engine` | 40 ran, **3 failed** | **pre-existing**, unchanged before/after: committed `A20/DECISION.json` source-digest drift |

The A19 producer's *real* log builder (`real_specs`) is blocked in this
working tree by the same pre-existing `ETP0-CLM-032` drift that fails
`test_corrections.Determinism`; the A19 identity controls therefore exercise the
identity path directly and run `main` with a minimal empty log. This is a
pre-existing environment/record drift, not caused by the identity change.

### Guards reported

```
pin_resolvability.py --strict
  resolved=10 missing=0 drift=0 manifest_problems=0   (exit 0)

freeze_all.py --commit 81ca3efdd --dry-run  (pinned-identity pre-flight)
  match=5   A19, A20, B8, A16, A11
  PRE_WORK_MARKER=5   A15, A17, B2, B4, A13
  WITHHELD=7   UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER
  SKIP-DECISION=2   A9, FRC
```

## D. The ordered re-emission chain this creates

The identity change does not re-emit anything. A later task that re-emits must
do so in dependency order. The order is the topological order of
`freeze_all.GENERATORS[*].requires` (verified by `test_freeze_order`), with the
**digest-commit** edges below (all verified against the committed records, not
inferred):

| order | generator | digest-commits / consumed by |
|---:|---|---|
| 1 | `UNSAFE` | produces `SAFETY-SITES`; A5, TRACE, FRC, A16, A11 consume it |
| 2 | `TRACE` | requires UNSAFE; A19, A16, A11 consume it |
| 3 | `A15` | A17, A20, A16, A11 consume it |
| 4 | `A17` | requires A15; B4, A20, A16, A11 consume it |
| 5 | `A5` | requires UNSAFE; A9, A20, B4, A13, A16, A11 consume it |
| 6 | `A9` | requires A5; B2, B4, A13, A16, A11 consume it |
| 7 | `B2` | requires A9; A16, A11 consume it |
| 8 | `A19` | requires TRACE; **A20/DECISION embeds its source `recordSha256`** (`evidence/a19/PROPAGATION.json`) |
| 9 | `A20` | requires A5/A15/A17/A19; **`A21/SUMMARY.decisionDigest` = `sha256(A20/DECISION.json)`** |
| — | `A21` (not in `freeze_all`) | consumes A20/DECISION; re-emit immediately after A20 |
| 10 | `B4` | requires A5/A9/A17; bundle is payload copies of those records |
| 11 | `A22` | independent; A16, A11 consume it |
| 12 | `A26` | independent; A16, A11 consume it |
| 13 | `B8` | independent; A16, A11 consume it |
| 14 | `FRC` | requires UNSAFE; DECISION/skip; A16, A11 consume it |
| 15 | `A13` | requires A5/A9; A16, A11 consume it |
| 16 | `A16` | requires everything above; **`INVENTORY.members[].sha256` digests every evidence JSON except the A11 cut and its own** (includes A19/A20/B8) |
| 17 | `A11` | requires A16 + everything; **`SCAN.members[].sha256` digests every evidence JSON except `evidence/a11/`** (includes A16/A19/A20/B8) |

Consequences for the next task:

1. Re-emitting **B8** changes its four record bytes, which changes the member
   digests in **A16/INVENTORY.json** and **A11/SCAN.json**; both must follow.
2. Re-emitting **A19** changes `A20/DECISION` (it embeds A19's source digest),
   which changes `A21/SUMMARY.decisionDigest`, which changes A16/A11 again.
   Order: **A19 → A20 → A21 → A16 → A11**.
3. `A16`/`A11` are terminal in the freeze registry; `A21`, `B4`'s copies and
   `docs/` digest tables must be refreshed around them as documented in
   `docs/RE-FREEZE-PLAN.md`.
4. The three converted generators now accept `--source-commit`, and their
   `freeze_all` write argv passes `--source-commit {commit}`. A whole-chain pass
   at a chosen `S` therefore renders `{commit}` from each generator's
   `observed_at`; for the pass to stamp `S`, the next task must set each
   generator's `observed_at`/`declared_pin` (and the manifest) to `S` first.
   Pre-work markers (A15, A17, B2, B4, A13) and the seven withheld generators
   are **not** part of this pass.

## Residuals (explicit)

1. **No record re-emitted.** B8 still declares `ca0dae55e`; A19/A20 still declare
   `f45cacbd2…` / `a1c3fa61b…`. The declared pins are `81ca3efdd`, `f45cacbd2…`,
   `a1c3fa61b…`. Closing this requires the ordered re-emission in §D.
2. `B8/build_evidence.py` keeps `BASE_COMMIT = "2ed2cd79f"` **only** as the
   base where the `before` counts were observed (`refusalCounts.before.observedAt`);
   it is not the record identity.
3. `test_corrections` (2) and `test_policy_engine` (3) fail for pre-existing
   live-evidence drift, with identical counts before and after this change.
   The A19 real producer is blocked by the same `ETP0-CLM-032` drift.
4. `evidence_currency.py --freshness` was **not** re-run; the established value
   is `CURRENT=3` from the B8 re-observation. After re-emission, freshness must
   be re-measured.
5. `pin_manifest.json` for A19/A20 was left unchanged (their declared pins are
   unchanged). Only B8's identity advanced.

## Files changed

```
 M evidence/a19/build_evidence.py
 M evidence/a20/build_evidence.py
 M forensics/tools/freeze_all.py
 M forensics/tools/pin_manifest.json
?? forensics/tools/tests/test_a19_identity.py
?? forensics/tools/tests/test_a20_identity.py
?? forensics/IDENTITY-CONVERSION-RECEIPT.md   (this file)
```

`git status --porcelain` shows no `evidence/**/*.json` modification.

## Exact commands run (selection)

```sh
free -g
git --no-pager log -1 --format='%H %s'
git rev-parse ca0dae55e:evidence/b8/build_evidence.py
git rev-parse 81ca3efdd:evidence/b8/build_evidence.py
git hash-object evidence/b8/build_evidence.py
python3 -m unittest forensics.tools.tests.test_a19_identity
python3 -m unittest forensics.tools.tests.test_a20_identity
python3 -m unittest forensics.tools.tests.test_b8_identity
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_order
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
python3 -m unittest forensics.tools.tests.test_evidence_currency
python3 -m unittest forensics.tools.tests.test_record_identity
python3 -m unittest forensics.tools.tests.test_corrections
python3 -m unittest forensics.tools.tests.test_policy_engine
python3 forensics/tools/pin_resolvability.py --strict
python3 forensics/tools/freeze_all.py --commit 81ca3efdd --dry-run
git --no-optional-locks status --porcelain=v1
```

## NOT_RUN

- Full unittest discovery (AGENTS.md §24.3); only named modules above ran.
- Rust library gate (`cargo fmt`/`clippy`/`cargo test`) — no Rust source changed
  and no Rust toolchain was permitted.
- The producers' write mode against `evidence/` (no re-emission).
- `evidence_currency.py --freshness` and full forensic regeneration.
- Whole-chain re-emission and A16/A11/A21 refresh (the §D chain, deferred).
