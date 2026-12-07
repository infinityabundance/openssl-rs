# Bounded re-emission receipt — B8 re-emitted at S; A19/A20 blocked, NOT_RUN

**Status:** bounded, source-only re-emission. **No commit, no push, no branch
change.** One generator (B8) re-emitted deterministically; its pin advanced.
A19's producer refused on the pre-existing `ETP0-CLM-032` live-digest drift, so
the A19→A20 chain was stopped and **neither A19 nor A20 was written**. No record
was hand-edited; no hardcoded identity fallback was introduced; no producer was
changed. No Rust build was run.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `4c5bc67faef989992c0f0e514bf161523d7bd61b` (`4c5bc67fa`) |
| run commit / **S** | `4c5bc67faef989992c0f0e514bf161523d7bd61b` |
| work tree | **dirty by design**: 5 modified files (3 B8 records + 2 pin files); no `evidence/**/*.json` outside `evidence/b8/` modified; no file added/deleted |
| toolchain | Python/git only; no `cargo`, `rustc`, docker, court or Rust build |
| Python | `command -v python3` → `/usr/bin/python3` (3.14.10). The memguard wrapper at `~/.cargo/bin/python3` is **not installed** (recorded, not assumed); no build ran, so no §6.1/§24.4 cap applied |
| memory | `free -g` → **48 GiB available**; python-only workload |
| scratch | `/tmp/openssl-rs-reemit/` (outside the repository); nothing under `evidence/` except the written B8 records |

## A/B. Producer write passes (scratch first, twice, byte-compared)

Every producer was run with `--source-commit 4c5bc67fa` into a scratch directory
twice before any tree write.

### B8 — re-emitted (deterministic)

```
python3 evidence/b8/build_evidence.py --out <scratch> --source-commit 4c5bc67fa   # run 1, rc=0
python3 evidence/b8/build_evidence.py --out <scratch2> --source-commit 4c5bc67fa  # run 2, rc=0
diff -r scratch scratch2        → IDENTICAL (all 4 files)
```

| file | bytes | run1 == run2 | vs in-tree committed |
|---|---:|---|---|
| `evidence/b8/ENFORCEMENT.json` | 5,505 | yes | **differs**: `baseCommit` only |
| `evidence/b8/SCHEMA.json` | 1,030 | yes | **differs**: `baseCommit` only |
| `evidence/b8/PENDING.json` | 2,869 | yes | **differs**: `baseCommit` only |
| `evidence/b8/CONTROLS.json` | 2,755 | yes | identical (no identity field) |

The only record delta is `baseCommit: ca0dae55e… → 4c5bc67fa`. The
`digests.gate` value is already `b57fb1f7…` in the committed record (the
gate-digest staleness corrected by the earlier `ca0dae55e` re-observation is no
longer present at S), so no digest line changed. Determinism was observed
**before** the tree write; the written tree is byte-identical to the scratch
pair (verified with `diff`).

Written:

```
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit 4c5bc67fa   # rc=0
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit 4c5bc67fa --check
  → code=CE_OK b8: check ok files=4   (rc=0)
```

### A19 — refused (deterministic refusal, nothing written)

```
python3 evidence/a19/build_evidence.py --out <scratch> --source-commit 4c5bc67fa
  → ETP0-CLM-032: the live claim object digest changed
      (f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7 !=
       bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89)
  → EXIT=1
```

Run twice: identical message, identical exit (`1`), and **zero files** written
to either scratch directory. The no-flag run (record-derived identity) refuses
identically. The refusal is the pre-existing live drift asserted by the
producer's own guard at `evidence/a19/build_evidence.py:707-716`
(`new["digest"] != spec["new_sha"]` for spec `ETP0-CLM-032`, whose expected
`new_sha` is `bac28d0a…` while the live `evidence/etp/claims.json` object now
digests to `f03d038a…`).

**A19 was not forced and its records were not hand-edited.** This is the same
drift that fails `test_corrections.Determinism` with the identical message
(see §E).

### A20 — NOT_RUN (depends on A19)

A20's `requires` includes A19 and its `DECISION` embeds A19's `PROPAGATION`
digest. Per the bounded instruction, the A19→A20 chain stops at the A19 refusal.
No A20 scratch run and no A20 write were performed.

## C. Pin updates (B8 only)

For the one generator actually re-emitted (B8), the declared identity was
advanced to S in both pin authorities. **The pin is evidence metadata naming the
source commit S = `4c5bc67fa`; it is not a rebase authority and does not alter
the records' declared identity, which the producer itself stamps from
`--source-commit`.**

| file | change |
|---|---|
| `forensics/tools/freeze_all.py` | B8 `observed_at`/`declared_pin`: `81ca3efdd` → `4c5bc67fa` |
| `forensics/tools/pin_manifest.json` | B8 `declared` → `4c5bc67fa`; `full` → `4c5bc67faef989992c0f0e514bf161523d7bd61b`; provenance/reproduction updated to record the deterministic re-emission at S |

No other generator's pin was changed (A19/A20/A16/A11 and the pre-work markers
retain their existing pins).

## D. Freshness and freeze pre-flight, before → after

"Before" was measured on a detached worktree at HEAD `4c5bc67fa` (clean
committed records + old pins); "after" on the working tree.

### Freshness (`evidence_currency.py --freshness`)

| quantity | before (clean worktree) | after (working tree) |
|---|---:|---:|
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |
| **`CURRENT`** | **0** | **3** |
| `DRIFTED` | 25 | 22 |
| `OBSERVED_ON_OTHER_LINEAGE` | 25 | 25 |
| `NO_OBSERVATION` | 1176 | 1176 |
| `INCONSISTENT` | 29 | 29 |

The three-class shift is exactly the B8 records:

| record | before | after |
|---|---|---|
| `evidence/b8/ENFORCEMENT.json` | `DRIFTED` (`obs=ca0dae55e`) | **`CURRENT`** (`obs=4c5bc67fa`) |
| `evidence/b8/SCHEMA.json` | `DRIFTED` (`obs=ca0dae55e`) | **`CURRENT`** (`obs=4c5bc67fa`) |
| `evidence/b8/PENDING.json` | `DRIFTED` (`obs=ca0dae55e`) | **`CURRENT`** (`obs=4c5bc67fa`) |
| `evidence/b8/CONTROLS.json` | `NO_OBSERVATION` | `NO_OBSERVATION` (no identity field) |

`CURRENT=3` at `4c5bc67fa`; `CONTROLS.json` carries no identity by construction
and is not claimed current. Note: 2 of the 3 `CURRENT` records have no checkable
input digests (the classifier reports "CURRENT without checkable inputs: 2");
that is a property of the record contents, not a promotion.

### Freeze pre-flight (`freeze_all.py --commit 4c5bc67fa --dry-run`)

| status | before | after |
|---|---:|---:|
| `match` | 5 (A19, A20, B8, A16, A11) | 5 (A19, A20, B8, A16, A11) |
| `PRE_WORK_MARKER` | 5 (A15, A17, B2, B4, A13) | 5 (A15, A17, B2, B4, A13) |
| `WITHHELD` | 7 (UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER) | 7 (same) |
| `SKIP-DECISION` | 2 (A9, FRC) | 2 (A9, FRC) |
| `MISMATCH` | 0 | 0 |

The only row-level change is B8: `pinned=81ca3efdd effective=81ca3efdd` →
`pinned=4c5bc67fa effective=4c5bc67fa` (both `match`). A19/A20 remain at their
existing pins (also `match`; not re-emitted).

### Pin resolvability (`pin_resolvability.py --strict`)

| | before | after |
|---|---|---|
| summary | `resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0` | `resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0` |
| B8 row | `81ca3efdd  RESOLVED present present yes` | `4c5bc67fa  RESOLVED present present yes` |

## E. Tests (actual counts; named modules only — no discovery)

| module | before (HEAD worktree) | after (working tree) | note |
|---|---|---|---|
| `test_b8_identity` | — | **5 ran, OK** | |
| `test_continuous_enforcement` | — | **43 ran, OK** | includes producer reproduction |
| `test_freeze_all` | — | **10 ran, OK** | |
| `test_freeze_observed_at` | — | **14 ran, OK** | |
| `test_freeze_order` | — | **11 ran, OK** | |
| `test_freeze_snapshot` | — | **18 ran, OK** | |
| `test_pin_resolvability` | — | **17 ran, OK** | |
| `test_evidence_currency` | — | **5 ran, OK** | |
| `test_record_identity` | — | **17 ran, OK** | |
| `test_a19_identity` | — | **9 ran, OK** | identity path only; empty log |
| `test_a20_identity` | — | **8 ran, OK** | |
| `test_corrections` | **51 ran, 2 failed** | **51 ran, 2 failed** | **pre-existing, identical** (same two tests) |
| `test_policy_engine` | **40 ran, 3 failed** | **40 ran, 3 failed** | **pre-existing, identical** (same three tests) |
| `test_sigstore_bundle` | **60 ran, 6 failed, 2 errors** | **60 ran, 6 failed, 2 errors** | **pre-existing, identical** (A16-population digests) |

The two `test_corrections` failures are unchanged and name the same drift as
A19's blocker:

```
FAIL: test_propagate_exits_zero_and_prints_the_code
FAIL: test_two_runs_are_byte_identical_and_match_committed
  AssertionError: 1 != 0 : ETP0-CLM-032: the live claim object digest changed
    (f03d038a… != bac28d0a…)
```

The three `test_policy_engine` failures are the pre-existing committed
`A20/DECISION.json` source-digest drift; A20 was not modified. The
`test_sigstore_bundle` counts are byte-for-byte the same before and after the B8
re-emission (the B8 member digests are already stale in A16; this task does not
re-emit A16/A11).

## F. Exact remaining blocker for A19/A20

A19 cannot be re-emitted at S without either (a) the live
`evidence/etp/claims.json` object for `ETP0-CLM-032` again digesting to
`bac28d0a…` (the value A19's `real_specs` pins), or (b) an intentional,
separately-reviewed change to that pinned expectation. Neither is in scope for a
bounded re-emission, and neither was done. The refusal is:

```
evidence/a19/build_evidence.py --out <dir> --source-commit 4c5bc67fa  → EXIT=1
ETP0-CLM-032: the live claim object digest changed
  (f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7 !=
   bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89)
```

Because A20 requires A19 (and embeds its `PROPAGATION` digest), A20 is also
blocked. Following the ordered chain in
`forensics/IDENTITY-CONVERSION-RECEIPT.md` §D, once A19 is unblocked the order
is **A19 → A20 → A21 → A16 → A11**; this task stops before A19, so none of those
were touched.

## Files changed (paths, sizes)

```
 M evidence/b8/ENFORCEMENT.json     5,505 B   (1 line: baseCommit → 4c5bc67fa)
 M evidence/b8/SCHEMA.json          1,030 B   (1 line: baseCommit → 4c5bc67fa)
 M evidence/b8/PENDING.json         2,869 B   (1 line: baseCommit → 4c5bc67fa)
 M forensics/tools/freeze_all.py   55,262 B   (B8 observed_at/declared_pin)
 M forensics/tools/pin_manifest.json 8,868 B  (B8 declared/full/provenance/reproduction)
?? forensics/BOUNDED-REEMISSION-RECEIPT.md    (this file)
```

`git status --porcelain` lists exactly the five modifications above (the
untracked receipt is this file). No `evidence/a19/**` or `evidence/a20/**`
change; no `docker/` change; no other generator's pin changed.

## Determinism / non-editing assurances

- Every written record came from two byte-identical scratch runs and the producer
  itself stamped S; none was hand-edited.
- No hardcoded identity fallback was introduced. B8's producer retains
  `BASE_COMMIT = "2ed2cd79f"` **only** as the base where the `before` counts were
  observed (`refusalCounts.before.observedAt`), never as a record identity.
- The written `baseCommit` is the exact `--source-commit` value (`4c5bc67fa`); it
  resolves to HEAD and the manifest carries the full SHA in `full`.

## Exact commands run (selection)

```sh
free -g
python3 evidence/b8/build_evidence.py --out /tmp/.../b8a --source-commit 4c5bc67fa
python3 evidence/b8/build_evidence.py --out /tmp/.../b8b --source-commit 4c5bc67fa
diff -r /tmp/.../b8a /tmp/.../b8b
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit 4c5bc67fa
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit 4c5bc67fa --check
python3 evidence/a19/build_evidence.py --out /tmp/.../a19r1 --source-commit 4c5bc67fa
python3 evidence/a19/build_evidence.py --out /tmp/.../a19r2 --source-commit 4c5bc67fa
git worktree add --detach /tmp/openssl-rs-before-4c5bc67fa 4c5bc67faef989992c0f0e514bf161523d7bd61b
python3 (worktree) forensics/tools/evidence_currency.py --root <wt> --freshness
python3 (worktree) forensics/tools/freeze_all.py --commit 4c5bc67fa --dry-run
python3 (worktree) forensics/tools/pin_resolvability.py --strict
python3 forensics/tools/evidence_currency.py --root . --freshness
python3 forensics/tools/freeze_all.py --commit 4c5bc67fa --dry-run
python3 forensics/tools/pin_resolvability.py --strict
python3 -m unittest forensics.tools.tests.test_corrections        # before + after
python3 -m unittest forensics.tools.tests.test_policy_engine      # before + after
python3 -m unittest forensics.tools.tests.test_sigstore_bundle    # before + after
python3 -m unittest forensics.tools.tests.test_b8_identity
python3 -m unittest forensics.tools.tests.test_continuous_enforcement
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_order
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
python3 -m unittest forensics.tools.tests.test_evidence_currency
python3 -m unittest forensics.tools.tests.test_record_identity
python3 -m unittest forensics.tools.tests.test_a19_identity
python3 -m unittest forensics.tools.tests.test_a20_identity
git worktree remove --force /tmp/openssl-rs-before-4c5bc67fa
git --no-optional-locks status --porcelain
```

## NOT_RUN

- **A20 re-emission** — blocked by A19 (its required upstream); not attempted.
- **A19→A20→A21→A16→A11 chain** — stops at A19; not touched.
- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- Rust library gate (`cargo fmt`/`clippy`/`cargo test`) — no Rust source changed;
  no Rust toolchain permitted/available in scope.
- Whole-chain re-emission and A16/A11/A21 refresh.
