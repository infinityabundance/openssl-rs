# B8 re-observation receipt — one generator proved at HEAD

**Status:** bounded mechanism proof. **No commit, no push, no branch change.**
One producer converted; one generator's records re-observed at HEAD. No
pre-work marker and no withheld generator was touched. No Rust build was run.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `ca0dae55e60eda3200de07209a4b65da295be991` (`ca0dae55e`) |
| work tree | **dirty by design**: the producer, the new test and the three re-observed records are uncommitted; `git status --porcelain` lists exactly those five paths |
| toolchain | Python/git only; no `cargo`, `rustc`, docker, court or Rust build |
| Python | `command -v python3` → `/usr/bin/python3` (3.14.10). The memguard `python3` at `~/.cargo/bin/python3` is **not installed**; recorded, not assumed. No build ran, so the §6.1/§24.4 cap was immaterial; `free -g` reported **49 GiB available** |
| scratch | `/home/user/DEV/openssl-rs-verification/` (outside the repository); nothing under the reference tree |

## A. Candidate selection

The five non-pre-work, non-withheld pinned generators were measured by their
committed directory footprint and their build/test coupling.

| generator | committed files | committed bytes | build-free? | producer identity handling | downstream digest binding |
|---|---:|---:|---|---|---|
| **B8** | 6 | **56,320** | yes (git + Python checkers) | hardcoded `BASE_COMMIT = "2ed2cd79f"` | none — only `test_freeze_order` names the path |
| A20 | 6 | 63,392 | yes | hardcoded `BASE_COMMIT` | `A21/SUMMARY.json` pins `A20/DECISION.json` bytes; `A20/DECISION` pins A19 digests → breaks `test_verification_summary` |
| A16 | 5 | 518,612 | yes | `--source-commit` with silent `or BASE_COMMIT` | `test_sigstore_bundle` pins the committed `INVENTORY.json` at `e946294ff` |
| A11 | 5 | 695,557 | yes | `--source-commit` default `= BASE_COMMIT` (silent) | `test_harden` consumes `A11/SCAN.json` |
| A19 | 6 | 956,108 | yes | hardcoded `BASE_COMMIT` | `A20/DECISION` pins `A19/PROPAGATION` digests |

**Selection: B8.** It has the smallest footprint (56,320 B; the four produced
JSON files total 12,252 B), runs without a Rust build (it invokes only `git` and
the in-tree Python checkers), its records are not bound by any test to another
record's digest, and it is exactly the generator `docs/RE-FREEZE-PLAN.md` §
"`continuous_enforcement`" names as the hardcoded-base case:
*"the producer writes a hardcoded `BASE_COMMIT 2ed2cd79f` while hashing the
working tree, so regeneration at HEAD would describe no single commit."*

A20 and A19 were rejected because re-observing them invalidates A21/A20 digest
bindings (the whole-chain coupling); A16/A11 are larger and their committed
records are pinned by tests. None of A15/A17/B2/B4/A13 (pre-work markers) or the
seven withheld generators was considered.

## B. Producer change (minimal, reviewable)

File: `evidence/b8/build_evidence.py` (diff: 68 insertions, 19 deletions).

1. New `--source-commit COMMIT` option. When supplied it is validated as a
   7–40 character hex commit and used as the top-level `baseCommit` of
   `ENFORCEMENT.json`, `SCHEMA.json` and `PENDING.json` (threaded through
   `build_records` → `enforcement_record`/`schema_record`/`pending_record`).
2. **No silent fallback to the hardcoded base.** When `--source-commit` is
   absent, the identity is read from the committed record under observation
   (`evidence/b8/ENFORCEMENT.json` → `baseCommit`) by `_declared_identity`. A
   record that is absent, unreadable, or declares no valid commit is a
   refusal (`SystemExit`), never `BASE_COMMIT`. A non-hex `--source-commit` is
   refused before any write.
3. `BASE_COMMIT = "2ed2cd79f"` is **retained only** as the historical base at
   which the before-counts were observed (still written to
   `refusalCounts.before.observedAt` and the `BEFORE_NOTE`) and as the freeze
   driver's declared pin for `pin_resolvability.py`. It is never used to stamp
   the record identity.

The historical `before` sub-observation is therefore not re-stamped: the record
declares the run commit, while `refusalCounts.before.observedAt` keeps the
honest provenance of the counts that were actually observed at `2ed2cd79f`.

## C. Write pass and determinism

```
HEAD=ca0dae55e60eda3200de07209a4b65da295be991
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit "$HEAD"
```

| comparison | result |
|---|---|
| two scratch runs at HEAD (`b8-head1`, `b8-head2`) | **identical** (all 4 files) |
| working-tree write vs fresh scratch run (`b8-verify`) | **identical** (ENFORCEMENT, SCHEMA, PENDING, CONTROLS) |
| no-flag run (record-derived identity) vs working tree | **identical** (all 4 files) |
| pre-edit baseline at `2ed2cd79f` (two scratch runs) | identical; only `ENFORCEMENT.digests.gate` differed from the committed bytes — the pre-existing staleness |

Only deterministic records were written.

## D. Freshness — before / after

`python3 forensics/tools/evidence_currency.py --freshness --list`

| quantity | before (tree=clean) | after (tree=dirty) |
|---|---:|---:|
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |
| pre-work markers | 16 | 16 |
| **`CURRENT`** | **0** | **3** |
| `DRIFTED` | 24 | 22 |
| `OBSERVED_ON_OTHER_LINEAGE` | 25 | 25 |
| `NO_OBSERVATION` | 1176 | 1176 |
| `INCONSISTENT` | 30 | 29 |

Per record (`evidence/b8/`):

| record | before | after |
|---|---|---|
| `ENFORCEMENT.json` | `DRIFTED` (`obs=2ed2cd79f`) | **`CURRENT`** (`obs=ca0dae55e`) |
| `SCHEMA.json` | `DRIFTED` (`obs=2ed2cd79f`) | **`CURRENT`** (`obs=ca0dae55e`) |
| `PENDING.json` | `INCONSISTENT` (`obs=2ed2cd79f`) | **`CURRENT`** (`obs=ca0dae55e`) |
| `CONTROLS.json` | `NO_OBSERVATION` | `NO_OBSERVATION` (no identity field) |

Exactly three records moved class (`DRIFTED −2`, `INCONSISTENT −1`,
`CURRENT +3`). **No other record's classification changed.** `CONTROLS.json`
carries no identity by construction and is correctly not claimed current.

## E. Emitted records (paths, sizes, declared identity)

| path | bytes | `baseCommit` |
|---|---:|---|
| `evidence/b8/ENFORCEMENT.json` | 5,536 | `ca0dae55e60eda3200de07209a4b65da295be991` |
| `evidence/b8/SCHEMA.json` | 1,061 | `ca0dae55e60eda3200de07209a4b65da295be991` |
| `evidence/b8/PENDING.json` | 2,900 | `ca0dae55e60eda3200de07209a4b65da295be991` |
| `evidence/b8/CONTROLS.json` | 2,755 | *(no identity; unchanged)* |

Total produced JSON: 12,252 B. The record diff is only:

* `ENFORCEMENT.json`: `baseCommit 2ed2cd79f → ca0dae55e…`; `digests.gate
  b162d583… → b57fb1f7…` (the current `release_gate.py`, i.e. the pre-existing
  staleness the re-observation corrects).
* `SCHEMA.json`, `PENDING.json`: `baseCommit 2ed2cd79f → ca0dae55e…` only.
* `CONTROLS.json`: unchanged.

## F. Tests (actual counts, one named module at a time — no discovery)

| module | result | note |
|---|---|---|
| `test_b8_identity` (new) | **5 ran, 5 passed, 0 failed** | passed identity used; non-commit refused; absent identity read from the record; missing record refused |
| `test_continuous_enforcement` | **43 ran, 43 passed, 0 failed** | baseline at HEAD: **43 ran, 2 failed** — the two producer tests; repaired by the change |
| `test_freeze_order` | 11 ran, 11 passed | |
| `test_freeze_all` | 10 ran, 10 passed | |
| `test_freeze_observed_at` | 14 ran, 14 passed | |
| `test_freeze_snapshot` | 18 ran, 18 passed | |
| `test_pin_resolvability` | 17 ran, 17 passed | |
| `test_evidence_currency` | 5 ran, 5 passed | |
| `test_record_identity` | 17 ran, 17 passed | |
| `pin_resolvability.py --strict` | `resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0` | guard remains green |

`test_sigstore_bundle` was measured before **and** after (it re-hashes A16's
working-tree population, which includes the B8 records): **60 ran, 6 failures, 2
errors** both times. The failures are the pre-existing A16 `frozenAtCandidate`
drift, not caused by this change (identical counts). It was not repaired, as it
is outside this generator's scope.

## G. Exact remaining blocker

This proves the mechanism for one generator; it does **not** migrate the rest.

1. **Per-generator identity is still historical in the driver/manifest.** B8's
   `freeze_all.GENERATORS` entry (`observed_at="2ed2cd79f"`) and
   `pin_manifest.json` still name the old observation. `pin_resolvability.py`
   stays green because it tracks that pin, not the record, so the record now
   declares `ca0dae55e` while the driver still declares `2ed2cd79f`. Advancing
   the declared pin to the chosen observation identity is part of the migration.
2. **The other four non-pre-work generators still hardcode or silently
   fall back.** A19 and A20 hardcode `BASE_COMMIT`; A16 and A11 accept
   `--source-commit` but silently fall back to their hardcoded base. Each needs
   the same explicit-identity conversion, then an **ordered** re-emission.
3. **Whole-chain re-emission is required.** `A16/INVENTORY.json` and
   `A11/SCAN.json` freeze the digest of every evidence JSON, including the B8
   records, so changing B8 alters their member digests. They are already stale
   and must be re-emitted in dependency order (UNSAFE → … → A16 → A11). A21 is
   not affected by B8.
4. **Pre-work markers and withheld generators are untouched** and remain
   `NO_OBSERVATION` by the recorded decisions (`forensics/PRE-WORK-MARKERS.md`);
   they are not part of this migration.
5. `CURRENT=3`, not 4: `CONTROLS.json` has no observation field. That is not a
   failure and no identity was invented for it.

## H. Diff boundary (paths and sizes)

Only these paths changed/added relative to `ca0dae55e`:

```
 M evidence/b8/ENFORCEMENT.json   5,536 B (2 lines: baseCommit, gate digest)
 M evidence/b8/SCHEMA.json        1,061 B (1 line: baseCommit)
 M evidence/b8/PENDING.json       2,900 B (1 line: baseCommit)
 M evidence/b8/build_evidence.py  68 insertions / 19 deletions
?? forensics/tools/tests/test_b8_identity.py  4,668 B (5 tests)
```

`git diff --name-only -- evidence` is exactly the three B8 records plus
`evidence/b8/build_evidence.py`. No `docker/` file, no pre-work record, no
withheld generator, no other evidence record was modified.

## NOT_RUN

- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- Rust library gate (`cargo fmt`/`clippy`/`cargo test`) — no Rust source
  changed and no Rust toolchain was permitted by the brief.
- `freeze_all --reproduce` for real generators (read-only, not required);
  the reproduction path is covered by the synthetic `test_freeze_snapshot`.
- Full-chain re-emission and the other generators' conversion (the blocker in
  §G).
- `docs/RE-FREEZE-PLAN.md` was not edited; its B8 command line still works
  because the no-flag path now reads the record's identity, and the canonical
  re-observation invocation is `--source-commit COMMIT`.

## Acceptance mapping

| requirement | observed |
|---|---|
| emitted records declare HEAD | 3 records declare `ca0dae55e60eda3200de07209a4b65da295be991` |
| reproduce byte-identically across two runs | yes (scratch/scratch, tree/scratch, no-flag/tree) |
| `CURRENT` 0 → observed count (>0) | `0 → 3` (ENFORCEMENT, SCHEMA, PENDING); CONTROLS has no identity |
| no other record modified | `git diff --name-only -- evidence` is the 3 B8 records + B8 producer |
| no pre-work/withheld generator touched | yes |
| no invented identities | identity is the observed HEAD; no other commit used |
| diff bounded | producer + new test + 3 records + this receipt |

## Exact commands run (selection)

```sh
free -g
python3 -m unittest forensics.tools.tests.test_continuous_enforcement   # baseline 2 failures
python3 forensics/tools/evidence_currency.py --freshness --list         # before
python3 evidence/b8/build_evidence.py --out <scratch1> --source-commit <HEAD>
python3 evidence/b8/build_evidence.py --out <scratch2> --source-commit <HEAD>
python3 evidence/b8/build_evidence.py --out evidence/b8 --source-commit <HEAD>
python3 evidence/b8/build_evidence.py --out <verify> --source-commit <HEAD>
python3 evidence/b8/build_evidence.py --out <noderived>                 # record-derived identity
python3 forensics/tools/evidence_currency.py --freshness --list         # after
python3 -m unittest forensics.tools.tests.test_b8_identity
python3 -m unittest forensics.tools.tests.test_continuous_enforcement
python3 -m unittest forensics.tools.tests.test_freeze_order
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
python3 -m unittest forensics.tools.tests.test_evidence_currency
python3 -m unittest forensics.tools.tests.test_record_identity
python3 forensics/tools/pin_resolvability.py --strict
git --no-optional-locks status --porcelain
git --no-optional-locks diff --name-only -- evidence
```
