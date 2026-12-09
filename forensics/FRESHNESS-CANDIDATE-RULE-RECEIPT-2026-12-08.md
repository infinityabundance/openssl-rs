# Freshness CURRENT rule: candidate equality — receipt (2026-12-08)

Read-only tooling change. No evidence record, receipt or ledger modified.
Not committed or pushed (per the dispatch brief).

## Identity

- Repo `/home/user/DEV/openssl-rs`, branch `staging`, HEAD at the scan
  `f7a0d33b433c4673bc4605f9ac75b2059c3c1853`.
- The change is an **uncommitted working-tree edit**, hence `tree=dirty` in the
  scan header; classification reads git blobs, not the working tree.
- candidate(HEAD): `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`.

## Rule

Before: `CURRENT` iff `resolved(observed_at) == candidate(HEAD)`. This rejected
records observed at a genuine evidence-only commit after the candidate (e.g.
A11 at `cdc20ef25`) — churn for evidence no build-relevant change invalidated.

After: a record declaring identity `S` is `CURRENT` iff **`S` is an ancestor of
HEAD and `candidate(S) == candidate(HEAD)`**. Equal candidates mean no `src/`,
`Cargo.toml`, `Cargo.lock`, `build.rs`, build script or evidence producer
changed between observation and HEAD; an evidence-only commit after the
candidate does not matter. Non-ancestors, unresolvable observations and
no-observation records keep their existing classes. `None` candidates never
match, so a repo without a build-relevant commit is never current by vacuous
equality.

`FreshnessResult` gains `candidate_commit` (candidate at the observation),
serialised in `to_json` and printed per record by `_print_freshness --list`
with the header's candidate-at-HEAD. `Repo.candidate` is cached per rev; one
`git log` per distinct observation commit is added.

Changed: `forensics/tools/evidence_currency.py`, its test module, this receipt.

## Tests (actual run)

`python3 -m unittest forensics.tools.tests.test_evidence_currency -v`:
**Ran 11 tests ... OK** (0 failures/errors/skips); `EvidenceCurrency` 5/5,
`FreshnessCandidate` 6/6.

- (i) `test_evidence_only_observation_after_candidate_stays_current`:
  candidate `C`; record declares `S = E1` (evidence-only after `C`); HEAD `E2`
  (evidence-only) -> `CURRENT`, `candidate_commit == C` (old rule: `DRIFTED`).
- (ii) `test_build_relevant_change_after_observation_is_not_current`:
  `Cargo.toml` change after `S` -> `DRIFTED`.
- (iii) `test_src_change_after_candidate_makes_record_stale` -> `DRIFTED`.
- (iv) `test_producer_change_after_candidate_makes_record_stale` -> `DRIFTED`.
- (v) `test_non_ancestor_observation_is_not_current` ->
  `OBSERVED_ON_OTHER_LINEAGE`, not `CURRENT`.
- existing `test_head_equal_to_candidate_stays_current` still passes.

No added line exceeds 88 columns (`git diff -U0` check).

## Real freshness scan (one run)

Court unavailable (`docker ps` -> permission denied on
`/var/run/docker.sock`). The 24 GiB cap was enforced with the kernel mechanism
§26 wraps, a transient systemd user scope:

```
systemd-run --user --scope -p MemoryMax=24G -p MemorySwapMax=0 \
  -p MemoryHigh=20G -- /usr/bin/python3 <scan>
```

`evidence_currency.py --root /home/user/DEV/openssl-rs --freshness --list`:

- `available` before **44 GiB** (20 GiB reserve; §6.1 measured-profile
  headroom 12 GiB satisfied). cgroup `memory.max` **25769803776** (24 GiB).
- cgroup `memory.peak` **15129255936 B = 14.09 GiB** (aggregate scope
  consumption incl. launcher/page cache; not process RSS).
- `memory.events`: `oom 0`, `oom_kill 0`, `max 0`, `high 0`.
- rc 0, 30.0 s, stderr empty, listing 1276 lines (saved to `/tmp`, not repo).
- `records scanned: 1255`; `with an observation: 79`; no declaration: 1176
  (`generated_at` only: 251).

Classes: `CURRENT=5, DRIFTED=20, OBSERVED_ON_OTHER_LINEAGE=25,
NO_OBSERVATION=1176, INCONSISTENT=29`.

`CURRENT` records (complete):

```
evidence/a11/CONTROLS.json     observed_at=cdc20ef25 candidate=ffb7ec426
evidence/a11/DIFFERENTIAL.json observed_at=cdc20ef25 candidate=ffb7ec426
evidence/a11/SCAN.json         observed_at=cdc20ef25 candidate=ffb7ec426
evidence/a16/CONTROLS.json     observed_at=ffb7ec426 candidate=ffb7ec426
evidence/a16/PROFILE.json      observed_at=ffb7ec426 candidate=ffb7ec426
```

The three A11 records are the churn removed: their evidence-only observation
`cdc20ef25` has candidate `ffb7ec426`, the candidate at HEAD.

## NOT_RUN / residuals

- **Old-rule comparative scan NOT_RUN** (one scan permitted); rule-level only:
  the A11 records would have been `DRIFTED` under the old equality.
- **Court run NOT_RUN** (Docker permission denied); systemd-scope cap replaced it.
- **Full unittest discovery NOT_RUN** (named module only, §24.3/§25.3).
- **Observed peak RSS NOT_RUN**: only aggregate cgroup `memory.peak` captured.
- **No commit/push** per brief; `tree=dirty` is these edits, not evidence.
