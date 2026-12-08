# Receipt — candidate semantics for `CURRENT` (evidence_currency.py)

- Source identity: `staging` at `f9be4e98f36531a8c1e728c911f52c44335223ea`
  (tool changes are uncommitted in the working tree; this receipt is committed
  with them by the orchestrator).
- Scope: `forensics/tools/evidence_currency.py`,
  `forensics/tools/tests/test_evidence_currency.py`, this receipt.
- No evidence JSON record, receipt, atlas, `SCAN.json`, `EVENTS.json` or
  `CONTROLS.json` was read or modified.

## A. How `CURRENT` was assigned before this change

`freshness_report()` classified a record `CURRENT` iff its resolved
`observed_at` commit equalled `HEAD` (pre-change line 1037):

```
elif resolved == head:
    classification = "CURRENT"
elif is_ancestor(resolved, head):
    classification = "DRIFTED"
```

Consequence: any commit after the frozen source candidate — including an
evidence-only commit — made every observation of the candidate `DRIFTED`.

The repository does **not** define a build-relevant path set in
`evidence_currency.py` or its test. AGENTS.md §22 defines the frozen candidate
`S` as "the commit containing every build-relevant input". This change encodes
that definition locally, explicitly, as `BUILD_RELEVANT_PATHS`
(lines 162–169), with a comment citing AGENTS.md §22.

## B. Candidate definition (implemented)

`Repo.candidate(rev)` (lines 371–393) runs, once per rev and cached per run:

```
git log -1 --format=%H <rev> -- <BUILD_RELEVANT_PATHS>
```

It returns the newest commit at or before `rev` that changed a build-relevant
input, or `None` when no such commit exists (nothing is then current).

Encoded path set (minimal, as briefed):

| pathspec | meaning |
|---|---|
| `src` | Rust sources and tests, any depth |
| `Cargo.toml`, `Cargo.lock` | dependency/build manifest |
| `build.rs` + `:(glob)**/build.rs` | build scripts, root and any depth |
| `:(glob)evidence/*/build_evidence.py` | evidence producer (derives evidence) |

Sanity-checked on the real repository (read-only): `candidate(HEAD)` resolves
to `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`, a commit that changed
`evidence/a16/build_evidence.py`; the newer `HEAD` commits are evidence/docs
only, so they do not move the candidate.

**Retained obligation (not a claim of completeness):** AGENTS.md §22 also names
"the verification tools, the recipes and the test definitions". Those are not
encoded because the brief scoped the set to the four inputs above plus the
evidence producer. A change confined to, e.g., `forensics/tools/` or a recipe
therefore does not move the candidate yet.

## C. Classification rule (implemented)

In `freshness_report()` (lines 1084–1096):

```
elif resolved == candidate and is_ancestor(resolved, head):
    classification = "CURRENT"
elif is_ancestor(resolved, head):
    classification = "DRIFTED"
```

- `CURRENT` requires `S == candidate(HEAD)` **and** `S` an ancestor of `HEAD`.
- An evidence-only commit after `S` leaves the candidate at `S`, so the
  observation stays `CURRENT`.
- A build-relevant change after `S` moves the candidate, so the observation is
  `DRIFTED`.
- Observations at another ancestor (e.g. an evidence commit after `S`) are
  `DRIFTED`; non-ancestors remain `OBSERVED_ON_OTHER_LINEAGE`; unknown and
  unresolvable identities keep their existing classes. The `base` /
  `introducing` classification path is untouched.

The candidate is exposed in the freshness metadata (`metadata["candidate"]`,
line 1142) and printed by `_print_freshness()` (lines 1165–1169).

## D. Tests

Command (only this module; no discovery):

```
python3 -m unittest forensics.tools.tests.test_evidence_currency -v
```

Observed result: **Ran 10 tests — OK** (0 failures, 0 errors, 0 skipped). Five
pre-existing tests plus five new synthetic-repository tests (tiny files, temp
dirs; `record_identity` is replaced by a test double so no other file is read):

| test | asserts |
|---|---|
| `test_evidence_only_commit_after_candidate_stays_current` | evidence-only commit after `S` keeps `CURRENT`; metadata and print expose `S` |
| `test_src_change_after_candidate_makes_record_stale` | `src/` change after `S` yields `DRIFTED` |
| `test_producer_change_after_candidate_makes_record_stale` | `evidence/*/build_evidence.py` change after `S` yields `DRIFTED` |
| `test_head_equal_to_candidate_stays_current` | `HEAD == S` yields `CURRENT` |
| `test_non_ancestor_observation_is_not_current` | non-ancestor observation yields `OBSERVED_ON_OTHER_LINEAGE`, never `CURRENT` |

`python3 -m py_compile` on both files: OK.

## E. NOT_RUN (deferred, never reported as pass)

- **Real `--freshness` scan: NOT_RUN.** It is a mapped measured profile
  (`evidence_currency.py --freshness` peaked at 9.83 GiB, AGENTS.md §6.1),
  and this task's cap/brief bars the run. No real-corpus `CURRENT` count is
  claimed.
- Full `unittest` discovery: NOT_RUN (§24.3); only the named module ran.
- Rust build/clippy: not applicable (Python-only change; no Rust builds).

## F. Diff bound

`git diff --stat` before this receipt: 2 files changed, 188 insertions(+),
10 deletions(−):
`forensics/tools/evidence_currency.py` (+80/−10) and
`forensics/tools/tests/test_evidence_currency.py` (+118). This receipt is the
only added file. Nothing under `evidence/` changed.
