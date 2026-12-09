# Evidence-inconsistency closure — 2026-12-08

`staging` HEAD `0186be9a3`; no commit/push. Diff: `record_identity.py`,
`evidence_inconsistency.py`, `test_evidence_inconsistency.py`, this receipt. No
`evidence/**` byte changed (a16/a11 untouched); the scan tree is `dirty` only in
those tools/tests.
## A. `nested-history-flattening` false positive — fixed at the source

Root cause: `record_identity._derive_input_digests` walked every `{path,sha256}`
descriptor, including preserved `history`/`superseded`/`oldValue`/`newValue`
snapshots, so one artifact recorded at several revisions became two simultaneous
inputs (`input-digest-conflict` → INCONSISTENT).

Fix: `HISTORICAL_CONTAINER_KEYS = {history, superseded, oldValue, newValue}`;
those subtrees are skipped; conflicts outside them are still reported (negative
control test). `evidence_inconsistency.py`’s `input_conflicts` contract now says
the facts exclude historical containers. Before, `a16/INVENTORY` conflicts = 3
paths and `a19/EVENTS` = 5 → `validate` appended `input-digest-conflict`; after,
both `conflicts=()`, `validate=[]`, classify **CURRENT**; all remaining
1,330 / 15 declared inputs match at `observed_at`.
## B. Recovered identities (exact, not invented)

`gh api repos/infinityabundance/openssl-rs/commits/<short>` returned the full SHA;
`git fetch --no-tags origin <full>` succeeded; `git rev-parse --verify <full>`
resolves. None is an ancestor of HEAD and **no local ref contains them**.

| declared | full SHA (recovered) | records | now |
|---|---|---|---|
| `24ac742f5` | `24ac742f5e62ba62a398071bd1b03c6517a68749` | b5 CONTROLS/MONITOR/WITNESSES | CONTROLS,WITNESSES OBSERVED; MONITOR INCONSISTENT |
| `19b710192` | `19b710192932417497007697ea26c2939220edb5` | b6 ARCHIVE/DEMONSTRATION/FIXTURE-2 | DEMO,FIXTURE-2 OBSERVED; ARCHIVE INCONSISTENT |
| `554acc9d0` | `554acc9d0b5e83fc8d86b75943270b95fefe7e07` | b7 ENUMERATION | OBSERVED |

The 5 OBSERVED records are consistent at a real, non-ancestor commit (valid
observation of another lineage). The 2 still INCONSISTENT are genuine: `b5/MONITOR`
input `store/monitor-store.jsonl` is absent at 24ac742f5; `b6/ARCHIVE`’s 9
archive-relative `members/…` paths are unverifiable at either identity
(`inputs-unverifiable-at-observed`).
## C/D. Producer attempts (two runs to scratch, byte-compared; nothing installed)

| records | producer | run1==run2 | == committed | action / exact blocker |
|---|---|---|---|---|
| b5 ×3 | `evidence/b5/build_evidence.py` (`build()`) | yes | yes | `--check` OK. No change needed. |
| b6 ×3 | `evidence/b6/build_evidence.py --out` | yes | no (14 files) | `--check` = `RV_REFUSED_RECONSTRUCTION_MISMATCH`. Producer reads the current A19/log tree, not bytes at base 19b710192; rewriting would be a false base observation. Unchanged. |
| b7 ×1 | `evidence/b7/build_evidence.py --out` | yes | yes | `--check` OK. No change needed. |
| a22 ×3 | `evidence/a22/build_evidence.py --out` | yes | no (all 3) | Tool digest `cff2d186` (working tree) vs recorded `ef5d6c79`; 65/4/1 differing leaves. Producer hashes the live tool, not `base:path`; installing would fabricate the declared identity. Unchanged. |
| etp-t6 ×1 | none (authored JSON; `binary_assurance.py check` only) | n/a | n/a | `check` PASS (7 builds, 13 claims, 0 refusals). `candidate.commit=c28ac7bb94` is stale: the F01 repair changed `closure-curl-049.json` (`b7219307…` now = HEAD) after the base. Needs a superseding re-authored observation at the truthful commit, then `check`. Unchanged. |

b5/b7 byte-identical means installing is a no-op; durable closure still needs the
recovered commits reachable (G1). b6/a22 are deterministic across runs but **not
faithful to the declared identity**, so they were not installed.
## E. Freshness scan (one run)

In-process `freshness_report('.')` + `_print_freshness`, in a user scope with
`MemoryMax=20G MemorySwapMax=0`; `available` 34 GiB, reserve 14 GiB. Observed peak
RSS **106,524 KiB**; cgroup `memory.peak` **377,950,208 B** (360 MiB); no OOM.
Cap note: the brief said 4 GiB, but AGENTS §6.1 records **14.08 GiB** for
`evidence_currency.py --freshness` and forbids 4 GiB for that profile, so the
measured cap (20 GiB) was used. This run peaked at 360 MiB and did **not**
reproduce 14.08 GiB; re-measure before tightening that clause.

| class | before | after |
|---|---|---|
| CURRENT | 11 | 14 |
| DRIFTED | 14 | 13 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 30 |
| NO_OBSERVATION | 1176 | 1176 |
| **INCONSISTENT** | **29** | **22** |

−7 = −2 nested-history (A) and −5 recovered-to-OBSERVED (B). The +1 CURRENT /
−1 DRIFTED is the already-landed REL-05 ABI-fingerprint re-emission, not this
batch. All **18 producer-pinned-base** and **2 digest-uncommitted** findings
remain; the 22 = 19 producer-pinned-base (18 + b5/MONITOR) + 2 digest-uncommitted
+ 1 inputs-unverifiable (b6/ARCHIVE). No genuine finding was suppressed.

Conditional on the three fetched objects: without them the 5 OBSERVED records
return to `malformed`, so a fresh clone would show **27** INCONSISTENT.
## F. Tests (named, run)

- `test_evidence_inconsistency`: **18** OK (14 prior + 4 new: synthetic history,
  genuine-duplicate control, and the two real records).
- `test_record_identity`: **17** OK.
- `test_evidence_currency`: **27** OK.
- Full forensics discovery: **NOT_RUN** (§24.3).

## G. Remaining work (exact)

1. **Durability.** Publish a ref containing the 3 SHAs, or re-observe the 5
   records at a reachable commit. Otherwise a fresh clone is MALFORMED ×5 and
   INCONSISTENT = 27; the 22 holds only with the fetched objects present.
2. **b6, a22:** resolve inputs at `base:path` (not the live tree), then emit
   *superseding* observations and re-run `--check`/the reproduction. In-place
   install was refused because it would bind current bytes to the old base.
3. **etp-t6:** re-author `candidate.commit` and the F01-derived bindings at a
   truthful commit, then `binary_assurance.py check`.
4. **Evidence changes require** a commit, then ordered
   `freeze_all.py --reemit --only A16` → commit → `--only A11`. This batch changed
   no evidence and `record_identity.py` is not an A16/A11 member, so no refresh is
   forced here; the 22 must be re-observed after any such change.
5. **NOT_RUN:** full unittest discovery, Rust build/test (none touched), and
   re-emission of A16/A11 (excluded by the brief).
