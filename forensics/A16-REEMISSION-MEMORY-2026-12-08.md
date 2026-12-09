# A16 re-emission at S = `6ec302378` and the bounded-fact memory profile (2026-12-08)

**Status:** working tree only; branch `staging`, HEAD `6ec302378594cbe44c01c9986ca9df528a5a93b7` (S); no commit; no push; Python/git only, no Rust build. Host `available` 38 GiB before every command.

## A. Driver result

`python3 forensics/tools/freeze_all.py --reemit --identity <S> --only A16 --snapshot-base /var/tmp/openssl-rs-a16-snap-6ec302378`, in a user scope with `MemoryMax=4G MemorySwapMax=0`: **rc 0**, `A16 identity=6ec302378 INSTALLED runs=[0, 0] deterministic=True`, `changed CONTROLS.json / INVENTORY.json / PROFILE.json`, elapsed 20.3 s, cgroup `memory.peak` 4,294,967,296 B (= cap; `memory.events` `max 6230`, `high 0`, `oom 0`, `oom_kill 0`), producer-child `VmHWM` 757,584 KiB.

**Memory incident (AGENTS §24.1–24.7), first attempt:** `--snapshot-base /tmp/...` was OOM-killed. `/tmp` is tmpfs (32G); the 3.8 GB snapshot checkout is shmem charged to the 4 GiB cgroup, so `git worktree add` was killed after 3.8 s (`journalctl`: "The kernel OOM killer killed some processes in this unit", unit result `oom-kill`, git core-dumped in `opendir`). available 38 GiB, cap 4G, observed peak 4G, producer runs 0, no evidence written; the unregistered snapshot was removed. Replaced by the disk-backed `/var/tmp` (btrfs) at the **same** 4 GiB cap — the memory-consuming unit (tmpfs worktree) removed, not merely the size raised. Not retried at a larger size.

## B. Verification (working tree vs S blobs vs installed tree)

- **1285/1285** population member digests equal S's committed blobs and **1285/1285** the installed tree files (0 mismatch, 0 missing); **42/42** certificate members likewise.
- Member set unchanged vs `950513ae2`: **0 added, 0 removed, 0 digest-changed**; certificate set identical.
- Changed fields: `sourceIdentity.baseCommit` / `baseCommitShort` in all three records, `population.frozenAtCandidate`, `certificatePopulation.frozenAtCandidate`, plus one appended `population.superseded` entry (`950513ae2`, 1285 members, record digests `746140c2…`/`c7398b93…`/`9db98154…` = the pre-pass record hashes). **No other field differs.**
- No record carries `/home/`, `/var/tmp` or the repository path.
- `git diff --stat evidence/a16`: 3 files, 28 insertions, 8 deletions.

## C. Pin and fixture

- `forensics/tools/freeze_all.py` A16 `observed_at`/`declared_pin` → S, with the pass recorded in the comment.
- `forensics/tools/pin_manifest.json` A16 `declared`/`full` → S with the measured provenance; `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0`.
- `forensics/tools/tests/test_sigstore_bundle.py` `FULL_COMMIT`/`SHORT_COMMIT` → S.

## D. Memory profile at a 2 GiB cap (user scope, `MemorySwapMax=0`, one command at a time)

| profile | rc | elapsed | cgroup `memory.peak` | `VmHWM` | recorded target |
|---|---|---|---|---|---|
| in-process determinism, 1 test | 0 | 7.55 s | 278,880,256 B (265.96 MiB) | 258,020 KiB (252.0 MiB) | 4.30 GiB |
| full `test_sigstore_bundle`, 61 tests | 0 | 29.35 s | 370,794,496 B (353.61 MiB) | 259,012 KiB (253.0 MiB) | 6.50 GiB |

`memory.events` for both: `high 0`, `max 0`, `oom 0`, `oom_kill 0` — no OOM at 2 GiB. The full-module peak is ~18× below 6.50 GiB and the in-process peak ~16× below 4.30 GiB.

## E. Named tests (2 GiB scope, sequential; scope peak 133,484,544 B, `VmHWM` 82,840 KiB)

`test_a16_identity` 10 OK · `test_a16_fact_cache` 10 OK · `test_freeze_reemit` 16 OK · `test_freeze_order` 12 OK · `test_freeze_all` 10 OK · `test_pin_resolvability` 17 OK · `test_harden` **71 ran, 3 failures, 1 error** (attributed):

- `test_the_declared_identity_is_the_current_candidate` and `test_the_producer_is_deterministic_and_matches_the_committed_bytes`: **pre-existing at committed HEAD**, not caused by this pass — `Repo.candidate('579d1a91c') = ffb7ec426` while `candidate('HEAD') = 6ec302378`, because commit `6ec302378` changed `evidence/a16/build_evidence.py` (a build-relevant input) after A11's declared identity. Candidate selection reads commits only, so working-tree edits cannot explain them.
- `test_the_frozen_record_reproduces_at_head` (error) and `test_the_frozen_scan_reports_growth_at_the_frozen_count`: **induced here by design** — A11's `SCAN.json` still freezes `evidence/a16/CONTROLS.json` at `9db98154…`; the A11 re-emission below clears both.

No memory-safety defect; nothing was silenced, skipped or ignored. The A11 re-emission is the blocking next step, not a deferred pass.

## F. Next A11 command

Commit this change as S1, then run it at S1 (snapshot base **on disk**, never `/tmp`; scope
`-p MemoryMax=4G -p MemorySwapMax=0`):

```
python3 forensics/tools/freeze_all.py --reemit --identity <S1> --only A11 \
  --snapshot-base /var/tmp/openssl-rs-a11-snap-<S1>
```

Then verify 1288/1288 member digests (the A11 population absorbs A16's three records) against S1's blobs and the installed tree, and `python3 forensics/tools/harden.py scan --frozen evidence/a11/SCAN.json`.

## G. Diff bound

Three A16 records, `freeze_all.py`, `pin_manifest.json`, `test_sigstore_bundle.py`, this receipt. No evidence file was hand-edited; only driver output was installed.
