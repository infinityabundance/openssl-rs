# Chain-manifest A16 re-emission at S = `62fd2d5e4` (2026-12-08)
**Status:** working tree only; `staging`, HEAD/S `62fd2d5e417b8aa900a8d464a758c95123cbfc9c`; no commit/push; Python/git only, no Rust build. Host `available` 32 GiB; one heavy command at a time.

## A. Driver (transactional install)
- Clean tracked tree. Disk-backed snapshot base `/var/tmp/openssl-rs-a16-snap-62fd2d5e4` (not `/tmp`, tmpfs); output base on the same nvme.
- `freeze_all.py --reemit --identity <S> --only A16 --snapshot-base …` in a user scope (`MemoryMax=4G`, `MemorySwapMax=0`): **rc 0**, `A16 INSTALLED runs=[0, 0] deterministic=True inputs=b7777941a746`; closure `generators=1 dependencies=16 entries=131 committed=16 overlay=0`; snapshots removed, worktrees clean.
- Installed `CONTROLS.json`, `INVENTORY.json`, `PROFILE.json`; `git diff --stat evidence/a16`: **3 files, 32 insertions(+), 12 deletions(-)** (numstat 2/2, 28/8, 2/2).
- Court: cgroup `memory.peak` 4 GiB (= cap, checkout page cache), peak RSS 803,241,984 B, `oom`/`oom_kill` 0, 25.6 s.

## B. Verification (S blobs and installed tree)
- **1285/1285** member digests equal S's committed blobs and **1285/1285** the installed tree; **42/42** certificate members likewise; 0 missing, 0 mismatch.
- Member set unchanged: **0 added, 0 removed**; the **3 digest-changed** members are exactly `etp6/MANIFEST`, `etp-t9/DEPENDENCIES`, `etp-t12/RUN`.
- Changed fields only: `sourceIdentity.baseCommit`/`baseCommitShort` (all three records), `population.frozenAtCandidate`, `certificatePopulation.frozenAtCandidate`, one appended `population.superseded` entry (19→20).
- No record contains `/home/`, `/var/tmp`, `/tmp/` or the repository path; the only `openssl-rs/…` text is the schema identifiers.

## C. Pin at S
- `forensics/tools/freeze_all.py` A16 `observed_at`/`declared_pin` → S; `forensics/tools/pin_manifest.json` A16 `declared`/`full` → S; `forensics/tools/tests/test_sigstore_bundle.py` `FULL_COMMIT`/`SHORT_COMMIT` → S / `62fd2d5e4`.
- `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0` (rc 0); A16 RESOLVED at S.

## D. Tests (2 GiB scope, `MemorySwapMax=0`, sequential)
`test_sigstore_bundle` **61 OK** (29.3 s, cgroup `memory.peak` **384,036,864 B**); `test_a16_identity` 10 OK; `test_a16_fact_cache` 10 OK; `test_freeze_reemit` 34 OK; `test_freeze_order` 12 OK; `test_freeze_all` 10 OK; `test_pin_resolvability` 17 OK. Matrix cgroup peak **134,635,520 B**; `oom`/`oom_kill` 0; **154 tests** total.

## E. Diff bound and next command
Bounded to the three A16 records, `freeze_all.py`, `pin_manifest.json`, `test_sigstore_bundle.py`, this receipt; no evidence file was hand-edited — only driver output was installed. Commit as S1, then re-emit A11:

    python3 forensics/tools/freeze_all.py --reemit --identity <S1> --only A11 --snapshot-base /var/tmp/openssl-rs-a11-snap-<S1>

Verify 1288/1288 member digests against S1's blobs and the installed tree, then `python3 forensics/tools/harden.py scan --frozen evidence/a11/SCAN.json`.
