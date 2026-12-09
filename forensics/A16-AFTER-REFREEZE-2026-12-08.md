# A16 after-refreeze re-emission at S = `2e9746c94` (2026-12-08)

**Status:** branch `staging`, HEAD/S = `2e9746c94ee491ba669abd20b4fbf3ffb70d8200`; working tree only, no commit/push. Python/git only, no build. Host `available` 27 GiB; one command at a time; every heavy command in its own `systemd-run` scope (`MemoryMax=4G`, `MemorySwapMax=0`).

## A. Re-emission (A16 alone)
`freeze_all.py --reemit --identity <S> --only A16 --snapshot-base /var/tmp/openssl-rs-a16-snap-2e9746c94` (disk btrfs, never `/tmp`): **rc 0**, `A16 identity=2e9746c94 INSTALLED runs=[0, 0] deterministic=True inputs=04eacc5337d8`; overlay `f5c3a45a9a20…` entries=3; closure `generators=1 dependencies=16 entries=131 committed=16 overlay=0`; elapsed 26.8 s; cgroup `memory.peak` 4,294,967,296 B (=cap; `max 12584`, `oom 0`, `oom_kill 0`); child `VmHWM` 842,395,648 B. Installed **changed** `CONTROLS.json`, `INVENTORY.json`, `PROFILE.json`; snapshots removed (base empty). `git diff --stat evidence/a16`: 3 files, 39 insertions(+), 19 deletions(-).

## B. Verification (S blobs and installed tree)
- Population **1285/1285** digests equal S's committed blobs **and** the installed tree (0 missing, 0 mismatch); **42/42** certificate members likewise; declared population equals `candidate_population(S)` (1285 json, 42 cert; 0 added, 0 removed).
- **9 digest-changed** members: `etp6/MANIFEST.json`, `etp-t9/DEPENDENCIES.json`, `etp-t12/RUN.json`, and six `evidence/performance-frontier/` records (`admission/ARMS.json`, `campaigns/M-A1/timing/raw/timing-summary.json`, `claims/PFP-0-refreeze-2e9c4c5cf.claim.json`, `claims/PFP-0.claim.json`, `claims/PFP-1.claim.json`, `claims/PFP-2.claim.json`). Certificate set: 0 changed.
- Other changes are identity only: `sourceIdentity.baseCommit`/`baseCommitShort` in all three records, both `frozenAtCandidate`, and one appended `population.superseded` (`1fbe277e3`; 23→24). No record contains `/home/`, `/var/tmp` or the repo path.

## C. Pin
`pin_resolvability.py --advance A16=<S>`: manifest-only (rc 0), `declared`/`full` = S; prior `1fbe277e3` appended to `superseded`. Twelve tool/test files byte-identical (`sha256sum -c` OK); only `evidence/a16/*` + `pin_manifest.json` modified. `--strict`: **`resolved=10 missing=0 drift=0 manifest_problems=0`** (rc 0).

## D. Named tests (2 GiB cap each; peaks recorded, `oom 0`)
`test_sigstore_bundle` **62 OK** (29.7 s; cgroup peak 383,901,696 B ≈ 366 MiB; `VmHWM` 267,173,888 B) · `test_a16_identity` **10 OK** · `test_a16_fact_cache` **10 OK** · `test_freeze_reemit` **34 OK** · `test_freeze_order` **12 OK** · `test_freeze_all` **10 OK** · `test_pin_resolvability` **25 OK**. Total **163**, 0 failures, 0 errors/skips.

## E. Next — A11 at S1
Commit this change as S1, then:
```
python3 forensics/tools/freeze_all.py --reemit --identity <S1> --only A11 \
  --snapshot-base /var/tmp/openssl-rs-a11-snap-<S1>
```
Verify 1288/1288 member digests against S1's blobs and the installed tree, then `python3 forensics/tools/harden.py scan --frozen evidence/a11/SCAN.json`.
