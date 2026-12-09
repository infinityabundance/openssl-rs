# A11 re-emission at S = `15d176173` (disk-backed snapshot) — 2026-12-08
**S (full):** `15d176173e85ac05b4fbf28a7814f24566e72931`; branch `staging`, HEAD = S, tree clean at start.
**Toolchains:** `/usr/bin/python3` + git only; no Rust build; one heavy command at a time.
**Caps:** 4 GiB for the driver, 2 GiB for the producer and the tests. `available` 37 GiB before the driver;
snapshot base `/var/tmp` (btrfs) — never `/tmp`, no tmpfs, no worktree left behind.

## A. Driver result

`python3 forensics/tools/freeze_all.py --reemit --identity <S> --only A11 --snapshot-base /var/tmp/openssl-rs-a11-snap-15d176173`
in a user scope with `MemoryMax=4G MemorySwapMax=0`:

- **rc 0**, `A11 identity=15d176173 INSTALLED runs=[0, 0] deterministic=True`.
- Installed only `CONTROLS.json` (16506 B), `DIFFERENTIAL.json` (25900 B), `SCAN.json` (610099 B).
- Elapsed 23.07 s; cgroup `memory.peak` 4,294,967,296 B (at cap; `max 5943`, `oom 0`, `oom_kill 0`).
  The cap occupancy is the disk-backed checkout's page cache, not producer RSS (see D).
- Snapshot worktree removed; the empty base directory was then deleted.
- `git diff --stat evidence/a11`: **3 files, 12 insertions, 12 deletions** (identity fields only).
## B. Verification (independent re-hash: S blobs + installed tree)

- Population members / unique / duplicates: **1288 / 1288 / 0**.
- Digest = S committed blob: **1288 / 1288**; digest and bytes = installed tree file: **1288 / 1288**.
- `bytes` field = actual size: 1288 / 1288; `sourceIdentity.baseCommit` and `frozenAtCandidate` = S.
- `harden.py scan --frozen evidence/a11/SCAN.json`: `code=PH_OK population=FROZEN files=1288
  examined=1109 strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0`.
- Absolute paths (`/home/`, `/var/tmp`, `/tmp/`, `/work`, `/root/`, `file://`): **0** in all three records.
- Member set unchanged from `579d1a91c`: 0 added, 0 removed, 0 digest-changed; only identity fields move.

## C. Pin advanced to S

- `forensics/tools/freeze_all.py`: A11 `observed_at` / `declared_pin` = S, comment updated.
- `forensics/tools/pin_manifest.json`: A11 `declared` / `full` = S, provenance and reproduction updated.
- `forensics/tools/tests/test_harden.py`: `BASE_COMMIT` = S.
- `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0`; A11 `RESOLVED present present yes`.

## D. A11 producer path at a 2 GiB cap (one run, user scope, `MemorySwapMax=0`)

`build_evidence.py --source-commit <S> --freeze-population <S>`: **rc 0**, 8.41 s,
cgroup `memory.peak` **41,168,896 B (39.26 MiB)**, child `VmHWM` **52,624 KiB (51.39 MiB)**;
`memory.events` `high 0 max 0 oom 0` — no OOM; not retried at a larger cap.

## E. Named tests (2 GiB scope, sequential, one process each)

`test_harden` 71 · `test_sigstore_bundle` 61 · `test_corrections` 58 · `test_verification_summary` 42 · `test_policy_engine` 40
`test_pin_resolvability` 17 · `test_record_identity` 17 · `test_freeze_reemit` 16 · `test_freeze_order` 12 · `test_evidence_currency` 11
`test_freeze_all` 10 · `test_a16_identity` 10 · `test_a16_fact_cache` 10.

**375 tests, 0 failures, 0 errors, 0 skipped**; suite cgroup peak 369,369,088 B (352.25 MiB), `oom 0`.
## F. Achieved memory targets

| profile | measured | target | status |
|---|---|---|---|
| freshness (`evidence_currency.py --freshness`) | 353 MiB | 1.00 GiB | met (recorded) |
| full `test_sigstore_bundle` | 353.6 MiB | 1.00 GiB | met |
| in-process determinism | 266 MiB | 0.50 GiB | met |
| A11 producer (this receipt) | 51.39 MiB `VmHWM` (39.26 MiB cgroup) | 1.00 GiB | met |

## G. Diff bound

`evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json`, `freeze_all.py`, `pin_manifest.json`, `test_harden.py`,
this receipt. No evidence file hand-edited; only driver output installed.
