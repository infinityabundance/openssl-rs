# Phase-25 stratum-court repair — 2026-12-02

Source identity: `integrate/pq-repairs` @ `4b1ebbf5c6a26cd37e5791bcd778bd04ae8fcc6e`.
Venue: `docker/openssl-rs-court.sh` (never the host). No commit or push was made.

## Root cause (exact)

Three independent defects; the first is the deterministic CI failure.

1. **The seal court read the registry the runner had just deleted.**
   `run_courts.py` deletes `artifacts/phase25/COURTS.json` before invoking
   `phase25_courts.py`. The `MS-SEAL` court calls
   `ms_seal.derive_property_findings → registry_counts() → _load(REGISTRY)`.
   `_load` raises `NotDriven` when the file is absent, but `registry_counts`
   caught only `(OSError, ValueError, KeyError)`. The uncaught `NotDriven`
   aborted the runner **before** `write_json(OUT, doc)`, so the runner exited 1
   and wrote no `COURTS.json`. This is exactly the reported job failure.
   Fix: `registry_counts` now tolerates `NotDriven` (an absent registry is the
   normal state while the runner is deriving it), in `forensics/tools/ms_seal.py`.

2. **The census and every census-derived plane were bound to an ancestor.**
   `artifacts/phase25/source-census.json` was measured at `e316f62f` (an
   ancestor of HEAD): 563 commits and 123 `src/` files (+48,225 lines) had
   landed since. The census reported 890 files / 191,536 sites against the
   current 912 files / 199,702 sites, so 18/22 courts failed on stale site ids
   and file digests (the reported 565 `file_sha256` mismatches, 16 unaccounted
   files and 46,624 site-count disagreements). Regenerated at HEAD with the
   repo's own tools (below). No threshold was changed.

3. **The runner exceeded the venue's default 4 GiB per-process `RLIMIT_DATA`.**
   With `COURTS.json` present, the same seal re-derivation then hit
   `MemoryError` in `ms_reduction.reduction_sensitivity_control → validate →
   reduction_findings → content_hash(census_body)`: the 16 control passes each
   re-canonicalised the full 13 MB census. The runner's measured peak was
   **4,236,184 KiB (≈4.04 GiB)**, just over the 4 GiB limit. The control now
   computes the invariant `content_hash(census_body)` once and passes it to the
   mutation checks (`forensics/tools/ms_reduction.py`); the peak dropped to
   **3,869,088 KiB (≈3.69 GiB)**, inside the default limit. Results and the
   sensitivity control are unchanged (self-test and `--check` pass).

## Commands / regeneration (all inside the court)

Before (HEAD, stale artifacts):

| command | exit | result |
|---|---|---|
| `python3 forensics/tools/phase25_courts.py` (default 4 GiB) | 1 | `MemoryError` in the seal re-derivation; no `COURTS.json` written |
| `python3 forensics/tools/run_courts.py --phase 25` | 1 | `ms_seal.NotDriven: committed artefact missing: artifacts/phase25/COURTS.json`; `did not write` |

Regeneration at HEAD (`ms_census.py --measure` needed the pinned nightly;
installed through the tool's documented path):

```
python3 forensics/tools/ms_census.py --measure                 # exit 0, 912 files / 199702 sites
python3 forensics/tools/ms_non_rust_tcb.py --measure          # exit 0
python3 forensics/tools/ms_obligations.py --measure           # exit 0 (and the other pure planes)
python3 forensics/tools/ms_ownership_planes.py --measure
python3 forensics/tools/ms_phase22_crosswalk.py --measure
python3 forensics/tools/ms_phase24_crosswalk.py --measure
python3 forensics/tools/ms_exposure.py --measure
python3 forensics/tools/ms_reduction.py --measure
python3 forensics/tools/ms_phase18_fuzz_crosswalk.py --measure
python3 forensics/tools/ms_phase24_safety_coverage.py --measure
python3 forensics/tools/ms_miri.py --measure                  # exit 0, all_pass=True
python3 forensics/tools/ms_asan.py --measure                  # exit 0, all_pass=True
python3 forensics/tools/ms_tsan.py --measure                  # exit 0, all_pass=True
python3 forensics/tools/ms_historical_cve.py --measure
python3 forensics/tools/ms_mechanism_reconciliation.py --measure
python3 forensics/tools/ms_red_team.py --measure
python3 forensics/tools/ms_frf_closure.py --measure
python3 forensics/tools/ms_seal.py --measure                  # regenerates summary.json + the seal doc
```

Miri initially failed with `can't find crate for std` because the tool's
hard-coded `MIRI_SYSROOT=/work/.phase25-miri-sysroot` did not exist. That is an
environment omission, not a code finding: the pinned nightly was installed and
`cargo miri setup --print-sysroot` built `/root/.cache/miri`; the expected path
was symlinked to it, after which the same command reproduced the plane.

After (fresh artifacts, defaults):

| command | exit | result |
|---|---|---|
| `python3 forensics/tools/phase25_courts.py` (default 4 GiB) | 0 | `all_pass=True`, 22/22 courts, wrote `artifacts/phase25/COURTS.json` |
| `python3 forensics/tools/run_courts.py --phase 25` | 0 | `ok: 1 phase(s) re-derived`; `the committed record is exactly what this run wrote` |
| `python3 forensics/tools/phase25_courts.py --self-test` | 0 | guard refuses a host invocation |
| `ms_reduction.py --self-test/--check`, `ms_seal.py --self-test/--check` | 0 | controls honest, specificity holds |

`artifacts/phase25/COURTS.json` is now written: `{"all_pass": true, "summary":
{"total": 22, "pass": 22, "fail": 0}}`.

## Stale quarantine entries (removed, not added)

`docs/CI-QUARANTINE.json` held three entries whose own `exit_condition` is "the
court passes and this entry is removed": `q-courts-phase25-ms-source-census`,
`q-courts-phase25-ms-non-rust-tcb`, `q-courts-phase25-ms-miri`. All three courts
now pass and reproduce, so the entries were removed (54 lines deleted, JSON
still valid, 7 entries remain). This is the policy's mandated stale-entry
removal, not a new quarantine.

## Remaining genuine findings (recorded by the instruments, not court failures)

Every court passes as an instrument; the planes record their real findings:

- **Miri** (4): the preserved AES/wrap UB runs (`crate-unit-stacked`,
  `crate-unit-tree`), one `mem-unit-stacked` harness failure (7/8, no UB site)
  and one Stacked/Tree model disagreement. None is marked PASS.
- **ASan/MSan** (1): an AddressSanitizer error in `asan-lib-suite` (795/800
  tests passed) plus two MSan uninitialised-value diagnostics; MSan is
  `UNSUPPORTED`.
- **TSan** (4): four harnesses failed without a data-race report (not
  concurrency findings, recorded as such).
- **Red team** (6): 13 attacks, `FOUND_GAP=1` (`rt-fuzz-unpreserved-failure`),
  `INCONCLUSIVE=1` (`rt-phase22-unwitnessed-external`), `NO_GAP=11`.
- **Mechanism reconciliation** (5): 7 mechanisms — `ELIMINATED=4`, `HIDDEN=2`,
  `UNRESOLVED=1` (named: `vm-heap-oob-read-ssl-dtls`,
  `vm-heap-oob-write-crypto-cms`, `vm-stack-oob-write-crypto-cms`).
- **CVE replay** (4): four `replay_unestablished` unknowns (CVE-2023-0286,
  CVE-2025-15467, CVE-2026-63072, CVE-2026-84782), recorded UNKNOWN with reasons.
- **Seal**: `passed=false`, `PARITY_VERIFIED` WITHHELD, 625 open residuals,
  196 externally reachable UNSUPPORTED sites — the seal's own bounded claim.

One evidence-quality residual is recorded rather than forced: `regeneration.json`
was **not** re-run. The Kani 0.68.0 release bundle is not installed in this
venue, and re-running the orchestrator would overwrite the valid Kani plane with
`KANI_UNSUPPORTED`; the `MS-CLEAN-REGEN` court passes its own pure checks
(`all_reproduced=false`, one recorded residual). This does not affect the
required stratum-court job.

## Logs

`phase25-before.txt`, `phase25-8g-before.txt`, `phase25-census-measure.txt`,
`phase25-nonrust-measure.txt`, `phase25-pureplanes-measure.txt`,
`phase25-miri-measure.txt`, `phase25-miri-setup.txt`,
`phase25-asan-measure.txt`, `phase25-tsan-measure.txt`,
`phase25-late-derivations-measure.txt`, `phase25-seal-measure.txt`,
`phase25-reduction-rememeasure.txt`, `phase25-seal-rememeasure.txt`,
`phase25-courts-4g-after-regen.txt`, `phase25-courts-4g-final.txt`,
`phase25-courts-registry-absent.txt`, `phase25-run-courts-4g-final.txt`,
`phase25-run-courts-sealed2.txt`, `phase25-courts-4g-maxrss.txt`,
`phase25-reduction-selftest.txt`, `phase25-seal-selftest.txt`,
`phase25-guard-selftest.txt`.

## Memory

Host `available` was 29–30 GiB before each heavy command. Heavy regeneration
(census, sanitizers) ran in an 8 GiB cgroup court with ample reserve, one
command at a time; ASan/TSan used the manifest's documented
`OPENSSL_RS_COURT_DATA=unlimited`. The required runner now passes at the court's
default 4 GiB per-process data limit (measured peak 3.69 GiB; `memory.events`
shows no OOM). No commit or push was performed.
