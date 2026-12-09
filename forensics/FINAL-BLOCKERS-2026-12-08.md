# Final blockers and evidence pass — 2026-12-09 (`staging` @ `4cba1f2e4`)

Single verification subagent. HEAD `4cba1f2e4c1293335da3ae928e156abf61b15a16`; build-relevant candidate **`6ec302378`** (unchanged; 0 commits touch `src/ Cargo.toml Cargo.lock build.rs` over `a86024f45..HEAD`). Python/git/docs only; no build, test, court or Docker; nothing committed. `available` 29 GiB before each run, 4 GiB cap (`min(4g, 29-8)`), one heavy command at a time.

## A. Freshness — one run, exit 0

`memory_court.py run --cap 4G -- python3 forensics/tools/evidence_currency.py --root . --freshness --list` → scanned **1255**; observations **79**; pre-work **16**; **CURRENT=15, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=28, NO_OBSERVATION=1176, INCONSISTENT=23**; DRIFTED with changed inputs **0/13**; CURRENT without checkable inputs 6.
Peak RSS **405,762,048 B (387.0 MiB)**; cgroup `memory.peak` 396,058,624 B (377.7 MiB); `oom_kill 0`; 27.04 s. Identical to the `52cba1ea5` run.
CURRENT (15): `a11/{CONTROLS,DIFFERENTIAL,SCAN}`, `a16/{CONTROLS,INVENTORY,PROFILE}`, `a19/{EVENTS,PROPAGATION}`, `a20/{DECISION,POLICY-PIN}`, `b8/{ENFORCEMENT,PENDING,SCHEMA}`, `abi-surface/fingerprint`, `etp6/MANIFEST`.
The 23 INCONSISTENT still include `etp-t9/DEPENDENCIES` (re-pin `8e4daa883` declared `46073ce9…`; `recorded_at_commit=26c127262` holds `d41a740f…`).

## B. Docs gate — red, not green

`docs_consistency.py` at `4cba1f2e4` exits **1** (`instrument-controls-baseline` only). Pre-edit residual is **exactly 2 new findings, one edge**: `evidence/a13/ARTEFACT.json -> evidence/etp-t12/RUN.json` (consumer-cascade and its digest/receipt-overshoot view), declared `e199607d…` vs actual `5a0312c8…`. The four `etp6/MANIFEST`→tool overshoots from `52cba1ea5` are gone after refreeze `ce49eab34`.
Post-edit tree (this receipt's doc edits): **7 new findings** = the A13 pair + one `etp6/MANIFEST -> docs/…` per edited doc — the documented re-dirtying (`MANIFEST-CYCLE-RESOLUTION` §G) that `--refreeze` run last repairs. Nothing baselined; peak RSS 263,581,696 B; cgroup 285,581,312 B; `oom_kill 0`.

## C. Statuses changed (evidence-based only)

`REL-01` OPEN → **BLOCKED** (CT gate needs a build/court; the split claim is record-level only and 0.0.65 is not reconstructible). `REL-02/03/04` stay PARTIAL (partial evidence exists) with their build/network/authority-binary blockers recorded. `CONS-02` stays PARTIAL with the gate text corrected to the A13 pair. `CONS-03`, `PROMO-01..04` stay BLOCKED with exact steps.
Ledger: **DONE 107 / OPEN 34 / PARTIAL 4 / CLOSED 4 / NOT_RUN 3 / BLOCKED 9** (161).

## D. Remaining blockers and the exact step that unblocks each

- `A13`: rebuild `artifacts/phase2/install/lib/libcrypto.so.3` to `fd25cc9e…` (16,863,992 B; disk `0ba5490f…`, 17,352,848 B) → `python3 evidence/a13/build_evidence.py --out evidence/a13` → re-emit **A13 → A16 → A11 → A19** → `--refreeze` last.
- `REL-01`: run the CT gate at the candidate in a build/court venue.
- `REL-02`: link `nmh`/`partclone`, adjudicate `xilinx-bootgen`, re-run `downstream_p1000_run.py --measure` then `downstream_reconciliation.py --measure` (~2 h 9 m, 8 GiB).
- `REL-03`: fetch the pinned authority binaries (network) and run the curl/OpenSSH courts.
- `REL-04`: build the split pair and run the single-ownership/split-DSO witness audit.
- `CONS-03`: run the PFP harness vs OpenSSL/rustls/AWS-LC/BoringSSL in a build venue.
- `PROMO-01`: two crate builds + link + L4/L7 (change set in `rt-split/DEFAULT-BUILD-RECEIPT.md`).
- `PROMO-02`: export a crates.io token; the environment has none.
- `PROMO-03`: PR #104 is open with red CI — **do not merge**.
- `PROMO-04`: docs consistency is red only for the A13 build; the courts job needs Docker.

## E. Validation and NOT_RUN

`json.load` parses `docs/CHECKPOINT.json` and `docs/TODO-LEDGER.json`; JSON `summary` equals the item recount (161 items). `docs_consistency.ledger_findings` → `failures=[]`, one note (2 curated aliases `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`). No gate is claimed green.
NOT_RUN: Rust build/fmt/clippy/test, courts, CT execution, performance, split build/link, full unittest discovery, A13 re-emission. Diff bound: the three docs, both ledgers, this receipt.
