# HANDOFF — 2026-12-02 — context limit reached; resume OpenSSH/curl SAFE_COMPATIBLE

Status: **CONTEXT INCIDENT** (AGENTS.md §25.1: a `spawn_agent` call failed with a
payload/context-length error). Per §25.2, dispatch stops here and state is
persisted. This is a platform limit, not a decision to abandon work.

## Exact state

- Branch: `integrate/pq-repairs`, pushed at **`688133407`**.
- The tracked backlog is **`docs/TODO-LEDGER.md` / `docs/TODO-LEDGER.json`** (39 items,
  statuses + evidence + next action). Use it as the single source of truth.
- Memory: host `available` ~30 GiB, swap free ~36 GiB. No host OOM. The P1000
  re-measurement ran in a bounded 8 GiB court (`oom=0 oom_kill=0`, peak at cap) and
  the court was torn down.

## Closed in this window (do not reopen)

- **Source repairs**, all merged and full-gate green on the integrated head
  (`2689 passed / 0 failed / 56 ignored`, fmt/clippy clean at the 4 GiB cap):
  - ML-DSA signing entropy cleansed by ownership on **every** exit path, with a
    failing-`RAND_METHOD` canary test that fails before / passes after.
  - `ssl` shipped unsafe sites **3739 → 3668** by mechanism (safe `raise_ssl`,
    borrowed handshake-type reader), bound unchanged at 3735.
  - ML-KEM implicit rejection pinned to `SHAKE256(z‖c)` plus a **cross-language**
    vector: Rust reproduces the reference `K` and `J(z‖c')` byte-for-byte.
  - Assumption-graph semantics: `ASSUMED_HARD`, six explicit edge relations,
    relation-aware impact, 29 DECLARED / 0 WITNESSED.
- **CI callback inventory** rebound correctly: OpenSSH 9.9p1 rebuilt to the exact
  recorded artifact `c7fe11e1…`; census/closure `b87` bound to the head; gate
  `pass: true`, `SOURCE_UNCHANGED`, `unresolved 0`. The 268 MB raw clippy JSONL is
  derived and deliberately not committed.
- **Phase 18** and **Phase 20** strata: evidence regenerated at this head; pass.
- **Phase 25** strata: `COURTS.json` written, **22/22 pass** (fixed a `NotDriven`
  bug, a 563-commit-stale census, and a re-canonicalisation memory bug).
- **Phase 24**: candidate-freeze and P1000 re-measured; `RT-CANDIDATE-FREEZE` now
  passes. Stratum is **17/19**.

## Open, with exact blockers (from TODO-LEDGER)

1. `CI-STRATUM-PHASE24` — two **genuine** findings, not stale evidence:
   - `DOWNSTREAM-1000-SEAL`: 3 real `DROP_IN_FAIL` of 226 — `nmh` (configure fail,
     base L4 → candidate L1), `partclone` (torrent SHA-1 mismatch),
     `xilinx-bootgen` (fixture unsigned). Cannot pass without fixing those or
     correcting the seal claim honestly.
   - `RT-BLOCKER-REMEDIATION`: the historical `still-blocked:libssh` /
     `missing_tool:cmake` claim is contradicted by the pinned-cmake venue seam
     (`29a5816d8`); needs SEAL adjudication, not a hash edit.
2. `CI-PROMOTE` — PR #104 is `staging` → `main` and red; `integrate/pq-repairs`
   is **not** yet in `staging`/`main`. Promote only after the required workflow is
   green; do not bypass protection.
3. `DS-SAFECOMPAT-OPENSSH`, `DS-SAFECOMPAT-CURL` — **the user's top priority**:
   previously established, now zero. Need the exact regression (FRC-5 closure,
   FRC-6 `NO_PATH`, ACVP/CT) and consumer courts re-run at the current candidate.
4. `DS-COUNT-200` — downstream L7 count still 167/1000; the P1000 run recorded
   PASS 203 / measurable 226, but the seal's 3 genuine failures block an honest
   count update until adjudicated.
5. Runtime split (`RT-SPLIT-0/1`, `RT-ALLOC`), hybrid TLS implementation
   (`TLS-HYBRID-IMPL`), PQ leakage court (`PQ-MLKEM-LEAKAGE`), 768/1024 vectors,
   SLH-DSA randomized signing, FrodoKEM/HQC (blocked on normative text), formal
   Lean replay, CBOM schema/deps, quarantine validation — all in the ledger.

## Verbatim next brief (dispatch as one subagent in a fresh thread)

> Restore OpenSSH and curl `SAFE_COMPATIBLE` evidence at `integrate/pq-repairs`
> (`688133407`). Read `AGENTS.md` (§7 graduation, §8 three axes, §22 identity) and
> `docs/TODO-LEDGER.md` items `DS-SAFECOMPAT-OPENSSH`, `DS-SAFECOMPAT-CURL`,
> `DS-COUNT-200`. Locate the graduation records (grep `SAFE_COMPATIBLE`,
> `FRC-5`, `FRC-6`, `NO_PATH`, `openssh`, `curl` under `docs/`, `evidence/`,
> `forensics/`, `courts/`). Determine whether FRC-6 `NO_PATH` is a stale evidence
> binding (fix it) or a genuine missing test (do not fabricate). Run the OpenSSH
> and curl consumer courts at the current candidate, capture negotiated/actual
> execution witnesses and artifact hashes, and re-bind the evidence to the exact
> candidate if the courts pass. Report the exact outstanding FRC-5 obligations if
> `SAFE_COMPATIBLE` cannot be claimed, and do not claim it unless §7 is met.
> Determine whether the P1000 PASS 203 legitimately updates the L7 count from
> 167/1000; update the atlas only with real evidence and state the governing rule.
> Update `docs/TODO-LEDGER.{md,json}`. Use a bounded court (≤8 GiB if 4 GiB fails
> with RLIMIT/MemoryError, recording the deviation); one heavy command at a time;
> no commit/push.

## Process notes that already cost time

- Builder commands need `PATH=/usr/local/cargo/bin:$PATH` inside the court.
- The court launcher is not executable; invoke via `sh docker/openssl-rs-court.sh`.
- A 4 GiB court is too small for the release/`debug=2` profile and the P1000
  workload; use ≤8 GiB with ≥20 GiB host reserve and record the deviation until
  the unified resource-contained court exists.
- Do not commit derived files >100 MB (e.g. raw clippy JSONL); commit the derived
  census/closure, not the JSONL.
- The quarantined `forensics/reference/mldsa_sig_ref.py` + `vectors/` remain
  untracked and unverified; do not cite or delete them.
