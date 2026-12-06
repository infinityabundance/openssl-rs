# Handoff — 2026-12-01, Campaign A/B checkpoint

Written by a bounded adjudication-and-checkpoint subagent (not the author of the
Campaign A/B increments). It records what is closed, what is open with its exact
blocker, and the verbatim next brief for the next admissible build window.

Machine-readable state is `docs/CHECKPOINT.json` (parse-checked with
`python3 -m json.tool`; it carries `parallel_campaigns`,
`completed_claims`, `active_obligation.build_window_obligation` and
`next_task.blocked_by`). This file is the prose half.

Do not commit or push from this checkpoint unless the orchestrator owns the
transport step. Nothing here claims a build, test or benchmark was run.

---

## Closed — do not reopen

### Campaign A — research admission

- `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` and
  `docs/CAMPAIGN-A/sources.json` record the research-admission result. This is
  the settled state of the admission step; do not re-fetch or re-summarise it.
- Standards checks are recorded: FIPS 203/204/205, SP 800-227, RFC 9954,
  RFC 10024, RFC 10073, RFC 9909 VERIFIED; CSWP 39 exists, its `-upd1` revision
  UNVERIFIED; ISO/IEC 18033-2 Amd 2 BLOCKED (Cloudflare 403).
- No numeric security data is admitted anywhere in Campaign A.

### Campaign B — assumption-graph skeleton (first increment)

- `docs/CAMPAIGN-B/assumptions.json`, `ASSUMPTION-GRAPH.md`, `validate.py`,
  `impact.py` are the validated first increment. Any change to the schema or the
  graph is a new increment, not a reopening of this one.
- Independently re-verified counts (committed `validate.log` reproduced exactly):
  **13 assumptions / 16 assumption_edges / 18 mechanisms / 24 properties /
  8 obligations / 5 consumers / 7 sources, 0 violations, RESULT: PASS.**
- `impact.py --assumption MODULE_LWE` reproduces `impact-MODULE_LWE.log` exactly:
  2 transitive assumptions, 6 transitive properties, 6 affected mechanisms,
  6 affected obligations, 3 affected consumers, and **12 SLH-DSA mechanisms
  unaffected** (plus 2 SLH-DSA obligations unaffected).
- Negative control confirmed: injecting a dangling `evidence_ref` and a numeric
  `security_level` makes `validate.py` exit nonzero and names both violations.
  `validate.py`'s numeric rejection is a genuine recursive walk
  (`scan_numeric_keys`) over every dict and list at any depth, rejecting numeric
  (int/float, non-bool) values under keys `probability`, `bits`, `confidence`,
  `security_level`, `bit_security`.
- Every obligation remains `OPEN` or `UNVERIFIED`; no mechanism graduated.

---

## Open — with the exact blocker

| item | blocker |
|---|---|
| Campaign A: paper PDF text | BLOCKED: the primary paper URL returns only a GitHub blob-viewer shell (`BLOCKED:no-extractable-text`). The theorem statement, abstract and limitations section were **not** retrieved and must not be reconstructed from memory. |
| Campaign A: Lean / nanoda replay | NOT_RUN. Requires a measured, court-capped toolchain run; no replay has been executed. |
| Campaign A: independent review | NOT_RUN. The record is self-adjudicated only. |
| Campaign B: PQ assurance obligations | `MLKEM_IMPLICIT_REJECTION_CT` OPEN, `MLDSA_REJECTION_SAMPLING` OPEN, `SLHDSA_ADDRESS_DOMAIN` UNVERIFIED (and `NTT_CORRECTNESS`, `SLHDSA_HASH_DISPATCH`, `HASH_PRIMITIVE_BINDING`, `ENTROPY_SOURCE_AUDIT` UNVERIFIED). All require executing code to establish. |
| `next_task`: split Increment 0/1 | BLOCKED BY MEMORY. Compiling/testing needs a court whose cap cannot be met at the current host availability (see below). Status NOT_RUN, not PASS. |

The split-increment task itself (`next_task` in `docs/CHECKPOINT.json`) is
unchanged; a `blocked_by` field was added that states the build is required and
not admissible now.

---

## Next brief — verbatim, for the next admissible build window

> **Obligation `CAMPAIGN-B-PQ-ASSURANCE-BUILD-WINDOW`.** Close three Campaign-B
> post-quantum assurances with independent tests: `MLKEM_IMPLICIT_REJECTION_CT`
> (currently OPEN), `MLDSA_REJECTION_SAMPLING` (currently OPEN) and
> `SLHDSA_ADDRESS_DOMAIN` (currently UNVERIFIED), as recorded in
> `docs/CAMPAIGN-B/assumptions.json`. These are the reachability-backed PQ
> obligations whose spec properties cannot be established without running code.
>
> **Acceptance criteria**
> 1. For each of the three obligations, an independent test (or, where a test
>    cannot establish the property, an explicitly labelled `NOT_RUN` with the
>    reason) is bound to the exact source candidate commit.
> 2. `MLKEM_IMPLICIT_REJECTION_CT`: the constant-time discipline of the
>    implicit-rejection path is checked by a leakage/δ test or a documented
>    equivalent; a source-only claim is **not** acceptable (§5.2, §11).
> 3. `MLDSA_REJECTION_SAMPLING`: the rejection-sampling distribution/loop-bound
>    property is exercised against malformed inputs, with a negative control
>    that would fail if the property were assumed rather than checked.
> 4. `SLHDSA_ADDRESS_DOMAIN`: the address-type domain separation between
>    WOTS/FORS/XMSS/hypertree is exercised across the twelve SLH-DSA parameter
>    sets, with a description of what was and was not covered.
> 5. Update `docs/CAMPAIGN-B/assumptions.json` obligation `state` **only** where
>    evidence actually establishes it; otherwise leave the state and record the
>    result. Do not invent numeric security data. Do not graduate any mechanism
>    to `SAFETY_DISCHARGED` / `SAFE_COMPATIBLE` on unit tests alone.
> 6. Re-run `python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json`
>    (must stay PASS) and `python3 -m json.tool docs/CHECKPOINT.json` (must
>    parse). Record `fmt`, `clippy -D warnings` and library tests with actual
>    output; mark every unrun gate `NOT_RUN`.
> 7. Record observed peak RSS, cgroup `memory.peak`, cgroup cap and host reserve
>    as four distinct quantities; state `RLIMIT_DATA` outcomes separately.
>
> **Memory cap (§24.4), to be measured immediately before the run**
> - `cap = min(4g, available - 8g)`, floor `2g`.
> - If `available - 8g < 2g`, **no court and no heavy command**; the task stays
>   NOT_RUN.
> - Run one heavy command at a time in `docker/openssl-rs-court.sh` with
>   `CARGO_BUILD_JOBS=4`; test with `--test-threads=4` or an exact test name.
> - Measured on record: the debug test profile peaks at **4.0 GiB at a 4 GiB
>   cap** (§6.1). Do not build into a RAM-backed tmpfs.
> - At the checkpoint writing, host `available` was **~9 GiB with swap free 0**,
>   so `available - 8g = 1g < 2g` and no build was admissible; this brief is
>   therefore queued, not run.

---

## Process note

Commit messages containing backticks are evaluated by the shell when passed via
`git commit -m`, which has already cost re-made commits. Write the message to a
file (e.g. `COMMIT_MSG.txt`) and use `git commit -F COMMIT_MSG.txt`; never inline
backticks in `-m`.

Point any resuming session at `docs/CHECKPOINT.json` for the machine-readable
state (`parallel_campaigns`, `completed_claims`,
`active_obligation.build_window_obligation`, `next_task.blocked_by`). This prose
file is the narrative companion, per AGENTS.md §25.5.
