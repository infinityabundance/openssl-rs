# Handoff — 2026-12-01, Campaign A/B/E checkpoint

Written by a bounded adjudication subagent that did not author the Campaign A or
Campaign B increments. It records what is closed and must not be reopened, what
is open with its exact blocker, the memory-cap derivation that makes a build
inadmissible right now, the verbatim brief for the next admissible build window,
and the commit process note.

Machine-readable state is `docs/CHECKPOINT.json` (`python3 -m json.tool` exits 0;
it carries `parallel_campaigns` with four entries, 18 `completed_claims`, and an
unchanged `next_task` with its `blocked_by`). This file is the prose half, per
AGENTS.md §25.5.

Nothing here claims a build, test, benchmark, `fmt` or `clippy` run. No `src/`
file was modified. No commit or push was made.

---

## Naming disambiguation (read this first)

`docs/CAMPAIGN-E/` — created by this checkpoint — is **Campaign E, the synthetic
cryptanalytic incident rehearsal**. It is *not* the pre-existing queued line in
`docs/CHECKPOINT.json` `then`, which reads "Campaign E: compact reproduction
entry point, external host, licensed standards, remaining instrument-absent
classes". That queued line is a different, older strand; it is untouched,
unnumbered here and not claimed. A resuming session should treat
`docs/CAMPAIGN-E/RECEIPT.md` as the authoritative description of the directory
and should not merge the two.

---

## Closed — do not reopen

### Campaign A — research admission

- `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` and `docs/CAMPAIGN-A/sources.json`
  are the settled admission record. Do not re-fetch, re-summarise or reconstruct
  it.
- Standards: FIPS 203/204/205, SP 800-227, RFC 9954, RFC 10024, RFC 10073,
  RFC 9909 VERIFIED; CSWP 39 exists but its `-upd1` revision is UNVERIFIED;
  ISO/IEC 18033-2 Amd 2 BLOCKED (Cloudflare 403).
- No numeric security data is admitted anywhere in Campaign A, and none may be
  introduced by later work.

### Campaign B — assumption graph, extended to the classical and hybrid surface

- `docs/CAMPAIGN-B/{assumptions.json, ASSUMPTION-GRAPH.md, validate.py,
  impact.py, validate.log}` is the validated extended increment: **19
  assumptions / 19 edges / 29 mechanisms / 39 properties / 13 obligations /
  5 consumers / 14 sources, 0 violations, RESULT: PASS**, exit 0.
- **Identity caveat (§22).** The extension is **uncommitted in the working tree**
  at the time of this checkpoint. `HEAD cef80ea7f` still carries the first
  increment (13 / 16 / 18 / 24 / 8); `assumptions.json` (SHA-256
  `796ad9e3…9d7d1e10`), `validate.py`, `validate.log`, `ASSUMPTION-GRAPH.md` and
  `impact-MODULE_LWE.log` all show as modified, and `impact-EC_DLOG.log` and
  `impact-all.log` are untracked additions. Every count and control above is
  bound to those bytes, not to `cef80ea7f`. The orchestrator's commit preserves
  them; any edit to the graph after this point invalidates this adjudication and
  requires a re-run rather than a re-quote.
- Independently re-adjudicated at `cef80ea7f` by an agent that did not write it:
  the committed `validate.log` is reproduced exactly.
- Negative control confirmed: a copy with a dangling `evidence_ref` **and** a
  numeric `bits` field exits 1 and names both violations
  (`dangling evidence_ref 'docs/CAMPAIGN-B/DOES-NOT-EXIST.md'`, `forbidden
  numeric security field 'bits' = 128`). The numeric rejection is a recursive
  walk over every dict and list at any depth.
- The `/tmp` clean-copy residual is fixed: a clean copy outside the repository,
  run with `--repo-root .`, exits 0. Repo-relative references no longer depend
  on where the graph file lives.
- New surface added by this increment: classical `AES_128_GCM`, `AES_256_GCM`,
  `X25519`, `P256_ECDH`, `P256_ECDSA`, `RSA_2048`, `RSA_3072`, and four hybrid
  KEM nodes `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`. Each hybrid carries a `surviving_component_model`
  (concatenation OR combiner) recorded as **stated, not verified**; propagation
  still flags the hybrid when either component weakens, which is conservative
  and deliberate.
- Every obligation remains `OPEN` or `UNVERIFIED`. No mechanism graduated.

### Campaign E — synthetic cryptanalytic incident rehearsal

- `docs/CAMPAIGN-E/{incidents.json, rehearse.py, rehearsal.log, canary.log,
  RECEIPT.md}`. Eight synthetic real-category events plus one canary, over the
  Campaign B graph: asymptotic lattice (ASYMPTOTIC_ONLY), parameter-specific
  (PARAMETER_SPECIFIC), family compromise (FAMILY_COMPROMISE), weakened SHA-2
  collision resistance, provider AEAD IV-handling defect (IMPLEMENTATION_DEFECT),
  defective randomness (RANDOMNESS_DEFECT), compiler side-channel regression
  (SIDE_CHANNEL_REGRESSION), invalidated IND-CCA reduction (PROOF_INVALIDATION),
  and the canary.
- `--all` exits 0 and `--incident SYN-2026-009` (the canary) exits 0.
- **The canary asserts ZERO.** `AFFECTED: 0` and the complete unaffected set
  enumerated — 29 mechanisms / 13 obligations / 5 consumers / 19 assumptions.
  A tool returning nothing would be indistinguishable from a correct zero, so
  the enumeration is the control.
- Authored-versus-derived `EVIDENCE_CROSSCHECK: MATCH` for all nine events. The
  check earned its place: it caught a genuine omission in the first authoring of
  `SYN-2026-007` (two obligations that name ML-KEM were missing).
- Deterministic: two `--all` runs are byte-identical. Unknown incident id exits
  2; unknown trigger, obligation or scope exits 3.
- Campaign E inherits the same identity caveat: it was rehearsed against the
  working-tree graph (`796ad9e3…9d7d1e10`), so its reports bind to that digest and
  not to `cef80ea7f`. If the graph is edited, `rehearse.py --all` must be re-run
  and both logs regenerated before any of these counts may be quoted again.
- The substantive finding: for any Module-LWE event the runnable *signature*
  migration path is SLH-DSA (twelve hash-based mechanisms, a genuinely diverse
  family), but **no mathematically diverse KEM is implemented** — the report
  prints "no mathematically diverse KEM implemented; FrodoKEM/HQC are P1 and
  NOT admitted", and notes that a classical-only ECDH substitution restores
  interoperability, not post-quantum confidentiality.
- Recorded limits rather than smoothed: the graph cannot express parameter
  specificity (one `MODULE_LWE` node), `ENTROPY` has no direct property citation
  so its entire effect is indirect, and property names are graph-local
  (`CONFIDENTIALITY` means public-key encryption for RSA and symmetric
  encryption for AES).
- It is `SYNTHETIC` and `SEGREGATED`: no real vulnerability is asserted, no
  cryptanalysis was performed, nothing links into the crate, and no obligation
  state changed.

---

## Open — with the exact blocker

| item | blocker |
|---|---|
| Campaign A: paper PDF text | **BLOCKED.** The primary paper URL returns only a GitHub blob-viewer shell (`BLOCKED:no-extractable-text`). The theorem statement, abstract and limitations section were not retrieved and must not be reconstructed from memory or from secondary summaries. |
| Campaign A: Lean / nanoda replay | **NOT_RUN.** Requires a measured, court-capped toolchain execution; no replay has been performed. The README claim that the development was checked in the Lean kernel and in nanoda is a claim, not an observed result. |
| Campaign A: independent review | **NOT_RUN.** The record is self-adjudicated only. |
| Campaign B: PQ assurance obligations | All 13 obligations are `OPEN` or `UNVERIFIED`. The four `OPEN` ones are `MLKEM_IMPLICIT_REJECTION_CT`, `MLDSA_REJECTION_SAMPLING`, `MLDSA_RANDOMIZED_SIGNING`, `AES_GCM_IV_UNIQUENESS`. Establishing or refuting any of them requires executing code in a measured build window; documentation cannot discharge an obligation (§7). |
| Campaign E: assurance | **NOT_RUN for assurance, complete as a rehearsal.** The rehearsal names which obligations would need re-establishment for each modelled event. It cannot close them; Campaign E's own inputs are synthetic, so its output is a routing result, never security evidence about the binary. |
| `next_task`: split Increment 0/1 | **BLOCKED BY MEMORY.** Compiling and testing the two increments needs a court whose cap cannot be met at current host availability (derivation below). Status `NOT_RUN`, not `PASS`. |
| `next_task.then` "Campaign E" line | untouched and unclaimed; see the naming disambiguation above. |

`next_task` and its `blocked_by` are unchanged by this checkpoint. The split
increment remains the queued build task; the PQ-assurance brief below is the
other queued build task and both fit one window in the order given.

---

## The §24.4 cap derivation — why no build is admissible now

Measured immediately before writing this handoff with `free -g`:

- `available` = **9 GiB**, swap free **0**.

§24.4: `cap = min(4g, available − 8g)`, floor `2g`.

```
available − 8g = 9 − 8 = 1g
cap = min(4g, 1g) = 1g
1g < 2g   →   the floor is not met
```

**Therefore: no new court, no heavy command, no build, no test discovery, no
benchmark.** This is not a preference; §24.4 says a cap that cannot be
established means the command does not run, and §6.1 says a court started
without the cap variables set is a violation even if it happens to fit.

For the record, the measured peaks that will govern the next admissible window
(§6.1): the debug test profile peaks at **4.0 GiB at a 4 GiB cap**; a release
build with `debug = 2` peaked at **3.56 GiB** (cgroup `memory.peak`
3,822,895,104 B) and at **2.69 GiB** (`memory.peak` 2,889,674,752 B) on a later
rebuild, so that profile takes the 12 GiB measured-profile headroom. At these
peaks a 4 GiB cap plus 12 GiB headroom requires `available ≥ 16 GiB`; with 9 GiB
available nothing builds.

Two independent failure mechanisms must be reported separately when a window
does open: cgroup OOM and `RLIMIT_DATA` exhaustion. A workload can abort against
`RLIMIT_DATA` while the cgroup is nowhere near full, and that distinction must
be recorded rather than reported as an OOM.

---

## Next brief — verbatim, for the next admissible build window

> **Obligation `CAMPAIGN-B-PQ-ASSURANCE-BUILD-WINDOW`.** Close the post-quantum
> assurances that require executing code. At minimum `MLKEM_IMPLICIT_REJECTION_CT`
> (OPEN), `MLDSA_REJECTION_SAMPLING` (OPEN), `MLDSA_RANDOMIZED_SIGNING` (OPEN)
> and `AES_GCM_IV_UNIQUENESS` (OPEN), then attempt `SLHDSA_ADDRESS_DOMAIN`,
> `NTT_CORRECTNESS`, `HASH_PRIMITIVE_BINDING` and `ENTROPY_SOURCE_AUDIT`
> (UNVERIFIED), as recorded in `docs/CAMPAIGN-B/assumptions.json`. Where a
> window cannot reach an obligation, record it `NOT_RUN` with the reason; do not
> relax the obligation to fit the window.
>
> **Acceptance criteria**
> 1. Every claimed result is an independent test (or an explicitly labelled
>    `NOT_RUN` with its reason) bound to the exact source candidate commit and
>    to the digest of the binary that actually ran (§22).
> 2. `MLKEM_IMPLICIT_REJECTION_CT`: the constant-time discipline of the
>    implicit-rejection path is checked by a leakage/δ test (ctgrind or dudect)
>    or a documented equivalent; a source-only claim is **not** acceptable
>    (§5.2, §11). State the target arch, compiler version, feature dispatch and
>    build profile measured; never claim constant time from source inspection.
> 3. `MLDSA_REJECTION_SAMPLING`: the rejection-sampling distribution and loop
>    bound are exercised against malformed inputs, with a negative control that
>    fails if the property is assumed rather than checked.
> 4. `MLDSA_RANDOMIZED_SIGNING`: the randomised-signing path is exercised with a
>    controlled source, and the test distinguishes it from deterministic signing.
> 5. `AES_GCM_IV_UNIQUENESS`: fixed-IV/nonce-reuse behaviour is tested at the
>    provider boundary, including the failure path, and the test states what it
>    did not cover.
> 6. `SLHDSA_ADDRESS_DOMAIN`: address-type domain separation among WOTS, FORS,
>    XMSS and the hypertree is exercised across all twelve SLH-DSA parameter
>    sets, describing coverage and non-coverage.
> 7. Update `docs/CAMPAIGN-B/assumptions.json` obligation `state` **only** where
>    evidence establishes it; otherwise leave the state and record the result.
>    Add no numeric security data. Do not graduate any mechanism to
>    `SAFETY_DISCHARGED` or `SAFE_COMPATIBLE` on unit tests alone (§7).
> 8. Cross-check each closed obligation against the events in
>    `docs/CAMPAIGN-E/incidents.json` that name it, and record which rehearsal
>    events would have to be re-run if the obligation's evidence later changes.
>    A rehearsal result is routing, not evidence; do not cite it as support.
> 9. Re-run `python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json`
>    (must stay PASS), `python3 docs/CAMPAIGN-E/rehearse.py --all` (must exit 0
>    with `EVIDENCE_CROSSCHECK: MATCH` throughout) and
>    `python3 -m json.tool docs/CHECKPOINT.json` (must parse). Record `fmt`,
>    `clippy --all-targets -- -D warnings` and the library tests with their
>    actual output; mark every unrun gate `NOT_RUN`.
> 10. Record observed peak RSS, cgroup `memory.peak`, the cgroup cap and host
>     reserve as four distinct quantities, with `RLIMIT_DATA` outcomes separate.
>
> **Memory cap (§24.4), to be measured immediately before the run**
> - `cap = min(4g, available − 8g)`, floor `2g`.
> - If `available − 8g < 2g`, **no court and no heavy command**; the task stays
>   `NOT_RUN`.
> - Run one heavy command at a time inside `docker/openssl-rs-court.sh` with
>   `CARGO_BUILD_JOBS=4`; test with `--test-threads=4` or an exact test name.
> - Check `free -g` and `docker ps` first; never build into a RAM-backed tmpfs.
> - At the time this brief was written, `available` was **9 GiB with swap free
>   0**, so `available − 8g = 1g < 2g` and no build was admissible; the brief is
>   queued, not run.

---

## Process note — commits

Commit messages containing backticks are evaluated by the shell when passed via
`git commit -m`, which has already cost re-made commits in this campaign. Write
the message to a file and commit with `git commit -F COMMIT_MSG.txt`; never
inline backticks in `-m`.

Only the orchestrator commits and pushes. Subagents return a report; the
orchestrator owns the transport step, the ledger update and the merge.

---

## Where to resume

1. Read `AGENTS.md` (§§6, 6.1, 7, 14, 22, 24, 25) before anything else.
2. Read `docs/CHECKPOINT.json` for machine-readable state:
   `parallel_campaigns` (Campaign A, Campaign B first increment, Campaign B
   extension, Campaign E), `completed_claims` (18 entries),
   `next_task` / `next_task.blocked_by`, and `active_obligation`.
3. Read this file for the narrative and the verbatim brief.
4. If `free -g` reports `available − 8g ≥ 2g`, the build window is open and the
   brief above is the work. If it does not, nothing compiles and the correct
   action is documentation, analysis or rehearsal only — never a court started
   without its cap.
