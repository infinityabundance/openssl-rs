# Session TODO — 2026-12-12

Derived from every item in the 10–12 December assessments. Work is executed one
subagent at a time (AGENTS.md §6, §25); the orchestrator only commits/pushes.
Each item states its acceptance evidence. `PASS`/`DONE` is never recorded from a
prediction.

**Frozen source for the final closure verdicts: `b424983b8b84939de5013491ed414ccc3f59e738`**
(the source with the public-only P-256 policy and the retention fix). The
frozen-source closure is adjudicated in `docs/CLOSURE-FINAL-2026-12-13.md`:
neither OpenSSH (run 49041028000) nor curl (run 49041030826) is `SAFE_COMPATIBLE`
(34 / 33 failing exclusions respectively).

## A. OpenSSH SAFE_COMPATIBLE (P0 — highest-value milestone)

- [x] **A1 DWARF inline attribution — fix `DW_AT_specification` traversal.**
      DONE `95b23deb6`: bounded, cycle-guarded spec walk; 408,775/408,775
      attributed on the retained sidecar (was 333,715), 13,354 crate instances
      recovered; 5 new controls; receipt `docs/LIMIT-0001-DWARF-SPEC-CHAIN-2026-12-12.md`.
      `consumer_closure.py` (~656–690) refuses an instance whose abstract origin
      has no `DW_AT_decl_file` instead of following the one
      `DW_AT_specification` hop to the file. Expected: 75,060 unattributed →
      0; ~13,354 of them crate `src/…`. Rename the incorrect
      `unresolvable_file_index` label. Negative control: a spec chain with no
      file anywhere must still refuse. Accept: unit test + real-binary rerun.
- [x] **A2 Ingest debug-split closure run** — 48946062340 cancelled as
      superseded (it predated the A1 fix); re-dispatched at `82031234c` as
      **48947609141**. Awaiting result.
- [x] **A3 LIMIT-0001 passes by attribution** (not by admission) once A1 lands;
      re-run closure and record the row.
      DONE: run **48962491254** (`58a66d890`) — `EX-OPENSSH-LIMIT-0001` is
      absent from `closure_discipline.failing_ids`; `analysis-limit-omissions`
      is 3 rows / 2 passing / 0 failing / 1 non-claim (`LIMIT-0003`); inlined
      attribution is **398,757/398,757** with **0 unattributed**. Recorded in
      `docs/CLOSURE-OPENSSH-RUN-48962491254.md`.
- [x] **A4 Analysis read-set witness** — DONE `71ab24627`: `ReadSetRecorder`
      streams `{path,size,sha256}` per input, domain-separated root, candidate
      binding against installed+inventory digests; incomplete/extra/unbound
      refuses; 14 targeted controls, 137 tests OK. Real-run confirmation
      pending (curl closure dispatched).
- [x] **A5 Coverage verifier: exact set equality, not digest+count.**
      ALREADY PRESENT (`5a07dc541`, refined `8fcdacafd`): on-disk SQLite
      distinct-identity index, two-way `EXCEPT` against an independently
      derived population (edge sidecar filtered by the digest-checked reachable
      ledger), candidate binding, malformed refusal; 4 mutation controls +
      positive; 123 tests OK. Honest residual: the expected set is independent
      of the shards but not of the producer (same `EdgeRecordStream` pass).
      Mutation controls: duplicate site identities, omitted-and-replaced
      records, malformed records, other-candidate records. Bounded memory via
      on-disk uniqueness index / external sort.
- [x] **A6 Claim-impact statement for the residual may-bound non-claim**, and
      DONE `c75c78efe`: `_partition_failing` enforces exactly-one-account
      (overlap/omission/duplicate refuse); `exclusions_explained_by_declaration`
      is reported separately; `material_limit` non-claims block graduation;
      `docs/OPENSSH-CLAIM-IMPACT-2026-12-12.md`.
      resolve non-claim / failing-row double counting by deriving one from the
      other (limitation appears once, once only, as a named non-claim).
- [ ] **A7 Adjudicate: re-run OpenSSH closure to a final measured
      `exclusions_failing` and record `SAFE_COMPATIBLE` honestly** (only when
      all five recorded conditions hold).
      **STATUS (2026-12-12, later — re-run 48994945569 at `6838a666f`): still
      does NOT graduate.** Fixed image-derived resolver. `exclusions_failing`
      **3** (down from 35), all three pre-existing libcrypto `materialised`/
      `reg-top` sites `0x1a01b4` / `0x1a521f` / `0x1a533e` (prior ids
      0101/0152/0153; site-level: 29 of the prior 35 now contract-bounded, 3
      absent from the residual population, 3 still `materialised`; no new
      failing site). `verdict.state` **ACCEPTED**, `safe_compatible` **false**,
      failing condition `no_failing_exclusions` (`observed: 3`); all other
      conditions true; 5/5 production obligations `DISCHARGED`, 0/0
      BLOCKED/UNKNOWN. Attribution 404,504/404,504 (0 unattributed); read-set
      complete (`all_match: true`, `traced: false`); residual population 2,515
      (3 shards, 1000+1000+515); verifier re-run **`NOT_RUN`** (python admission:
      `available` 9 GiB ⇒ cap 1 GiB < 2 GiB floor). **Sampling caveat (G11)
      still open**: `exclusions_failing` is over the embedded 200-row prefix
      (`residual_sites_bound: TRUNCATED_BOUNDED`, omitted 2,315;
      `exclusion_population` absent), so the figure is not population-wide.
      Ledger `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**. Receipt:
      `docs/CLOSURE-OPENSSH-RUN-48994945569.md`.
      *Prior frozen run (a34bc679b, 48986414219): 35 failing — preserved below.*
      **STATUS (2026-12-12): frozen-source v2 re-run does NOT graduate.**
      *Frozen-source adjudication (authoritative for `a34bc679b`):* run
      **48986414219** (workflow `split-build`, head **`a34bc679b`**, contains the
      `strndup`/`memdup` change `a3276c0c6`; `closure=true`,
      `closure_discipline` debug=split, `l4_l7=false`) — `verdict.state`
      **ACCEPTED**, `refusals []`, 5/5 production obligations `DISCHARGED`,
      `BLOCKED`/`UNKNOWN` 0/0, but **`verdict.safe_compatible` false**:
      `exclusions_failing` **35 of 246** (all `EX-OPENSSH-RESID-*`,
      `unresolved-indirect-sites`), so the single failing condition is
      `no_failing_exclusions` (`observed: 35`). Attribution
      404,504/404,504 (0 unattributed); read-set complete (`all_match: true`,
      `traced: false`); residual-site index independently re-verified
      **`verified: true`** (2,518/2,518 records, root `39c47e59…`, 3 shards, no
      `CD_RESIDUAL_INDEX_*` refusal). Identity verified against the retained
      artifacts: libcrypto `3b8c497c…f864`, libssl `a97e1475…2cf7`, analysed
      `ssh` `c87602e6…2a21`. **Not graduated**; ledger
      `DS-SAFECOMPAT-OPENSSH` stays `PARTIAL`. Receipt:
      `docs/CLOSURE-OPENSSH-RUN-48986414219.md`.
      **Tool-version delta (receipt-field only):** the tool at `a34bc679b`
      predates the `population_scope` field added at `012886e87` (not an ancestor
      of `a34bc679b`), so the receipt carries no `population_scope`; the re-run
      verifier differs from the `a34bc679b` tool only by that added scope block
      (77-line insertion), so this is a receipt-field delta, not a verification
      delta.
      *Interim v2 measurement (superseded; not the frozen identity):* run
      **48983022084** (head `1ad739e6c`, an **ancestor** of `a34bc679b`) was
      `safe_compatible` **true** with 0/246 failing and attribution
      405,073/405,073; it predates `a3276c0c6`, so the later frozen source
      **refutes** it rather than confirming it. Receipt:
      `docs/CLOSURE-OPENSSH-RUN-48983022084.md`.
      *DONE at run **48970797497*** (split-build, head `734ab3827`,
      `closure=true`, `closure_debug=split`, `l4_l7=false`): `verdict.state`
      **ACCEPTED**, `safe_compatible` **true**, `refusals []`,
      5/5 production obligations `DISCHARGED`, `BLOCKED`/`UNKNOWN` 0/0,
      `exclusions_failing` **0 of 246** (`failing_ids []`), attribution
      405,073/405,073 (0 unattributed), read-set complete (`all_match: true`).
      All five recorded conditions hold; the seven `reg-top`
      `EX-OPENSSH-RESID-*` rows that failed in `48962491254` are resolved by the
      resolver rules at `734ab3827`. Recorded **`SAFE_COMPATIBLE`** — a graduation
      **later refuted** (see A7's status line and the final closure records) — with the one
      named non-material non-claim `LIMIT-0003`; identity `libcrypto
      f334726806e5…` / `libssl ee88148ca1e3…` / `ssh 952a4a421734…`. Receipt
      cited, not committed: `docs/CLOSURE-OPENSSH-RUN-48970797497.md` (refused
      by verifier v2; not a current credential).
      *Superseded earlier measurement (preserved):* run 48962491254 (head
      `58a66d890`) was ACCEPTED with `safe_compatible` **false**,
      `exclusions_failing` 7 of 246 (all `EX-OPENSSH-RESID-*`, `reg-top`
      unresolved indirect sites); its single failing condition was
      `no_failing_exclusions` (`observed: 7`). Superseded `MemoryError` run:
      48955190539, fixed by streaming (`58a66d890`).
      **STATUS (2026-12-12 — population-wide exclusion bar, runs 49026130670 /
      49026133446 at `47dfc98b1`): still does NOT graduate.** OpenSSH
      (`ci/closure`, run **49026130670**) and curl (`ci/curl`, run
      **49026133446**), both SUCCESS at head **`47dfc98b1`** (the commit that
      computes the exclusion bar over the streamed population). `verdict.state`
      **ACCEPTED**, `safe_compatible` **false**; the single failing condition is
      `no_failing_exclusions` (`observed: 27`); all other conditions true.
      Population-wide counts, identical for both runs: `exclusion_population`
      **`streamed-population`**, `population_wide` **true**, `population_covered`
      **2,514**, `exclusions_passing_total` **2,447**, `exclusions_failing` =
      `exclusions_failing_total` **27**, `exclusions_scoped_total` **40**;
      invariant **2,447 + 27 + 40 = 2,514** (`exclusion_invariant_holds`
      **true**). The 27 are `method-store-callsite-caller` refutation admissions,
      all `RESID:libcrypto.so.3:*`. Attribution 404,504/404,504 (0 unattributed);
      read-set complete (`all_match: true`, `traced: false`, strace absent).
      **Expected `1,898 / 2,515` was NOT reproduced**: that is the prior
      frozen-build figure (run 48994945569, source `6838a666f`, `578 pass /
      1,898 fail / 39 scoped = 2,515`); at `47dfc98b1` the population is 2,514 and
      failing fell to **27**. Ledger `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**.
      Note the receipt's embedded `residual_sites` list is still a 200-row prefix
      (`TRUNCATED_BOUNDED`), but the *exclusion bar* is over the full streamed
      population. `47dfc98b1` predates the public-only P-256 policy
      `753430324`, so a final run at the frozen source `97faa8acf` is in progress
      (runs **49033307252** / **49033310136**). Receipt:
      `docs/CLOSURE-POPULATION-WIDE-2026-12-12.md`.
      **FINAL measured state (2026-12-13, frozen source `b424983b8` — the source
      with the public-only P-256 policy and the retention fix): still does NOT
      graduate.** OpenSSH (run **49041028000**, ref `ci/final-ssh`) and curl (run
      **49041030826**, ref `ci/final-curl`), both SUCCESS at head
      **`b424983b8b84939de5013491ed414ccc3f59e738`**. `verdict.state`
      **ACCEPTED**, `refusals []`, `safe_compatible` **false**; same single
      failing condition `no_failing_exclusions`. **Population-wide, the two runs
      now differ by one member:** OpenSSH (`exclusions_passing_total` **2,432** /
      `exclusions_failing` = `exclusions_failing_total` **34** /
      `exclusions_scoped_total` **40** = `population_covered` **2,506**); curl
      (2,432 / **33** / 40 = **2,505**). `exclusion_population`
      **`streamed-population`**, `population_wide` **true**,
      `exclusion_invariant_holds` **true** for both. All displayed failing ids
      are `RESID:libcrypto.so.3:*`; the 20-row prefixes share their first 12
      entries and diverge at index 12 (no full-set equality claimed). All other
      conditions true; 5/5 production obligations `DISCHARGED`, 0/0
      BLOCKED/UNKNOWN (`reachable_files` 653 OpenSSH / 666 curl). Attribution
      398,030/398,030 (0 unattributed); read-set complete (`all_match: true`,
      `traced: false`, `TRACE_NOT_RUN`), inputs 6/6 (OpenSSH) / 7/7 (curl).
      `population_scope: analysis-derived`, `completeness_proven: false` (G23
      non-claim retained). Ledger `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**.
      Receipt: `docs/CLOSURE-FINAL-2026-12-13.md`.

      **STATUS (2026-12-13 — final OpenSSH re-run `49053682790` at `5819ad05b`,
      ref `ci/final-ssh`): still does NOT graduate.** `verdict.state`
      **`ACCEPTED`**, `refusals []`, `safe_compatible` **false**; the single
      failing condition remains `no_failing_exclusions` (**observed 16**); the
      other four conditions true; 5/5 production obligations `DISCHARGED`, 0/0
      BLOCKED/UNKNOWN (`reachable_files` 650). Population-wide:
      `exclusion_population` **`streamed-population`**, `population_covered`
      **2,510** = `exclusions_passing_total` **2,453** + `exclusions_failing`
      **16** + `exclusions_scoped_total` **41**; `exclusion_invariant_holds`
      **true**; `exclusion_rows` 246. All 16 failing ids are
      `RESID:libcrypto.so.3:*` (first five identical to the curl `49053685252`
      run). Attribution 402,776/402,776 (0 unattributed), 293,159 ranges /
      1,220 files. **Read-set trace is `TRACE_UNDECLARED_ROOT`** (not a match):
      6/6 declared inputs matched (`not_opened`/`missing` 0), but **143
      undeclared opens** under the install prefix — 142 `include/openssl/*.h`
      plus the installed `lib/libssl.so.3`. **Retention guard exercised:**
      `RETENTION-openssh-49053682790.json`, `receipt_sha256 == recomputed_sha256`
      = `97717cbf…5a7bb166`, `ssh` present at 981,704 B and independently
      re-hashed to `97717cbf…5a7bb166` = `artifact_identity.sha256`. Ledger
      `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**. Receipt:
      `docs/CLOSURE-FINAL-2026-12-13.md` §S1–§S6.

## B. Contracts / memory safety (P0–P1)

- [ ] **B1 Finish the delegated-contract audit** — 459 of 532 delegated sites
      remain unverified. Prefer structurally eliminating adoption.
- [ ] **B2 Publish the refreshed census** (941 files; post-census delta
      re-derived) and reconcile ZERO_UNSAFE vs closure-zero-production.
- [ ] **B3 Fresh compiler-backed census at the freeze point**; confirm the
      undocumented-unsafe-function count is 0.

## C. Performance frontier (P1)

- [x] **C1 Re-confirm the P-256-specialised reduction negative** (1.28× slower,
      8,208 comparisons) is on record; REDC closed as a direction.
      Confirmed on record (`docs/P256-REDUCTION-NEGATIVE-2026-12-12.md`).
- [x] **C2 Fused CIOS / `mulx`+`adcx` carry-chain evaluation** — DONE
      `3e071f8d8`: multiply 23.949→16.354 ns (**−31.7%**), fixed-base `k·G`
      **−17.1%**, 100k-pair differential + KAT + forced-fallback controls;
      `docs/P256-FUSED-CIOS-2026-12-12.md`. Retained obligation: all-ones-limb
      inputs are outside the kernel domain (as the generic kernel).
- [x] **C3 Record CPU model + `vaes`/`vpclmulqdq`/`avx512f` on every benchmark
      run; report AES ratios per CPU class.** DONE `92a859100`: `cpu_identity`
      block (model, vendor, 10 flags, `cpu_class`, nproc), per-CPU-class AES
      with no averaging across classes, per-op peak RSS, seeded order,
      allowed-CPU affinity (honest `null`).
- [x] **C4 AVX-512 / AVX2+VAES AES-GCM kernel**: own CT gate entry + witnesses +
      forced-off fallback tests before any shipping claim.
      *Partly done:* the P-256 fused path now has declared CT subjects
      (`p256-fused-mul`, `p256-fused-mul-generic`) that fail closed until
      witnessed (`ab4469779`). No AES kernel was added; no claim made.
- [ ] **C5 RSA verify kernel/width probe** (done — bit-granular, 17-bit assert);
      record it as the standing regression guard for that bug class.
- [ ] **C6 Re-run same-run A/B after any crypto change** (ECDSA-sign 0.912
      needs a repeat, not a regression verdict).

## D. Downstream consumers (P1–P2)

- [x] **D1 curl closure — first successful run** (`closure_family=curl`).
      Dispatched at `92a859100` as run **48949598201** (cancelled by a newer
      queued run). curl L4/L7 re-measured in run **48956792363** (success).
      The curl *closure* still has no completed run — queued after the OpenSSH
      closure re-run on `ci/closure`.
- [x] **D2 Re-measure nginx, HAProxy, Redis** against the canonical split pair.
      DONE in run **48956792363** (`families=curl,openssh,nginx,haproxy,redis`,
      success; L7-functional rows for all five). **Structural finding:** the
      split-build L4/L7 lane writes `forensics/downstream/*-atlas.json`, but the
      courts read `forensics/atlas/downstream-corpus.json` and
      `courts/phase17/downstream/*/result.json`, which only
      `run_all.sh` produces — and no workflow runs it. Witnesses remain at
      `0.0.54`; retention was patched (`eaff6e55a`) but refresh needs that lane.
      The lane now exists: `.github/workflows/downstream-corpus.yml`
      (dispatch-only; uploads `downstream-corpus-<run_id>`, 14-day retention,
      never commits). Remaining: dispatch it and ingest the registers in a
      reviewed step. Caveat: the driver measures the frozen prefix
      `artifacts/install-2ec587d7-adc238f3` while `record.py` stamps
      `candidate` from `Cargo.toml`, so the run refreshes the freshness key but
      does not rebind the measured binaries to the canonical pair.
- [ ] **D3 Rustls TLS-level benchmark** (separate column; aws-lc-rs is not the
      primitive library column).

## E. Release engineering (P0–P1)

- [x] **E1 Record the `DT_RUNPATH=$ORIGIN` divergence** — DONE (already):
      `docs/RELEASE-0.0.66.md` §"Known, scoped ABI divergence" and
      `docs/ABI_POLICY.md` §8, including the secure-execution fallback and the
      `OPENSSL_RS_INTERNAL_1.0` version-node guard.
- [x] **E2 Close the standing release-gate refusals** honestly (independent
      trust domains, release authorisation, external-reproduction packaging,
      instrument identity, branch-audit identity).
      *Partial:* 52 → **44** live refusals. Closed: 6 freeze-time records
      (A11/A16 refrozen at identity) and both claim-digest refusals (EV-04
      re-measured, A19 pin advanced deterministically). Remaining 44 are
      rebuild/refreeze (33) or structurally impossible solo (3).
- [ ] **E3 Evidence-determinism + full active-stratum courts** un-skipped in CI.
- [x] **E4 Remove the "narrow checks when red" handoff instruction** — DONE
      (already): replaced by the development-admission policy in
      `docs/HANDOFF-2026-12-10-EVENING.md` §4 (named, recorded admission;
      `enforce_admins` stays true; never described as a green release).
- [ ] **E5 Promote staging → main with a genuinely green PR** (no override).
- [ ] **E6 Retire cross-DSO bridge machinery** (after a release or two of the
      split pair; monolithic recipe stays as the control).

## F. Methodology

- [ ] **F1 Full-population peak-memory measurement is a mandatory acceptance
      criterion** for closure-instrument optimisations (the 6,000-function
      slice did not reveal the OOM).
- [ ] **F2 Every new code path that handles key material gets a CT gate entry,
      witnesses, and a forced-off fallback test.**

## G. 12 December assessment (07:35) — follow-up items

- [ ] **G1 Residual verifier candidate binding** — require a non-empty
      candidate identity and mandatory artifact-digest binding; independently
      validate the sidecar and reachability-ledger digests; add a negative
      control for a different build with the same module name; distinguish
      exact equality with the analysis-derived population from independent
      proof of reachability completeness.
- [ ] **G2 Debug-sidecar binding stronger than build-id** — retain
      executable-section equality and the debug-file digest alongside the
      build-id assertion.
- [ ] **G3 Read-set challenged by process-level file-access tracing** —
      instrument the analysis with an independent `openat` trace and compare
      it to the recorded read set; a path opened but not recorded must fail.
- [ ] **G4 Prevent push-triggered runs from cancelling confirmed closure
      dispatches** — key the split-build concurrency group so a
      `workflow_dispatch` run never queues against a push run.
- [x] **G5 Execute the expanded 15-entry CT matrix** (13 + AES-256-GCM default
      + forced-portable) and record the measured result; do not fabricate
      witnesses. DONE run **48987077321** (`staging` @ `c3ae24c50`, subject
      libcrypto `3ebd9303…`, libssl `f52a3528…`, canary `ab7e7fb5…`): verdict
      `PASS_WITH_SKIP`, exit 0, gate identity `119f8d49a9b0e605`, 17 required
      entries — 16 `PASS`, `p256-fused-mul` **`SKIP`**
      (`instrument_cpu_lacks_bmi2_adx`; a SKIP is **not** a CT pass).
      `aes-gcm` and `aes-gcm-portable` both `PASS`; `p256-fused-mul-generic`
      `PASS`. Record `docs/CT-CERTIFICATION-2026-12-12-B.md`.
- [x] **G6 Complete a curl closure execution** and adjudicate it. DONE run
      **48994948946** (`6838a666f`, ref `ci/curl`, conclusion success):
      `verdict.state` **ACCEPTED**, `safe_compatible` **false**, 3 failing
      (`EX-CURL-RESID-0098/0149/0150`, `materialised`/`reg-top`, down from 35;
      same three libcrypto sites as OpenSSH), all other conditions true,
      attribution 404,504/404,504 (0 unattributed), read-set complete
      (`all_match: true`, `traced: false`), residual population 2,515. **Not
      graduated**: 3 pre-existing rows remain and G11 is open. The analysed
      `libcurl.so.4.8.0` is not retained in the artifact (digest `7dfe9b54…4d59`
      recorded only, not independently hashed). Receipt:
      `docs/CLOSURE-CURL-RUN-48994948946.md`.
- [ ] **G7 Finish the strndup/memdup adoption tranche** (18 sites identified)
      once the Rust memory floor permits. **Unaffected by the 2026-12-12 closure
      re-runs**: the `a34bc679b..6838a666f` range contains no strndup/memdup/adopt
      commit (its head is the image-derived resolver), so the tranche is neither
      implemented nor verified by runs 48994945569 / 48994948946. `free -g` at
      adjudication shows `available` ≈ 9 GiB (still below the build floor), so
      the blocker is unchanged.
- [ ] **G8 Record the independent-adjudication limitation** for the OpenSSH
      `SAFE_COMPATIBLE` result: author-adjudicated, not independently
      adjudicated.
- [ ] **G9 Decide the P-256 asm! kernel question** (record a decision, not
      another experiment): keep the fused-CIOS Rust path, with the asm! +
      machine-code-proof option and its verification obligation stated.
- [x] **G10 Verify the AES-GCM forced-portable CT row fails rather than
      silently measuring the hardware path.** DONE run **48987077321**:
      `aes-gcm-portable` `PASS` (exit 0, 0 unclassified) with AES-NI/VAES
      cleared, and the default `aes-gcm` arm also `PASS`. The gate at
      `c3ae24c50` refuses to record a portable CT result unless the driver
      proves the cleared arm from both load bases, so this PASS is the
      proven-portable outcome, not a silent hardware measurement. The dedicated
      negative-control tests are in-tree from `2f181aa1a`; this run does not
      execute the gate's unit tests. Record
      `docs/CT-CERTIFICATION-2026-12-12-B.md`.

## H. Prompt-derived TODO (verbatim coverage)

- [ ] H1 "Require a non-empty candidate identity and mandatory artifact-digest
      binding" → G1
- [ ] H2 "Independently validate the sidecar and reachability-ledger digests" → G1
- [ ] H3 "Add a negative control for a different build with the same module
      name" → G1
- [ ] H4 "Distinguish exact equality with the analysis-derived population from
      independent proof that reachability is complete" → G1 (documented scope)
- [ ] H5 "Executable-section equality and debug-file digest verification" → G2
- [ ] H6 "Independent process-level file-access tracing" → G3
- [ ] H7 "Prevent push-triggered jobs from cancelling long-running closure
      confirmation jobs" → G4
- [ ] H8 "Execute the expanded 15-entry CT matrix" → G5
- [ ] H9 "Complete curl closure" → G6
- [ ] H10 "Resolve the 459 unverified ownership delegations" → G7 (and the
      classification correction at `f37d1ec86`)
- [ ] H11 "Independently adjudicate any proposed SAFE_COMPATIBLE result" → G8
- [ ] H12 "Consolidate staging and restore full release qualification" → PR #134
      (blocked on two structural checks; not overridden)
- [ ] H13 "The asm! versus compiler-gap fork" → G9

## I. Session results (recorded)

- **Refuted, not graduated.** An interim `48970797497` measurement read
  `SAFE_COMPATIBLE = true` on the 200-row sample; the frozen-source re-run
  (`48986414219`) had 35 failing rows, `48994945569` had 3 in the sample, and
  the **population-wide** audit shows **1,898 of 2,515** residual sites failing.
  Neither consumer is `SAFE_COMPATIBLE`; see
  `docs/CLOSURE-OPENSSH-RUN-48986414219.md` and
  `docs/CLOSURE-OPENSSH-RUN-48994945569.md`.
- Fused CIOS P-256: multiply −31.7% (public operands only); `k·G` −17.1% was
  measured before the public-only restriction, so it no longer applies to
  signing/keygen/ECDH.
- Coverage exact-set-equality, ownership classification correction, reentrancy
  court, census published, release refusals 52 → 44.

## J. Sampling limitation found in the frozen-source diagnosis (2026-12-12)

- [ ] **G11 Exclusion rows are drawn from a 200-row embedded sample.**
      RESOLVED by G12/G13 below (`47dfc98b1`): the exclusion bar is now computed
      over the streamed population and an embedded-sample fallback can never
      graduate. The measurement consequence is recorded: live population-wide
      the source `47dfc98b1` has **27 failing of 2,514** (2,447 pass + 40
      scoped; runs `49026130670`/`49026133446`). An earlier 1,898 figure came
      from a read-only replay whose scratch root lacked the installed pair and
      is withdrawn.

## K. 12 December 20:45 assessment — follow-up items

- [x] **G12 Full-population exclusion adjudication (closes G11).**
      DONE `47dfc98b1`: streams the shards, classifies every record
      (`pass`/`fail`/`scoped`), asserts `pass+fail+scoped == population`, emits
      `exclusion_population`, `population_covered`, `population_wide`,
      `exclusion_invariant_holds`; an `embedded-sample` fallback can never pass.
      Real shards (run `48994945569`): 578 pass / 1,898 fail / 39 scoped =
      2,515.
      **Real-run confirmation at frozen source `b424983b8`:** OpenSSH run
      `49041028000` 2,506 = 2,432 + 34 + 40; curl run `49041030826` 2,505 =
      2,432 + 33 + 40; `exclusion_population` `streamed-population`,
      `population_wide: true`, `exclusion_invariant_holds: true`. The two
      families differ by exactly one population member and one failing row.
- [x] **G13 Failing-site-beyond-position-200 control.** DONE `47dfc98b1`:
      `test_a_failure_beyond_the_embedded_prefix_fails_the_bar` plus the mirror,
      scoped-count, invariant-violation, malformed-shard and fallback controls.
      **Real-run confirmation (frozen source `b424983b8`):** the embedded
      `residual_sites` list is still `TRUNCATED_BOUNDED` (200 of 2,506 / 2,305
      omitted), yet the bar reports 34 (OpenSSH) / 33 (curl) failing rows that
      the 200-row display prefix alone would not surface — i.e. failures beyond
      the embedded prefix are counted, not hidden.
- [x] **G14 Resolve the shared libcrypto sites.** DONE `6838a666f` + `bf6a9599d`:
      image-derived thread cells, sibling-allocator, E7SF and PKCS12 tail-call
      rules (no pinned offsets); the sample count fell 35 → 3 and the 3 are the
      population-wide set that remains to be scoped/resolved (see G12).
- [x] **G15 Repair the latest failing unit tests.** DONE `bc6f49748`:
      `bn::implicit_flow` whitelist line had drifted after `f8397676c`; the
      behaviour was unchanged, the expectation was stale.
- [x] **G16 Correct stale graduation claims.** DONE `c62701c55` + `6e229cd77`:
      handoff, checkpoint, PR #134 body and the two stale lines corrected; the
      new `claim_consistency.py` check requires a `SAFE_COMPATIBLE` assertion to
      cite a receipt whose `safe_compatible` is `true`, with self-verified
      historical exemptions and 17 controls.
- [x] **G17 Fused P-256 interim CT policy.** DONE `753430324`: the fused arm is
      selected only for `OperandClass::Public` (verification); secret paths are
      generic and the default is fail-closed Secret. 10,000-pair differential +
      dispatch tests.
- [x] **G18 Fused-kernel CT instrument gap.** DONE `6ef5933e3`: the fused row now
      drives verification and its SKIP names both `public_operands_only` and
      `instrument_cpu_lacks_bmi2_adx`; the generic row stays mandatory. A native
      CT entry becomes required only if the fused arm is ever extended to
      secrets.
- [x] **G19 Retain the exact curl consumer binary.** DONE `1cbc84e87`: root cause
      was `upload-artifact` skipping hidden `.libs/`; `include-hidden-files:
      true` + a fail-closed retention guard (resolves one match, writes
      `RETENTION.json`). Proven by the next closure run, not before.
      **PROVEN (frozen source `b424983b8`).** Both runs ship a retention record
      and the binary: `RETENTION-openssh-49041028000.json`
      (`retained_in_artifact: true`, sha `4ca52553…9d8994bd`, 981,704 B, at
      `install/bin/ssh`) and `RETENTION-curl-49041030826.json`
      (`retained_in_artifact: true`, sha `7dfe9b54…ea844d59`, 781,280 B, at the
      formerly-dropped hidden path `curl-8.10.1/lib/.libs/libcurl.so.4.8.0`).
      Independently re-hashed from the downloaded artifacts; each digest equals
      both its `RETENTION.json` and the receipt's `artifact_identity.sha256`.
      Proof in `docs/CLOSURE-FINAL-2026-12-13.md` §4.
- [ ] **G20 Refresh downstream witness registers** — BLOCKED until the corpus
      lane exists on the default branch; the measured-pair binding is ready.
- [x] **G21 Reframe the asm! admission bar.** DONE `096fb2918`: the
      machine-checked proof is the gate; 2× is not the deciding threshold.
- [x] **G22 Record the runtime-memory frontier.** DONE `096fb2918`:
      `docs/RUNTIME-MEMORY-FRONTIER-2026-12-12.md`.
- [x] **G23 Reachability soundness** remains not established; the receipt
      emits `population_scope: analysis-derived`, `completeness_proven: false`
      (`012886e87`), and `docs/REACHABILITY-COMPLETENESS-SCOPE-2026-12-12.md`
      names the evidence that would establish it.

## L. 12 December 23:24 assessment — follow-up items

- [x] **L1 Public-operand provenance at the ECDSA verification boundary** (P0).
      DONE `3ae9effea` + `5ec02e80d`: a `try_verify_double_scalar_mul` entry
      point establishes publicness at the ECDSA verify caller; the shape-based
      `try_double_scalar_mul` passes `OperandClass::Secret` unconditionally, so
      the `u1G+u2Q` shape can never reach the fused arm. 10,000-input
      differential; a control asserts the shape path stays generic.
- [ ] **L2 Decompose and resolve the population-wide residual failures** (P0).
      *In progress.* Full decomposition of the `b424983b8` **34**: `dso_shared`
      lazy-symbol 16; X509V3 extension-method 6; provider method dispatch 4; CONF
      module table 3; `FREE_FN` allocator slot 2; X509_PUBKEY field 1; BN mod-exp
      method 1; RCU node 1. The 16 `dso_shared` sites are resolved
      image-derivedly (`4b7225d1a`: 13 enumerated cells + bounded register-copy
      chain, 8 controls), projecting **18** (OpenSSH) / **17** (curl).
      **Measured at the new source `5819ad05b`** (OpenSSH run `49053682790`, curl
      run `49053685252`): `exclusions_failing` = **16** population-wide — the
      projected 18/17 did **not** materialise. All 16 are
      `RESID:libcrypto.so.3:*` unresolved-indirect-sites, with the same first
      five addresses in both families; 16 remain versus 34 at `b424983b8` and 27
      at `47dfc98b1`. Remaining work: eliminate or correctly bound those 16.
- [x] **L3 Strengthen the consumer-binary retention guard** (P0).
      DONE `b2457098d`: the guard now selects exactly one current, non-derived
      receipt, takes `artifact_identity.path`/`sha256` from it, refuses a
      wildcard that matches anything else, and fails closed on a digest
      mismatch. The receipt-derived form is now **exercised** by curl closure
      run **49053685252** (`ci/final-curl`):
      `RETENTION-curl-49053685252.json` exists, `receipt_sha256 ==
      recomputed_sha256` = `7dfe9b54…ea844d59`, `libcurl.so.4.8.0` present at the
      hidden `lib/.libs/` path (781,280 B) and independently re-hashed to
      `7dfe9b54…ea844d59` = `artifact_identity.sha256`. (Naming nuance: this
      schema's `receipt_sha256` is the receipt-named **artifact** digest, not the
      closure-JSON file digest `e5cf6698…`.) Recorded in
      `docs/CLOSURE-FINAL-2026-12-13.md` §F5. **Also exercised by OpenSSH run
      `49053682790`** (`ci/final-ssh`, `5819ad05b`):
      `RETENTION-openssh-49053682790.json`, `receipt_sha256 ==
      recomputed_sha256` = `97717cbf…5a7bb166`, `ssh` present at 981,704 B and
      independently re-hashed to `97717cbf…5a7bb166` =
      `artifact_identity.sha256`; recorded in §S5.
- [x] **L4 Strengthen claim consistency against superseded receipts** (P0).
      DONE `bfe8ebf3f`: a cited receipt must be `true`, **population-wide** with
      the invariant recorded, **current** (candidate digest or an ancestor
      source commit), and **not superseded** (markers in the first 40 lines or a
      `## Superseded` section). 25 controls. It immediately rejected the v1
      receipt, which is exactly the class the review named.
- [ ] **L5 Restore green development CI** (P0).
      Unit tests pass in CI (G15 fixed). Docs consistency is red only on the
      instrument-controls baseline drift that each refreeze re-creates; the
      post-refreeze run is the check. Structural reds remain: evidence
      determinism (844 unwired functions) and active-stratum courts.
- [x] **L6 Re-measure performance after the public-only restriction** (P1).
      DONE run `49052904935`: ECDSA sign **1.001** (parity — the pre-restriction
      1.155 is withdrawn), ECDSA verify **1.978**, RSA verify 1.623, AES-GCM
      1.329, SHA-256 0.996. `docs/PERFORMANCE-FRONTIER-2026-12-13.md`.
- [x] **L7 Re-execute CT verification at the new binary identity** (P1).
      DONE run `49055469973`: **PASS WITH SKIP** at DSO `ecc96ff1…`, canary
      `eccab67e…`; the fused row is a verification-workload selection proof and
      a named SKIP. `docs/CT-CERTIFICATION-2026-12-13.md`. **Correction
      (2026-12-13, from curl `49053685252` and OpenSSH `49053682790`):** the CT
      DSO `ecc96ff1…` is a **release-profile** build; the closure subject
      `libcrypto.so.3` `1a9ced35…` (build-id `c6793390…`, debug sidecar
      `20f7a983…`, `libssl.so.3` `a97e1475…`) is the **debug-split** artefact — a
      stripped runtime DSO plus external DWARF. Both derive from tree `5819ad05b`,
      so the different digests are **expected by construction** (different build
      profile → different machine code), **not** an unbound claim. The earlier
      "open gap" framing is withdrawn: the CT PASS-WITH-SKIP certifies the
      release-profile binary it measured, which is legitimately a different
      artefact from the closure's debug-split build. No CT result is asserted for
      the debug-split `1a9ced35…` build itself.
- [x] **L8 Execute independent read-set tracing** (P1).
      DONE (implementation) `5819ad05b`: `audit_trace_runner.py` captures
      interpreter-level `open`/`os.open` events when `strace` is absent, and
      `read_set_trace.py` records `trace_kind`. Scope documented honestly: it
      is not a syscall-level proof and does not see subprocess accesses.
      **First real capture** at curl closure run **49053685252**
      (`read-set-trace.json`): `trace_kind` `python-audit-hook`, `traced` true,
      `status` **`TRACE_UNDECLARED_ROOT`** — *not* `TRACE_MATCHES`. All 7 declared
      inputs matched (`not_opened` 0, `missing` 0), but **142 undeclared opens**
      were observed, all OpenSSL headers under the declared install prefix
      (`include/openssl/*.h`), in addition to 1,081 out-of-scope and 1 write-only
      skipped. This is a declaration gap (the 7-file read set is narrower than
      the install-prefix root the tool walks), not a safety finding; the trace is
      not upgraded to a clean match. Recorded in `docs/CLOSURE-FINAL-2026-12-13.md`
      §F4. **Second capture — OpenSSH run `49053682790`** (`ci/final-ssh`,
      `5819ad05b`): `trace_kind` `python-audit-hook`, `traced` true, status
      **`TRACE_UNDECLARED_ROOT`**; 6/6 declared inputs matched (`not_opened` 0,
      `missing` 0) but **143 undeclared opens** (142 `include/openssl/*.h` + the
      installed `lib/libssl.so.3`), 1,080 out-of-scope, 1 write-only skipped; not
      upgraded to a match. §S4.
- [ ] **L9 Consolidate staging into main** (P1).
      Only through the documented green/admission path; 0.0.67 is the first
      release that would ship measured P-256 field improvements. PR #134 is
      open and its body reflects the refutation; the two structural reds still
      block a green merge.
- [x] **L10 Stronger call-graph soundness evidence** (P2).
      Not established; recorded. `completeness_proven: false` is emitted and
      `docs/REACHABILITY-COMPLETENESS-SCOPE-2026-12-12.md` names the evidence
      that would establish it. Not to be confused with the population-wide
      exclusion bar, which is a different property.
- [x] **L11 Deprioritise further cryptographic acceleration** until L1 is
      resolved and the population-wide pipeline is stable. L1 is resolved;
      no new acceleration was started in this batch.

## M. 13 December 04:33 assessment — follow-up items

- [ ] **M1 Deduplicate and resolve the population-wide failures** (P0).
      **Partial: 16 → 10** at run `49071003032` (source `69158eb68`); projection
      met exactly. `a0fc31865` (provider method-slot + CONF module-field
      contracts) removed **6** sites in **3** functions: `CONF_modules_load`
      (3), `provider::cipher::chacha20_poly1305_aead_cipher` (2),
      `provider::decode_msblob2key::msblob2key_decode` (1). **No new failures.**
      The **10 remaining** (9 functions) are: `apps::kdf::app_params_new_from_opts`,
      `x509::x_pubkey::x509_pubkey_ex_d2i_ex`, `pkcs12::p12_mutl::pkcs12_gen_mac`
      (2 sites), `bn::blinding::create_param_impl`, `runtime::rcu::ossl_synchronize_rcu`,
      `CRYPTO_cbc128_decrypt`, `CRYPTO_ccm128_decrypt_ccm64`,
      `pem::pem_pk8::do_pk8pkey`, `apps::mac::app_params_new_from_opts`.
      **Both families:** curl run `49071005249` (source `69158eb68`, ref
      `ci/proof-curl`) reports `exclusions_failing_total` = **10**,
      `population_covered` = **2,510** (**2,459 pass + 10 fail + 41 scoped**,
      `exclusion_invariant_holds: true`), and the **same 10
      `RESID:libcrypto.so.3:…` ids** (set-identical, same `libcrypto.so.3`
      `1a9ced35…`). Recorded in `docs/CLOSURE-PROOF-2026-12-13.md` §C2.
      (The earlier X509V3/provider/CONF/FREE_FN split was a hypothesis; the
      authoritative attribution is in `docs/CLOSURE-PROOF-2026-12-13.md` §6.)
- [ ] **M2 Reconcile the undeclared analysis inputs** (P0).
      **Partial.** `7665fb308` declares the install-prefix headers: at run
      `49071003032` `declared_inputs` = **148**, `matched` **148/148**,
      `missing_input` **0**, `not_opened` **0** — the 142-header gap is closed.
      But status is still **`TRACE_UNDECLARED_ROOT`** with **42** undeclared
      opens, all dynamic-loader search-path probes under the candidate prefix
      (1 `include/openssl` dir open + 41 library-path probes: 34 hwcaps/haswell/
      avx512/x86_64 variants, 7 direct sibling libs), and the header paths are
      declared **by path, not digest-bound**. **Both families:** curl run
      `49071005249` has `declared_inputs` = **149**, `matched` **149/149**,
      `missing_input` **0**, `not_opened` **0**, status still
      **`TRACE_UNDECLARED_ROOT`** with **41** undeclared loader probes
      (1 `include/openssl` dir + 40 library probes: `libtinfo.so.6` ×19,
      `libssl.so.3` ×18, `libz`/`libgcc_s`/`libc` ×1 each); `failed_attempts`
      and `directory_probe` are absent from that trace. See
      `docs/CLOSURE-PROOF-2026-12-13.md` §C3. Remaining: declare the loader
      probe space (or constrain the trace root) and bind a header-tree digest.
- [x] **M3 Make read-set reconciliation a graduation condition** (P0).
      **Done** in `fb7f65e54`: `read_set_reconciled` is a sixth
      `safe_compatible_conditions` entry. Demonstrated at run `49071003032`,
      where it is **`false`** (observed `{traced:null,status:null}`; the sibling
      `read-set-trace.json` independently reports `TRACE_UNDECLARED_ROOT`) and
      is one of the two failing conditions that keep OpenSSH ungraduated,
      independent of `no_failing_exclusions`.
- [ ] **M4 Remove ancestry-only safety-receipt admission** (P0).
      `Receipt._identity_problem()` accepts an ancestor source commit when no
      current install digest exists. Ancestry is provenance, not qualification:
      require an exact build-relevant input digest or a verified equivalence
      witness covering every input the claim depends on.
- [ ] **M5 Restore green development CI and consolidate staging** (P0).
      The `split-build` closure workflow is **green** at `69158eb68` (run
      `49071003032`, conclusion success), but that run has a single
      closure/build/ABI job and is **not** the full development CI. The 844
      `unwired_function` and active-stratum reds are not shown addressed here,
      so M5 stays **open**. **0.0.67 prepared**, not cut:
      `docs/RELEASE-0.0.67.md` states exactly what it carries, what it must not
      claim, and the evidence-identity obligations (CT at the release digest;
      closure at the same identity) before a cut.
- [x] **M6 Establish syscall-level read-set evidence** (P1).
      Implemented `b1f0bdb02`: the trace step prefers a real `strace -f -y`
      (with a best-effort in-container install), falls back to the audit hook,
      and never fails the job. **Blocker recorded:** the court runs without
      `CAP_SYS_PTRACE` under Docker's default seccomp, so `ptrace` may be denied;
      enabling it is a creation-time change in `docker/` (out of scope).
- [x] **M7 Bind the release-profile binary to the consumer closure** (P1).
      **Attempted and refused on evidence.** `build_equivalence.py` compared the
      release DSO `ecc96ff1…` and the debug-split candidate `1a9ced35…`: the
      executable sections differ (`.text` differs in 5,178,231 bytes), so no
      equivalence witness exists for that pair. A combined claim needs CT at the
      closure identity (or vice versa). `docs/RELEASE-BINARY-EQUIVALENCE-2026-12-13.md`.
- [ ] **M8 Refresh downstream compatibility registers** (P1). Blocked until the
      corpus lane exists on the default branch.
- [ ] **M9 Stronger call-graph soundness evidence** (P2). Keep
      `completeness_proven: false` until then.

## N. 13 December 05:40 assessment — follow-up items

- [ ] **N1 One canonical binary for all release evidence** (P0).
      Build the shipped release **once at `debug = 2`**, split the DWARF out and
      strip; ship the stripped file and retain the debug file as evidence bound
      by build-id **plus** a hash of the executable sections (the PFP-54
      pattern applied to the release). Then the CT gate, the consumer closure
      and the shipped bytes share one `.text`, and `build_equivalence.py` must
      pass on that pair by construction. Check first that `debug = 2` does not
      change optimised codegen (same-run A/B of the two profiles); if it does,
      measure the cost and adopt the new build as the release identity.
- [ ] **N2 Schema-bound equivalence-witness admission** (P0).
      `Receipt._identity_problem()` accepts a matching build-relevant digest plus
      any non-empty input dict. Require a verified, schema-bound equivalence
      receipt naming **both artifact digests**, the comparison result, the
      applicable policy, and the exact property eligible for transfer; re-derive
      the individual input identities rather than trusting the dict.
- [ ] **N3 Execute and reconcile the expanded read set** (P0).
      A fresh run must report `TRACE_MATCHES` (result-aware classification now
      ignores failed loader probes and directory searches). Also distinguish the
      **analysis's** opens from the **evidence hasher's** opens, so hashing
      declared inputs cannot itself make them appear as observed reads and weaken
      over-declaration detection.
- [ ] **N4 Resolve the remaining 10 shared exclusion failures** (P0).
      5 caller-supplied ABI callbacks, 2 `FREE_FN`, X509_PUBKEY, BN mod-exp, RCU
      — the set is identical in both consumers, so fix each cause once.
- [ ] **N5 Consolidate staging into main** (P1). Through the documented path.
- [ ] **N6 Qualify 0.0.67 against the canonical binary** (P1), once N1 lands.
- [ ] **N7 Modularise the large verification instruments** (P2). Split the
      closure module along candidate identity / reachability / callback contracts
      / exclusion adjudication / verdict composition, with explicit interfaces.
- [ ] **N8 Keep the audit-hook trace explicitly weaker than the syscall trace**
      in every verdict and report, and record container permissions.

## O. 13 December 22:30 review — follow-up items

- [x] **O1 Measure `debug = 2` canonical-binary performance cost** — done: five of six ops within noise, ECDSA P-256 verify −4.6%, RSS unchanged (`docs/PERF-DEBUG2-COST-2026-12-13.md`).
- [ ] **O2 Record CT witnesses at the canonical libcrypto digest.**
- [ ] **O3 Harden equivalence-witness admission** — both artifact digests must match the subject identities, recompute the comparison from retained bytes or an authenticated comparison receipt, and admit only a closed set of transferable properties per policy.
- [ ] **O4 Obtain a clean receipt-bound read-set reconciliation (`TRACE_MATCHES`).**
- [ ] **O5 Re-run both closures after the six landed fixes** — runs 49173241014 / 49173246272.
- [ ] **O6 Finish the two unwitnessed rows** — `x509_pubkey_ex_d2i_ex` per-instance NULL funcs; BN blinding field-of-exported-parameter.
- [ ] **O7 Restore green development CI.**
- [ ] **O8 Consolidate staging into main; publish an accurately qualified 0.0.67.**
