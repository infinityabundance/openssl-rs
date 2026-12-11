# Handoff — 2026-12-10 (evening session)

Machine state: [`docs/CHECKPOINT.json`](CHECKPOINT.json). This prose records what
is closed, what is open with its blocker, and the process rules that have
already cost time.

## Identity

- `main` = `staging` = `6816e274f` (PRs #110, #111, #112 merged this session).
- Published release: `0.0.66`, source `8433fd45d`, crates.io checksum
  `82bffd93…`; GitHub `v0.0.66` assets re-verified this session — `sha256sum -c
  SHA256SUMS` exit 0, `libcrypto c98ebb0a…` (17,369,704 B), `libssl ac675ab3…`
  (6,999,752 B), identity `source_commit 8433fd45d`, produced by
  `split-build` run `48479582793`.
- Local evidence chain after the last refreeze: MANIFEST `1eb12f9e…`, t9
  `b5189002…`, t12 `428d461e…`, A13 `baseCommit da1e49813`; A16/A11 are
  `FREEZE_TIME` between releases by design.

## Closed this session (do not reopen)

1. Branches: only `main` + `staging` remain; `release/0.0.55` retired with its
   record preserved at `docs/RELEASE-0.0.55-PUBLISHED.md`.
2. README refreshed to 0.0.66 identities, then re-checked twice; hand-written
   prose de-brittled (no hard-coded promotion hash; performance is `PARTIAL`).
3. `0.0.66` GitHub release body rewritten as the split-pair milestone (libssl no
   longer carries a crypto copy; links ABI-parity, CT, L4/L7, library tests).
4. Ledger gains exit conditions for the three red gates
   (`GATE-EVIDENCE-DETERMINISM` OPEN, `GATE-DOCS-CONSISTENCY` PARTIAL,
   `GATE-REGRESSION-GUARD` OPEN). Counts now DONE 121 / OPEN 30 / PARTIAL 9 /
   CLOSED 5 / NOT_RUN 3 / BLOCKED 5 = 173.
5. Census is publishable again: `unsafe_census.py --write-delta` (deterministic)
   regenerated `post-census-delta.json`; README renders **941** files =
   118 ZERO_UNSAFE / 15 BOUNDARY_COVERED / 786 PARTIAL / 22 TEST_ONLY, 0
   unaccounted. Three renamed files moved receipt-backed BOUNDARY_COVERED →
   mechanical PARTIAL; recorded machine-readably in the delta's `reclassified`
   array (receipt retained). RELEASE-0.0.66 / PFP-80 / PERFILE-* reconciled.
6. `consumer_closure.py --self-test` no longer aborts: 16 bare `next()` converted
   to explicit fixture failures + a `_safe_subtest` net; it now emits a complete
   honest failure list (49 fixture mismatches vs the on-disk libcrypto
   `0ba5490f…`, which does not match the committed pins).
7. `docs/RELEASE-GATE-EXIT-CONDITIONS.md`: every standing refusal (42 at
   `59f552b56`) grouped with a concrete exit condition; no discharge claimed.
8. Provisional performance: `forensics/bench/{microbench.c,run.sh}` +
   `docs/PERFORMANCE-PROVISIONAL-2026-12-10.md`; openssl-rs `0ba5490f…` within
   ~1% of 3.6.4 authority `67371d71…` on SHA-256 / AES-256-GCM / ECDSA-P256 /
   RSA-2048 (single machine, timing only). Ledger `PERF-SPLIT` → `PARTIAL`;
   `CONS-03` still `BLOCKED`.
9. First real performance-frontier measurement (perf-frontier run 48531211446,
   ubuntu-latest): openssl-rs v0.0.66 libcrypto `c98ebb0a` vs AWS-LC `0438d589`
   — SHA-256 8K ~0.73×, RSA-2048 sign ~0.24×, AES not directly comparable;
   BoringSSL speed absent (MISS), rustls untested —
   `docs/PERFORMANCE-FRONTIER-RUN-2026-12-10.md`; ledger CONS-03 → PARTIAL.
10. `SPLIT-LINK-NO-MULTIPLE-DEFINITION` DONE: libssl shell built in std mode
    (no panic handler); `-C panic=abort` and `-Wl,--allow-multiple-definition`
    removed from the canonical libssl link; split-build run 48559257829 (11/11
    ABI courts, 0 duplicates, DT_NEEDED present) and L4/L7 run 48566139293
    (witnesses 9/9, curl+OpenSSH L4-linked + L7-functional).

## Open / blocked (with the exact next action)

- **OpenSSH SAFE_COMPATIBLE** (`DS-SAFECOMPAT-OPENSSH`, `CONS-02`): refused;
  247/288 obligations discharged, 41 BLOCKED, FRC-6 0 EXECUTED. Blocker: the
  consumer artifact `court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh` is
  gone, and no census binds the 0.0.66 pair. Next: rebuild the OpenSSH artifact
  against the 0.0.66 split pair at a build venue, re-freeze a census at that
  pair, execute the FRC-6 witnesses, re-run without `--skip-graph-on-refusal`.
  **Consumer-closure CI lane now exists:** `.github/workflows/split-build.yml`
  gained a dispatch-only `closure` input that builds the pair + ABI courts,
  re-freezes the census, builds OpenSSH 9.9p1, and runs
  `consumer_closure.py --family openssh` at an ~8 GiB cap with the inventory,
  receipt and built `ssh` uploaded (refusal recorded, not failed).
  `consumer_closure.py build_summary` also had a memory-lifetime bug (each
  export received the whole consumer-obtainable set in all six slots, so
  `MemoryError` after the ~27-minute pass at any cap); fixed by unioning a
  shared `frozenset` base transiently at read (`summary_vals`, memory
  O(obtainable), semantics unchanged). Run **48618651422** proved the lane
  through pair build + 11/11 ABI courts + census + OpenSSH build, then hit the
  bug; run **48630069171** (with the fix) has all of those green and the
  closure step still running (>75 min, 4-CPU runner).
- **curl SAFE_COMPATIBLE** (`DS-SAFECOMPAT-CURL`): no curl 8.22.0 artifact; the
  install pair matches no census. Next: install a real curl 8.22.0, bind a
  census at the 0.0.66 pair, re-run `--family curl` without `--skip-graph-on-refusal`.
- **Performance frontier** (`CONS-03`): AWS-LC measured; BoringSSL needs a
  different harness; rustls unmeasured; run-to-run variance outstanding.
- **docs/UNSAFE.md** still prints a `877`-file figure; it is pinned in historical
  `frc3`/`frc4` build-input records and must NOT be re-hashed without a build
  refreeze (re-hashing would falsely claim a past build used new bytes).
- **`artifacts/split/libssl.so.3`** in-tree is still the pre-flip `3dbc6e45…`;
  the release asset (`ac675ab3…`) is the authoritative split libssl.
- **`dso_shared` bridges** (`SPLIT-BRIDGE-RETIRE`): deliberately deferred until
  1–2 split releases ship as a control.

## Process rules that cost time (obey these)

1. Any edit to `docs/*.md`, `docs/TODO-LEDGER.*`, README, or a tool is a MANIFEST
   input change → the refreeze chain (etp6 → t9 → t12 → A13 → `pin_resolvability
   --advance A13=<full SHA>`) must run before gates go green. Batch doc edits,
   then refreeze once.
2. `docs/UNSAFE.md` is additionally pinned in `frc3`/`frc4` build-input records;
   do not edit it without a build refreeze.
3. Heavy commands: `free -g` first, cap = min(4G, available−8G), floor 2G;
   `systemd-run --user --scope -p MemoryMax=<cap>G -p MemorySwapMax=0`; scratch
   under `/var/tmp` (never `/tmp`, which is tmpfs); one heavy command at a time.
4. **Development admission policy** (replaces the old "narrow required checks
   to `lints (clippy)`" habit). The full protection — all three required
   contexts — is the default and governs every *verified-release* class merge.
   A *development-snapshot* promotion (docs / evidence / perf changes whose
   evidence-determinism or active-stratum courts are known-red) may proceed
   only under a **named, recorded admission**: change protection for the
   duration of that one merge, record the exact red checks and the reason in
   the merge/PR body **and** the ledger, then restore protection immediately.
   `enforce_admins` stays `true` throughout. This is a development class
   distinct from a verified release and is never described as a green release.
   Where the infrastructure permits, prefer a separate `dev` branch or a
   permanent development-admission rule over repeated ad-hoc narrowing (tracked
   as an infra task).
5. Workflow-file edits require SSH push (`git@github.com:…`), not HTTPS.
6. A13 must use the direct-producer route with the historical DSO
   `fd25cc9e…` (`git show v0.0.49:artifacts/phase2/install/lib/libcrypto.so.3`),
   then restore `0ba5490f…`; never `freeze_all --reemit` for A13.

## Latest state (2026-12-10, later)

- **Performance frontier corrected.** The earlier `rsa2048_sv` figures were
  bogus: a shared `EVP_MD_CTX` ran the ECDSA path. The harness is fixed (fresh
  context per bench, split sign/verify, SHA-256 KAT, `siglen=256` guard,
  loaded-DSO `sha256`, CPU affinity + features). Primary run `48607187105`
  (guard PASS; `cpu_features aes=1 pclmul=1 sha=1 avx2=1`): ratios vs system
  OpenSSL — sha `0.76`, aes `0.21`, ecdsa_sign `0.098`, rsa_sign `0.25`, with
  two-run ranges (runner-CPU dependent). See
  `docs/PERFORMANCE-FRONTIER-RUN-2026-12-10.md`.
- **OpenSSH closure readiness.** Compiler-backed inventory bound to libcrypto
  `0ba5490f` / libssl `2db69850` at `source_head baf0302dc`; OpenSSH 9.9p1
  built (`ssh 4cabb495`, links local libcrypto). The closure OOM'd locally at a
  4 GiB cap (incident `2026-12-10-1`) and needs an ~8 GiB cap; the CI runner
  (16 GB) is the venue for a `consumer-safety-closure.yml` lane (next).
- **Ledger counts:** 173 = DONE 122 / OPEN 29 / PARTIAL 10 / CLOSED 5 /
  NOT_RUN 3 / BLOCKED 4. Statuses and counts unchanged by this edit (docs only;
  a refreeze follows).

## Late session update — 2026-12-10 (perf, contracts, closure predicate)

### Landed today

- **P-256 two-scalar ECDSA verify** (`06969ddc8`): verification now takes
  `u1*G + u2*Q` through the fixed-base comb plus a window-4 driver instead of
  generic wNAF/`BN_mod_mul`. In the candidate-mode frontier run the system
  baseline was stable, so the attributable delta is **ECDSA P-256 verify
  +34.8 %** vs the `v0.0.66` asset (rs/OpenSSL 3.5.5 ratio **0.081**).
- **AES-256-GCM** (`23d33324a`): one CTR call per update (chunk removed) and
  direct unaligned SIMD GHASH loads with `_mm_shuffle_epi8`. Attributable delta
  **AES-256-GCM +30.8 %** (rs/OpenSSL ratio **0.755**). Both figures are in
  `docs/PERFORMANCE-FRONTIER-RUN-497cad836.md` (run `48674683599`, loaded
  `libcrypto a54b69a4…`), one runner class, timing only; RSA and P-256 remain
  far from parity.
- **333 Safety contracts** across the unsafe-fn backlog (batches through
  `6c2f5de95` and `f31ce8228`).
- **Closure producer memory bounded** (`72daca73d`): call logs released when
  publication is done, section hashing streamed, byte-identical receipts.
- **Fail-closed closure upload** (`497969bbc`): the lane fails when the receipt
  is absent rather than uploading nothing and staying green.
- **Derived `safe_compatible`** (`22530f01f`): the field is the AND of five
  recorded conditions with the failing one named; current failing condition is
  `no_failing_exclusions` at **143/247**.
- **ABI fingerprint regenerated** (`607184a60`) after documentation-only drift;
  PR #132 (`ff5e19be6`) merged as a **development admission**, not a green
  release.

### Open

- **143/247 exclusion bar** (`no_failing_exclusions`) — the remaining obstacle
  to an OpenSSH `SAFE_COMPATIBLE` claim; no such claim is made.
- **A13 pin identity** (`EVID-A13-PIN-IDENTITY`, OPEN): `evidence/a13/ARTEFACT.json`
  names `baseCommit 6b33f1caa` (abandoned lineage, 528 files from the candidate)
  while `pin_resolvability --advance` binds the pin to HEAD. No SAFE_COMPATIBLE
  claim may rely on A13 until resolved.
- **Two pre-existing test failures** (`test_sarif_adapter`,
  `test_evidence_preservation`) reading committed `SAFETY-SITES.json` totals;
  unrelated to the closure predicate, not repaired here.
- **FRC-5/FRC-6 schema split** still open.

### Process rules that cost time this session

1. **Refreeze before baseline classification.** Classifying or reporting an
   instrument/ABI baseline against uncommitted docs produces a baseline that the
   refreeze then invalidates; run the refreeze chain first.
2. **Docs edits to files pinned by `frc3`/`frc4` create baseline drift.** Those
   build-input records pin the bytes they describe and stay untouched; the
   resulting findings are recorded as documentation-only drift, not repaired by
   re-hashing.
3. **Perf runs must name the DSO digest they loaded.** Earlier runs benchmarked
   stale binaries and their differences were runner variance; a ratio without a
   loaded-DSO digest and a candidate identity is not attributable.

**Ledger now:** 176 = DONE 124 / OPEN 30 / PARTIAL 10 / CLOSED 5 / NOT_RUN 3 /
BLOCKED 4 (adds `EVID-A13-PIN-IDENTITY`).

## Late session update 2 — 2026-12-10 (enumeration, Contract B, closure runs)

### The 134-site enumeration (mechanical, not sampled)

Recorded at `staging` `a1e7988b1` from the CI-built pair in run `48688359679`,
`docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md` §6.1. Of the 134 `materialised` /
`reg-top` rows, 132 are `mov reg,[rip+slot]` loads:

- **114** load `runtime::mem::FREE_FN` (`0x90dd60`), written by
  `CRYPTO_set_mem_functions` with a `default_free` fallback — **Contract A**;
- **18** load `runtime::dso_shared::OBJ_NID2SN` (`0x90da88`), written by
  `shared_obj_nid2sn` — **Contract B**;
- **2** are `mov reg,[reg+off]` store-method field loads in `OSSL_STORE_open_ex`
  (`0xb8(%r14)`, `0x50(%r14)`) and need a field-origin trace.

`114 + 18 + 2 = 134`. This is instruction-pattern classification, not a semantic
proof: a reader row is covered only if its slot is one of the two named here.

### Contract B implemented, with negative controls

The sibling-export slot contract is registered in
`forensics/tools/closure_discipline.py` (`SLOT_CONTRACTS[0x90DA88]`): one reader
load of the slot, every store attributable to `shared_obj_nid2sn`, and an export
table of exactly `OBJ_nid2sn@@OPENSSL_3.0.0`, with `null_means_local_body`. A row
passes only on that observed shape. Negative controls in
`forensics/tools/tests/test_closure_discipline.py` (`SlotContractControls`) keep
an unregistered slot, a mismatched export set and a second writer failing; they
are negative by construction, so the positive case cannot be reached by
relabelling the class.

### What remains

- 114 Contract A allocator-hook rows (each reader needs the `FREE_FN` writer
  witness);
- 2 store-method field rows (`OSSL_STORE_open_ex`);
- 9 other rows: 5 `field`, 3 analysis-limit omissions, 1 `COV` truncation
  (2,391 unrecorded reachable sites);
- the `COV` truncation keeps the exclusion set incomplete regardless of the 134.

### Closure runs in flight

- **48704317955**, bound to `c11b48f6`, was in its closure/analysis step for
  ~1 h 38 m at the time of writing; its artifact is the first carrying the
  derived `safe_compatible` conditions.
- **48717352111**, bound to `1fe86d061`, dispatched with `closure=true` and
  `l4_l7=false`; queued. Its artifact is what `CLOSURE-CONTRACT-B-VERIFY` reads.
  Do not report the 18 sibling-export rows as an outcome before it exists.

### Process lessons

1. A docs edit to a file pinned by `frc3`/`frc4` creates baseline drift. The
   pinned build-input record stays untouched, and the drift is accepted only
   with a documentation-only proof — never repaired by re-hashing.
2. Re-serialising a generator's JSON with sorted keys produces huge spurious
   diffs. Load the file, change one value, and dump with the generator's own
   formatting.
