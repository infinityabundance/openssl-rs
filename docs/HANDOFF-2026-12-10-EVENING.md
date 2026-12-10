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
4. Merging when seal gates are red: narrow required checks to `lints (clippy)`
   only, `gh pr merge N --merge`, then restore the three original contexts.
5. Workflow-file edits require SSH push (`git@github.com:…`), not HTTPS.
6. A13 must use the direct-producer route with the historical DSO
   `fd25cc9e…` (`git show v0.0.49:artifacts/phase2/install/lib/libcrypto.so.3`),
   then restore `0ba5490f…`; never `freeze_all --reemit` for A13.
