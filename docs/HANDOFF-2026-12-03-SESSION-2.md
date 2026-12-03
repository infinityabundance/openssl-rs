# HANDOFF — 2026-12-03 — session 2 (documentation consistency)

Status: **normal close**, not an incident. This session applied the source changes
already committed by the previous window to the tracked documentation, ran the
cheap documentation gates, and left the working tree ready for the orchestrator to
commit. No `src/` change was made in this session.

## Exact state

- Source HEAD (`S`): **`27aaabe1d`** on `staging` (`git rev-parse --short HEAD` at
  the start of this session). This handoff and the documentation fixes beside it
  are the evidence set **about** `S`; committing them does not move `S`.
- `candidate-freeze` still names the published **0.0.54** candidate
  (`source_commit` `d72c60d9c`), which is a different, older identity than `S`.
  Do not conflate the two.
- Library test floor: **2725 passed / 0 failed / 56 ignored**.
- `main`: **not advanced** (see the one-line blocker below).
- Tracked backlog: `docs/TODO-LEDGER.md` / `.json` (summary corrected to
  DONE 18 / OPEN 17 / CLOSED 1 / NOT_RUN 3 / BLOCKED 2, 41 items).

## Closed in the last source batch (do not reopen)

1. **`PQ-MLKEM-LEAKAGE`** — CLOSED. ctgrind reports **0** taint contexts in
   `key::decap` on 512/768/1024, and the memory-borne canary fires **2×**. BINSEC
   `-checkct` is **`NOT_RUN`** (stalls on GOT-indirect calls) and is **not
   claimed**. Receipt: `forensics/mlkem-ct/RECEIPT.md`.
2. **`TLS-HYBRID-IMPL`** — DONE. TLS 1.3 completes the three RFC 10024 hybrid
   groups; the literal `SecretArray<64>` was replaced by a table-derived bound
   (max 80). Tests in `src/ssl/tls13_enc.rs` and `src/ssl/t1_lib.rs`.
3. **Hybrid component order** — pinned to RFC 10024: `X25519MLKEM768` is
   ML-KEM-first; the SecP groups are ECDHE-first. Receipt:
   `forensics/tls-hybrid/ORDER-RFC10024.md`.
4. **`RT-SPLIT-0`** — DONE. cfg-gated partition with a zero-surface leaf;
   `libssl.so` defined symbols **608 → 608**. Receipt:
   `forensics/rt-split/INCREMENT-0.md`.
5. **`TLS-HYBRID-INTEROP`** — interop part DONE against the distro OpenSSL 4.1.1:
   6/6 hybrid runs plus a refusing negative control; 7/7 after R1; 5/5 for
   secp256r1/secp384r1. Receipt: `forensics/tls-hybrid/INTEROP.md`. The item stays
   **OPEN only for downgrade/resumption** (below).
6. **R1** — FIXED. `SSL_get_negotiated_group` / `SSL_get0_group_name` now report
   the negotiated group (they returned 0/NULL before).
7. **`TLS13-ECDHE-SECP`** — DONE. TLS 1.3 now negotiates `secp256r1` and
   `secp384r1` (previously refused).
8. **`QUARANTINE-MLDSA-SIG`** — DONE. The reference model was broken (`_Xof.read`
   reset the SHAKE position past 512 bytes); repaired spec-faithfully and admitted.
   The Python model and Rust both reproduce ACVP for 44/65/87. Receipt:
   `forensics/reference/QUARANTINE-MLDSA-SIG-DECISION.md`.
9. **Test floor** — 2725 passed / 0 failed / 56 ignored.

## Documentation refreshed in this session

- `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md` — re-derived to the committed
  226-measurable plane. Of the **7 stale seal-doc markers** the ledger recorded,
  **6 were regenerated truthfully** from committed artefacts (ladder
  `203/20/3/774`, pass split `19/184`, and the atlas / consumer-receipt / residual
  / candidate-identity hashes). The **7th marker — "all 226 measurable families" —
  is withheld as `NOT_RUN`**, because it is false at 223/226. The seal court still
  fails on that withheld marker plus the 2 genuine findings (`223/226` baseline;
  `L4-linked` 225 < measurable 226).
- `docs/CAMPAIGN-B/REFINEMENT-CHAIN.{md,json}` — ML-DSA model `ADMITTED` (not
  `QUARANTINED`); hybrid rows and the link-count table now state the implemented
  TLS 1.3 path; the `SecretArray<64>` blocker is recorded as replaced.
- `docs/CAMPAIGN-INDEX.md`, `docs/CAMPAIGN-C/HYBRID-TLS-INVENTORY.md`,
  `docs/CAMPAIGN-C/RECEIPT.md`, `docs/HANDOFF-2026-12-01-CAMPAIGN-ABCDE.md` — the
  "hybrid TLS absent at the provider layer only" statements are preserved as
  history and carry an explicit **Superseded 2026-12-03** note pointing at
  `forensics/tls-hybrid/INTEROP.md`. (Bodies are not rewritten: article 10.)
- `docs/TODO-LEDGER.{md,json}` — summary, integration head and current test floor
  corrected; the phase-24 row now records 6 regenerated + 1 withheld marker.
- `docs/CI.md` — records the two facts that cost the first command of a build
  window: the court needs `PATH=/usr/local/cargo/bin:$PATH`, and
  `docker/openssl-rs-court.sh` is **not executable** (invoke via `sh`).

## Open, with exact blockers

- **`TLS-HYBRID-INTEROP`** — OPEN only for downgrade/resumption: a single-group
  configuration removes the negotiation choice, so downgrade resistance is not
  tested; the reduced TLS 1.3 handshake does not populate `session->kex_group` on
  resumption. Needs a build (debug test build is admissible at the 4 GiB cap).
- **`CI-STRATUM-PHASE24`** — OPEN. The seal still fails on the withheld false
  marker and the two genuine findings above. Closing it needs a **full P1000
  re-run at 8 GiB**, which is **not admissible under the current §24.4 cap**
  (`min(4g, available-8g)` = 4 GiB while incidents are recent), plus removal of
  the two stale quarantine entries `q-courts-phase24-rt-candidate-freeze` /
  `q-courts-phase24-downstream-1000-seal`. No `all_pass` claim.
- **`PQ-ACVP`** — NOT_RUN; needs a build plus Wycheproof/ACVP vectors.
- **`DS-SAFECOMPAT-OPENSSH` / `DS-SAFECOMPAT-CURL`** — NOT MET; no SAFE_COMPATIBLE
  claim (FRC-5 discharge, closure obligations and an `EXECUTED` FRC-6 witness are
  missing).
- **`DS-COUNT-200`** — L7-functional 184/1000; 203/226 measurable DROP_IN_PASS,
  3 FAIL; seal open.
- **`RT-SPLIT-1`**, **`RT-ALLOC`**, **`CI-PATH`**, **`CI-GUARD`** — as the ledger
  records; `CI-PATH` has a documented workaround now but the image fix is open.
- **`DIV-FRODOKEM`** (ISO text HTTP 403), **`DIV-HQC`** (final spec not issued),
  **`FORMAL-LEAN`** (toolchain + measured cap) — external/tooling blockers.
- **Absent tools / venue** — no external FRF venue (`/mnt/1tb_kingston` absent,
  no `frf`/`gemel` binaries), so any marker that only the FRF tool can regenerate
  is `NOT_RUN`, never hand-edited. No such marker was needed for the seven
  seal-doc items; all six regenerated markers came from committed JSON.

## The exact one-line blocker for `main`

> `main` is blocked because the required checks fail on **evidence-determinism**
> (the external FRF venue is absent: no `/mnt/1tb_kingston`, no `frf`/`gemel`, so
> the 0.0.46 covering claim cannot be re-frozen) and on the **Phase-24
> downstream seal** (223/226 baseline; `L4-linked` 225 < 226; full P1000 not
> re-run).

## Verbatim next brief (fresh session)

> Close `TLS-HYBRID-INTEROP`'s remaining downgrade/resumption scope. In the court
> (`PATH=/usr/local/cargo/bin:$PATH`, invoke `docker/openssl-rs-court.sh` via
> `sh`), add TLS 1.3 tests that (a) attempt an active downgrade across a
> mixed classical+hybrid group list and require it to be refused, and (b) resume a
> hybrid session and require the resumed connection to report the negotiated
> group, which needs `session->kex_group` to be populated by the reduced handshake.
> Keep `DEFAULT_GROUPS` unchanged. Record the test names, the court cap, observed
> peak and cgroup peak; run fmt, clippy `-D warnings`, and the library tests; do
> not claim constant-time or SAFE_COMPATIBLE. If the full P1000 is ever attempted,
> it needs 8 GiB and is **not** admissible at the §24.4 4 GiB cap. Report the
> ledger row update; the orchestrator commits.

## Process rules that have cost time

- **Court PATH**: `PATH=/usr/local/cargo/bin:$PATH`; invoke the launcher via
  `sh`, never `./` (it is not executable).
- **Cap**: §24.4 is operative — `cap = min(4g, available-8g)`, floor 2g, no build
  if the floor is not met. A debug test build peaks ~4.0 GiB at a 4 GiB cap; a
  full P1000 needs 8 GiB and is not admissible under that cap.
- **Do not hand-edit a hash or marker a tool should produce.** Six seal markers
  were copied from `phase24_courts.seal_derived_markers` over committed JSON; the
  seventh is `NOT_RUN` because it is false, not because a tool is absent.
- **Historical documents keep their bodies.** Corrections are banners, not
  rewrites (article 10); `docs/CAMPAIGN-C/*` and the dated handoffs now say so.
- **Repository is the durable state.** This handoff plus `docs/CHECKPOINT.json`
  are the resumable state; agent context is disposable (§25).
