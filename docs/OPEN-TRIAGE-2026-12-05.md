# Open-work triage — 2026-12-05

Scope: the 28 non-terminal items in `docs/TODO-LEDGER.json` at HEAD `c99d46813`.
Constraint: host `available` ~15 GiB, swap exhausted, editor 13.5 GB — **no build,
test, cargo or heavy command is authorised this batch**. Classification is by the
smallest unit that can *advance* an item, not by the whole item's eventual cost.

Ledger counts computed from the `items` array: DONE 60, OPEN 22, NOT_RUN 3,
BLOCKED 3, CLOSED 3 (n=91).

## Per-class counts

| class | count | meaning |
|---|---|---|
| READONLY | 7 | analysis, document, or pure-Python tool; no cargo |
| LIGHT | 4 | `cargo check` / clippy only (peak ~1–2 GiB) |
| HEAVY | 11 | test suite, release build, ctgrind/valgrind, or consumer build |
| EXTERNAL | 6 | FRF venue, runner, spec text, or admin/infra decision |
| **total** | **28** | |

## READONLY — advance now, no build

| id | status | single next action |
|---|---|---|
| DS-SAFECOMPAT-CURL | OPEN | Run `forensics/tools/consumer_closure.py` at the current lib/consumer pair; treat the libssl embedded copy as its own FRC-5/6 subject. |
| FORMAL-ARITH | OPEN | Draft the lemma statements for the checked `checked_mul`/`checked_add` sites (e.g. `src/asn1/owned.rs`) plus a proof plan; proving itself is deferred. |
| CBOM-SCHEMA | OPEN | Fetch the official CycloneDX JSON schema and diff it against `docs/CAMPAIGN-B/cbom.cdx.json`; `cbom_check.py` is explicitly *not* a schema validator (`forensics/tools/cbom_check.py:5-6`). |
| CBOM-DEPS | OPEN | Populate the hybrid component `dependsOn` edges in `forensics/tools/cbom_export.py` / `cbom.cdx.json`; all edges currently empty (`cbom.cdx.json:1844`). |
| ACC-51 | OPEN | Compile the Section 51 vertical-chain checklist from existing receipts; identify the one missing link. |
| ACC-52 | NOT_RUN | Draft the Section 52 criteria mapping; sequence after ACC-51's missing link is named. |
| CT-ECDSA-PUBLISHED-S | OPEN | Record the authorised-boundary argument for the published-`s` length, or show it value-identical to the authority; ctgrind only if it changes. |

## LIGHT — `cargo check`/clippy only (all still defer the test suite)

| id | status | single next action |
|---|---|---|
| RT-SINGLE-OWNER | OPEN | Draft split increment 0 (new `ossl_rs_artifact_crypto` skeleton) and `cargo check` it; no artifact crate exists yet (only 3 `Cargo.toml`s in tree). |
| PKI-PQ | OPEN | Implement the first RFC-defined composite/chain encoder behind a feature gate; `cargo check` to close types, tests deferred. |
| CT-AUTHORITY-LAYOUT-PROBE-SOUNDNESS | OPEN | Replace `detect_bn_layout`'s `mincore` probe (`courts/phase18/timing/ct_rsa.c:119`) with per-implementation fixed-offset adapters + a positive control; compile only. |
| SSL-ABI-SIGNATURE-PARITY | OPEN | Restore definition-binding checks for the SSL configuration (the 131 gated coercions in `src/crypto_abi.rs`) without pulling definitions into the artifact; `cargo check` the ssl config. |

## HEAVY — blocked until memory frees

CI-STRATUM-PHASE24, PQ-ACVP, RT-ALLOC, CT-ECDSA-FIXEDTOP,
TLS13-RESUMPTION-GROUP, TLS13-HRR, DS-SAFECOMPAT-OPENSSH, DS-COUNT-200,
DS-NGINX-HAPROXY-REDIS, CT-DH-LENGTH-READ, SSL-EXECUTES-HMAC-DIGEST.

Highest-value three once memory recovers:

1. **SSL-EXECUTES-HMAC-DIGEST** — a hidden obligation: the CT gate measured
   libcrypto's HMAC/SHA-256, not the copy libssl executes on handshake secrets.
   Correcting this invalidates prior gate claims, so it must not wait.
2. **DS-SAFECOMPAT-OPENSSH** — 63 FRC-5 sites + 41 closure obligations and an
   *executed* FRC-6 witness; highest consumer-graduation value.
3. **PQ-ACVP** — the missing cryptographic-assurance axis (ACVP/Wycheproof replay);
   needs a build window.

## EXTERNAL — not actionable on this host

CI-PROMOTE (FRF venue + protection merge), CI-PATH and CI-GUARD (court
image/profile / resource-cap infra), DIV-FRODOKEM (normative text), DIV-HQC
(spec pin), FORMAL-LEAN (pinned venue).

## Stale-status candidates (reported, statuses unchanged)

1. **TLS13-RESUMPTION-GROUP (OPEN) — next-step text is stale, item is not.**
   The claimed missing work "store the initial group, then test" is present:
   `record_session_kex_group` is defined and wired at
   `src/ssl/statem/statem_clnt.rs:2278,2312` and
   `src/ssl/statem/statem_srvr.rs:5562,5786`, with resumption tests at
   `src/ssl/statem/statem_srvr.rs:8166`. Only the client `pre_shared_key` offer
   remains absent (`src/ssl/statem/extensions_clnt.rs:29-30`), so the real next
   action is "construct the client PSK offer", not "store/test".
2. **Ledger summary block is stale.** `docs/TODO-LEDGER.json:13-20` says
   total 88 / DONE 59 / OPEN 20, but the `items` array has 91 entries and
   computes DONE 60 / OPEN 22 / NOT_RUN 3 / BLOCKED 3 / CLOSED 3. The counts in
   the summary, not the item statuses, are the defect.
3. Checked and **not** stale: CBOM-DEPS (`cbom.cdx.json:1844` still empty),
   CT-AUTHORITY-LAYOUT-PROBE-SOUNDNESS (`mincore` still at
   `courts/phase18/timing/ct_rsa.c:119`), FORMAL-LEAN (no `*.lean` files),
   CBOM-SCHEMA (`cbom_check.py:5-6` disclaims schema validation),
   RT-SINGLE-OWNER (no artifact crate).

## Memory recovery

Freeing the HEAVY class (11 items) unblocks the test suite, the P1000/consumer
courts and ctgrind. The three highest-value HEAVY items are listed above; a
4 GiB-cap court with a 12 GiB host reserve is sufficient for the measured debug
test profile, while the P1000 re-measurement additionally needs ~28 GiB
available (CI-STRATUM-PHASE24).
