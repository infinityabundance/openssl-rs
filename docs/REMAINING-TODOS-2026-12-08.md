# Remaining TODO plan — 2026-12-09

Planning document only. It moves no status, adds no evidence and claims no
completion. Every requirement, evidence summary and next action below is read
from `docs/TODO-LEDGER.json` / `docs/TODO-LEDGER.md`, `docs/TASKS-2026-12-08-MEMORY-RELEASE.md`,
`docs/STATUS-2026-12-08.md`, `docs/CHECKPOINT.json` and the receipts named in
those rows. Where a cited text is stale, the contradiction is recorded in §C and
the row keeps the ledger's status.

> **Superseded (2026-12-09, post-merge).** This is a read-only snapshot at
> `b3dd4fa93`, taken before the `0.0.65` publication and the PR #104 merge. The
> counts and rows below are therefore historical. `0.0.65` is now published
> (crates.io, `2026-12-09T19:51:05Z`, sha256 `a5f71935…`) and PR #104 is merged
> at `53a0a81e5`; `PROMO-02`/`PROMO-03`/`PROMO-06`/`PROMO-07`/`PROMO-08`/`REL-09`
> are now DONE. `docs/TODO-LEDGER.json`/`.md` are authoritative; see
> `forensics/POST-MERGE-2026-12-09.md`.

- **Repository:** branch `staging`, HEAD `b3dd4fa93` (`docs: refresh the README
  against recorded identities`; docs/evidence-only).
- **Frozen candidate:** `6ec302378`; `src_fingerprint`
  `68897a0ddbed557c967852ab04ef17464b3866447ddcfece42a74437b2f7336f`.
- **Currency measurement identity:** the freeze-time run at `587d093c7`
  (`CURRENT=15, DRIFTED=13, FREEZE_TIME=0`); later evidence-only commits do not
  move the candidate. See §C.3.
- **Method:** `wc -c` + targeted reads and `grep`; JSON parsed with `python3`;
  no build, no test, no court, no Docker, no `--freshness`. Nothing committed or
  pushed.

## Counts

| status | JSON items | counted by `docs_consistency.py`? |
|---|---:|---|
| DONE | 109 | yes |
| OPEN | 34 | yes |
| PARTIAL | 8 | no (declared status) |
| BLOCKED | 9 | yes |
| NOT_RUN | 3 | yes |
| CLOSED | 4 | yes |
| **total** | **167** | total compared |

Non-DONE/CLOSED inventory: **54 items** (34 OPEN + 8 PARTIAL + 9 BLOCKED +
3 NOT_RUN). These counts are the `docs/TODO-LEDGER.json` recount at the time of
this audit; `docs_consistency.ledger_findings` compares the markdown projection
in `TODO-LEDGER.md` against that same recount.

## Flag key

| flag | meaning |
|---|---|
| `a` | no build: Python, docs, git, read-only analysis, or a Python court against artefacts already on disk |
| `b` | a build venue (Rust build, link, `cargo test`, ctgrind, consumer build) |
| `c` | the crates.io publish step (credentials are present; this is not an absent prerequisite) |
| `d` | a Docker/court container |
| `e` | an owner decision (including governance, external venue, spec or authority-binary acquisition) |

A row can carry more than one flag. "Files" names the source, tool or receipt a
change would touch; where the ledger names no path, that is stated rather than
guessed.

---

## A. OPEN (34)

| ID | requirement (one line) | current evidence (ledger) | exact next action | needs | files |
|---|---|---|---|---|---|
| `CI-STRATUM-PHASE24` | Phase-24 candidate-freeze/atlas/tier/failure-min seal | seal at 223/226 measurable; `DOWNSTREAM-1000-SEAL` fails; `nmh`/`partclone` reach L7 on re-run, `xilinx-bootgen` is consumer private-layout UB; courts job blocked by Docker; full P1000 needs 8 GiB cap, 28 GiB available, 7759 s | re-run `downstream_p1000_run.py --measure` then `downstream_reconciliation.py --measure`; remove the two stale quarantine entries; regenerate; no `all_pass` claim | b, d | `forensics/tools/downstream_p1000_run.py`, `downstream_reconciliation.py`, `run_courts.py`, `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md`, `docs/CI-QUARANTINE.json` |
| `CI-PROMOTE` | promote the integration branch to `main` | absent external FRF venue; phase-24 seal open; direct push GH006 and admin merge refused | restore FRF venue, re-run the FRF store at 0.0.54, resolve the phase-24 seal, merge through protection | b, d, e | `.github/workflows` (not named in the row), `forensics/regression-baseline.json`, `docs/STATUS-2026-12-08.md` |
| `CI-PATH` | court PATH resolves `cargo` | `cargo: not found` without an explicit PATH; workaround in `docs/CI.md` | fix in the court image/profile | d | `docs/CI.md`; court image (`docker/` is out of scope) |
| `CI-GUARD` | profile-aware resource cap | 4 GiB `RLIMIT_DATA` failed; closure needed 8 GiB | unified resource-contained court | d | court launcher (`docker/` out of scope), `forensics/tools/memory_court.py` |
| `RT-SINGLE-OWNER` | single-owner runtime partition | split increments and conservation outstanding | start split increment 0: `ossl_rs_artifact_crypto` skeleton, then `cargo check` | b | `src/runtime/*`, `Cargo.toml` |
| `CT-ECDSA-FIXEDTOP` | ECDSA generic sign keeps the fixed-top Montgomery chain | source read only: `src/ec/ecdsa_ossl.rs:1240,1281,1299-1300` normalise; fixed-width helpers exist at `src/bn/mont.rs:955,974` | ctgrind P-384 ECDSA sign with `d`/`k` tainted, contexts at store/normalise/pad_to | b | `src/ec/ecdsa_ossl.rs`, `src/bn/mont.rs`, `courts/phase18/timing/*` |
| `TLS13-RESUMPTION-GROUP` | resumed TLS 1.3 reports the initial negotiated group | client never constructs `pre_shared_key`; `OPEN-TRIAGE-2026-12-05` records that `session.kex_group` storage is already wired (`statem_clnt.rs:2278,2312`; `statem_srvr.rs:5562,5786`), so only the PSK offer remains (§C.5) | implement the client PSK offer, then test `SSL_get_negotiated_group` / `SSL_get0_group_name` across resumption | b | `src/ssl/statem/extensions_clnt.rs`, `statem_clnt.rs`, `src/ssl/ssl_sess.rs`, `src/ssl/t1_lib.rs` |
| `TLS13-HRR` | client-side HelloRetryRequest | assessment only: no client HRR parse (treated as malformed zero-group ServerHello), no cookie, no server cookie verification; ~500–900 lines | bounded batch: HRR parse, cookie construction, second-ClientHello transcript test | b | `src/ssl/statem/{statem_clnt,extensions_clnt,extensions_srvr,statem_srvr}.rs`, `src/ssl/t1_lib.rs` |
| `PKI-PQ` | composite/chain/policy PQ certificate encoders | campaign C inventory: PQ encoders present; composite/chain/policy absent | implement per RFC behind a feature gate | b, e | PKI encoder source (path not named in the row) |
| `DS-SAFECOMPAT-OPENSSH` | `SAFE_COMPATIBLE` OpenSSH | probe 31/31 pass; FRC-5 0/99 discharged, 63 BLOCKED; closure-ssh-b88 247/288; FRC-6 187 NO_PATH; 5/7 mechanisms NOT_ESTABLISHED | discharge the 63 FRC-5 sites and 41 closure obligations; add an EXECUTED FRC-6 witness | b, d | `evidence/safe-compatible/openssh/*`, `forensics/tools/consumer_closure.py`, FRC-5/6 tools |
| `DS-SAFECOMPAT-CURL` | `SAFE_COMPATIBLE` curl | 31/31 at 0.0.62; 0.0.63 libssl verify regression (exit 60 / verify 68); no current-candidate closure | run `consumer_closure.py` at the current pair; bind the libssl embedded copy as its own FRC-5/6 subject; re-adjudicate | a (tool run), b (exact candidate) | `forensics/tools/consumer_closure.py`, `forensics/downstream/curl-hybrid/*`, court install tree |
| `DS-COUNT-200` | move the downstream L7 count toward 200 | L7 184/1000 (authority 185); DROP_IN_PASS 203/226; seal open | after adjudication, admit recipes to raise measurable/L7 coverage **or** restate the target over the measurable plane | b, e | `forensics/downstream/runtime-functional-atlas.json`, P1000 data |
| `DS-NGINX-HAPROXY-REDIS` | continue high-value consumers | ledger evidence: none | after openssh/curl, run nginx/HAProxy/Redis courts | b, d | `forensics/downstream/*` recipes (none named) |
| `FORMAL-ARITH` | machine-checked arithmetic proofs | reference models exist; proofs not | draft lemma statements for the `checked_mul`/`checked_add` sites plus a proof plan; proving needs the toolchain | a (plan), b (proofs) | `src/asn1/owned.rs`, new proof-plan document |
| `CBOM-DEPS` | hybrid component `dependsOn` edges | root `dependsOn` 31 mechanisms; hybrid→base edges need X448/P-384 ECDH components the BOM does not list | derive the edges in `cbom_export.py` from the graph's combiner, **or** record why the assumption-level graph cannot supply them; re-run `cbom_check.py` | a | `forensics/tools/cbom_export.py`, `docs/CAMPAIGN-B/CBOM.md` |
| `ACC-51` | Section 51 minimum criteria | 3 demonstrated / 3 partial / 4 not run; no compiled checklist | compile the Section 51 vertical-chain checklist from existing receipts and name the one missing link | a (checklist), b (closing) | new ACC-51 checklist (path to choose), existing receipts |
| `CT-AUTHORITY-LAYOUT-PROBE-SOUNDNESS` | authority taint harness must not use `mincore` as a layout oracle | `AUDIT.md` §4: mapped pages do not prove a valid BIGNUM; positive control only exercises `cmpnaive` | per-implementation fixed-offset adapters (authority pinned `bn_local.h`, crate `BigNum`) plus a positive control on the BIGNUM marking path | b | `courts/phase18/timing/ct_rsa.c`, `forensics/ct-authority-harness/AUDIT.md` |
| `SSL-ABI-SIGNATURE-PARITY` | SSL artifact checks declaration↔definition binding | 131 coercions gated to `not(ossl_rs_artifact_ssl)`; manifest 286 agree / 3 disagree / 29 unresolved | add a cross-artifact signature check (manifest or per-symbol witnesses) without compiling definitions into libssl | b | `src/crypto_abi.rs`, `forensics/tools/abi_signature_manifest.py` |
| `SSL-EXECUTES-HMAC-DIGEST-ARTIFACT` | split libssl must not emit local HMAC/digest/SRP definitions | `nm` shows `HMAC`, `SHA256`, `SHA384`, `SRP_create_verifier_BN_ex` in `libssl.a` | split excludes the definitions; re-run `nm` and the CT/differential gates on the split artifact | b | `src/lib.rs`, `forensics/tools/build_phase2.sh`, `frc_canonical_build.sh` |
| `RT-RUNTIME-STATE-WITNESSES` | runtime witness for each duplicated state class | all seven classes witnessed; umbrella open only for RNG's 15 module statics | witness the RNG statics with digest-bound offsets | b | `forensics/rt-split/RUNTIME-WITNESS.md`, `RNG-WITNESS.md` |
| `RT-ABI-PARITY-EC-ERASURE` | EC accessors declared with `void *` pointees | `EC_KEY_get0_group` / `EC_GROUP_get_curve_name` erased; manifest 286/3/29 | leaf-relocate `EcGroup`/`EcKey`, or add an explicit witness; otherwise record accepted ABI debt by owner decision | b, e | `src/crypto_abi.rs`, `src/ec/key.rs`, `src/ec/lib.rs` |
| `CANONICAL-SPLIT-LINK` | canonical build emits the split pair | `frc_canonical_build.sh` links one monolithic archive into both DSOs | teach it the ssl-gated archive for libssl and the full archive for libcrypto; emit both digests; verify `DT_NEEDED`, 0 unresolved, phase-2 ABI courts | b | `forensics/tools/frc_canonical_build.sh`, split receipts |
| `RT-BRIDGE-RETIREMENT` | retire cross-DSO bridge machinery if redundant | 28 bridged symbols; split libssl compiles no `dso_shared`; monolithic still defines all 28 locally | rebuild both configurations and re-run witnesses before deletion; start with the OBJ structural guard | b | `src/runtime/dso_shared.rs`, `forensics/rt-split/BRIDGE-INVENTORY.md` |
| `SPLIT-LINK-NO-MULTIPLE-DEFINITION` | split libssl link must not need `--allow-multiple-definition` | `build_phase2.sh` uses the flag; shell built from a `no_std` scaffold | generate the shell in std mode, remove the flag, relink; confirm no multiple-definition, `DT_NEEDED libcrypto.so.3`, no `rust_begin_unwind` collision | b | `forensics/tools/build_phase2.sh` |
| `SPLIT-PAIR-CONTRACT` | mismatched split pair fails at build | libssl imports `openssl_rs_init_crypto@OPENSSL_RS_INTERNAL_1.0`; mismatch fails at load | encode the required internal export as a link/build assertion; record it in the split receipts | b | `forensics/tools/pair_contract_check.py`, build script |
| `SPLIT-EVIDENCE-REBIND-OWNERSHIP` | executed LOCAL-offset ownership assertion on split libssl | all LOCAL-offset assertions were N/A by construction; classification "INHERENT" proposed, left OPEN for a reviewer | independent reviewer confirms INHERENT or names the missing assertion; optionally add the split-only `readelf` assertion | e | `forensics/rt-split/SPLIT-OWNERSHIP.md` |
| `SPLIT-FUNCTIONAL-COHORT` | downstream cohort against the split pair | only curl 4/4; OpenSSH/nginx/HAProxy/Redis not run on the split pair | run OpenSSH then the remaining families against the split pair; record per-family L7 with split digests | b, d | downstream recipes, `evidence/release-split/*` |
| `SPLIT-ABI-SURFACE-FINGERPRINT` | embed the ABI-surface fingerprint in the built artifacts | fingerprint computed and CURRENT but vacuous; not embedded; pair check does not read it | embed in the internal version node at the next canonical build; extend `pair_contract_check.py` to compare | a (checker), b (embed) | `forensics/tools/abi_surface_fingerprint.py`, `pair_contract_check.py`, `frc_canonical_build.sh` |
| `REL-08` | make A16/A11 freeze-time records so the re-emission cascade stops | mechanism implemented (policy `freeze-time/1`); release-candidate refresh remains | regenerate A16 then A11 once at the frozen candidate and run `release_gate.py --require-freeze-time` | a, b | `forensics/tools/pin_manifest.json`, `evidence_currency.py`, `release_gate.py`, `forensics/FREEZE-TIME-SCOPE-2026-12-09.md` |
| `PROMO-08` | release 0.0.65 and publish with the now-present credentials | credentials present; no publish attempted since they were made available; crates.io serves 0.0.64 | run the release procedure, publish, verify crates.io serves 0.0.65 and the checksum matches | c | `Cargo.toml`, `evidence/release-0.0.65/PUBLICATION.md`, `forensics/tools/verify_release_payloads.py` |
| `DOC-01` | two independent stale-documentation audits | audit 1 (README) and audit 2 (status/handoff/ledger) recorded; reviewer ≠ author | complete when both audits are committed and their drift is fixed | a | `README.md`, `docs/STATUS-2026-12-08.md`, `docs/CANDIDATE-2026-12-08.md`, `docs/HANDOFF-2026-12-08.md`, `docs/TODO-LEDGER.*` |
| `PROMO-02` | publish 0.0.65 to crates.io | credentials now present (superseding the historical `error: no token found`); 0.0.65 not yet served | run the release procedure and `cargo publish`, then verify crates.io serves 0.0.65 | c | `Cargo.toml`, `evidence/release-0.0.65/PUBLICATION.md` |
| `EVIDENCE-LATENT-CYCLE-B85C` | remove the latent b85c freeze/ledger two-way cycle | `FREEZE-b85c` pins ledgers by digest; ledgers pin FREEZE by stale `freeze_sha256` (`63169cd1` vs `b08131b1`) | change ledger producers to drop `freeze_sha256` and keep the path; apply with the ordered re-emission | e, a | `evidence/FREEZE-b85c.json`, ledger producers |
| `PROMO-05` | close remaining evidence inconsistencies without weakening gates | `--check` reports `inconsistent-at-base=5`; 23 stale artefacts; `EVIDENCE-REBASE-DECISION` OPEN | resolve under `REL-05`/`REL-06` without `--update`; the A13 part needs the recorded DSO rebuilt | e, b | `forensics/tools/docs_consistency.py`, `evidence/a13`, `docs/RE-FREEZE-PLAN.md` |

---

## B. PARTIAL (8)

| ID | requirement (one line) | current evidence (ledger) | exact next action | needs | files |
|---|---|---|---|---|---|
| `REL-02` | the 1,000-family corpus | PARTIAL: seal at 223/226; `DOWNSTREAM-1000-SEAL` fails | link `nmh`/`partclone`, adjudicate `xilinx-bootgen`, re-run P1000 in a build venue | b | P1000 tools/data (as `CI-STRATUM-PHASE24`) |
| `REL-03` | curl and OpenSSH courts at the exact candidate | PARTIAL: courts/inventories exist; exact HEAD claim status is `CLAIM-APPLICABILITY-AUDIT-REMAINDER` | fetch the pinned authority binaries and run both courts at the exact candidate | b (network + authority binaries) | `forensics/downstream/curl-hybrid/*`, `evidence/safe-compatible/openssh/*` |
| `REL-04` | split ABI surface and single-ownership witnesses | PARTIAL: ABI fingerprint CURRENT but vacuous; split CT record `147b7b72` is record-level; witness audit NOT_RUN | build the split pair and execute the single-ownership/split-DSO witness audit at the ABI record identity | b | `forensics/rt-split/*`, `abi_surface_fingerprint.py` |
| `CONS-02` | first fully earned `SAFE_COMPATIBLE` via the OpenSSH closure campaign | PARTIAL: 23 INCONSISTENT; 5 records durable only by fetch-by-SHA; FRC-6 absent; docs gate red for the A13→t12 edge | bind FRC-6 EXECUTED; make the 3 recovered identities durable; repair `etp-t9`; rebuild the DSO → A13→A16→A11→A19 | b, d, e | `evidence/frc*`, `evidence/a13`, `evidence/etp-t9`, `docs/CHECKPOINT.json` |
| `ENV-01` | add the memguard installer wherever sessions run | docs/MEMORY-PROTECTION.md + docs/CI.md document it; fail-closed exit 97 verified via the repo wrapper; **installation not performed**; host still has plain symlinks and no `rustup.real` | run `forensics/tools/memguard/install.sh` in every image/profile and observe the exit-97 refusal; record the observed install | host environment action (no build; not Python/docs/git, so not in §E) | `forensics/tools/memguard/install.sh`, `docs/MEMORY-PROTECTION.md` |
| `EVIDENCE-CIRCULAR-DEPENDENCY-ETP` | break the ETP self-settling claim and the TRACEABILITY/HAZARDS cycle | genuine 8-node SCC; the two record edits were not applied | apply both edits inside one ordered claims → TRACEABILITY → RECONCILIATION pass | e, a | `evidence/etp/claims.json`, `evidence/etp-t15/RECONCILIATION.json` |
| `REL-09` | retain measured CT DSO bytes keyed by digest | release-assets workflow attaches digest-named DSOs + `SHA256SUMS`; not yet observed in a run | run on a `v*` tag, record the URL and reproduce each digest | a, b | `.github/workflows/release-assets.yml`, `evidence/release-0.0.65/CT-MATRIX.md` |
| `PROMO-06` | add a GitHub Actions split-pair build job | workflow added (`ubuntu-latest`, capped court, digests, phase-2 ABI courts); not observed green; no L7 | run it on a 16 GB runner, record URL + digests, confirm failure on a court/check, extend to L4/L7 | a, b | `.github/workflows/split-build.yml`, `forensics/tools/split_build.sh`, `frc_canonical_build.sh` |

`ENV-01` is **PARTIAL** after the §B/§F correction (was DONE). It is not a
Python/docs/git-only item: the remaining step mutates `~/.cargo/bin`.

---

## C. BLOCKED (9)

| ID | requirement (one line) | current evidence (ledger) | exact next action | needs | files |
|---|---|---|---|---|---|
| `RT-ALLOC` | cross-DSO allocation/destruction conservation | behavioural divergence fixed at `df7c6387e`; libssl still defines the seven allocator/init symbols locally | execute `SPLIT-SINGLE-OWNER-ARCHIVE`: green `ossl_rs_artifact_crypto` owning `runtime/{mem,init,err,err_state,thread,thread_events,threads_common,dso_shared}`, then gate the SSL artifact against it | b | `src/runtime/*`, `Cargo.toml`, split build |
| `DIV-FRODOKEM` | FrodoKEM admission/implementation | normative text unavailable (ISO Amd 2 HTTP 403) | obtain the normative text or record a deferral | e | docs only until the spec exists |
| `DIV-HQC` | HQC admission/implementation | final spec not issued | pin the spec when issued, or record a deferral | e | docs only until the spec exists |
| `REL-01` | bring the CT gate into the identity model | 0.0.65 is `NOT_RECONSTRUCTIBLE_AT_HEAD`; the split rebind is record-level only | run the CT gate at the candidate in a build/court venue | b, d | `forensics/ct-release-gate/*`, `evidence/release-0.0.65/CT-MATRIX.md` |
| `PROMO-01` | make the split pair the default build | needs two crate builds, a link, and L4/L7 re-validation; change set in `DEFAULT-BUILD-RECEIPT.md` | build both crates, link, re-run L4/L7 in a build venue | b | `forensics/rt-split/DEFAULT-BUILD-RECEIPT.md`, `Cargo.toml`, build script |
| `PROMO-03` | update `main` from `843c91c09` | PR #104 is open with red CI; `CI-PROMOTE` open | do not merge until `CI-PROMOTE` is green; then update through branch protection | e, b | `.github/workflows`, `main` |
| `PROMO-04` | complete staging promotion / receipt-checker CI | Docker socket permission denied; courts steps 3–10,14 NOT_RUN; 27 pre-existing regressions; docs red only for A13 | provide Docker access for the courts job; rebuild the DSO for the A13 half | d, b | `.github/workflows`, `forensics/regression-baseline.json`, `evidence/a13` |
| `PROMO-07` | merge `staging` into `main`, clean branches, stay honest about red checks | `origin/main` is `843c91c09`; PR #104 open with red required checks; no verified merge | resolve/declare every red check, merge through branch protection, then delete stale branches | e, b | `.github/workflows/`, `docs/RELEASE_GATES.md` |
| `CONS-03` | competitive performance vs OpenSSL/rustls/AWS-LC/BoringSSL | blocked by build venue; `PERF-WORKLOAD-TIMED-OPS-DECLARATION` is a prerequisite | settle the declaration, then run the PFP harness in a build venue | b, e | performance harness, `evidence/performance-frontier` |

---

## D. NOT_RUN (3)

| ID | requirement (one line) | current evidence (ledger) | exact next action | needs | files |
|---|---|---|---|---|---|
| `PQ-ACVP` | full ACVP/Wycheproof replay | requires build + vectors | run in a build window | b | vector harness, `evidence/*` |
| `FORMAL-LEAN` | Lean/nanoda replay of the lattice result | paper PDF blocked; toolchain absent | pinned venue + toolchain | b, e | new proof files |
| `ACC-52` | Section 52 frontier criteria | 0 demonstrated | draft the mapping after `ACC-51` names the missing link | a (draft), b (closing) | new ACC-52 document |

---

## E. What can be executed in this environment (Python/docs/git only)

This section is a plan; none of it is claimed as done here.

| batch | items | why it is executable here | what it does **not** do |
|---|---|---|---|
| **P0** | this document + receipt + ledger reference | docs + JSON validation | moves no status except the `ENV-01` correction (§B) |
| **P1** | `ACC-51` → `ACC-52` | compile an acceptance checklist and criteria map from receipts already in the tree | does not close the vertical chain; closing is build-gated |
| **P2** | `CBOM-DEPS` | edit `cbom_export.py` and re-run `cbom_check.py`; or record why the graph cannot supply the edges | only if the assumption-level graph is the right source; otherwise records the refusal |
| **P3** | `FORMAL-ARITH` | draft lemma statements and a proof plan | proving stays `b` |
| **P4** | `DS-SAFECOMPAT-CURL` | `consumer_closure.py` is Python and the install tree exists on disk | records the court at the current identity; no `SAFE_COMPATIBLE` claim |
| **P5** | `SPLIT-EVIDENCE-REBIND-OWNERSHIP` | read-only reviewer adjudication of an already-written classification | reviewer must not be the author (AGENTS §15) |
| **P6** | docs identity alignment (`STATUS`/`CANDIDATE`/`CHECKPOINT` → HEAD + the 805-test receipt) | docs only | re-dirties the `etp6/MANIFEST` pins; `--refreeze` last; the A13 edge remains; needs owner sign-off because it moves the declared evidence tip |
| **P7** | `EVIDENCE-REBASE-DECISION` → `EVIDENCE-CURRENCY-CLASSIFICATION`, `EVIDENCE-CIRCULAR-DEPENDENCY-ETP`, `EVIDENCE-LATENT-CYCLE-B85C`, non-A13 part of `PROMO-05` | pure Python edits/checks once the owner chooses A/B/C/D | the A13 part of `PROMO-05` still needs the DSO rebuild (`b`) |
| **P8** | `PERF-WORKLOAD-TIMED-OPS-DECLARATION` | edit the registry and regenerate five pins in Python | needs the owner's timed-operation decision first; `CONS-03` still needs `b` |

Ordering: **P1–P5 are independent and can start immediately**; **P6** needs an
owner decision on the declared evidence tip; **P7/P8** need owner decisions and
should run as single ordered chains, not incremental repairs.

Venue-gated work that cannot run here: `b` (build: `REL-01`–`REL-04`,
`CI-STRATUM-PHASE24`, `PROMO-01`, `PROMO-04`, `CONS-03`, the `RT-*`/`SPLIT-*`/
`SSL-*`/`CT-*`/`TLS13-*`/`PKI-PQ`/`RT-SINGLE-OWNER`/`PQ-ACVP` rows), `c`
(`PROMO-02`/`PROMO-08` publish step; credentials are present), `d` (`CI-PATH`, `CI-GUARD`, courts), `e` (specs, FRF venue,
governance).

## F. Contradictions found

Resolution (P6 docs alignment, `forensics/DOCS-ALIGNMENT-P1-P8-2026-12-08.md`):
items 1–3 and 5–6 are corrected in the documents they name; item 4 is a
reporting shorthand, item 7 remains an open wording note, and items 8–9 are
supplementary notes. No ledger status was moved by this alignment beyond the
already-recorded `ENV-01` DONE→PARTIAL correction.

1. **`ENV-01`: DONE vs its own evidence.** The row is DONE while its evidence
   says "Installation itself was NOT performed and is not claimed" and its next
   action is to run `install.sh`. `docs/TASKS-2026-12-08-MEMORY-RELEASE.md` §11
   marked it OPEN, and the host still has `cargo`/`rustc` symlinked to `rustup`
   with no `rustup.real`. Corrected to PARTIAL in §B and in TASKS §11; this is
   the only status change.
2. **Task doc vs ledger statuses.** `TASKS-2026-12-08-MEMORY-RELEASE.md` still
   lists `REL-01` OPEN (ledger: BLOCKED) and `REL-06`, `REL-07` OPEN (ledger:
   DONE for identity/document scope). The task doc was stale relative to the
   ledger, not the reverse. Corrected in TASKS §7.
3. **Identity headers disagree.** At the time of this plan, `TASKS` named source
   identity `46597aa33`; the ledger `integration_head` and `STATUS` named
   `4cba1f2e4`; git HEAD was `090686c35`; `HANDOFF` named `e1c2c7228`. The P6
   alignment binds all five to HEAD `09366ef27` and candidate `6ec302378`; the
   second docs audit (2026-12-09) then binds them to HEAD `b3dd4fa93` with the
   same candidate `6ec302378` (later docs/evidence-only commits do not move the
   candidate). No status row is affected.
4. **Count shorthand.** "DONE 107 / OPEN 34 / PARTIAL 4 / BLOCKED 9" sums to
   154; the 161 total also needs CLOSED 4 and NOT_RUN 3. The ledger's own summary
   line names all six, so this is a reporting shorthand, not a ledger defect.
5. **`TLS13-RESUMPTION-GROUP` next action is stale.** The ledger said to "store
   the initial group in `session.kex_group`", but `docs/OPEN-TRIAGE-2026-12-05.md`
   records `record_session_kex_group` already wired in `src/ssl/statem/statem_clnt.rs`
   and `src/ssl/statem/statem_srvr.rs`; only the client PSK offer remains.
   Status OPEN is still correct; the next-action text overstated the gap.
   Corrected in the ledger by P6.
6. **`REL-06`/`REL-07` evidence text is older than the document it points at.**
   Both rows cited evidence tip `6bdcc96f3` and counts `CURRENT=14 … INCONSISTENT=22`;
   `STATUS-2026-12-08.md` measured at `4cba1f2e4` reads `CURRENT=15 … INCONSISTENT=23`;
   the later freeze-time run at `587d093c7` reads the same counts with
   `FREEZE_TIME=0` (`forensics/FREEZE-TIME-SCOPE-2026-12-09.md`).
   The DONE scope (identity/document) still holds; the evidence text was refreshed
   by P6, with the post-P8 staleness recorded.
7. **`PROMO-05` mixes two metrics.** "`inconsistent-at-base=5`; 23 stale
   artefacts" and `STATUS`'s "23 INCONSISTENT" are different measurements that
   share a number; neither is wrong, but the row should say which metric it
   quotes.
8. **No contradiction found** between the ledger summary and a recount of the
   JSON items, or between `STATUS` §3/§7 and `FINAL-BLOCKERS-2026-12-08.md`.
9. **Single-step decomposition source.** The one-step next actions used in §E for
   `ACC-51`/`ACC-52`, `CBOM-DEPS`, `FORMAL-ARITH` and `DS-SAFECOMPAT-CURL` come
   from `docs/OPEN-TRIAGE-2026-12-05.md`; that document is a 2026-12-05 snapshot
   and its status counts (n=91) are superseded by the current ledger.

## G. Validation and NOT_RUN

- `python3 -c "json.load(...)"` on `docs/TODO-LEDGER.json`: parses; 161 items;
  `summary` equals the item recount after the §B correction.
- `docs_consistency.ledger_findings`: `failures=[]`; the one note is the two
  curated alias rows (`PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).
- NOT_RUN: the full `docs_consistency.py` gate (not re-run; the A13 edge and the
  documented `etp6/MANIFEST` re-dirtying remain open), any Rust build/test,
  courts, Docker, CT, performance, P1000, `--freshness`, and every batch in §E.

---

**Superseded 2026-12-10: split is now the default.** The `CANONICAL-SPLIT-LINK`
and `PROMO-01` rows in §A are historical: the canonical build
(`forensics/tools/build_phase2.sh`, `forensics/tools/frc_canonical_build.sh`)
now emits the split pair by default, with `OPENSSL_RS_MONOLITHIC=1` as the
byte-identical monolithic rollback. Verified by split-build push run
`48460778102` (both configs, 0 duplicate definitions, pair contract, 11/11
phase-2 ABI courts incl. `ABI-LOAD`) and dispatch run `48461605160`
(curl+OpenSSH L4/L7); `SPLIT-FUNCTIONAL-COHORT` stays PARTIAL because other
families were not run. `SPLIT-LINK-NO-MULTIPLE-DEFINITION` stays OPEN. The
ledger (`docs/TODO-LEDGER.json`/`.md`) is authoritative. See
`forensics/SPLIT-DEFAULT-FLIP-2026-12-10.md`.
