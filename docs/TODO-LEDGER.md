# OpenSSL-RS — Canonical TODO ledger (tracked)

Authority: this file and `TODO-LEDGER.json` are the single tracked backlog. Every
closed item names its evidence; every open item names its blocker and next action.
Status ∈ {DONE, IN_PROGRESS, OPEN, BLOCKED, NOT_RUN}.

Last updated: 2026-12-03. Integration head: `integrate/pq-repairs` @ `d72c60d9c`.

## A. Integration / CI (blocking promotion and SAFE_COMPATIBLE)

| ID | Item | Status | Evidence / blocker | Next action |
|---|---|---|---|---|
| CI-CALLBACK | Callback inventory rebound to head | DONE | `ff9687996`; gate pass, `SOURCE_UNCHANGED`, unresolved 0 | — |
| CI-STRATUM-PHASE18 | HOSTILE-BOUNDARY-REGISTER | DONE | `cdbb6f820`; `artifacts/phase18/COURTS.json` regenerated at head (ssl shipped unsafe 3668 < 3735 bound, no drift); `run_courts.py --phase 18 --phase 20` exit 0; record reproduces in every field | — |
| CI-STRATUM-PHASE20 | CUSTODIAN-BOUNDARY-REGISTER | DONE | `cdbb6f820`; record regenerated: CUSTODIAN-BOUNDARY-REGISTER and RT-CUSTODIAN-RESIDUALS pass (63962 live residuals, 0 findings); only the two pre-existing quarantined items remain with matching signatures; `run_courts.py --phase 18 --phase 20` exit 0 | — |
| CI-STRATUM-PHASE24 | candidate-freeze / atlas / tier / failure-min | OPEN | `d72c60d9c`; re-measured 24.11 + 24.12 at the current install (0.0.54, `identity_hash=e7ca50c4…`) in an 8 GiB/12 GiB-DATA court. **RT-CANDIDATE-FREEZE now PASSES** (was `72e9b232…`/0.0.46) and RT-P1000-RUN passes; P1000 peaked at the 8 GiB cap (`max=114861`) with `oom=0 oom_kill=0`, 7758 s. Regenerated the pure derivations (reconciliation, shared-blockers, recipe-campaign, close-batch) + generated docs (biggest-movers, seal census) and fixed a hardcoded no-op sensitivity mutation in `downstream_reconciliation.py`. **17/19 courts pass.** Remaining: (1) DOWNSTREAM-1000-SEAL genuinely fails — the current run has 3 `DROP_IN_FAIL` of 226 (nmh, partclone, xilinx-bootgen), so the candidate does not reach baseline for every measurable family (223/226) and the hand-authored seal markers/roots are stale; (2) RT-BLOCKER-REMEDIATION — the 24.17 record's `still-blocked:libssh`/`missing_tool: cmake` is contradicted because the 2026-12-01 pinned-cmake venue seam (`29a5816d8`) now builds libssh to L7-functional. See `evidence/build-window-2026-12-02/phase24-freeze-REPAIR.md` | SEAL adjudication: (a) update `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md` derived markers/bound-roots to the new plane and record the 3 `DROP_IN_FAIL` (223/226) as the seal's bounded finding; (b) correct 24.17 `still-blocked:libssh` (preserve the historical claim; add resolution-by-cmake-admission), then re-run `phase24_courts.py` (expect 18/19; seal remains the genuine finding). No `all_pass` claim is made |
| CI-STRATUM-PHASE25 | phase25 courts | DONE | `4b1ebbf5c`; 22/22 pass, `run_courts.py --phase 25` exit 0; census/Miri/18 planes regenerated at head; absent-registry seal bug + 4 GiB re-hash `MemoryError` fixed; 3 stale quarantine entries removed | — |
| CI-PROMOTE | Promote integration to main | OPEN | PR #104 (staging) red; `integrate/pq-repairs` not in staging/main | after courts green, PR/merge |
| CI-PATH | Court PATH (cargo) | OPEN | `cargo: not found` without explicit PATH | fix in image/profile |
| CI-GUARD | Profile-aware resource cap | OPEN | 4 GiB RLIMIT_DATA failed; closure needed 8 GiB | unified resource-contained court |

## B. Source repairs

| ID | Item | Status | Evidence |
|---|---|---|---|
| SRC-MLDSA-CLEANSE | Ownership-enforced signing entropy cleanse + canary test | DONE | `173dd127f`; before fail / after pass |
| SRC-SSL-UNSAFE | Remove 4 shipped unsafe sites (bound unchanged) | DONE | `6b071baa9`; ssl 3739→3668; 2689 pass |
| SRC-MLKEM-IMPLICIT | Rust implicit rejection = `J(z‖c)` + cross-language vector | DONE | `66df67e98`; K and `J(z‖c')` byte-for-byte |
| SRC-SEMANTICS | Assumption-graph semantics corrected | DONE | `c42d5e82f`; validator 0, tests 10/10 |

## C. Post-quantum assurance

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| PQ-MLKEM-LEAKAGE | Candidate-bound CT (ctgrind/dudect) on decapsulation | OPEN | needs harness + tools |
| PQ-MLKEM-768-1024 | Rust↔reference vectors for 768/1024 | OPEN | extend existing vector test |
| PQ-SLHDSA-RANDOM | Randomized/hedged signing (opt_rand) implementation+test | OPEN | obligation added, no test |
| PQ-ACVP | Full ACVP/Wycheproof replay | NOT_RUN | needs build + vectors |
| PQ-MLDSA-RNG | (see SRC-MLDSA-CLEANSE) | DONE | — |

## D. Runtime architecture

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| RT-SINGLE-OWNER | Single-owner runtime partition | OPEN | split increments + conservation |
| RT-SPLIT-0 | Split increment 0 (`ssl_ciph_table.rs` under cfg) | OPEN | build window |
| RT-SPLIT-1 | Split increment 1 (`ssl_err_legacy.rs`, one boundary item) | OPEN | after 0 |
| RT-ALLOC | Cross-DSO allocation/destruction conservation | OPEN | consumer-visible defect |

## E. TLS / PKI

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| TLS-HYBRID-DESIGN | Hybrid TLS consumption design (21 tasks) | DONE | `docs/CAMPAIGN-C/DESIGN-TASKS.json` |
| TLS-HYBRID-IMPL | Consume groups in handshake; `SecretArray<64>`→≥80 | OPEN | implement + build |
| TLS-HYBRID-INTEROP | Interop + downgrade/resumption tests | OPEN | after impl |
| PKI-PQ | PQ cert encoders present; composite/chain/policy absent | OPEN | implement per RFC |

## F. Downstream / SAFE_COMPATIBLE

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| DS-SAFECOMPAT-OPENSSH | SAFE_COMPATIBLE OpenSSH | OPEN | currently not MET; FRC-5 closure + CI |
| DS-SAFECOMPAT-CURL | SAFE_COMPATIBLE curl | OPEN | currently not MET; FRC-5/6 |
| DS-COUNT-200 | Move 167/1000 toward 200 | OPEN | downstream expansion |
| DS-NGINX-HAPROXY-REDIS | Continue high-value consumers | OPEN | after openssh/curl |

## G. Diversification

| ID | Item | Status | Blocker |
|---|---|---|---|
| DIV-FRODOKEM | FrodoKEM admission/implementation | BLOCKED | ISO Amd 2 HTTP 403 |
| DIV-HQC | HQC admission/implementation | BLOCKED | final spec not issued |

## H. Formal / research

| ID | Item | Status | Blocker |
|---|---|---|---|
| FORMAL-LEAN | Lean/nanoda replay of the lattice result | NOT_RUN | toolchain + measured cap |
| FORMAL-ARITH | Machine-checked arithmetic proofs | OPEN | reference models exist; proofs not |
| CBOM-SCHEMA | Validate CBOM against official CycloneDX schema | OPEN | schema fetch |
| CBOM-DEPS | Hybrid component `dependsOn` | OPEN | graph mechanism edges |
| QUARANTINE-MLDSA-SIG | Validate quarantined ML-DSA signature model | OPEN | write/run test |

## I. Acceptance

| ID | Item | Status |
|---|---|---|
| ACC-51 | §51 minimum criteria | PARTIAL (3 demonstrated / 3 partial / 4 not run) |
| ACC-52 | §52 frontier criteria | NOT_DEMONSTRATED (0) |
| RECEIPT | Assumption-aware receipt template | DONE |
| POLICY-DESIGN | Provider policy design | DONE (implementation OPEN) |
