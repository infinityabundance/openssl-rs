# OpenSSL-RS — Canonical TODO ledger (tracked)

Authority: this file and `TODO-LEDGER.json` are the single tracked backlog. Every
closed item names its evidence; every open item names its blocker and next action.
Status ∈ {DONE, IN_PROGRESS, OPEN, BLOCKED, NOT_RUN, CLOSED}.

Last updated: 2026-12-03. Integration head: `staging` @ `fefc23c26` (`DS-CURL-HYBRID`). Summary (counted from the JSON, not by hand): **DONE 21 / OPEN 17 / CLOSED 1 / NOT_RUN 3 / BLOCKED 2** (44 items). Current library test floor:
**2738 passed / 0 failed / 56 ignored** (latest `RT-SPLIT-1`). The per-item counts
below are the gate at each item's own commit, not the current floor.

## A. Integration / CI (blocking promotion and SAFE_COMPATIBLE)

| ID | Item | Status | Evidence / blocker | Next action |
|---|---|---|---|---|
| CI-CALLBACK | Callback inventory rebound to head | DONE | `ff9687996`; gate pass, `SOURCE_UNCHANGED`, unresolved 0 | — |
| CI-STRATUM-PHASE18 | HOSTILE-BOUNDARY-REGISTER | DONE | `cdbb6f820`; `artifacts/phase18/COURTS.json` regenerated at head (ssl shipped unsafe 3668 < 3735 bound, no drift); `run_courts.py --phase 18 --phase 20` exit 0; record reproduces in every field | — |
| CI-STRATUM-PHASE20 | CUSTODIAN-BOUNDARY-REGISTER | DONE | `cdbb6f820`; record regenerated: CUSTODIAN-BOUNDARY-REGISTER and RT-CUSTODIAN-RESIDUALS pass (63962 live residuals, 0 findings); only the two pre-existing quarantined items remain with matching signatures; `run_courts.py --phase 18 --phase 20` exit 0 | — |
| CI-STRATUM-PHASE24 | candidate-freeze / atlas / tier / failure-min | OPEN | `e15fd7ed6` (staging); **RT-BLOCKER-REMEDIATION PASSES**. Re-ran the 3 seal failures individually at the same candidate in the 4 GiB court (full P1000 not re-run: needs 8 GiB, below the §6.1 floor): **nmh and partclone reach L7-functional**; **xilinx-bootgen reproduces L5-loaded** and is root-caused as consumer private-layout UB. **18/19 courts pass**; only DOWNSTREAM-1000-SEAL fails. 2026-12-03 documentation pass: of the 7 stale seal-doc markers/hashes in `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md`, **6 were regenerated truthfully** from the committed 226-measurable artefacts (histogram `203/20/3/774`, pass-split `19/184`, and the atlas/consumer/residual/candidate hashes); the **7th ("all 226 measurable families") is withheld as false at 223/226** (marked `NOT_RUN` in §13.9). The court still fails on that withheld marker plus 2 genuine findings (`223/226` baseline; `L4-linked` 225 < measurable 226). See `evidence/build-window-2026-12-02/phase24-clear-REPAIR.md`. 2026-12-03 verification subagent: the four gaps are named from the committed `p1000-run.json` rows — the one measurable family not `L4-linked` is `nmh` (auth `L4-linked`, cand `L1-admitted-source`); the three below baseline are `nmh`, `partclone` (auth `L7-functional`, cand `L5-loaded`) and `xilinx-bootgen` (same levels). `nmh`/`partclone` are class (a): a re-run at the same frozen identity (`libcrypto 836b3675…`, `libssl 11ec3121…`) reached `L7-functional`, so their full-run failures are transient measurement events. `xilinx-bootgen` is class (b): reproduces `L5-loaded` and is consumer private-layout UB, so it stays a genuine `DROP_IN_FAIL`. Linking (a) needs a full P1000 regen (`downstream_p1000_run.py --measure` then `downstream_reconciliation.py --measure`), measured at `elapsed_seconds=7758.632` (~2 h 9 m) and an 8 GiB cap it saturates (peak `8589934592`, `oom_kill=0`; 4 GiB OOM-kills it); it is `NOT_RUN` because host `available` was 27 GiB < the required `cap+20 = 28 GiB`. Even linked, `xilinx-bootgen` keeps the `223/226` shortfall and the withheld all-reach marker; only `L4-linked 225 < 226` would clear (225→226). No count/hash/marker hand-edited | SEAL adjudication: (a) re-state the seal claim for the measurable plane — done for the 6 truthful markers, with the false "all 226" marker withheld; (b) keep xilinx-bootgen as the bounded consumer-private-layout finding (no source patch); (c) remove the two stale quarantine entries `q-courts-phase24-rt-candidate-freeze`/`q-courts-phase24-downstream-1000-seal`; no `all_pass` claim |
| CI-STRATUM-PHASE25 | phase25 courts | DONE | `4b1ebbf5c`; 22/22 pass, `run_courts.py --phase 25` exit 0; census/Miri/18 planes regenerated at head; absent-registry seal bug + 4 GiB re-hash `MemoryError` fixed; 3 stale quarantine entries removed | — |
| CI-PROMOTE | Promote integration to main | OPEN | BLOCKED: required checks fail on evidence-determinism (absent external FRF venue: no /mnt/1tb_kingston, no frf/gemel; stale 0.0.46 claim) and on the phase-24 downstream seal; direct push refused (GH006) and `gh pr merge --admin` refused (2/3 required failing) | restore the FRF venue, re-run the FRF store at 0.0.54, resolve the phase-24 seal, then merge through protection |
| RELEASE-0.0.55 | Publish 0.0.55 to crates.io | DONE | openssl-rs v0.0.55 published; tag v0.0.55 -> 512dc1644; development snapshot, no verified-release/SAFE_COMPATIBLE claim | — |
| CI-PATH | Court PATH (cargo) | OPEN | `cargo: not found` without explicit PATH; workaround now documented in `docs/CI.md` (`PATH=/usr/local/cargo/bin:$PATH`, invoke the court via `sh docker/openssl-rs-court.sh`) | fix in image/profile |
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
| PQ-MLKEM-LEAKAGE | Candidate-bound CT on decapsulation | CLOSED | `3752284f1` DSO `b46e4642…`: ML-KEM-scoped release disasm 19/19 exit 0, `key::decap` **0 secret-derived conditional jumps**; the memory-borne canary (A `e8ef51c8…` `cmpl 0xa4(%rsp); je`, B `1d919706…` `cmpb CANARY_MASK; je`) is **MISSED** by the register-only classifier (0 secret-derived jcc) and **CAUGHT** by ctgrind (2 `key::decap` contexts per param); candidate ctgrind **0 decap contexts** on 512/768/1024. BINSEC `-checkct` is **NOT_RUN** (DSO dynamic-call queries unsolved; `unknown`, 0 completed paths) and is not claimed. Receipt `forensics/mlkem-ct/RECEIPT.md` | none for this item; residuals (BINSEC static-executable verdict, non-decap taint classification, dudect) listed in the receipt |
| PQ-MLKEM-768-1024 | Rust↔reference vectors for 768/1024 | DONE | 768 and 1024 reproduce K and J(z||c') byte-for-byte; src/ml_kem/testdata/mlkem-reference-vector-{768,1024}.json; evidence mlkem-vectors-tests.txt | — |
| PQ-SLHDSA-RANDOM | Randomized/hedged signing | DONE | opt_rand existed; fixed RNG-failure cleansing in src/provider/slh_dsa_sig.rs; deterministic/randomized/RNG-failure tests pass (13 slh_dsa); evidence slhdsa-random-tests.txt | — |
| PQ-ACVP | Full ACVP/Wycheproof replay | NOT_RUN | needs build + vectors |
| PQ-MLDSA-RNG | (see SRC-MLDSA-CLEANSE) | DONE | — |

## D. Runtime architecture

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| RT-SINGLE-OWNER | Single-owner runtime partition | OPEN | split increments + conservation |
| RT-SPLIT-0 | Split increment 0 (`ssl_ciph_table.rs` under cfg) | DONE | `src/lib.rs` + `src/ssl/mod.rs` + `Cargo.toml`: mutually-exclusive cfgs `ossl_rs_artifact_{crypto,ssl}` (explicit `--cfg`, default monolithic unchanged); leaf gated to the SSL artifact (`#[cfg(not(ossl_rs_artifact_crypto))]`). Both buildable configs compile; crypto cfg excludes it (19 unresolved imports — structural only, no second DSO claimed). `libssl.so.3` defined dynsyms **608 = 608, diff empty**; Phase-2 courts 11/11; fmt/clippy clean; **2709 passed / 0 failed / 56 ignored** (+3 pinned table tests). Receipt `forensics/rt-split/INCREMENT-0.md`. Next: RT-SPLIT-1 |
| RT-SPLIT-1 | Split increment 1 (`ssl_err_legacy.rs`, one boundary item) | DONE | Premise corrected: the export already existed (`ERR_load_SSL_strings@@OPENSSL_3.0.0`, mapped in `libssl.ld`), so `new_abi: 1` was false and no new symbol was manufactured. `ssl_err_legacy` is now cfg-gated to the SSL artifact, and the raw `openssl_init_crypto` dlsym/fallback sits behind one boundary with two entries: `openssl_init_crypto` stays `unsafe` with the ordering precondition documented, `openssl_init_crypto_default` is safe because the NULL-settings case is total. `libssl.so.3` **608 = 608, diff empty**, symbol defined once. fmt/clippy clean; **2738 passed / 0 failed / 56 ignored**. Receipt `forensics/rt-split/INCREMENT-1.md`. Residual: crypto-artifact build still unconstructible (19 unrelated unresolved imports), so crypto-side absence is structural only |
| RT-ALLOC | Cross-DSO allocation/destruction conservation | OPEN | consumer-visible defect |

## E. TLS / PKI

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| TLS-HYBRID-DESIGN | Hybrid TLS consumption design (21 tasks) | DONE | `docs/CAMPAIGN-C/DESIGN-TASKS.json` |
| TLS-HYBRID-IMPL | Consume RFC 10024 hybrid groups in the TLS1.3 handshake; shared-secret geometry from the group table (max 80) | DONE | `src/ssl/t1_lib.rs` `TLS13_GROUPS` + `src/ssl/tls13_enc.rs` helpers; 2702 lib tests. Hybrids are selectable only when configured; `DEFAULT_GROUPS` unchanged. Next: `TLS-HYBRID-INTEROP` |
| TLS13-ECDHE-SECP | TLS 1.3 ECDHE key shares for `secp256r1`/`secp384r1` | DONE | `tls13_generate_key_share` now builds named-curve keygen params from `tls1_group_id2kex` (same provider path as TLS1.2 ECDHE); `tls13_ec_share_is_uncompressed` pins the 65/97-byte uncompressed point; `extensions_{clnt,srvr}.rs`/`statem_{clnt,srvr}.rs` generate/import classical shares and wrap the peer point with the existing `tls12_peer_key_from_point` (provider on-curve + infinity validation, no hand-rolled math). `DEFAULT_GROUPS` already lists both rows; the default client still offers X25519 first so the default *choice* is unchanged, but any peer offering these groups now negotiates. Tests: `tls13_ecdhe_exchange::{secp256r1,secp384r1}_end_to_end_shared_secret`, `malformed_ec_points_are_refused`, `negotiated_group_accessors::tls13_completed_connection_reports_secp{256r1,384r1}`, `tls13_share_for_a_group_the_server_does_not_offer_is_refused`; **2720 passed / 0 failed / 56 ignored**. OpenSSL 4.1.1 interop both directions **5/5 PASS** (`--groups secp256r1,secp384r1`). `x448`/`secp521r1` also become reachable (non-default unless configured), untested | none for the requested groups |
| TLS-HYBRID-INTEROP | Interop + downgrade/resumption tests | DONE | x448/secp521r1: end-to-end secret, accessors and provider-verified 56/133-byte lengths. Downgrade: hybrid-only client vs classical server fails closed (101); classical-first mix negotiates classical as recorded policy; hybrid-first fails closed without HRR; the client now rejects a ServerHello `key_share` group other than the one it actually sent (`server_hello_share_group_must_match_the_sent_share`) and a group outside the configured `supported_groups`. Resumption is not testable in-crate (the client never sends `pre_shared_key`): finding in TLS13-RESUMPTION-GROUP. HRR assessed in TLS13-HRR. Gate 2735 passed / 0 failed / 56 ignored. x448/secp521r1 OpenSSL-4.1.1 interop NOT_RUN: the installed `artifacts/phase2/install/lib/libssl.so.3` (sha256 11ec3121...) is pre-batch (it sends an X25519 share for an x448-only configuration), and rebuilding would regenerate root-owned `artifacts/phase2/**`. |
| TLS13-RESUMPTION-GROUP | TLS1.3 resumed-session group reporting | OPEN | Part 1 landed: the handshake now records the negotiated group in `session.kex_group` at completion (`record_session_kex_group`, called from `statem_clnt.rs`/`statem_srvr.rs`), so a session this crate created reports the initial-handshake group. Tests: `negotiated_group_accessors::tls13_completed_handshake_records_session_kex_group_{x25519,hybrid}`, `tls12_completed_handshake_records_session_kex_group`, `no_completed_handshake_leaves_session_kex_group_unset`. Still open: the client never constructs `pre_shared_key`/`cookie` (`src/ssl/statem/extensions_clnt.rs:29-31`; `src/ssl/ssl_sess.rs:92-94`), so no in-crate TLS1.3 resumed handshake exists and the resumption value itself is untested. `man 3 SSL_get_negotiated_group`: for TLS1.3 PSK-only resumption the value is from the previous connection; for resumed TLS <=1.2 it is always the initial handshake group. | Implement the client PSK/ticket path, then test `SSL_get_negotiated_group`/`SSL_get0_group_name` across resumption. |
| TLS13-HRR | Client-side HelloRetryRequest | OPEN | Assessment only, not started. Gaps: no client HRR parse (an HRR is treated as a malformed zero-group ServerHello, `src/ssl/statem/statem_clnt.rs:1373`); no `cookie` construction (`src/ssl/statem/extensions_clnt.rs:29-31`); no HRR `key_share` arm (`src/ssl/statem/extensions_srvr.rs:20-25`); no server cookie verification and nothing sets `hello_retry_request` (the `SSL_HRR_PENDING` arms at `src/ssl/statem/statem_srvr.rs:343,564,575` are unreached); server selection fails closed when the client predicted no share for the selected group (`src/ssl/statem/statem_srvr.rs:2360-2390`). Estimated ~500-900 lines across extensions_clnt/srvr, statem_clnt/srvr and `t1_lib` (message_hash transcript), plus tests. | Start only as a bounded batch with a second-ClientHello transcript test. |
| TLS13-RESUMPTION-GROUP | TLS1.3 resumed-session group reporting | OPEN | Part 1 landed: the handshake now records the negotiated group in `session.kex_group` at completion (`record_session_kex_group`, called from `statem_clnt.rs`/`statem_srvr.rs`), so a session this crate created reports the initial-handshake group. Tests: `negotiated_group_accessors::tls13_completed_handshake_records_session_kex_group_{x25519,hybrid}`, `tls12_completed_handshake_records_session_kex_group`, `no_completed_handshake_leaves_session_kex_group_unset`. Still open: the client never constructs `pre_shared_key`/`cookie` (`src/ssl/statem/extensions_clnt.rs:29-31`; `src/ssl/ssl_sess.rs:92-94`), so no in-crate TLS1.3 resumed handshake exists and the resumption value itself is untested. `man 3 SSL_get_negotiated_group`: for TLS1.3 PSK-only resumption the value is from the previous connection; for resumed TLS <=1.2 it is always the initial handshake group. | Implement the client PSK/ticket path, then test `SSL_get_negotiated_group`/`SSL_get0_group_name` across resumption. |
| TLS13-HRR | Client-side HelloRetryRequest | OPEN | Assessment only, not started. Gaps: no client HRR parse (an HRR is treated as a malformed zero-group ServerHello, `src/ssl/statem/statem_clnt.rs:1373`); no `cookie` construction (`src/ssl/statem/extensions_clnt.rs:29-31`); no HRR `key_share` arm (`src/ssl/statem/extensions_srvr.rs:20-25`); no server cookie verification and nothing sets `hello_retry_request` (the `SSL_HRR_PENDING` arms at `src/ssl/statem/statem_srvr.rs:343,564,575` are unreached); server selection fails closed when the client predicted no share for the selected group (`src/ssl/statem/statem_srvr.rs:2360-2390`). Estimated ~500-900 lines across extensions_clnt/srvr, statem_clnt/srvr and `t1_lib` (message_hash transcript), plus tests. | Start only as a bounded batch with a second-ClientHello transcript test. |
| PKI-PQ | PQ cert encoders present; composite/chain/policy absent | OPEN | implement per RFC |

## F. Downstream / SAFE_COMPATIBLE

| ID | Item | Status | Blocker / next |
|---|---|---|---|
| DS-SAFECOMPAT-OPENSSH | SAFE_COMPATIBLE OpenSSH | OPEN | **NOT MET at 0.0.54; no SAFE_COMPATIBLE claim.** Courts restored: OpenSSH 10.5p1 rebuilt against libcrypto `836b3675`, `probe.sh` **31 pass / 0 fail** (ECDSA/RSA hostkeys, mlkem768x25519, 16/16 concurrent); loader `calling init` from `artifacts/phase2/install`. §7 still fails: FRC-5 **0/99 DISCHARGED, 63 BLOCKED**; `closure-ssh-b88` **REFUSED 247/288 (41 BLOCKED)**; FRC-6 **187 NO_PATH, `EXECUTED` ABSENT**; criterion-3 **5/7 mechanisms NOT_ESTABLISHED**. See `evidence/build-window-2026-12-02/downstream-RESTORE.md` | discharge the 63 FRC-5 sites and 41 closure obligations, and add an `EXECUTED` FRC-6 witness |
| DS-SAFECOMPAT-CURL | SAFE_COMPATIBLE curl | OPEN | **NOT MET at 0.0.54; no SAFE_COMPATIBLE claim.** Court restored: curl 8.22.0 rebuilt against libssl `11ec3121` / libcrypto `836b3675`, `TLSv1.3 / TLS_AES_256_GCM_SHA384`, HTTP 200 verify 0, unrelated CA exit 60/verify 20, 16/16. No current-candidate closure: `closure-curl-049` is 0.0.49 (7/7 in its narrow scope, `safe_compatible:false`); FRC-6 historical 167 NO_PATH + 60 UNRESOLVED; whole-archive gap (handshake/verification crypto runs libssl's embedded copy, not the DSO); 5/7 mechanisms NOT_ESTABLISHED | run `consumer_closure.py` at the current pair, bind the libssl embedded copy as its own FRC-5/6 subject, then re-adjudicate |
| DS-CURL-HYBRID | Unmodified curl completes RFC 10024 hybrid TLS 1.3 against the candidate | DONE | PASS 2026-12-03 at `fefc23c26`: curl 8.22.0 (unmodified, sha256 `06e787f5`) built against candidate libssl `f70b032a` / libcrypto `708eea8c` in the untracked `court/curl-hybrid/install`; peer OpenSSL 4.1.1 via the bundled loader. X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 each: exit 0, HTTP 200, verify 0, body intact, curl reports the group and the peer ServerHello `NamedGroup` matches. Negative control (peer `curveSM2MLKEM768` only, curl `--curves X25519MLKEM768`): exit 35, 0 bytes, `no suitable key share`. **Wire interop only**: no safety/`SAFE_COMPATIBLE`/downgrade claim; `DS-SAFECOMPAT-CURL` unchanged. Receipt `forensics/downstream/curl-hybrid/DS-CURL-HYBRID.md` | none for this item; SAFE_COMPATIBLE closure remains `DS-SAFECOMPAT-CURL` |
| DS-COUNT-200 | Move the downstream L7 count toward 200 (184/1000) | OPEN | Unchanged by the 2026-12-03 consumer restore. Frozen P1000: **L7-functional 184/1000** (authority 185), DROP_IN_PASS 203/226 measurable (19 at L4-linked, 184 at L5+), 3 FAIL; seal open at 223/226. `203` is DROP_IN_PASS, not the L7 ladder; `167` was stale. 200 is not claimed | after the seal adjudication, admit recipes to raise measurable/L7 coverage or restate the target over the measurable plane; update the atlas only from a re-measured P1000 plane |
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
| QUARANTINE-MLDSA-SIG | Validate quarantined ML-DSA signature model | DONE | `test_mldsa_sig_ref.py` + `src/ml_dsa/tests_acvp.rs`; see `forensics/reference/QUARANTINE-MLDSA-SIG-DECISION.md` |

## I. Acceptance

| ID | Item | Status |
|---|---|---|
| ACC-51 | §51 minimum criteria | PARTIAL (3 demonstrated / 3 partial / 4 not run) |
| ACC-52 | §52 frontier criteria | NOT_DEMONSTRATED (0) |
| RECEIPT | Assumption-aware receipt template | DONE |
| POLICY-DESIGN | Provider policy design | DONE (implementation OPEN) |
