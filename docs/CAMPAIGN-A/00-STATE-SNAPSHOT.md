# Campaign A — state snapshot (2026-12-01)

Read-only reconnaissance snapshot. Every figure below is quoted from a tracked
artifact or an observed command; nothing here was produced by a build or test.
Anything that would require compiling or running is marked `NOT_RUN`.

## 1. Repository identity

| | |
|---|---|
| `git rev-parse HEAD` | `1fb0a40697018151d3cd2134b87e4de283c5fa4b` |
| current branch | `staging` (tracks `origin/staging`, same SHA) |
| `main` (local) | `5e265b0a31c23b1c7eb40f0669928994d027456a` |
| `origin/main` | `843c91c09a40dc1850bd0039753d18337f396727` |
| `origin/staging` | `1fb0a4069…` (== local `staging`) |
| `origin/HEAD` | `-> origin/main` |
| tags present | through `v0.0.54` |

Working tree: **no tracked modifications**. Three untracked `artifacts/`
directories are present (porcelain reports 3 top-level entries; `-uall`
enumerates 458 files inside them):

```
?? artifacts/install-3ddeb977cdf80d62-64f3447a0a303a41/
?? artifacts/install-64e8a439-99d2b637/
?? artifacts/install-b240aa41-b3968391/
```

Last 15 commits (`git --no-pager log -n 15 --oneline`):

```
1fb0a4069 (HEAD -> staging, origin/staging) handoff: context rotation at b587a5704, before the limit not after
b587a5704 runtime: allocator routing is all-or-nothing, once, and never revised
28170f76d split: the exact surface libssl would need, and the first increment
9df025985 tls: a missing cipher match raises, and an early Certificate is unexpected
6bb345baf census: 552 production state symbols, and bridging cannot finish
9ec3e0415 runtime: the bridge now proves its sibling, and fails closed when it cannot
10eb7e092 frc5: the 1000 discrepancy was a transcription; bridge soundness challenged
a87eaf964 candidate: re-freeze at HEAD as 7f8821ce/774e912d; phase 2 rebuilt at HEAD
5aea05098 phase20: correct the counts, and refuse to rebind a witness onto a wrong pair
9425a140f ec: back inside the shipped unsafe bound, by mechanism not by counting
3042a8daf gate: correct two stale registers, and let the gate get stricter
cdfb819bd candidate: freeze 8f61f271/2829b9f4 at f9c722d39, reproduced from two build roots
f9c722d39 ci: quarantine carries a signature and an owner, or it does not carry
cb88cc27e libssl: the three reviewer checks, and one of them passes for the wrong reason
4a1a4aedd openssh: regress units and Wycheproof, with the shared failures named
```

## 2. Campaign state (from `docs/HANDOFF-2026-12-01-CONTEXT.md` + `docs/CHECKPOINT.json`)

### Closed — must not be reopened

- **Consumers bound** (`evidence/safe-compatible/`): four-column witnesses
  (imported / linked / static / executed) for OpenSSH and curl. OpenSSH: court
  31/31, authority differential 31/31 (one `ldd`-path hunk), cross-implementation
  crypto 28/28, regress units 868 with zero differing outcomes, Wycheproof ECDSA
  1530/1530 and ECDH 5288/5304 with all 16 failures shared with the authority.
- **`x509::v3_asid` UB removed** (`aa9498acb`): `verify_cb.unwrap_unchecked` on a
  callback an application may clear mid-walk; authority has the same UB at
  `v3_asid.c:708`, not reproduced.
- **Two TLS divergences fixed** (`9df025985`): `SSL_CTX_set_cipher_list` raises
  `0xa0000b9` on a non-match, silent on a NULL stack; an early `Certificate` is
  an unexpected-message violation (alert 10), not `WANT_READ`.
- **ec back inside its shipped bound** (`9425a140f`): 1721 → **1674**,
  `extern_c_fns` 547 → 545, 47 sites removed across eleven mechanisms; bound not
  moved.
- **Runtime state, two families at the root** (`df7c6387e`, `a9010ac71`): one
  allocator table, one init/`stopped` state, one default lib ctx; cross-DSO
  foreign frees 36 → 0; post-cleanup re-init matches authority.
- **Bridge hardened** (`9ec3e0415`): `dlopen(RTLD_NOLOAD)` sibling, same-address
  provenance, layout witness, fail-closed poison, compile-time
  `offset_of(lock) == 0`; old "exact `repr(C)` layout" claim was false
  (`comp_methods` 144 vs 304).
- **Bridge ownership transitions adjudicated** (`b587a5704`): partial triple
  resolution reproduced (`free(): invalid pointer`, exit 134); replaced by one
  all-or-nothing, monotone, layout-independent `AllocatorRouting`.
- **CI quarantine** (`f9c722d39`): `docs/CI-QUARANTINE.json`, 12 → 10 entries,
  item **and** signature matching, stale entries block, 15 tests; two entries
  removed rather than re-signed.
- **Courts recovered by re-execution**: phase 6 `RT-LIBCTX`, phase 14
  `RT-SSL-OBJECT`, phase 21, phase 18 `HOSTILE-BOUNDARY-REGISTER`, phase 20
  `RT-CUSTODIAN-MATURITY`, `RT-CUSTODIAN-RESIDUALS`, `CUSTODIAN-BOUNDARY-REGISTER`.
- **Census** (`6bb345baf`): 552 production state carriers — 46 bridged, 10
  unreachable, **488 duplicated**, 8 unknown; bridging cannot finish.
- **Split surface** (`28170f76d`): 510 distinct items, 0 unresolved, 0
  collisions; 299 already exported, 161 exportable, 40 opaque handles, 10
  generic/trait. Intra-SSL graph is one 27-file SCC.
- **Link-line split disproved**: without `--whole-archive` and with `-lcrypto`,
  5,898 crypto definitions still arrive from 18 of 60 archive members.

### Open — with the exact blocker

| item | blocker |
|---|---|
| `RT-SUBSTITUTION-WITNESS` | corpus `link.detail` is an `ldd` measurement of six programs against `install-2ec587d7`; needs a Phase-17 re-run at the current pair |
| `RT-RECEIPT-CLOSURE` | FRF compiler absent from this venue; claim still records `0.0.46` |
| Phase 25 | multi-program rebuilds + Miri exceed the 900 s bound |
| Phase 12 re-admission | needs a HEAD `clippy-*.jsonl` and the OpenSSH 9.9p1 `ssh` artifact |
| FRC-1 1.11–1.21 | production-width REDC congruence; needs an integer/`Z/2⁶⁴` proof assistant |
| FRC-4 3.1/3.2/3.4/3.6 | no translation-validation prover in the venue |
| FRC-5 | **0/99 discharged**; 1,155 unresolved register targets; 129 `UNIDENTIFIED` dispatches; 2 `mont_mul_cios_into` sites with no FRC item |
| nonce-inverse | `PROHIBITED_OPEN`; needs the Design A/B/C decision |
| MUST_RE-RUN | ctgrind, KEYCLASS, relational traces, full allocation sweep, valgrind arm at the current pair |
| PFP-97 / PFP-101 | 19,445 exposure sites / 42 remaining shared load failures |
| GAP-curl | blocked on the archive split and on libssl being its own evidence subject |
| GAP-openssh | FRC-6 per-site `NO_PATH`, ACVP vectors, constant-time |

### `active_obligation`

```json
{
 "id": "CONSUMER-SAFE-COMPATIBLE-OPENSSH-CURL",
 "written": "2026-12-01",
 "statement": "Advance OpenSSH 10.5p1 and curl 8.22.0 to candidate-bound, adjudicable SAFE_COMPATIBLE gap statements against libcrypto 2ec587d7 / libssl adc238f3. Both remain NOT MET. The FRC-5 inventory is now candidate-bound to 2ec587d7; the OpenSSH-reachable groups are adjudicated but not discharged.",
 "verdicts": { "openssh": "NOT_MET", "curl": "NOT_MET" },
 "witness_root": "evidence/safe-compatible/",
 "frc5": {
  "inventory": "evidence/frc5/CALL-SITES-2ec587d7.json",
  "adjudication": "evidence/frc5/candidate-2ec587d7.json",
  "counts": "0 DISCHARGED / 36 EXCLUDED / 63 BLOCKED of 99",
  "openssh_reachable_groups": "5 BLOCKED_TECHNICAL on per-kernel FRC-1 items, 2 EXCLUDED (empty set), 2 source sites BLOCKED_NO_FRC_COVERAGE (mont_mul_cios_into), 0 DISCHARGED",
  "frc1_cios4": "item 1.17 BLOCKED_INFEASIBLE (harness executed; reduce_512 unwinding assertion; no mathematical verdict)"
 },
 "frc5_libssl": {
  "inventory": "evidence/frc5/CALL-SITES-libssl-adc238f3.json",
  "adjudication": "evidence/frc5/candidate-libssl-adc238f3.json",
  "counts": "0 DISCHARGED / 36 EXCLUDED / 63 BLOCKED of 99",
  "curl_reachable_groups": "5 kernel groups BLOCKED_TECHNICAL; 4 non-kernel mechanisms BLOCKED_NO_FRC_COVERAGE (TLS-HANDSHAKE, TLS-RECORD, CERT-CHAIN-VERIFY, X509-PARSE); 2 source sites BLOCKED_NO_FRC_COVERAGE (mont_mul_cios_into); 0 DISCHARGED"
 },
 "candidate_bound": true,
 "hidden_obligations": 0,
 "new_evidence_identity_obligation": "curl (narrowed 2026-12-01): libssl adc238f3 now has its own FRC-5 (99 sites, 0 discharged) and FRC-6 (33 imports, NO_PATH); the five kernels it embeds are instruction-identical to the 2ec587d7 kernels. The residual identity gap is the NON-kernel crypto the GET executes (AES-256-GCM/GHASH, HKDF-SHA384, ECDHE, RSA-2048 verify, ASN.1/X.509 parse): no FRC-5 inventory, no safety evidence bound to adc238f3"
}
```

### `next_task` (verbatim from CHECKPOINT.json)

```json
{
 "title": "Split Increment 0/1 — compile src/ssl/ssl_ciph_table.rs, then src/ssl/ssl_err_legacy.rs, under the cfg partition",
 "note": "The manifest is complete: 510 production items, 299 already exported, 0 unresolved. Do not attempt the 27-file core yet. Increment 0 is a zero-external-surface leaf (ssl_ciph_table.rs, closure 1) that proves the two-artifact/cfg build without any ABI change. Increment 1 is ssl_err_legacy.rs (closure 1), which needs exactly one EXPORTABLE item (runtime::dso_shared::openssl_init_crypto) and emits one libssl export (ERR_load_SSL_strings). Provide no more than those two increments; record which of the 510 items remain unprovided.",
 "inputs": [
  "evidence/safe-compatible/SPLIT-SURFACE.md",
  "evidence/safe-compatible/SPLIT-SURFACE.json (query, do not dump)",
  "src/ssl/ssl_ciph_table.rs",
  "src/ssl/ssl_err_legacy.rs",
  "src/runtime/dso_shared.rs",
  "artifacts/phase2/libssl.ld"
 ],
 "acceptance_criteria": [
  "the SSL artifact compiles under the new cfg with only ssl_ciph_table.rs (Increment 0), with the crypto tree absent; no libssl export names added or removed (Phase-2 shell stubs remain)",
  "Increment 1 compiles ssl_err_legacy.rs, crosses exactly one boundary item (openssl_init_crypto as a C ABI entry, or a recorded redesign that calls the already-exported OPENSSL_init_crypto and preserves dso_shared provenance/poisoning), and exports only ERR_load_SSL_strings",
  "the other 509 items are explicitly recorded as not yet provided; no claim that the split is complete",
  "fmt, clippy -D warnings, library tests and the ABI-SYMBOL court run; the export set is unchanged",
  "exact commands, memory cap, observed peak and cgroup peak recorded; one heavy command at a time"
 ],
 "read_only": false,
 "context_budget": "one dispatch; read the prose manifest and the two increment files; do not dump SPLIT-SURFACE.json",
 "memory_cap": "cap = min(4g, available-8g), floor 2g; all builds/tests in docker/openssl-rs-court.sh with CARGO_BUILD_JOBS=4; abort if available-8g < 2g"
}
```

`campaign_a_progress`: units 1, 2a, 2b, 2c, 2d = `DONE`;
`unit_3_promotion_adjudication` = `NOT_STARTED — blocked by context limit, not by
any technical reason`.

### `completed_claims` (14; full text in CHECKPOINT.json)

1. FRC-5 inventory re-derived and bound to 2ec587d7: 99 sites, 0 DISCHARGED, 36
   EXCLUDED, 63 BLOCKED; object 26 = 13 direct + 2 register-reaching + 11
   rip-relative. `evidence/frc5/CALL-SITES-2ec587d7.json`.
2. OpenSSH-reachable FRC-5 groups adjudicated (P256-MONT-REDUCE 13,
   P256-WIDE-MUL 2, GENERIC-MONT-MUL 5, GENERIC-MONT-LADDER 4,
   GENERIC-MODEXP-STAGED 2) all BLOCKED_TECHNICAL; BN-CTX and ECDSA-SIG-ASN1
   EXCLUDED (empty). `evidence/frc5/candidate-2ec587d7.json`.
3. Delta vs superseded 642d3e74 inventory: 0 added/removed/reclassified.
4. FRC-6 bound to 2ec587d7: 187 OpenSSL imports, all NO_PATH; EXECUTED ABSENT.
   `evidence/frc6/WITNESSES-2ec587d7.json`.
5. libssl adc238f3 bound as curl evidence subject: FRC-5 99 sites (0 discharged),
   FRC-6 33 imports (NO_PATH); all 26 object sites instruction-identical to
   2ec587d7. `evidence/frc5/CANDIDATE-libssl-adc238f3.md`.
6. FRC-1/2/4 per-item decomposition: FRC-1 21 items (10 scoped, 5 infeasible, 6
   open), FRC-2 9 (6 scoped, 3 outstanding), FRC-4 6 (2 scoped, 4 outstanding).
7. FRC-2 kernel-path scoped closure: 0 unsafe tokens in 15 bodies; Miri passed 3
   kernel tests and refused 3 UB canaries. `evidence/frc2/KERNEL-SCOPE.json`.
8. FRC-5 per-site adjudication replaced the hardcoded dependency string.
9. `cios4_equiv_full_width` executed under 4 GiB cap: BLOCKED_INFEASIBLE (CBMC
   unwinding assertion; 0 of 618 failed, no counterexample); sampled peak
   4,283,785,216 B.
10. FRC-6 execution witness via callgrind 3.19.0: named kernels executed under
    real OpenSSH and curl workloads; canaries did not fire; per-site NO_PATH
    retained.
11. ASN1_ITEM dispatch family adjudicated: 11/11
    EXTERNAL_ABI_CONTRACT_SATISFIED, hidden=0, no source change.
12. OpenSSH authority differential + cross-implementation crypto: 31/31 and
    28/28; no divergence; compatibility only, not safety.
13. EC unsafe-footprint closed: 1721 → 1674 sites, 547 → 545 extern C fns, 47
    sites by mechanism; library 2676/0/56 at that commit; two named custodial
    courts still fail on FRF/candidate identity (unrelated).
14. Allocator-bridge ownership transitions adjudicated/fixed (working tree on
    28170f76d): one `AllocatorRouting`; reproduced pre-fix invalid free; gate
    fmt/clippy/2682 tests PASS; **uncommitted — orchestrator to commit**.

### `blocked_claims` (11)

1. promotion adjudication: `NOT_STARTED`; five decisions to separate.
2. nonce-inverse residual: `PROHIBITED_OPEN`; needs Design A/B/C.
3. L2d/L3 at production width; L6c Fermat needs a primality proof.
4. FRC-5: 0/99 discharged; 5 kernel groups BLOCKED_TECHNICAL; 2
   `mont_mul_cios_into` source sites BLOCKED_NO_FRC_COVERAGE; 4 curl non-kernel
   mechanisms BLOCKED_NO_FRC_COVERAGE; 37 source-side sites remain blocked.
5. FRC-10 semantic links L2/L5/L6/L11.
6. silicon cache behaviour; native placement; load attribution G5.
7. non-P-256 variable-length BIGNUM arithmetic; external-host reproduction;
   consumer graduation.
8. SAFE_COMPATIBLE OpenSSH: **NOT MET** (FRC-5 0/99; FRC-6 NOT_RUN at
   2ec587d7). Differential/regress/Wycheproof now RUN; ACVP, finite-field-DH,
   constant-time NOT_RUN.
9. SAFE_COMPATIBLE curl: **NOT MET** — libssl adc238f3 bound, but non-kernel
   crypto (AES-GCM/GHASH, HKDF-SHA384, ECDHE, RSA-2048 verify, ASN.1/X.509) has
   no FRC-5 inventory or safety evidence; FRC-1/2/4 PARTIAL.
10. STOP `LIBSSL-EMBEDDED-COPY`: `CRYPTO_set_mem_functions` does not see libssl
    allocations (ctx_new 48 vs 332, ssl_new 0 vs 16); 36/36 X509 frees cross
    allocators (vs 0); `OPENSSL_init_ssl` returns 1 and `SSL_CTX_new` succeeds
    after `OPENSSL_cleanup` where authority returns 0/NULL. Latent for curl,
    consumer-visible via public API.
11. Incidental: `SSL_CTX_set_cipher_list` returns 0 without raising on a
    non-matching list (`ssl_lib.rs:11287`); authority raises `0xa0000b9`. Track
    separately from the embedded-copy verdict.

### `evidence_applicability` (14 entries, condensed)

| subject | consumer | applicable | note |
|---|---|---|---|
| libcrypto 2ec587d7 DSO | openssh | true | executed crypto provider |
| libcrypto 2ec587d7 DSO | curl | partial | X509/BIO/ERR/CA/utilities; handshake+chain use libssl embedded copy |
| libssl adc238f3 | curl | true | frozen pair member; embedded copy runs handshake/verification |
| FRC-5 99-site (2ec587d7) | openssh | true | 5 groups BLOCKED_TECHNICAL, 2 EXCLUDED, 0/99 |
| FRC-5 99-site (2ec587d7) | curl | false | describes libcrypto DSO, not libssl embedded copy |
| nonce-inverse caller-kinv | both | false | neither imports `ECDSA_do_sign*`/`ECDSA_sign*` |
| BN_CTX poison model | openssh | true | executed; poison transition NOT_RUN |
| BN_CTX poison model | curl | false | curl imports no `BN_CTX_*` |
| signature-serialization 7.7 | openssh | true | d2i/i2d_ECDSA_SIG executed; FIXED deliberate |
| signature-serialization 7.7 | curl | false | no ECDSA encoder imported/bound |
| libssl adc238f3 embedded copy | all | true | allocator/DRBG/lib-ctx registry/init flag duplicated (see STOP #10) |
| FRC-5 99-site (libssl adc238f3) | curl | true | 26 object + 73 source, 0 discharged; 9 groups BLOCKED_TECHNICAL |
| FRC-6 libssl (33 imports) | curl | true | all NO_PATH; EXECUTED ABSENT |
| FRC-6 callgrind witness | openssh+curl | true | kernel frames seen in both DSOs; per-site NO_PATH retained |

## 3. Accountability (`docs/CAMPAIGN-ACCOUNTABILITY.md`)

Two real campaigns:

- **`etp-programme` — `OPEN`.** Opening = the 86-row queue in `docs/ETP-TODO.md`
  at A17 freeze candidate `731b066e2` (`2026-11-24T00:20:00Z`); 16 amendments
  (one per later queue-changing commit); **terminator: none**; state `OPEN`. The
  produced/missing view is frozen at `asOfCommit` `1155843e6`. The A17 forward
  freeze remains `OPEN`; nothing in this item closes it.
- **`a22-adversarial-qualification` — `CLOSED_CLEAN`.** Eight experiments,
  **8 PASS / 0 FAIL / 0 SKIP / 0 NOT_RUN** at `e4029e0d5`, after the repair in
  `evidence/defects/e5-e6/RECEIPT.md`. Earlier closure (from `d3050312f`) is
  preserved: E5 `FAIL`→`PASS`, E6 `SKIP`→`PASS`.

Standing `NOT_RUN` items (these are the named accountability gaps, not
"blockers" in the handoff sense):

- no independent closer — the same tool produces and validates the records;
- no authenticated opening — A22's opening is reconstructed, not a
  DSSE-authenticated preregistration, no transparency-log inclusion;
- no closure of the A17 forward freeze (`OPEN`);
- no trust root, witness or timestamp;
- no independent review, BOUNDARY audit or SEAL for this item;
- no Rust build or test claimed (no Rust source modified);
- completeness of either plan is not established.

## 4. PQ module inventory (post-quantum)

`git ls-files <dir> | xargs wc -l`:

**`src/ml_kem` — 5 files, 3,990 lines**

```
1329 src/ml_kem/arith.rs
1453 src/ml_kem/key.rs
 447 src/ml_kem/mod.rs
  80 src/ml_kem/tables.rs
 681 src/ml_kem/tests.rs
```

**`src/ml_dsa` — 11 files, 6,856 lines**

```
1625 src/ml_dsa/encoders.rs
  93 src/ml_dsa/hash.rs
1544 src/ml_dsa/key.rs
 133 src/ml_dsa/key_compress.rs
 361 src/ml_dsa/mod.rs
 146 src/ml_dsa/ntt.rs
1092 src/ml_dsa/poly.rs
 425 src/ml_dsa/sample.rs
 965 src/ml_dsa/sign.rs
  53 src/ml_dsa/tables.rs
 419 src/ml_dsa/tests.rs
```

**`src/slh_dsa` — 12 files, 5,504 lines**

```
438 src/slh_dsa/adrs.rs
741 src/slh_dsa/dsa.rs
493 src/slh_dsa/fors.rs
770 src/slh_dsa/hash.rs
256 src/slh_dsa/hash_ctx.rs
214 src/slh_dsa/hypertree.rs
808 src/slh_dsa/key.rs
191 src/slh_dsa/mod.rs
165 src/slh_dsa/params.rs
617 src/slh_dsa/tests.rs
539 src/slh_dsa/wots.rs
272 src/slh_dsa/xmss.rs
```

Totals: **28 files / 16,350 lines** across the three modules (3,990 + 6,856 +
5,504).

**Provider integration.** There is no `src/providers` directory; the integration
tree is `src/provider` (singular). `src/evp` contains **no** references to the
PQ modules. Files under `src/provider` referencing `ml_kem`/`ml_dsa`/`slh_dsa`:

```
src/provider/capabilities.rs
src/provider/decode_der2key.rs
src/provider/der_ml_dsa_key.rs
src/provider/der_slh_dsa_key.rs
src/provider/ec_kem.rs
src/provider/encode_key2any.rs
src/provider/encode_key2text.rs
src/provider/kem.rs
src/provider/keymgmt.rs
src/provider/ml_common_codecs.rs
src/provider/ml_dsa_codecs.rs
src/provider/ml_dsa_kmgmt.rs
src/provider/ml_dsa_sig.rs
src/provider/ml_kem_codecs.rs
src/provider/ml_kem_kem.rs
src/provider/ml_kem_kmgmt.rs
src/provider/mlx_kem.rs
src/provider/mlx_kmgmt.rs
src/provider/mod.rs
src/provider/signature.rs
src/provider/slh_dsa_kmgmt.rs
src/provider/slh_dsa_sig.rs
```

Additional non-PQ-module references under `src/` (outside the three module
directories): `src/runtime/err_sites.rs`, `src/runtime/constant_time.rs`,
`src/http/http_lib.rs`, `src/lib.rs`, `src/packet.rs`, `src/rand/pool.rs`.

## 5. Version

`Cargo.toml:35` → `version = "0.0.54"`. Per the handoff this is a **development
snapshot carrying a measured candidate, permanently**; the published crate is
`openssl-rs 0.0.54`.

## 6. Existing registers relevant to a "cryptographic assumption graph"

Searched filenames (`git ls-files | grep -iE 'assumption|resilience|cbom|cryptanalytic'`)
and file contents (`grep -il` for `cryptanalytic|CBOM|assumption graph|cryptographic
assumption|resilience`):

- **No content matches** anywhere in the tracked tree.
- **One filename match:** `forensics/memory-safety/campaign/safe-c33/atlas-refresh/callback-gate-controls/overrides-excluded-assumption.json`
  — a callback-gate control fixture, **not** an assumption register.

Conclusion: **no cryptographic-assumption / CARE / resilience / CBOM register
exists in the repository.** None found.

## 7. Memory (`free -g`)

```
              total        used        free      shared  buff/cache   available
Mem:              45          35           8           0           2          10
Swap:             45          45           0
```

`available` = **10 GiB**; **Swap free = 0** (45 GiB used of 45 GiB). Under
`AGENTS.md` §24.4 the cap would be `min(4g, 10g-8g) = 2g` (at the floor), but the
build precondition in `docs/HANDOFF.md` also requires `Swap free >= 8 GiB`, which
is **not met**. No build is admissible in this state.

## 8. NOT_RUN (requires build/test)

- **Library test count: NOT_RUN.** Per the handoff it is **2682 passed / 0
  failed / 56 ignored**; reported here as *per handoff, not re-run*. (An earlier
  completed claim records 2676/0/56 at the ec commit; the 2682 figure is the
  handoff's floor.)
- `cargo fmt` / `clippy -D warnings`: **NOT_RUN**.
- ABI-SYMBOL court, differential courts, Miri, sanitizers: **NOT_RUN**.
- All of §3's accountability `NOT_RUN` items remain `NOT_RUN`.

## 9. Observed discrepancies vs the handoff

- Handoff says `staging` HEAD is `b587a5704`; **observed HEAD is `1fb0a4069`**,
  which is one commit later (the handoff commit itself, whose parent is
  `b587a5704`).
- Handoff says `main` HEAD is `843c91c09`; that is **`origin/main`**. Local
  `main` is `5e265b0a` (diverged).
- `docs/CHECKPOINT.json` has `source_commit = 28170f76d`, one commit behind the
  handoff's stated source `b587a5704` (two behind HEAD), even though its
  `written_because` describes the `b587a5704` allocator unit. The checkpoint's
  source identity lags the tree it describes.
- Handoff lists four probe-only DSOs (`install-b3…`, `install-240aa41-b3968391`,
  `install-3ddeb977…`, `install-64e8a439…`); only **three** untracked artifact
  directories are present.
- `docs/HANDOFF.md` is **stale**: it names `staging` HEAD `c51ea3d4` and crate
  `0.0.53`, predating the current `1fb0a4069` / `0.0.54` state.
