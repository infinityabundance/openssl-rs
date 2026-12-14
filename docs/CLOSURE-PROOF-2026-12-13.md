# Closure proof — OpenSSH run `49071003032` (source `69158eb68`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.**
This run carries the header declaration (`7665fb308`), the provider/CONF
bounding (`a0fc31865`) and the sixth graduation condition (`fb7f65e54`).
`verdict.state` = **`ACCEPTED`** but `verdict.safe_compatible` = **`false`**:
`no_failing_exclusions` (observed **10**) and `read_set_reconciled` (observed
**false**) both fail. OpenSSH is **not** graduated.

- Date recorded: 2026-12-13.
- Adjudicating tree: `staging`, HEAD `69158eb68`, clean at start.
- Run: `49071003032`, workflow `split-build`, head
  **`69158eb682ea93033e22b2ee7b1aeb9a174f0a82`**, ref `ci/proof-ssh`,
  conclusion **success** (single job `split-build: canonical pair +
  split/pair/ABI checks`).
- Receipt: `consumer-closure-49071003032/closure/openssh-split-debug-closure.json`
  (27,668,578 bytes; schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`).
- Downloaded with `gh run download 49071003032 -D /var/tmp/p-ssh`; digests
  recomputed by this adjudicator from the retained bytes under a
  `systemd-run --user --scope` cap (`MemoryMax=4G`, `TMPDIR=/var/tmp`), not
  taken from a receipt field. No Rust and no Docker ran.

## 1. Identity

`source_identity.repository_head` =
`69158eb682ea93033e22b2ee7b1aeb9a174f0a82`, branch `ci/proof-ssh`.
`tracked_tree_dirty` = **true** but `tracked_tree_dirty_build_relevant` =
**false** (`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty paths
are `artifacts/phase2/*` outputs and `forensics/atlas/*` registers, not `src/`,
`Cargo.*`, `build.rs` or `build_evidence.py`. Hence `build_relevant_tree_clean`
passes.

Candidate `sha256` (from `candidate_identity`):

| field | digest |
|---|---|
| `libcrypto_so_3_sha256` (stripped) | `1a9ced35a3fb4de28df2554ace8e3352056935d8a972146d528d3970960b3fd8` |
| `libssl_so_3_sha256` (stripped) | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` |
| `debug_file.sha256` (`libcrypto.so.3.debug`) | `20f7a98343a169f912a0a460fa5dcbe1dbf1910a5e85f771af561c6f970129de` |

`debug_file.gnu_build_id` = `c67933900360ecb3a923e2a411637dfd280a8cab`, equal
to `shipped_dso_gnu_build_id`; `candidate_is_stripped_same_link: true`,
`candidate_is_self_contained: false` (DWARF is the external sidecar).

Consumer binary (`artifact_identity`): path
`court/tmp/openssh-closure/closure-49071003032/install/bin/ssh`, `sha256` =
`736062ba91f177d0e1a9eb437973e6ca78ba4489a5a534f0a1caf41a87391576`, size
**981,704** bytes, `DT_NEEDED` `libcrypto.so.3`, `libz.so.1`, `libc.so.6`,
`RUNPATH` `/work/artifacts/phase2/install/lib`.

Identity nuance: `ledger_record.artifact_matches_this_build` = **false**,
`level` = `L4-linked`; `artifact_sha256_recorded` =
`45da459f72fafb25fb49d6d50406354d4baa54f2f18510ae9a560314a499b63a` refers to a
different candidate install, so this run does not re-establish L4/L7.

## 2. Population-wide counts and the invariant

`closure_discipline`:

| field | value |
|---|---|
| `exclusion_population` | `streamed-population` |
| `population_covered` | **2,510** |
| `population_wide` | **true** |
| `exclusion_invariant_holds` | **true** |
| `exclusions_passing_total` | **2,459** |
| `exclusions_failing_total` | **10** |
| `exclusions_scoped_total` | **41** |
| `failing_ids_truncated` | **false** (full list of 10 present) |
| `exclusion_rows` | 246 |

**Invariant holds:** `2,459 (pass) + 10 (fail) + 41 (scoped) = 2,510` =
`population_covered`, and `exclusion_invariant_holds: true`.

Streamed categories: `unresolved-indirect-sites` 2,510 / passing 2,459 / failing
**10** / non_claim 41; `production-operation-exclusions` 5/5/0;
`documented-enrolment-exclusions` 37/37/0; `indirect-target-drops` 0/0/0;
`analysis-limit-omissions` 3 rows / 2 passing / 0 failing / 1 non_claim
(`EX-OPENSSH-LIMIT-0003`, `LIMIT-0003` declared non-claim).

Production obligations: **5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all
`C_ABI_CONTRACT`; `reachable_files` **650**; `v1_uncontracted_operations_total`
**202**. `verdict.state` is `ACCEPTED` because no *refusal* fired — **acceptance
is not graduation**.

## 3. Verdict and the six safe-compatible conditions

`verdict.state` = **`ACCEPTED`**; `verdict.safe_compatible` = **`false`**;
`verdict.reason` = `no refusal condition fired; safe-compatible conditions
failing: no_failing_exclusions, read_set_reconciled; declared non-claims:
LIMIT-0003`; `verdict.safe_compatible_failing_conditions` =
`["no_failing_exclusions","read_set_reconciled"]`; `verdict.material_non_claims`
= `[]`.

| condition | `value` / `observed` |
|---|---|
| `no_refusals` | **true** / `0` |
| `no_blocked_or_unknown_obligations` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` |
| `no_failing_exclusions` | **false** / **`10`** |
| `disposition_conflicts_not_enforced` | **true** / `false` (`enforced:false`) |
| `build_relevant_tree_clean` | **true** / `false` (build-relevant tree not dirty) |
| `read_set_reconciled` | **false** / `{"traced":null,"status":null}` |

The sixth condition is the newly added `read_set_reconciled` (`fb7f65e54`). In
this receipt its `observed` came back `null/null` (the receipt does not embed
the runtime trace reconciliation), so it fails closed. Independently of that
wiring, the sibling `read-set-trace.json` (below) reports `traced:true`,
`status:TRACE_UNDECLARED_ROOT` — **also** not reconciled. Both roads give
`read_set_reconciled = false`.

`precision.inlined_ranges.totals`: **402,776 / 402,776** inlined instances
attributed (0 unattributed), **293,159** ranges over **1,220** files, **82,962**
abstract subprograms; every `unattributed_breakdown` arm is `0`.

## 4. Read-set trace — the key result

Sibling `closure/read-set-trace.json` (schema
`openssl-rs/campaign/safe-c33/read-set-trace/v1`):

| field | observed |
|---|---|
| `status` | **`TRACE_UNDECLARED_ROOT`** (not `TRACE_MATCHES`) |
| `trace_kind` | `strace` (header: `syscalls=openat,open follow=1 cwd=/work`) |
| `traced` | **true** |
| `declared_read_set_complete` | **true** |
| `declared_inputs` | **148** (install-prefix OpenSSL headers) |
| `matched` | **148 / 148** |
| `missing_input` | `0` |
| `not_opened` | `0` |
| `out_of_scope` | **1,310** |
| `undeclared_root` | **42** |
| `write_only_skipped` | `1` |
| `syscalls_declared` | `openat`, `open` |
| `syscalls_observed` | `openat` |

**Did the header declaration (`7665fb308`) make it `TRACE_MATCHES`? No.** The
declaration brought the read set from 6 inputs (previous run `49053682790`) to
**148 header inputs**, and all 148 now match (`matched 148/148`,
`missing 0`, `not_opened 0`). But the trace still reports **42 undeclared
opens**, so the status remains `TRACE_UNDECLARED_ROOT`.

All 42 undeclared paths are under the declared candidate prefix
(`/work/artifacts/phase2/install`) and are dynamic-loader search-path probes,
not analysis source reads:

- **1** directory open: `include/openssl`;
- **41** library-path probes, of which **34** are `glibc-hwcaps/…`,
  `haswell/…`, `avx512_1/…`, `x86_64/…` variant probes for `libcrypto.so.3`
  and `libtinfo.so.6`, and **7** are direct sibling probes:
  `lib/libc.so.6`, `lib/libgcc_s.so.1`, `lib/libssl.so.3`, `lib/libtinfo.so.6`,
  `lib/libz.so.1`, `lib/tls/libcrypto.so.3`, `lib/tls/libtinfo.so.6`.

This is a **declaration gap about the loader's search path**, not a safety
finding and not a missing analysis input: every declared input was opened and
nothing declared is absent. The header paths are declared **by path**, not
individually digest-bound in this trace. Honest status:
**`TRACE_UNDECLARED_ROOT`** — the read-set trace is **not** a clean match at
this run.

## 5. Retention proof

`consumer-closure-49071003032/closure/RETENTION-openssh-49071003032.json`
(schema `openssl-rs/closure-retention/v1`, `run_id` `49071003032`):

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| `receipt_path` | `court/closure/openssh-split-debug-closure.json` |
| `receipt_sha256` | `736062ba91f177d0e1a9eb437973e6ca78ba4489a5a534f0a1caf41a87391576` |
| `recomputed_sha256` | `736062ba91f177d0e1a9eb437973e6ca78ba4489a5a534f0a1caf41a87391576` |
| `receipt_sha256 == recomputed_sha256` | **yes** |
| artifact `sha256` / `size_bytes` | `736062ba…87391576` / **981,704** |
| `artifact_rel_in_checkout` | `court/tmp/openssh-closure/closure-49071003032/install/bin/ssh` |
| present in artifact at | `consumer-closure-49071003032/tmp/openssh-closure/closure-49071003032/install/bin/ssh` |
| **independent `sha256`** (recomputed) | `736062ba91f177d0e1a9eb437973e6ca78ba4489a5a534f0a1caf41a87391576` |
| independent size | **981,704** |
| equals `artifact_identity.sha256` | **yes** |

The consumer `ssh` binary is retained and independently re-hashes to
`736062ba…`, equal to both receipt fields and `artifact_identity.sha256`. As in
the prior records, `receipt_sha256`/`recomputed_sha256` carry the **artifact
digest named by the receipt** (they equal `artifact_identity.sha256`), not the
SHA-256 of the closure JSON file itself (that file hashes to
`68b415fbebf40390ffb7e730da029b5656d4305bd85238280ccd9624bed214b0`,
27,668,578 bytes). The required equality and the independent re-hash agreement
hold.

## 6. Delta vs the previous 16 (run `49053682790`)

The previous OpenSSH receipt (`49053682790`, source `5819ad05b`) had
`exclusions_failing_total` = **16**. This run has **10** — the projection from
`a0fc31865` ("16 → projected 10") is met **exactly**.

Both builds ship the **same stripped `libcrypto.so.3`**
(`1a9ced35…`), so `RESID:libcrypto.so.3:<function>:<call_site>` addresses are
directly comparable. Set arithmetic over the two full `failing_ids` lists (both
`failing_ids_truncated:false`):

- **remaining** = the current 10 (= previous 16 minus 6);
- **fixed** = 6 sites in 3 functions;
- **new in current** = **0**.

### 6.1 The 10 that remain (9 distinct calling functions)

| calling function | `function:call_site` ids |
|---|---|
| `openssl_rs::apps::kdf::app_params_new_from_opts` | `0x190aa0:0x191099` |
| `openssl_rs::x509::x_pubkey::x509_pubkey_ex_d2i_ex` | `0x19fa20:0x19fccb` |
| `openssl_rs::pkcs12::p12_mutl::pkcs12_gen_mac` | `0x220250:0x220969`, `0x220250:0x220a44` |
| `openssl_rs::bn::blinding::create_param_impl` | `0x289080:0x289833` |
| `openssl_rs::runtime::rcu::ossl_synchronize_rcu` | `0x2967a0:0x296aeb` |
| `CRYPTO_cbc128_decrypt` | `0x2abcf0:0x2abfcd` |
| `CRYPTO_ccm128_decrypt_ccm64` | `0x2acbb0:0x2acced` |
| `openssl_rs::pem::pem_pk8::do_pk8pkey` | `0x49b0b0:0x49b3aa` |
| `openssl_rs::apps::mac::app_params_new_from_opts` | `0x4daab0:0x4daf15` |

### 6.2 The 6 that the provider/CONF bounding resolved

| calling function | resolved ids | commit intent |
|---|---|---|
| `CONF_modules_load` | `0x274dd0:0x275328`, `0x274dd0:0x275629`, `0x274dd0:0x27582b` | CONF module-field contract (`a0fc31865`) |
| `openssl_rs::provider::cipher::chacha20_poly1305_aead_cipher` | `0x579340:0x579caa`, `0x579340:0x579e50` | provider method-slot contract (`a0fc31865`) |
| `openssl_rs::provider::decode_msblob2key::msblob2key_decode` | `0x3f1960:0x3f1c6a` | provider method-slot contract (`a0fc31865`) |

Correction to the earlier M1 hypothesis: the previous 16 were **not** the
"X509V3 extension-method 6 / provider 4 / CONF 3 / FREE_FN 2" split; the actual
attribution above (derived from `function_address` → `defining_function` in the
run's 51,159-record edge sidecar) is the authoritative breakdown.

## 7. Honest verdict

- **OpenSSH: not graduated.** `verdict.safe_compatible` is **`false`**.
  `no_failing_exclusions` observed **10** of **2,510** and `read_set_reconciled`
  observed **false**. The population-wide invariant holds and the verdict is
  `ACCEPTED` (no refusal), but acceptance is not graduation.
- **The header declaration did not produce `TRACE_MATCHES`.** Declared inputs
  rose to 148 and all matched (`missing`/`not_opened` 0), but 42 undeclared
  loader search-path probes remain, so status is `TRACE_UNDECLARED_ROOT`.
- **The provider/CONF bounding worked as projected:** 16 → **10** exactly, with
  the 6 removed sites all in `CONF_modules_load` (3), `chacha20_poly1305_aead_cipher`
  (2) and `msblob2key_decode` (1); **no new failures** appeared.
- **The sixth condition is in force and blocks graduation**
  (`read_set_reconciled` is a failing condition, independent of
  `no_failing_exclusions`).
- **Retention is proven** at this run (§5).
- Graduation would have required **both** `TRACE_MATCHES` **and**
  `exclusions_failing_total == 0` **and** `verdict.safe_compatible` literally
  `true`. None of the three holds here, so no graduation is reported.

---

Adjudicated by the evidence adjudicator from the retained `49071003032`
artifacts; every digest in §1/§5 was recomputed from the downloaded bytes, and
every attribution in §6 was derived from the run's own edge-record sidecar
(`function_address` → `defining_function`), not from a receipt summary field.
The previous-16 comparison used the retained `49053682790` receipt (same
`libcrypto.so.3` digest `1a9ced35…`). No Rust and no Docker ran for this
adjudication.

---

# Closure proof — curl run `49071005249` (source `69158eb68`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.** Same
source and candidate as the OpenSSH run above (`69158eb68`; identical stripped
`libcrypto.so.3` `1a9ced35…`, `libssl.so.3` `a97e1475…`, debug sidecar
`20f7a983…`, build-id `c6793390…`). `verdict.state` = **`ACCEPTED`**;
`verdict.safe_compatible` = **`false`**.

- Date recorded: 2026-12-13.
- Adjudicating tree: `staging`, HEAD `bca9f1316`, clean at start.
- Run `49071005249`, workflow `split-build`, head
  **`69158eb682ea93033e22b2ee7b1aeb9a174f0a82`**, ref `ci/proof-curl`,
  `workflow_dispatch`, conclusion **success**.
- Receipt: `consumer-closure-49071005249/closure/curl-split-debug-closure.json`
  (27,896,916 bytes; own SHA-256 `0b1adce7…`; schema
  `openssl-rs/campaign/safe-c33/consumer-closure/v2`).
- Downloaded with `gh run download 49071005249 -D /var/tmp/p-curl`; digests
  recomputed from the retained bytes with `sha256sum`. No Rust and no Docker ran.

## C1. Verdict and the six conditions

`verdict.state` = **`ACCEPTED`**; `verdict.safe_compatible` = **`false`**;
`safe_compatible_failing_conditions` =
`["no_failing_exclusions","read_set_reconciled"]`;
`verdict.reason` = `no refusal condition fired; safe-compatible conditions
failing: no_failing_exclusions, read_set_reconciled; declared non-claims:
LIMIT-0003`.

| condition | value / observed |
|---|---|
| `no_refusals` | **true** / `0` |
| `no_blocked_or_unknown_obligations` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` |
| `no_failing_exclusions` | **false** / **`10`** |
| `disposition_conflicts_not_enforced` | **true** / `null` |
| `build_relevant_tree_clean` | **true** / `null` |
| `read_set_reconciled` | **false** / `{"traced":null,"status":null}` |

`read_set_reconciled.value` = **`false`**. As in the OpenSSH receipt, the
embedded `observed` is `null/null` (the receipt does not embed the runtime trace
reconciliation) so it fails closed; the sibling `read-set-trace.json` also
reports `TRACE_UNDECLARED_ROOT`.

`precision.inlined_ranges.totals`: **402,776 / 402,776** inlined instances
attributed (**0** unattributed), **293,159** ranges over **1,220** files,
**82,962** abstract subprograms; every `unattributed_breakdown` arm is **0**.

## C2. Population-wide counts and the invariant

`closure_discipline`:

| field | value |
|---|---|
| `exclusion_population` | `streamed-population` |
| `population_covered` | **2,510** |
| `exclusion_invariant_holds` | **true** |
| `exclusions_passing_total` | **2,459** |
| `exclusions_failing_total` | **10** |
| `exclusions_scoped_total` | **41** |
| `exclusion_rows` | 246 |
| `failing_ids_truncated` | **false** (full list of 10 present) |

**Invariant holds:** `2,459 (pass) + 10 (fail) + 41 (scoped) = 2,510` =
`population_covered`, and `exclusion_invariant_holds: true`.

Categories: `unresolved-indirect-sites` 2,510 / pass 2,459 / fail **10** /
non_claim 41; `production-operation-exclusions` 5/5/0;
`documented-enrolment-exclusions` 37/37/0; `indirect-target-drops` 0/0/0;
`analysis-limit-omissions` 3 rows / 2 pass / 0 fail / 1 non_claim
(`EX-CURL-LIMIT-0003`, `LIMIT-0003` declared non-claim). Production obligations:
**5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all `C_ABI_CONTRACT`;
`reachable_files` **663**; `v1_uncontracted_operations_total` **202**.

**The 10 are set-identical to OpenSSH's 10** (both runs ship the same stripped
`libcrypto.so.3` `1a9ced35…`): `0x190aa0:0x191099`, `0x19fa20:0x19fccb`,
`0x220250:0x220969`, `0x220250:0x220a44`, `0x289080:0x289833`,
`0x2967a0:0x296aeb`, `0x2abcf0:0x2abfcd`, `0x2acbb0:0x2acced`,
`0x49b0b0:0x49b3aa`, `0x4daab0:0x4daf15` — the same nine calling functions as
§6.1.

## C3. Read-set trace

Sibling `closure/read-set-trace.json` (schema
`openssl-rs/campaign/safe-c33/read-set-trace/v1`):

| field | observed |
|---|---|
| `status` | **`TRACE_UNDECLARED_ROOT`** |
| `trace_kind` | `strace` (header `syscalls=openat,open follow=1 cwd=/work`) |
| `traced` | **true** |
| `matched` | **149 / 149** |
| `undeclared_root` | **41** (all under `/work/artifacts/phase2/install`) |
| `not_opened` | **0** |
| `failed_attempts` | **absent** (field not present) |
| `directory_probe` | **absent** (field not present) |
| `declared_inputs` / `missing_input` / `out_of_scope` / `write_only_skipped` | 149 / 0 / 1,311 / 1 |

The receipt's embedded `precision.analysis_read_set.read_set.trace` agrees:
`trace_kind` **`strace`**, `status` **`TRACE_UNDECLARED_ROOT`**, `traced`
**`true`**. All 41 undeclared opens are dynamic-loader search-path probes under
the declared candidate prefix: **1** directory open (`include/openssl`) and
**40** library probes (`libtinfo.so.6` ×19, `libssl.so.3` ×18,
`libz`/`libgcc_s`/`libc` ×1 each). Every declared input was opened
(`matched 149/149`); nothing declared is absent.

## C4. Retention proof

`consumer-closure-49071005249/closure/RETENTION-curl-49071005249.json`
(schema `openssl-rs/closure-retention/v1`, `run_id` `49071005249`):

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| `receipt_path` | `court/closure/curl-split-debug-closure.json` |
| `receipt_sha256` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| `recomputed_sha256` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| `receipt_sha256 == recomputed_sha256` | **yes** |
| artifact `sha256` / `size_bytes` | `7dfe9b54…ea844d59` / **781,280** |
| `artifact_rel_in_checkout` | `court/tmp/curl-closure/closure-49071005249/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` |
| **independent `sha256sum`** (`libcurl.so.4.8.0`) | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| independent size / equals `artifact_identity.sha256` | **781,280** / **yes** |

`libcurl.so.4.8.0` is present at the hidden `lib/.libs/` path and independently
re-hashes to `7dfe9b54…`, equal to both receipt fields and
`artifact_identity.sha256`. As recorded for §F5/§S5, `receipt_sha256`/
`recomputed_sha256` carry the receipt-named **artifact** digest, not the closure
JSON's own SHA-256 (that file hashes to `0b1adce7…`, 27,896,916 bytes). The
required equality and the independent re-hash agreement hold.

## C5. Honest verdict

- **curl: not graduated.** `safe_compatible` is **`false`**;
  `no_failing_exclusions` observed **10** of **2,510** and `read_set_reconciled`
  observed **false**. The population-wide invariant holds and the verdict is
  `ACCEPTED` (no refusal), but acceptance is not graduation.
- **The curl count is also 10**, set-identical to OpenSSH's 10 remaining sites
  (same candidate `libcrypto.so.3`).
- **Read-set remains unreconciled:** `TRACE_UNDECLARED_ROOT`, 41 undeclared
  loader probes; `failed_attempts` and `directory_probe` are not present in this
  trace.
- **Retention is proven** (§C4).

---

Adjudicated from the retained `49071005249` artifacts with `jq` for every JSON
field and `sha256sum` for every digest recomputed. No Rust and no Docker ran.
