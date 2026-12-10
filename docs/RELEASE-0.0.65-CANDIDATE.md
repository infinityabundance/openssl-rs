# openssl-rs 0.0.65 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-06 on branch `staging` at HEAD `d4adaa4e9`.
The frozen source candidate `S` is the version-bump commit the orchestrator
creates on top of that base; this preparing agent did not commit, push, tag or
publish (`AGENTS.md` §22). The evidence commit `E` — this document — names that
same `S` and the base tree it was cut from.

> **Publication status (2026-12-09, superseding the preparation snapshot).**
> This document remains the historical 0.0.65 preparation snapshot, but the
> version is now **published**: crates.io serves `0.0.65` from
> `2026-12-09T19:51:05Z` (sha256
> `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31`,
> `.crate` 10,332,878 B / 1,375 files), packaged from source commit
> `235afc629`; tag `v0.0.65` dereferences to `235afc629`, and the GitHub release
> is published (`PROMO-02` / `PROMO-08` `DONE`). The earlier 2026-12-08 `cargo
> publish` attempt remains recorded `BLOCKED` with `error: no token found` in
> `evidence/release-0.0.65/PUBLICATION.md` as a historical record. Publication
> is a packaging fact, not a verification result.

## Identity

| | |
|---|---|
| Version | `0.0.65` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `staging` |
| Base commit | `d4adaa4e9c8c5ea2c3e96172d3c8d6a68b17f76c` |
| Base tree | `4acf187bd54c6945fdbbd926238c7a51549ab186` |
| Previous release | `v0.0.64` at `613d8899b` (tag `v0.0.64`; frozen `S = 936ef604e`) |
| Frozen source candidate `S` | the `0.0.65` version-bump commit created on the base |
| Evidence commit `E` | the commit carrying this document; it names `S` |
| Court | `openssl-rs-court`, cgroup cap **10 GiB** (`10737418240` B), `OPENSSL_RS_COURT_DATA` **16 GiB** per exec, `CARGO_BUILD_JOBS<=4`, `--test-threads=4` |

`Cargo.toml` (line 35) and `Cargo.lock` (line 114) moved `0.0.64 -> 0.0.65`.
No source constant asserts the version; the bump is the only build-relevant
delta from the base, so it changes the DSO digests.

## What changed since 0.0.64

Commits in `4d59a6a84..d4adaa4e9` (35, including the two that form the `0.0.64`
release). Itemised by mechanism:

1. **32 erased pointer/callback fields restored to typed pointers** in the
   shared EVP and X.509 leaves (batches A/B/C: `9f661089d`, `122fadb87`;
   `forensics/rt-split/TYPED-RESTORATION.md` records 32 of the original 50 as
   restored, 18 retained as 12 KEEP + 6 UNRESOLVED).
2. **COMPUTE set reduced to zero at source level.** Server session-ticket digest
   (`bd20cd278`) and SRP verifier (`68349282e`) now route through the
   libcrypto ABI, completing the TLS 1.2 PRF / TLS 1.3 HKDF / Finished / binder
   batches (`58dd06581`, `a4e551e24`, `3c1df31b1`). This is source-level
   closure only; the emitted artifact still carries local copies (below).
3. **`OwnedBuf` / `OwnedCStr` / `SecretArray` moved to `src/owned_leaf`** and
   re-pointed at the authority-exported `CRYPTO_*` symbols; the allocator-seam
   definitions themselves were not moved (`70aaed1dc`).
4. **`guard_ffi` relocated to `src/ffi_guard`**, with its counter reached
   through `openssl_rs_ffi_panic_recorded@@OPENSSL_RS_INTERNAL_1.0`
   (`625284a2b`).
5. **`openssl_rs_err_set_error` and `openssl_rs_evp_pkey_q_keygen` exported in
   the internal node**, both previously `LOCAL` (`536cf1a3a`; enforced by
   `forensics/tools/internal_export_check.py`).
6. **`EcKey` / `EcGroup` / `Rsa` ABI boundaries named opaque `#[repr(C)]`
   handles** (`EcKeyHandle`, `EcGroupHandle`, `RsaHandle`) instead of `void *`
   erasure (`822f44fc6`, `e19e18fdf`); `abi_signature_manifest` `disagree`
   **3 -> 0**.
7. **NID table made reproducible from its generator, with a fail-closed
   control** (`f2b818834`, `e8960e52a`; `gen_nid_table.py`,
   `generated_obj_table_check.py`, wired into `docs_consistency.py`).
8. **Verifier hardening**: fully-qualified type identity (`7602532f9`),
   imported-alias expansion (`31e2b8f87`), and re-export / super / uniform-import
   resolution (`d74dc51fd`); `unresolved` **29 -> 10**, `disagree` **3 -> 0**.
9. **`OpenSslStack` and other shared-leaf repointing** (`c9f1ecf4d`,
   `d4adaa4e9`).
10. **Source-coupling metrics.** The census is **clean at this tree**:
    `split_owner_deps.py --check` exits 0 and derives **15491** edges with
    `ssl -> STATEFUL` **90**. **237** is the recorded baseline
    (`STATEFUL-PLAN.md` at `623a7dd2a`); the earlier **91** figure was the last
    recorded receipt (`70aaed1dc`) before the committed TSVs were regenerated.
    Gated libssl-artifact residual
    **195 -> 74** (171 `src/ssl` + 24 shared-internal, then the seven
    shared-leaf errors removed; `ARCHIVE-SPLIT-BREAKDOWN-2.md`, section
    "Shared-leaf purity", `e19e18fdf` + `d4adaa4e9` change). **Both are
    source-coupling metrics, not evidence of a working split artifact.**

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**; it is a development
  snapshot (the `0.0.65` version is published, but publication does not qualify
  this snapshot);
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no whole-library parity claim** and **no exact authority parity**: the
  export set is the authority symbol set **plus seven declared internal
  symbols** (`openssl_rs_err_set_error`, `openssl_rs_evp_pkey_q_keygen`,
  `openssl_rs_ffi_panic_recorded`, `openssl_rs_thread_local_get_ex`,
  `openssl_rs_thread_local_set_ex`, `openssl_rs_thread_event_key`,
  `openssl_rs_thread_event_register`, all `@@OPENSSL_RS_INTERNAL_1.0`);
  `OPENSSL_3.0.0` is untouched;
- no memory-safety, downstream or cryptographic parity claim, and no FIPS
  validation;
- **no split artifact pair exists yet.** *(Superseding note 2026-12-06: this
  remains true of the 0.0.65 candidate described here, which was not built as
  a split pair. A post-candidate split pair now exists and is documented
  separately in `forensics/rt-split/SPLIT-MILESTONE.md`, `SPLIT-L7.md` and
  `SPLIT-OWNERSHIP.md`; it is not part of, and does not change, this
  candidate.)*

Specific to this candidate:

- The CT gate's context counts are **ctgrind context counts, not statistical
  timing evidence** and not a proof of constant time (`AGENTS.md` §5, §8, §11).
- The seven added symbols are **declared internal exports**, not authority
  exports; their presence is a divergence from the authority's dynamic symbol
  table.
- dudect, BINSEC and physical channels remain `NOT_RUN`.
- The CT matrix covers **13 named configurations** and is **not a whole-library
  constant-time claim**; its context counts are not timing evidence.
- The **12 known-and-attributed residues are not certified clean**.
- The downstream curl and OpenSSH results are **not a `SAFE_COMPATIBLE`
  graduation**.
- The local gate is development feedback (`AGENTS.md` §6), not a safety
  certificate.

## Split artifact status

`libssl` still contains its own emitted copies of the routed functions
(`HMAC`, `SHA256`, `SHA384`, `SRP_create_verifier_BN_ex`) until the binary split
removes those object files; this is tracked by
`SSL-EXECUTES-HMAC-DIGEST-ARTIFACT`. `evp_pkey_keygen` remains the single
`crypto_abi` gated reference (recorded deliberate remainder).

## Gate at the exact tree (observed this dispatch)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit **0**, clean |
| `cargo clippy --all-targets -- -D warnings` | exit **0**, 0 errors |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2831 passed; 0 failed; 56 ignored**, 137.34 s |
| `python3 forensics/tools/docs_consistency.py` | exit **0** |
| `python3 forensics/tools/abi_signature_manifest.py --check` | exit **0**, `agree=312 disagree=0 unresolved=10` |
| `python3 forensics/tools/internal_export_check.py` | exit **0**: `6538 exported definitions, 246 non-authority, 7 declared internal, 267 crypto_abi foreign declarations` |
| `python3 forensics/tools/split_owner_deps.py --check` | exit **0**: `SPLIT-OWNER-DEPS.tsv` and `SPLIT-OWNER-CLASS.tsv` both report "matches derived table"; **15491** edges, `ssl -> STATEFUL` **90**. The census is regenerated and clean at this tree. |
| `python3 forensics/tools/ct_release_gate.py` | **PASS 13/13**, exit 0, retained run `ea4b20ad4ed1b2a0`, recorded against the `0.0.65` pair in `evidence/release-0.0.65/CT-MATRIX.md`; not re-run in this dispatch. |

Floor `2831 / 0 / 56` is met exactly (no newly ignored tests). The
`split_owner_deps.py --check` census is now clean at this tree (see above).

> Historical note (2026-12-09): the `docs_consistency.py` exit 0 above was
> observed at the 0.0.65 preparation tree. At the current candidate the gate is
> **red only for the A13 build edge** and is not claimed green
> (`docs/STATUS-2026-12-08.md` §3.1).

## Evidence (release 0.0.65)

### Build identity and reproducibility — `evidence/release-0.0.65/BUILD.md`

Two canonical builds from `b36977a69` in separate fresh directories produced
byte-identical artifacts: **REPRODUCIBLE 8/8**, 0 differing artifacts.

- `libcrypto.so.3` `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250`
- `libssl.so.3` `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af`

This is **same-environment determinism by one operator on one host, not
independent third-party reproduction**. The canonical target emits **no static
archives, no `legacy.so` and no `bin/openssl`**.

### Constant-time matrix — `evidence/release-0.0.65/CT-MATRIX.md`

**PASS 13/13**, exit 0, retained run `ea4b20ad4ed1b2a0`. Zero unclassified,
zero subject carrier, zero recombination. Classification: **24
authorised-boundary, 10 inherent-fault-decision, 12
known-and-attributed residue**. The residues are ECDSA nonce variable-time
handling (PFP-7) and ML-KEM rejection sampling at key import, and they are
**not certified clean**. Controls: `cmpcmp` silent, `cmpnaive` FIRED,
`length-taint` PASS, `recomb` SILENT, `canary-B` FIRED.

### Downstream — `evidence/release-0.0.65/DOWNSTREAM.md`

curl **PASS** (3/3 hybrid groups + refusal control, `failures=0`); OpenSSH
**PASS** (31/31, 16/16 concurrent). Identical to the 0.0.64 figures. Libraries
resolved from the candidate prefix by `ldd` before each probe.

### Census

Regenerated at this tree: `ssl -> STATEFUL` **90** edges, total **15491**;
`split_owner_deps.py --check` exit 0.

## Memory record (`AGENTS.md` §6.1, §24)

- Host `free -g`: **available 35 GiB** at admission, **35 GiB** before the full
  suite. Running court `openssl-rs-court` cap `10737418240` B (10 GiB),
  `OPENSSL_RS_COURT_DATA=16 GiB` per exec, one heavy command at a time,
  `CARGO_BUILD_JOBS=4`, `--test-threads=4`. No cgroup OOM, no `RLIMIT_DATA`
  abort (`memory.events: oom=0 oom_kill=0`).

## Hand-off

The preparing agent did not commit, push, tag, publish or package. Publication
requires committing the version bump and this evidence document; do not publish
from this working tree.
