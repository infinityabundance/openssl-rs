# REGRESSION 0.0.63 — curl hybrid verify failure bisect

Status: **fixed and verified** (2026-12-06; source HEAD `00cae2a1d` plus the local-registration change; pair libcrypto `a21f8710…` / libssl `49cebefb…`). See "Fix and after-state" at the end.

## Regression under test (measured, not re-derived)

- 0.0.62 pair (`libcrypto 5d4cd0fd…`, `libssl ef254428…`): curl hybrid court PASS.
- 0.0.63 pair (`libcrypto 745f72da…`, `libssl f34f6bf2…`): curl hybrid court FAIL,
  0/3 groups, `curl_exit=60`, `ssl_verify=68`
  (`CA signature digest algorithm too weak`), HTTP `000`.
- Evidence: `evidence/release-0.0.63/downstream-rebind/`.

## Method

For each commit a detached worktree was added (`.bisect-<sha>`) and the pair built
*inside the repo* with `forensics/tools/build_phase2.sh`. The build ran in an isolated
court (`OPENSSL_RS_COURT_NAME=openssl-rs-bisect`, 4 GiB mem, 4 GiB swap, `RLIMIT_DATA`
4 GiB, `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_TEST_DEBUG=0`) created from the worktree so
that `/work` was the **worktree**, never the main checkout. The untracked
`forensics/authorities/prefix/openssl-3.6.4-production` (26 MiB, absent from a fresh
worktree) was copied in first. All eleven Phase-2 courts passed for every commit.

Each pair was installed into `court/curl-hybrid/install/lib` (the curl binary's RUNPATH
target), renaming the replaced pair by its **true sha256** (`.0.0.63`, `.0.0.62`, or
`.sha-<8hex>`), then `forensics/downstream/curl-hybrid/hybrid_probe.sh` was run in the
main court. `d46ea0151` was tested first, then the search narrowed.

## Bisect sequence and verdicts

| # | commit | pair sha256 (libcrypto / libssl) | verdict | verify |
|---|--------|----------------------------------|---------|--------|
| 1 | `d46ea0151` initialization bridge | `e9cfdd13…` / `ad4b2831…` | **FAIL** (0/3) | 68 |
| 2 | `363c717c6` OBJ/NID bridge | `9d0a1a6c…` / `6a307d42…` | **PASS** (3/3) | 0 |
| 3 | `cc7bf6285` thread-local key bridge | `8e885cd8…` / `1118e922…` | **PASS** (3/3) | 0 |

Negative control (`curveSM2MLKEM768` only) PASSed on every run.

## First bad commit

**`d46ea0151` — “rt-split: bridge initialization, closing the last split state class”.**

`d46ea0151` FAILs and its parent `cc7bf6285` PASSes. The only untested commits between
the passing `363c717c6` and the failing `d46ea0151` (`9163b6c46`, `6c8bd9e88`,
`4685ee1d1`) are all ancestors of the passing `cc7bf6285`, so none of them introduces
the defect: the defect is present at `d46ea0151` and absent at `cc7bf6285`.

(Note on scope: the provided five-commit list omits `9163b6c46`, `6c8bd9e88`,
`4685ee1d1`, which are on the linear chain `456e0c8d9 → 363c717c6 → 9163b6c46 →
6c8bd9e88 → 4685ee1d1 → cc7bf6285 → d46ea0151 → 175fb0d96`. `cc7bf6285` passing covers
them for bisect purposes.)

## Mechanism (established)

Classification per §3 of the brief: **(b) an initialization side effect**, which
starves a **per-DSO digest-name registry** that the verify path reads — *not* an
`OBJ_add_sigid`/`OBJ_find_sigid_algs` table inconsistency.

Chain:

1. `d46ea0151` turns libssl's exported `OPENSSL_init_crypto` into a router to
   libcrypto's owner (`src/runtime/dso_shared.rs::openssl_init_crypto`), moving the old
   body to `src/runtime/init.rs::local_init_crypto`. Before d46 the exported
   `OPENSSL_init_crypto` was the body itself (`cc7bf6285:src/runtime/init.rs:739`), so
   libssl's internal GOT-slot callers ran libssl's **local** init.
2. The local init is what runs `OPENSSL_INIT_ADD_ALL_DIGESTS` →
   `add_all_legacy_methods` (`src/runtime/init.rs:259-260`) →
   `openssl_add_all_digests_int` (`src/evp/c_alld.rs:70`) → `EVP_add_digest` →
   `OBJ_NAME_add`, populating **this DSO's** `OBJ_NAME` MD registry.
3. After d46 that step runs only in libcrypto, so libssl's own `OBJ_NAME` digest
   registry is never populated.
4. libssl's local X.509 verify path still calls `EVP_get_digestbyname(OBJ_nid2sn(mdnid))`
   (`src/x509/x509_set.rs:351`), which reads the local registry via
   `OBJ_NAME_get(..., OBJ_NAME_TYPE_MD_METH)` (`src/evp/legacy_evp.rs:322`). It now
   returns NULL, so `x509_sig_info_init` returns 0 (`src/x509/x509_set.rs:353-355`).
5. `X509_get_signature_info` therefore returns 0; `check_sig_level` returns 0
   (`src/x509/x509_vfy.rs:5272-5280`); `check_auth_level` raises
   `X509_V_ERR_CA_MD_TOO_WEAK` = 68 (`src/x509/x509_vfy.rs:2857-2859`). The auth level
   itself is `SSL_get_security_level` (default 1) set at `src/ssl/ssl_cert.rs:1179`, so
   `check_sig_level` is reached and then fails on the digest lookup.

Why the candidate `openssl` CLI passes but curl fails: the CLI statically links one
crate copy (one init body, one registry); curl links the split `libssl.so.3` /
`libcrypto.so.3`, where libssl's verify path reads its own now-unpopulated registry.

`OBJ_find_sigid_algs` is a compile-time static table (`src/runtime/obj.rs:1910-1986`)
and always resolves `NID_sha256WithRSAEncryption`, so the sigid cross-reference is not
the failing lookup; the failure is the subsequent name-registry fetch.

## Open items / next experiment

- Confirm at runtime that the NULL is the `EVP_get_digestbyname` legacy-table fetch
  (not e.g. `OBJ_nid2sn`): with the `d46ea0151` pair installed, run curl under a
  test-only witness that observes `OBJ_NAME_get(OBJ_NAME_TYPE_MD_METH)` for the
  SHA-256 short name from libssl's copy, or instrument `x509_sig_info_init`'s
  `X509_SET_284` site and check the raised error on the curl path.
- The structural fix (not done here) is either to route the verify path's digest-name
  lookup across the DSO boundary the same way `OBJ_nid2sn` is bridged (363), or to keep
  the local `ADD_ALL_DIGESTS` registry populated when init is routed; this must preserve
  the single `stopped`/terminal-state invariant d46 was added to enforce.

## Reproduction commands

```
git worktree add --detach .bisect-<sha> <sha>
cp -a forensics/authorities/prefix .bisect-<sha>/forensics/authorities/
(cd .bisect-<sha> && OPENSSL_RS_COURT_NAME=openssl-rs-bisect OPENSSL_RS_COURT_MEM=4g \
   OPENSSL_RS_COURT_MEMSWAP=4g bash docker/openssl-rs-court.sh up && \
 OPENSSL_RS_COURT_NAME=openssl-rs-bisect bash docker/openssl-rs-court.sh exec env \
   CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 OPENSSL_RS_SUBAGENT=1 \
   bash forensics/tools/build_phase2.sh)
bash docker/openssl-rs-court.sh exec sh /work/court/bisect-install.sh \
   /work/.bisect-<sha>/artifacts/phase2/install/lib
bash docker/openssl-rs-court.sh exec sh /work/forensics/downstream/curl-hybrid/hybrid_probe.sh
```

## Fix and after-state (2026-12-06)

**Root cause (as established above, not re-derived).** `d46ea0151` routed
libssl's exported `OPENSSL_init_crypto` to libcrypto, so libssl's local
`ADD_ALL_DIGESTS` registration never ran and its per-DSO `OBJ_NAME` MD table
stayed empty. The verify path's local `EVP_get_digestbyname` then returned NULL.

**Fix.** The routed path (`src/runtime/dso_shared.rs::init_crypto_impl`, the
sibling-resolved branch) now runs the **registration-only** side effects before
forwarding the stateful init: `crate::runtime::init::local_registration(opts)`
(`src/runtime/init.rs`), which guards each legacy adder with its own `Once`
(`openssl_add_all_ciphers_int` / `openssl_add_all_digests_int`). It touches only
this DSO's `OBJ_NAME` tables -- not `BASE_INITED`, `OPTSDONE`, `STOPPED` or the
configuration slot -- so libssl's registry is populated while the DSO still holds
no init state of its own. In libcrypto's own copy and in a standalone build the
sibling does not resolve, `local_init_crypto` runs the adders itself, so nothing
is registered twice in one registry.

**State guarantee and post-cleanup behaviour.** Unchanged: libssl's private
`BASE_INITED` stays 0 in every witness scenario, and after libcrypto's cleanup a
libssl local init still returns 0 (it forwards to libcrypto's terminal
`STOPPED`). `init-thread-witness.c` re-run against the new pair reports
`libssl LOCAL OPENSSL_init_crypto after cleanup = 0`, `libssl BASE_INITED=0`
before and after, and `OPENSSL_init_crypto/reinit = 1/1` on the live path.

**After-state, measured.**

- Pair rebuilt with `forensics/tools/build_phase2.sh`: all 11 Phase-2 courts pass.
- `libcrypto.so.3` sha256 `a21f8710efe4781d1afa60e2cb72f8046a2018679468f55a7fd47b956396b36d`
- `libssl.so.3` sha256 `49cebefbfe6a1d61b8c2b15822e9cbb8c2329dc36c314c4f2918dba1707ba127`
- curl hybrid (`hybrid_probe.sh`): **3/3 PASS**, `ssl_verify=0`,
  `http_code=200` for X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024;
  refusal control `neg_curl_exit=35`, `neg_body_bytes=0`.
- Library suite: **2817 passed / 0 failed / 56 ignored**; `cargo fmt`, `clippy -D warnings`,
  `cargo check --lib` and `RUSTFLAGS=--cfg ossl_rs_artifact_ssl cargo check --lib` all exit 0.

**Witness offsets updated** for the new pair (`forensics/rt-split/init-thread-witness.c`,
`nm -C -S`); the digest comment at the top of the file now names the new pair.
