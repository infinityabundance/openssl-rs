# COMPUTE-ROUTING-PLAN — TLS 1.2 PRF, TLS 1.3 HKDF, Finished HMAC, ticket SHA-256

Status: **PLANNED — NOT IMPLEMENTED.** This document does not change any ledger
status. `SSL-EXECUTES-HMAC-DIGEST` stays **OPEN** until the routing lands and the
evidence in §4 is observed against a frozen candidate.

Scope: route libssl's handshake-secret computations through the already-exported
`EVP_KDF` / `EVP_MAC` / `EVP_Digest` entry points, so the constant-time gate
measures the code that actually ran instead of a parallel libcrypto copy.
Surveyed read-only at `HEAD 05c298d39`.

## 1. Call sites

| # | site | computation | inputs → output |
|---|------|-------------|-----------------|
| 1 | `src/ssl/t1_enc.rs:137-223` `p_hash` | TLS1.2 `P_hash`: `A(1)=HMAC(md, secret, seed)`; each round `HMAC(md, secret, A(i)‖seed)`, then `A(i+1)=HMAC(md, secret, A(i))` | `md`, `secret`, `seed`, `out.len()` → `out`, `1/0` |
| 2 | `src/ssl/t1_enc.rs:230-248` `tls12_prf` | folds `label‖seed` into a 255-byte stack buffer, then `p_hash(prf_md(md_kind), …)` | `md_kind`, `secret`, `label`, `seed`, `out` |
| 3 | `src/ssl/t1_enc.rs:91` `prf_md` | selects `EVP_sha256()` / `EVP_sha384()` | `md_kind` → live `EVP_MD*` |
| 4 | `src/ssl/tls13_enc.rs:224-253` `hkdf_extract` | `PRK = HMAC(md, key=salt, data=IKM)` | `md`, `salt`, `ikm`, `out[hash_len]` |
| 5 | `src/ssl/tls13_enc.rs:263-327` `hkdf_expand` | `T(i)=HMAC(md, key=PRK, data=T(i-1)‖info‖i)`, `i=1..n≤255`, truncate to `out.len()` | `md`, `prk`, `info`, `out` |
| 6 | `src/ssl/tls13_enc.rs:337-351` `hkdf_expand_label` | `encode_hkdf_label(out.len,label,context)` then `hkdf_expand` | `md`, `secret`, `label`, `context`, `out` |
| 7 | `src/ssl/tls13_enc.rs:358-377` `derive_secret` | `hkdf_expand_label(secret, label, hash)` at digest length | `md`, `secret`, `label`, `hash`, `out[hash_len]` |
| 8 | `src/ssl/tls13_enc.rs:1034-1044` `tls13_psk_do_binder` | `binder = HMAC(md, key=finishedkey, data=transcript_hash)` | finished key, hash → binder |
| 9 | `src/ssl/tls13_enc.rs:1177-1185` `tls13_finished_mac` | `verify_data = HMAC(md, key=finsecret, data=transcript_hash)` | finished key, hash → `out` |
| 10 | `src/ssl/statem/statem_clnt.rs:4074` and `:4173` | `resume_id = SHA256(ticket)` for TLS1.2 / TLS1.3 `NewSessionTicket` | ticket bytes → 32-byte id |

Sites 1–9 use the legacy `crate::mac::hmac::HMAC` (`t1_enc.rs:43`,
`tls13_enc.rs:70`); site 10 uses `crate::digest::sha2::SHA256`.

## 2. Replacements and whether they exist

| site | exported replacement | provider row (landed) | exists? |
|---|---|---|---|
| 1–2 | `EVP_KDF_fetch(NULL,"TLS1-PRF",NULL)` + `EVP_KDF_derive`; params `digest`, `secret`, `seed` | `DEFLT_KDFS[10]` `provider/kdf.rs:12091`, `TLS1_PRF_FUNCTIONS:6656`, `tls1_prf_ctx_derive:6391` | **yes** |
| 4 | `EVP_KDF` `"HKDF"`, `mode=EXTRACT_ONLY`; params `digest`, `key`(IKM), `salt` | `DEFLT_KDFS[0]` `kdf.rs:12020`, `HKDF_FUNCTIONS:5775`, `hkdf_derive_okm:4887` | **yes** |
| 5–7 | `EVP_KDF` `"TLS13-KDF"`; params `digest`, `key`(secret), `label`, `data`(context) | `DEFLT_KDFS[4]` `kdf.rs:12048`, `TLS13_KDF_FUNCTIONS:5952`, `tls13_derive:5653` | **yes** |
| 5 (raw, non-label) | `EVP_KDF` `"HKDF"`, `mode=EXPAND_ONLY`; params `digest`, `key`(PRK), `info` | same HKDF row | **yes** |
| 8–9 | `EVP_MAC_fetch(NULL,"HMAC",NULL)`, `EVP_MAC_init/update/final`; param `digest` | `DEFLT_MACS` `provider/mac.rs:808`, `HMAC_FUNCTIONS:2317`, `hmac_init:2030` | **yes** |
| 10 | `EVP_Digest` / `EVP_Q_digest` with `EVP_sha256()` | `src/evp/digest.rs:3474` / `:3513` | **yes** |

API symbols: `EVP_KDF_fetch` `evp/kdf.rs:445`, `EVP_KDF_CTX_new:789`,
`EVP_KDF_CTX_set_params:695`, `EVP_KDF_derive:1049`, `EVP_KDF_CTX_free:859`;
`EVP_MAC_fetch` `evp/mac.rs:479`, `EVP_MAC_init:1081`, with
`EVP_MAC_update/final/CTX_new/CTX_free` already used by `src/apps/mac.rs:58-59`.

**`crypto_abi` declaration status: absent.** `src/crypto_abi.rs` declares only
the allocator and error exports today; it has no `EVP_KDF_*`, `EVP_MAC_*` or
`EVP_Digest` entry (the grep is empty). The split design says the SSL side must
reference the declared ABI, not the implementing module
(`crypto_abi.rs:1-16`), so the routing batch must add `extern "C"`
declarations and the `const _: fn(..) = <definition>;` binding coercions for
these symbols plus the `OSSL_PARAM` constructors/type it needs. This is
declaration-only work and adds no export.

## 3. Semantics that must be preserved exactly

- **TLS1.2 concatenation order and bound.** `seed = label‖seed` in that order
  (`t1_enc.rs:244-245`); the 255-byte bound at `:240-243` and the duplicate
  `seed.len() <= 255` check at `:143` must be retained or reproduced. `TLS1-PRF`
  receives `secret` and the already-concatenated `seed`; the provider adds no
  label of its own.
- **A(i) chaining.** `A(1)=HMAC(secret, seed)`, `A(i+1)=HMAC(secret, A(i))`;
  output block `i` is `HMAC(secret, A(i)‖seed)`; truncate the final block, do not
  pad. PRF hash is SHA-256 or SHA-384 only (`t1_enc.rs:91`); no MD5-SHA1 arm is
  reachable, so TLS1.0/1.1 is out of scope for this routing.
- **HKDF extract ordering.** key=**salt**, data=**IKM** — reversing them changes
  every TLS1.3 secret. Empty `salt` must behave as zeros of digest length, as
  the direct `HMAC(secret="")` call does; PRK is exactly `hash_len` bytes.
- **HKDF expand.** Data is `T(i-1)‖info‖i` (omit `T(i-1)` at `i=1`), counter is
  one byte starting at 1, at most 255 blocks, output truncated to the requested
  length.
- **`HkdfLabel` bytes.** `u16(out_len) ‖ u8(label_len) ‖ label ‖
  u8(context_len) ‖ context` (RFC 8446 §7.1). `TLS13-KDF` builds this from
  `label` + `data`; the caller must pass the full label (`"c hs traffic"`, no
  `"tls13 "` prefix) and the transcript hash as `data`. `encode_hkdf_label` may
  be deleted only after a byte-equality test pins the encoding.
- **Finished/binder direction.** `HMAC(key=finished_key, data=transcript)`; the
  arguments are not interchangeable.
- **Ticket hash.** SHA-256 over exactly `ticketlen` bytes; id length stays 32.
- **Error/compat.** Every site currently returns `0`/NULL and the caller tears
  the handshake down. The EVP path must map fetch/ctx/derive failure to the same
  outcome, on every path free the ctx (`EVP_KDF_CTX_free` / `EVP_MAC_CTX_free`),
  and must not panic. Fetch failures raise an EVP error reason the direct call
  never did; that new failure reason is a compatibility delta to record and
  test.
- **libctx/properties.** Use `NULL`/default properties. A custom or FIPS libctx
  may resolve a different provider; record the compatibility scope.

## 4. Evidence plan

1. **Parity before deletion (primary).** A test-only dual-run computes the old
   direct implementation and the new EVP result for random inputs and boundary
   lengths `{0,1,hash_len-1,hash_len,hash_len+1,255·hash_len}` over both
   SHA-256 and SHA-384, for PRF, extract, expand, expand_label, Finished and
   binder; asserts byte equality. Fails the batch, not the test, if unequal.
2. **Negative control.** Flip one label byte / swap extract key and data and
   confirm the comparator detects inequality. A court that cannot fail is not
   evidence.
3. **Existing vector tests.** Targeted runs of the provider/evp KDF and MAC
   suites (`src/provider/kdf.rs`, `src/evp/kdf.rs`, `src/evp/mac.rs`,
   `src/provider/mac.rs`) plus the digest one-shot tests (`src/evp/digest.rs`).
4. **Handshake courts.** Full TLS1.2 (ECDHE-RSA/ECDHE-ECDSA) and TLS1.3
   handshakes against the pinned OpenSSL authority, comparing master secret,
   key block, `verify_data`/binder and the resumption ticket id. The TLS1.3
   courts must include the `NewSessionTicket`/resumption path that exercises
   site 10.
5. **Consumer L7.** `curl` and the other L7 families in
   `runtime-functional-atlas.json` (e.g. nginx, HAProxy, Redis) over TLS1.2 and
   TLS1.3. OpenSSH does **not** link libssl for TLS; it is not evidence for this
   routing and must not be cited as such.
6. **Artefact identity (§22).** Freeze source `S`, build once, record the
   `libssl.so.3` and `libcrypto.so.3` hashes and the digest of the consumer
   executable that actually ran in the runtime row. Evidence generated from a
   DSO rebuilt after measurement is not admissible.

**Not covered by this plan.** It does **not** add HMAC/HKDF/SHA-256 rows to the
CT matrix, does not run dudect/ctgrind, Miri or ASan, and does not discharge
confidentiality or prove constant time. Routing removes the "measured the wrong
copy" gap and makes a CT measurement bindable to the executed code; the
resulting provider path has its own control flow (fetch, param parsing) that no
existing CT row characterises. No ledger promotion follows from §4.

## 5. Size and order of work

Ordered batches (each bounded, each with its own parity test before the old body
is deleted):

0. `crypto_abi.rs`: declare `EVP_KDF_fetch/CTX_new/CTX_set_params/derive/CTX_free`,
   `EVP_MAC_fetch/CTX_new/init/update/final/CTX_free`,
   `EVP_Digest`/`EVP_Q_digest`, `OSSL_PARAM_construct_*` and `OsslParam`; add
   binding coercions. No behaviour change.
1. Site 10 (`statem_clnt.rs:4074,4173`) → `EVP_Digest`/`EVP_Q_digest`.
   Lowest risk: one-shot, unkeyed, no secret scratch.
2. Sites 1–2 → `TLS1-PRF`; keep `tls12_prf`'s `label‖seed` buffer and bounds;
   delete `p_hash`.
3. Sites 4–7 → `HKDF` (extract) and `TLS13-KDF` (label expand); delete
   `hkdf_extract`, `hkdf_expand`, `encode_hkdf_label` only after the byte test.
4. Sites 8–9 → `EVP_MAC` `HMAC`; delete the remaining `HMAC` import.
5. Remove unused `HMAC`/`SHA256` imports, run FAST/BATCH gates.

Estimated net change: ≈ **−120…−180 lines in `src/ssl`**, **+60…−90 lines in
`src/crypto_abi.rs`**, plus parity tests. `p_hash` (86 lines), `hkdf_*`/label
encoder (≈125 lines) are replaced by thin fetch/param/derive wrappers.

## 6. Blockers and open obligations

- **B1 — provider activation (must resolve first).** Direct `HMAC`/`SHA256`
  needs no provider; `EVP_KDF_fetch`/`EVP_MAC_fetch` resolve through
  `evp_generic_fetch` and fail if the default provider is not loaded (see
  `src/apps/kdf.rs:26`). A handshake must not acquire a new dependency on
  provider activation without a test that proves the default provider is
  available on the handshake path, and a recorded compatibility consequence for
  a bare/custom libctx.
- **B2 — TLS1-PRF scope.** `prf_md` selects only SHA-256/384, so the
  MD5-SHA1 (TLS1.0/1.1) arm is unreachable. Confirm no such suite path exists;
  otherwise routing is incomplete for those suites.
- **B3 — secret lifecycle.** The provider HKDF and TLS1-PRF contexts do cleanse
  and zero their key/secret/seed storage (`CRYPTO_clear_free` at
  `provider/kdf.rs:5156-5158` and `:6316-6317`, then `write_bytes`). Routing
  removes the caller's `SecretArray` scrubbing, so (a) every ctx must be freed
  on every exit, and (b) the `EVP_MAC` HMAC provider's key cleansing must be
  verified; if it is not cleansed, routing is a §5 regression.
- **B4 — split edge.** Without the `crypto_abi` declarations the SSL side would
  still reference `crate::mac`/`crate::digest` implementations, so the routing
  would not fix `RT-ALLOC`'s dependency direction. The declarations are part of
  the change, not optional.
- **B5 — param names.** `TLS13-KDF`'s context is `data`
  (`provider/kdf.rs:277`), not `context`; a wrong name yields an empty context
  and a wrong traffic secret with no error. Pin with the label byte test.
- **B6 — zero-length output.** `hkdf_expand` returns success for `out.len()==0`;
  confirm `EVP_KDF_derive` does the same, or reproduce the current outcome.
- **B7 — error-reason delta.** New `EVP_R_*` reasons on fetch/derive failure
  may surface where the handshake previously returned the direct-call code.

## 7. Definition of done

All ten sites route through declared exported entries; the old direct bodies and
imports are gone; parity + negative-control tests pass; TLS1.2/TLS1.3
differential and L7 courts pass against the frozen candidate; the secret-free
paths in §6 B3 are verified; the evidence receipt names `S` and the artefact
hashes. Only then may `SSL-EXECUTES-HMAC-DIGEST` move; a CT matrix row is still a
separate obligation.
