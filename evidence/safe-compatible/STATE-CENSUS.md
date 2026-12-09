# Crypto-half global state census

**Source identity:** `staging` HEAD `9ec3e0415` (clean tree). Read-only analysis; no `src/` change. This census exists to decide whether the `dso_shared` bridge can be declared finished.

## 1. Method

Enumerated by walking every `.rs` file under `src/` except `src/ssl/` and `src/x509/` (the SSL/X.509 protocol layer), matching:

- `^\s*(pub(\([^)]*\))?\s+)?static(\s+mut)?\s+NAME\s*:`
- `thread_local! {` blocks (their inner statics are reported individually)
- `OnceLock` / `LazyLock` / `OnceCell` / `lazy_static!` / `Once`
- `Atomic{Bool,Usize,Isize,U8..U64,I8..I64,Ptr}`

A symbol is included when it is a **state carrier** (mutable, atomic, lock/once, cell, raw pointer) or a **function-pointer dispatch table** (the mission's `RAND_METHOD` / `EC_METHOD` / provider-table clause). It is excluded when it is immutable non-dispatch data (S-boxes, OID/param tables) or an ASN.1 `ITEM`/`TEMPLATE`/`AUX`/`ADB` schema descriptor: those carry no runtime state and cannot differ between two copies. Excluded counts are reported below so the omission is explicit, not quiet.

Reproduce with:

```sh
python3 evidence/safe-compatible/tools/state_census_extract.py > /tmp/census.json
CENSUS_RAW=/tmp/census.json python3 evidence/safe-compatible/tools/state_census.py
```

The classifier's rules are in `state_census.py`; every rule cites a source or evidence witness. `#[cfg(test)]` items (including multi-line `cfg(all(test, ...))` and `#[path]` test modules) are reported with class `UNREACHABLE_FROM_LIBSSL` because they are not compiled into `libssl.so.3`.

## 2. Counts

| set | symbols |
|---|---:|
| raw static/thread-local entries | 2030 |
| included (state + dispatch) | 854 |
| of which production | 552 |
| of which test-only | 302 |
| excluded immutable data / ASN.1 schema | 1178 |

**Production classes:**

| class | production | all (incl. test-only) |
|---|---:|---:|
| BRIDGED | 46 | 46 |
| UNREACHABLE_FROM_LIBSSL | 10 | 312 |
| DUPLICATED | 488 | 488 |
| UNKNOWN | 8 | 8 |

Excluded: asn1_schema 416, data 762.

## 3. State carriers (production)

Each symbol has its own row; the **family** column names the shared rule, whose full witness and consequence are in the family legend below and verbatim in `state-census.json`. `kind` is the declaration form.

### Family legend

| family | class(es) | witness / consequence |
|---|---|---|
| ASN1_STRING_TABLE registry | DUPLICATED | asn1/a_strnid.rs:196-205 — ASN1_STRING_TABLE_add through libcrypto is invisible to libssl's X509 string handling/printing; a custom string-table constraint does not apply on the TLS path. |
| ASYNC job/stack machinery | UNREACHABLE_FROM_LIBSSL | src/ssl calls only ASYNC_WAIT_CTX_get_* (ssl_lib.rs:9858-9906); it never calls ASYNC_start_job or the stack allocator |
| BIO method table | DUPLICATED | runtime/bio/*, evp/bio_*, asn1/bio_asn1.rs — Identity only: an immutable BIO_METHOD table. BIO_* exports bind to libcrypto; libssl's copy serves libssl-internal BIOs. Method pointer identity differs across DSOs; no behavioural difference in the tested paths. |
| BIO_get_new_index counter | UNREACHABLE_FROM_LIBSSL | BIO_get_new_index has no caller in src/ outside its own definition; the exported name binds to libcrypto |
| CLI global flags | UNREACHABLE_FROM_LIBSSL | src/apps has no caller from src/ssl; the flags belong to the openssl CLI dispatcher; both DSOs localise the symbols |
| CONF dynamic-module registry | UNKNOWN | settle with a counter in libssl's CONF_module_add and a libcrypto-registered dynamic module under SSL_CTX_new_ex / SSL_CTX_config; normal pair routes init to libcrypto, so it may never run — If libssl's registry is entered (fallback/local link shape), dynamic CONF modules registered through libcrypto are absent from it and a custom provider/EVP config module is not run on the libssl side. |
| CONF method / once flag | UNKNOWN | settle with the same CONF-entry counter; normal pair routes OPENSSL_init_crypto to libcrypto — If libssl runs its own CONF path, NCONF_default()/CONF_modules_load use libssl's method-pointer and once flag; whether that path runs depends on the same condition. |
| CRYPTO_THREAD_LOCAL master key | DUPLICATED | threads_common.rs:266-278; rand/rand_lib.rs:1336 uses the key via CRYPTO_THREAD_get_local_ex — Each DSO creates its own pthread_key_t for the master key. CRYPTO_THREAD_LOCAL values stored through libcrypto are not visible to libssl (and vice versa). This is the mechanism behind the per-DSO secondary DRBGs and the per-DSO thread-default libctx. |
| DES_crypt static buffer | DUPLICATED | des/mod.rs:1812 — Identity only: the 14-byte static DES_crypt buffer is per DSO; not shared (and not thread-safe in the authority). |
| DH method | DUPLICATED | dh/key.rs:370 — a consumer-installed/default DH method through libcrypto is not used by libssl's DH operations. |
| DSA method | DUPLICATED | dsa/ossl.rs:147 — a consumer-installed/default DSA method through libcrypto is not used by libssl's DSA operations. |
| EC_KEY method | DUPLICATED | ec/kmeth.rs:262 — EC_KEY_set_method/EC_KEY_OpenSSL through libcrypto are not seen by libssl's EC operations; a consumer-installed EC_KEY_METHOD is bypassed on the TLS ECDHE/ECDSA path. |
| ENGINE list / per-type table / locks | DUPLICATED | engine/eng_list.rs:60-66, eng_table.rs:188, eng_lib.rs:347-965, eng_cnf.rs:63-74, eng_dyn.rs:301 — An ENGINE registered or loaded through libcrypto (ENGINE_add/ENGINE_by_id, the default engine APIs) is absent from libssl's ENGINE list and per-type tables. libssl uses an ENGINE only when a caller passes one explicitly to SSL_CTX_set_client_cert_engine; ENGINE_init/finish then run libssl's engine code with libssl's DYNAMIC_EX_DATA_IDX and locks. TLS default-engine lookup through libssl finds no engine. |
| ERR_get_next_error_library counter | UNREACHABLE_FROM_LIBSSL | only ERR_get_next_error_library (err.rs:2229) reads/writes it; no src/ssl caller; the exported name binds to libcrypto |
| EVP PKEY method table | DUPLICATED | evp/pkey_ctx.rs, */pmeth.rs, */ameth.rs — Identity only: a legacy EVP_PKEY_METHOD / EVP_PKEY_ASN1_METHOD table, selected/registered per DSO; pointer identity differs. Consumer-registered methods are the separate APP_PKEY_METHODS / APP_METHODS rows. |
| EVP_PKEY_ASN1 app methods | DUPLICATED | evp/pkey_asn1.rs:373 — EVP_PKEY_asn1_add0 through libcrypto is not visible to libssl's EVP_PKEY ASN.1 dispatch; a custom key type's ASN.1 method is not used in TLS key parsing/printing. |
| EVP_PKEY_meth app methods | DUPLICATED | evp/pkey_ctx.rs:2094 — EVP_PKEY_meth_add0 through libcrypto is not visible to libssl; a custom EVP_PKEY_METHOD is not used for TLS signing/derivation. |
| GCM hardware-width cache | DUPLICATED | modes/gcm.rs:571 — none observable: per-DSO cache of the hardware GCM width. |
| OBJ database / name registry | DUPLICATED | obj.rs:427-431,1799,2037; ssl_cert/ssl_ciph use crate::runtime::obj directly — OBJ_create / OBJ_add_sigid / OBJ_NAME_add through libcrypto are invisible to libssl's embedded OBJ/X509 code. A consumer-added cipher/digest name is not found by SSL_CTX_set_cipher_list; a custom OID/NID or sigid pair resolves differently on the TLS path. Both NEXT_NID counters start at NUM_NID, so independently created objects take colliding NID numbers. |
| OPENSSL_config once flag | UNREACHABLE_FROM_LIBSSL | only OPENSSL_config/OPENSSL_no_config (sap.rs:113-158) touch it; no src/ssl caller; the export binds to libcrypto |
| OPENSSL_ia32cap decision cache | DUPLICATED | cpu.rs:195-208 reads std::env per DSO; no shared symbol — Conditional: OPENSSL_ia32cap is parsed and cached separately per DSO. It is a documented set-before-init interface, so a consumer that follows that order sees identical decisions; a post-init change is observed by only one DSO. |
| OS entropy device cache | DUPLICATED | rand/unix.rs:120-131 — none observable: each DSO keeps its own /dev/urandom cache; both read the same OS source. |
| OSSL_STORE loader registry | DUPLICATED | store/store_register.rs:139-146; ssl/ssl_cert.rs:725 — OSSL_STORE loader registrations through libcrypto are absent from libssl's registry. SSL_CTX_load_verify_locations / add_uris_recursive (ssl_cert.rs:725-737) call libssl's OSSL_STORE_open, so a consumer-registered loader for a custom URI scheme is not used on the TLS certificate-store path. |
| P-256 Montgomery table cache | DUPLICATED | ec/p256/fixed_base.rs:361 — none observable: immutable computed table, one per DSO; values identical. |
| P-256 backend selection cache | DUPLICATED | ec/p256.rs:1133 — none observable: per-DSO cache of the P-256 backend selected from the same CPU/environment. |
| PBE algorithm registry | DUPLICATED | evp/evp_pbe.rs:503-511 — EVP_PBE_alg_add through libcrypto is invisible to libssl's PEM/EVP key decryption. A custom PBE scheme is not used when TLS loads an encrypted key via SSL_CTX_use_PrivateKey_file. |
| RAND engine reference | DUPLICATED | rand/rand_lib.rs:291 — RAND_set_rand_engine through libcrypto does not reach libssl; an engine-backed RAND is not used by TLS. |
| RAND init-once | DUPLICATED | rand/rand_lib.rs:277-281 — No behavioural difference: each DSO runs its own RAND init-once; the primary DRBG is the shared default-libctx slot, so the flags themselves have no separate consumer-visible effect. |
| RAND method/engine locks | DUPLICATED | rand/rand_lib.rs:283-287 — No behavioural difference: they guard the per-DSO method/engine pointer. |
| RAND_METHOD object | DUPLICATED | rand/rand_lib.rs:2330 — Identity only: RAND_OpenSSL()/RAND_get_rand_method return a different table address per DSO; the table contents are identical and it is immutable. libssl's copy is not consumer-reachable. |
| RAND_METHOD table | DUPLICATED | rand/rand_lib.rs:285,724; LIBSSL-EMBEDDED-COPY.md §5 — RAND_set_rand_method through libcrypto does not reach libssl's RAND_bytes. A consumer-installed RAND_METHOD is not used by TLS nonce/key generation. |
| RSA method | DUPLICATED | rsa/ossl.rs:347 — RSA_set_default_method / RSA_PKCS1_OpenSSL through libcrypto are not used by libssl's RSA signing/decryption; a custom/default RSA_METHOD is bypassed for TLS keys. |
| SM3 method table | UNREACHABLE_FROM_LIBSSL | no `crate::sm3` reference anywhere in src/; the module is whole-archived but never entered |
| SRP group table cache | DUPLICATED | srp/srp_lib.rs:704 — none observable: immutable group table cache. |
| UI ex_data index | DUPLICATED | ui/ui_util.rs:133-139 — The ex_data index used for UI-method data is allocated per DSO; a UI_METHOD created through libcrypto and used by libssl would use a different data slot. |
| UI method / terminal state | DUPLICATED | ui/ui_openssl.rs:99-124,587-651; UI_new reaches UI_get_default_method (ui_lib.rs:440) — The default UI_METHOD and terminal state are per DSO. UI_set_default_method through libcrypto does not change the method libssl uses for a PEM passphrase prompt; two concurrent prompts from the two DSOs do not share termios/signal bookkeeping. |
| X.509 v3 extension method table | DUPLICATED | ct/ct_x509v3.rs, ocsp/v3_ocsp.rs — Identity only: an immutable X509V3_EXT_METHOD table; libssl's X.509 copy uses its own. The global X509V3_EXT_add registry lives in the x509 layer, outside this census. |
| allocator recursion guard | DUPLICATED | alloc.rs:39-41 — none observable: a per-thread recursion guard for this DSO's own allocation shim. |
| allocator table | BRIDGED | dso_shared::shared_crypto_{malloc,realloc,free} route every funnel allocation; foreign frees 36/36 -> 0/0 (LIBSSL-EMBEDDED-COPY.md §2/§5) |
| any-to-obj algorithm table | DUPLICATED | provider/file_store_any2obj.rs:782 — Identity only: an immutable OsslAlgorithm table (declared mut as in the authority), one copy per DSO. |
| context liveness registry | DUPLICATED | context/mod.rs:1131,1593; LIBSSL-EMBEDDED-COPY.md §5 'foreign heap libctx' — A non-default OSSL_LIB_CTX created by libcrypto is not in libssl's registry; lib_ctx_get_data returns NULL for it (context/mod.rs:1593-1600), so SSL_CTX_new_ex(ctx, ...) does not see the caller's provider/DRBG/method-store configuration. |
| default OSSL_LIB_CTX | BRIDGED | shared_default_lib_ctx / shared_lib_ctx_get_data resolve the sibling's OSSL_LIB_CTX_get0_global_default / OSSL_LIB_CTX_get_data (context/mod.rs:429-433); DRBG-primary delta 0->4 and provider-fallback witnesses measured (LIBSSL-EMBEDDED-COPY.md §2a) |
| default-context once guard | BRIDGED | once guard for the bridged identity; the object resolved is libcrypto's (shared_default_lib_ctx / shared_lib_ctx_get_data resolve the sibling's OSSL_LIB_CTX_get0_global_default / OSSL_LIB_CTX_get_data (context/mod.rs:429-433); DRBG-primary delta 0->4 and provider-fallback witnesses measured (LIBSSL-EMBEDDED-COPY.md §2a)) |
| dso_shared mechanism | BRIDGED | the dso_shared route itself: provenance-checked LazySymbol cache (dso_shared.rs:714) |
| error state / string-loaded bits | BRIDGED | ERR_STATE reached through dso_shared::err_state_ptr(); libssl-raised records read back through libcrypto identically (LIBSSL-EMBEDDED-COPY.md §2/§9) |
| ex_data registry | DUPLICATED | ex_data.rs:195 REGISTRY; ssl/ssl_lib.rs:78-79 imports the local CRYPTO_*_ex_data — CRYPTO_get_ex_new_index and the free callbacks registered through libcrypto are absent from libssl's REGISTRY. An ex_data free callback registered for SSL/SSL_CTX objects is not invoked by libssl's SSL_free/SSL_CTX_free (ssl_lib.rs:3211 uses libssl's CRYPTO_free_ex_data), and independently allocated indices can collide. |
| exported-cipher name table | DUPLICATED | provider/cipher.rs:15046-15078 — No behavioural difference: the table is generated per DSO from identical provider tables; no mutable state. |
| external-KDK secret side table | DUPLICATED | rsa/ossl.rs:1548-1561,1358 — The per-RSA external-KDK secret side table is per DSO and keyed by the RSA address. The same external RSA object used through libcrypto and through libssl derives two different KDK secrets, so KDK-based external-key operations can disagree depending on the call path. |
| init / stopped state | BRIDGED | libssl's OPENSSL_init_ssl / ERR_load_SSL_strings route through dso_shared::openssl_init_crypto (ssl/ssl_init.rs:76, ssl/ssl_err_legacy.rs:31); post-cleanup init_ssl 1->0 measured (LIBSSL-EMBEDDED-COPY.md §2) |
| legacy EVP method object | DUPLICATED | evp/cipher.rs:393-397 and per-algorithm tables; EVP_* exported from libcrypto only — Identity only: an immutable compile-time EVP_CIPHER/EVP_MD method object, one per DSO. The address differs, but the EVP_* exports bind to libcrypto, so a consumer does not obtain libssl's copy; there is no mutable state and no behavioural difference. |
| legacy passphrase prompt buffer | DUPLICATED | evp/p_legacy.rs:141 — none observable: a static prompt buffer used only by the deprecated PEM passphrase prompt; one per DSO. |
| method dispatch table | DUPLICATED | source declaration — Identity only: an immutable method table, one per DSO; address identity differs, behaviour identical. |
| named-group / constant BIGNUM cache | DUPLICATED | bn/dh.rs:88-398, bn/srp.rs:542-651, bn/primes.rs:154-463, bn/rsa_fips186_4.rs:76 — Identity only: lazily built BIGNUM constants (RFC 3526/7919 primes, curve primes) are cached per DSO; BN_get_rfc3526_prime_* / BN_get_rfc7919_* return a different pointer per DSO. The values are identical, the objects must not be mutated or freed by callers, and libssl's copies are not consumer-reachable. |
| named-group table cache | DUPLICATED | ffc/dh.rs:171 — none observable: immutable named-group table cache. |
| one-shot static output buffer | DUPLICATED | digest/*.rs static mut STATIC_MD; mac/hmac.rs:59; des/mod.rs:1812 — Identity only: the one-shot static output buffer used by SHA1()/MD5()/... when the caller passes a NULL output pointer is per DSO. A consumer reading libcrypto's buffer is unaffected; libssl's copy is not consumer-reachable (and the authority's buffer is not thread-safe either). |
| panic-guard counter | DUPLICATED | ffi/mod.rs:48 — none observable: a per-DSO count of panics caught at the FFI guard. |
| per-thread secondary DRBG | DUPLICATED | rand_lib.rs:1338,1346 / 1683,1762 / 1835,1858 call CRYPTO_THREAD_{get,set}_local_ex with DRBG_PUB_KEY/DRBG_PRIV_KEY (ids 1/2); the table is the per-DSO master key (threads_common.rs:266-278) — libssl's handshake and libcrypto's RAND_bytes draw from different per-thread secondary DRBG children of the shared primary. A consumer-visible consequence is that RAND_get0_public(NULL)/RAND_get0_private(NULL) through libcrypto name a child that the libssl path does not use, and a reseed/state read on that child does not describe the stream TLS drew from. Measured: the shared primary advances across a ClientHello (delta 4; authority 6), while the child streams remain distinct (LIBSSL-EMBEDDED-COPY.md §2a/§5). |
| property cache fallback seed | DUPLICATED | property/store.rs:971 — none observable: a fallback xorshift seed for the property-definition cache; cache contents are identical. |
| provider algorithm dispatch table | DUPLICATED | provider/*.rs; provider store slot 1 is shared (LIBSSL-EMBEDDED-COPY.md §2a) — Identity only: an immutable OSSL_DISPATCH table, one per DSO. The provider instance in the shared default-libctx store is initialised by one DSO, so only that copy runs; no mutable state and no behavioural difference. |
| provider core entropy/nonce callbacks | DUPLICATED | provider/seeding.rs:98-105,167-205 — No behavioural difference: core-dispatch entropy/nonce function pointers are stored per DSO. Only the copy of the DSO that initialised the provider instance is set; the provider instance itself is shared through the default libctx. |
| secure heap | DUPLICATED | secure.rs:218; evp/pem_bridge.rs:125,204; ec/ecx_key.rs:43 — CRYPTO_secure_malloc_init through libcrypto initialises libcrypto's HEAP only. libssl's embedded secure allocations (EVP PEM bridge, ECX private scalars) fall back to the ordinary allocator: CRYPTO_secure_used() under-reports, and the secure-heap locking/zeroisation property does not cover libssl's 'secure' buffers. |
| ssl_conf command table | BRIDGED | conf_ssl_name_find/get/get_cmd routed through libcrypto (ssl/ssl_mcnf.rs:107-177); SSL_CTX_config reads libcrypto's ssl_conf store (LIBSSL-EMBEDDED-COPY.md §5) |
| thread-default libctx | DUPLICATED | context/mod.rs:403,1024-1108; the key lives in the per-DSO master key — OSSL_LIB_CTX_set0_default through libcrypto sets libcrypto's per-thread key; libssl's get_thread_default_context reads its own key. A thread default set through libcrypto is not observed by libssl (the global default is). |
| thread-event registry | DUPLICATED | thread_events.rs:167-273; init.rs:1122 calls libssl's OPENSSL_thread_stop from libssl's local cleanup only — Thread-stop handlers registered by a provider initialised in one DSO are not run by the other DSO's OPENSSL_thread_stop. No difference for stock consumers; a provider's per-thread teardown depends on which DSO initialised it. |

### Carrier rows

| module | symbol | file:line | kind | class | family |
|---|---|---|---|---|---|
| apps | `V_VERBOSE` | src/apps/verify.rs:99 | static_mut | **UNREACHABLE_FROM_LIBSSL** | CLI global flags |
| apps | `VFLAGS` | src/apps/verify.rs:101 | static_mut | **UNREACHABLE_FROM_LIBSSL** | CLI global flags |
| asn1 | `GLOBAL_MASK` | src/asn1/a_strnid.rs:196 | atomic | **DUPLICATED** | ASN1_STRING_TABLE registry |
| asn1 | `STABLE` | src/asn1/a_strnid.rs:205 | atomic | **DUPLICATED** | ASN1_STRING_TABLE registry |
| async | `ASYNC_MEM_LOCK` | src/async/arch/async_posix.rs:85 | atomic | **UNREACHABLE_FROM_LIBSSL** | ASYNC job/stack machinery |
| async | `ALLOW_CUSTOMIZE` | src/async/arch/async_posix.rs:88 | atomic | **UNREACHABLE_FROM_LIBSSL** | ASYNC job/stack machinery |
| async | `STACK_ALLOC_IMPL` | src/async/arch/async_posix.rs:95 | atomic | **UNREACHABLE_FROM_LIBSSL** | ASYNC job/stack machinery |
| async | `STACK_FREE_IMPL` | src/async/arch/async_posix.rs:97 | atomic | **UNREACHABLE_FROM_LIBSSL** | ASYNC job/stack machinery |
| bn | `CACHE` | src/bn/bn_srp.rs:542 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:555 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:567 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:579 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:591 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:603 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:615 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:627 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:639 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/bn_srp.rs:651 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:88 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:98 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:108 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:118 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:128 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:138 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:148 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:158 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:168 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:178 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:188 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:198 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:208 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:218 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:228 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:238 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:248 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:258 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:268 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:278 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:288 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:298 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:308 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:318 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:328 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:338 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:348 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:358 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:368 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:378 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:388 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `CACHE` | src/bn/dh.rs:398 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `NIST_192` | src/bn/primes.rs:154 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `NIST_224` | src/bn/primes.rs:156 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `NIST_256` | src/bn/primes.rs:158 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `NIST_384` | src/bn/primes.rs:160 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `NIST_521` | src/bn/primes.rs:162 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `SMALL_FACTORS` | src/bn/primes.rs:463 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| bn | `INV_SQRT_2` | src/bn/rsa_fips186_4.rs:76 | atomic | **DUPLICATED** | named-group / constant BIGNUM cache |
| context | `DEFAULT_CONTEXT` | src/context/mod.rs:385 | cell | **BRIDGED** | default OSSL_LIB_CTX |
| context | `DEFAULT_CONTEXT_INIT` | src/context/mod.rs:394 | atomic | **BRIDGED** | default-context once guard |
| context | `DEFAULT_CONTEXT_THREAD_LOCAL` | src/context/mod.rs:403 | atomic | **DUPLICATED** | thread-default libctx |
| context | `DEFAULT_CONTEXT_INITED` | src/context/mod.rs:412 | atomic | **BRIDGED** | default-context once guard |
| context | `LIVE_CONTEXTS` | src/context/mod.rs:1131 | lock_once | **DUPLICATED** | context liveness registry |
| des | `DES_CRYPT_BUFF` | src/des/mod.rs:1812 | static_mut | **DUPLICATED** | DES_crypt static buffer |
| dh | `DEFAULT_DH_METHOD` | src/dh/key.rs:370 | atomic | **DUPLICATED** | DH method |
| digest | `STATIC_MD` | src/digest/md4.rs:221 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/md5.rs:231 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `MDC2_ONESHOT_MD` | src/digest/mdc2.rs:212 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/ripemd.rs:289 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha1.rs:249 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha1.rs:288 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha2.rs:1016 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha2.rs:1036 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha2.rs:1056 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/sha2.rs:1076 | static_mut | **DUPLICATED** | one-shot static output buffer |
| digest | `STATIC_MD` | src/digest/wp.rs:457 | static_mut | **DUPLICATED** | one-shot static output buffer |
| dsa | `DEFAULT_DSA_METHOD` | src/dsa/ossl.rs:147 | atomic | **DUPLICATED** | DSA method |
| ec | `DEFAULT_EC_KEY_METHOD` | src/ec/kmeth.rs:262 | atomic | **DUPLICATED** | EC_KEY method |
| ec | `SELECTED` | src/ec/p256.rs:1133 | atomic | **DUPLICATED** | P-256 backend selection cache |
| ec | `MONT_TABLE` | src/ec/p256/fixed_base.rs:361 | lock_once | **DUPLICATED** | P-256 Montgomery table cache |
| engine | `INITIALIZED_ENGINES` | src/engine/eng_cnf.rs:63 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `INITIALIZED_ENGINES_LOCK` | src/engine/eng_cnf.rs:74 | lock_once | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `DYNAMIC_EX_DATA_IDX` | src/engine/eng_dyn.rs:301 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `GLOBAL_ENGINE_LOCK` | src/engine/eng_lib.rs:347 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `ENGINE_LOCK_INIT` | src/engine/eng_lib.rs:353 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `CLEANUP_STACK` | src/engine/eng_lib.rs:612 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `INTERNAL_STATIC_HACK` | src/engine/eng_lib.rs:965 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `ENGINE_LIST_HEAD` | src/engine/eng_list.rs:60 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `ENGINE_LIST_TAIL` | src/engine/eng_list.rs:62 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `ENGINE_DYN_LIST_HEAD` | src/engine/eng_list.rs:64 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `ENGINE_DYN_LIST_TAIL` | src/engine/eng_list.rs:66 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `TABLE_FLAGS` | src/engine/eng_table.rs:188 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `PKEY_ASN1_METH_TABLE` | src/engine/tb_asnmth.rs:49 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `CIPHER_TABLE` | src/engine/tb_cipher.rs:37 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `DH_TABLE` | src/engine/tb_dh.rs:30 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `DIGEST_TABLE` | src/engine/tb_digest.rs:48 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `DSA_TABLE` | src/engine/tb_dsa.rs:30 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `EC_TABLE` | src/engine/tb_eckey.rs:30 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `PKEY_METH_TABLE` | src/engine/tb_pkmeth.rs:35 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `RAND_TABLE` | src/engine/tb_rand.rs:30 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| engine | `RSA_TABLE` | src/engine/tb_rsa.rs:31 | atomic | **DUPLICATED** | ENGINE list / per-type table / locks |
| evp | `PBE_ALGS` | src/evp/evp_pbe.rs:503 | atomic | **DUPLICATED** | PBE algorithm registry |
| evp | `PBE_ALGS_LOCK` | src/evp/evp_pbe.rs:511 | lock_once | **DUPLICATED** | PBE algorithm registry |
| evp | `PROMPT_STRING` | src/evp/p_legacy.rs:141 | static_mut | **DUPLICATED** | legacy passphrase prompt buffer |
| evp | `APP_METHODS` | src/evp/pkey_asn1.rs:373 | lock_once | **DUPLICATED** | EVP_PKEY_ASN1 app methods |
| evp | `APP_PKEY_METHODS` | src/evp/pkey_ctx.rs:2094 | static_mut | **DUPLICATED** | EVP_PKEY_meth app methods |
| ffc | `TABLE` | src/ffc/dh.rs:171 | lock_once | **DUPLICATED** | named-group table cache |
| ffi | `PANICS_CAUGHT` | src/ffi/mod.rs:48 | atomic | **DUPLICATED** | panic-guard counter |
| mac | `STATIC_MD` | src/mac/hmac.rs:59 | static_mut | **DUPLICATED** | one-shot static output buffer |
| modes | `WIDTH` | src/modes/gcm.rs:571 | lock_once | **DUPLICATED** | GCM hardware-width cache |
| property | `GLOBAL_SEED` | src/property/store.rs:971 | atomic | **DUPLICATED** | property cache fallback seed |
| provider | `EXPORTED_CIPHERS` | src/provider/cipher.rs:15046 | cell | **DUPLICATED** | exported-cipher name table |
| provider | `EXPORTED_CIPHERS_INIT` | src/provider/cipher.rs:15078 | lock_once | **DUPLICATED** | exported-cipher name table |
| provider | `DER_TO_OBJ_DECODER_FUNCTIONS` | src/provider/file_store_any2obj.rs:693 | dispatch | **DUPLICATED** | any-to-obj algorithm table |
| provider | `MSBLOB_TO_OBJ_DECODER_FUNCTIONS` | src/provider/file_store_any2obj.rs:721 | dispatch | **DUPLICATED** | any-to-obj algorithm table |
| provider | `PVK_TO_OBJ_DECODER_FUNCTIONS` | src/provider/file_store_any2obj.rs:749 | dispatch | **DUPLICATED** | any-to-obj algorithm table |
| provider | `ossl_any_to_obj_algorithm` | src/provider/file_store_any2obj.rs:782 | static_mut | **DUPLICATED** | any-to-obj algorithm table |
| provider | `C_GET_ENTROPY` | src/provider/seeding.rs:98 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_GET_USER_ENTROPY` | src/provider/seeding.rs:99 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_CLEANUP_ENTROPY` | src/provider/seeding.rs:100 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_CLEANUP_USER_ENTROPY` | src/provider/seeding.rs:101 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_GET_NONCE` | src/provider/seeding.rs:102 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_GET_USER_NONCE` | src/provider/seeding.rs:103 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_CLEANUP_NONCE` | src/provider/seeding.rs:104 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| provider | `C_CLEANUP_USER_NONCE` | src/provider/seeding.rs:105 | static_mut | **DUPLICATED** | provider core entropy/nonce callbacks |
| rand | `RAND_INIT` | src/rand/rand_lib.rs:277 | atomic | **DUPLICATED** | RAND init-once |
| rand | `RAND_INIT_RET` | src/rand/rand_lib.rs:279 | atomic | **DUPLICATED** | RAND init-once |
| rand | `RAND_INITED` | src/rand/rand_lib.rs:281 | atomic | **DUPLICATED** | RAND init-once |
| rand | `RAND_METH_LOCK` | src/rand/rand_lib.rs:283 | atomic | **DUPLICATED** | RAND method/engine locks |
| rand | `DEFAULT_RAND_METH` | src/rand/rand_lib.rs:285 | atomic | **DUPLICATED** | RAND_METHOD table |
| rand | `RAND_ENGINE_LOCK` | src/rand/rand_lib.rs:287 | atomic | **DUPLICATED** | RAND method/engine locks |
| rand | `FUNCT_REF` | src/rand/rand_lib.rs:291 | atomic | **DUPLICATED** | RAND engine reference |
| rand | `DRBG_PUB_SLOT` | src/rand/rand_lib.rs:1338 | thread-local slot (DRBG_PUB_KEY (id 2)) | **DUPLICATED** | per-thread secondary DRBG |
| rand | `DRBG_PRIV_SLOT` | src/rand/rand_lib.rs:1346 | thread-local slot (DRBG_PRIV_KEY (id 1)) | **DUPLICATED** | per-thread secondary DRBG |
| rand | `OSSL_RAND_METH` | src/rand/rand_lib.rs:2330 | dispatch | **DUPLICATED** | RAND_METHOD object |
| rand | `RANDOM_DEVICES` | src/rand/unix.rs:120 | lock_once | **DUPLICATED** | OS entropy device cache |
| rand | `KEEP_RANDOM_DEVICES_OPEN` | src/rand/unix.rs:124 | atomic | **DUPLICATED** | OS entropy device cache |
| rand | `SHM_ADDR` | src/rand/unix.rs:127 | atomic | **DUPLICATED** | OS entropy device cache |
| rand | `SEEDED` | src/rand/unix.rs:131 | atomic | **DUPLICATED** | OS entropy device cache |
| rsa | `DEFAULT_RSA_METH` | src/rsa/ossl.rs:347 | atomic | **DUPLICATED** | RSA method |
| rsa | `EXT_KDK_STORE` | src/rsa/ossl.rs:1548 | lock_once | **DUPLICATED** | external-KDK secret side table |
| rsa | `EXT_KDK_STORE_CV` | src/rsa/ossl.rs:1556 | lock_once | **DUPLICATED** | external-KDK secret side table |
| runtime | `QUIET` | src/runtime/alloc.rs:41 | cell/thread_local | **DUPLICATED** | allocator recursion guard |
| runtime | `NEXT` | src/runtime/bio/mod.rs:1947 | atomic | **UNREACHABLE_FROM_LIBSSL** | BIO_get_new_index counter |
| runtime | `SSL_NAMES` | src/runtime/conf/conf_ssl.rs:133 | atomic | **BRIDGED** | ssl_conf command table |
| runtime | `SSL_NAMES_COUNT` | src/runtime/conf/conf_ssl.rs:135 | atomic | **BRIDGED** | ssl_conf command table |
| runtime | `DEFAULT_METHOD` | src/runtime/conf/def.rs:809 | dispatch | **UNKNOWN** | CONF method / once flag |
| runtime | `WIN32_METHOD` | src/runtime/conf/def.rs:823 | dispatch | **UNKNOWN** | CONF method / once flag |
| runtime | `DEFAULT_CONF_METHOD` | src/runtime/conf/lib.rs:55 | atomic | **UNKNOWN** | CONF method / once flag |
| runtime | `OPENSSL_CONFIGURED` | src/runtime/conf/sap.rs:84 | atomic | **UNREACHABLE_FROM_LIBSSL** | OPENSSL_config once flag |
| runtime | `INIT_MODULE_LIST_LOCK` | src/runtime/confmod/mod.rs:257 | atomic | **UNKNOWN** | CONF dynamic-module registry |
| runtime | `MODULE_LIST_LOCK` | src/runtime/confmod/mod.rs:266 | atomic | **UNKNOWN** | CONF dynamic-module registry |
| runtime | `SUPPORTED_MODULES` | src/runtime/confmod/mod.rs:272 | atomic | **UNKNOWN** | CONF dynamic-module registry |
| runtime | `INITIALIZED_MODULES` | src/runtime/confmod/mod.rs:275 | atomic | **UNKNOWN** | CONF dynamic-module registry |
| runtime | `LOAD_BUILTIN_MODULES` | src/runtime/confmod/mod.rs:279 | atomic | **UNKNOWN** | CONF dynamic-module registry |
| runtime | `DECISIONS` | src/runtime/cpu.rs:197 | lock_once | **DUPLICATED** | OPENSSL_ia32cap decision cache |
| runtime | `STATE_READY` | src/runtime/err.rs:946 | cell/thread_local | **BRIDGED** | error state / string-loaded bits |
| runtime | `STATE_IN_USE` | src/runtime/err.rs:950 | cell/thread_local | **BRIDGED** | error state / string-loaded bits |
| runtime | `PENDING_RELEASES` | src/runtime/err.rs:955 | cell/thread_local | **BRIDGED** | error state / string-loaded bits |
| runtime | `GENERIC_LOADED` | src/runtime/err.rs:1027 | atomic | **BRIDGED** | error state / string-loaded bits |
| runtime | `LIB_LOADED` | src/runtime/err.rs:1029 | atomic | **BRIDGED** | error state / string-loaded bits |
| runtime | `NEXT_LIB` | src/runtime/err.rs:2235 | atomic | **UNREACHABLE_FROM_LIBSSL** | ERR_get_next_error_library counter |
| runtime | `REGISTRY` | src/runtime/ex_data.rs:195 | lock_once | **DUPLICATED** | ex_data registry |
| runtime | `STOPPED` | src/runtime/init.rs:385 | atomic | **BRIDGED** | init / stopped state |
| runtime | `BASE_INITED` | src/runtime/init.rs:388 | atomic | **BRIDGED** | init / stopped state |
| runtime | `OPTSDONE` | src/runtime/init.rs:390 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ATEXIT_ONCE` | src/runtime/init.rs:393 | lock_once | **BRIDGED** | init / stopped state |
| runtime | `ATEXIT_OK` | src/runtime/init.rs:397 | atomic | **BRIDGED** | init / stopped state |
| runtime | `BASE_ONCE` | src/runtime/init.rs:452 | atomic | **BRIDGED** | init / stopped state |
| runtime | `BASE_ONCE_RET` | src/runtime/init.rs:463 | atomic | **BRIDGED** | init / stopped state |
| runtime | `IN_INIT_CONFIG_LOCAL` | src/runtime/init.rs:479 | atomic | **BRIDGED** | init / stopped state |
| runtime | `CONFIG_ONCE` | src/runtime/init.rs:493 | atomic | **BRIDGED** | init / stopped state |
| runtime | `CONFIG_ONCE_RET` | src/runtime/init.rs:497 | atomic | **BRIDGED** | init / stopped state |
| runtime | `CONF_SETTINGS` | src/runtime/init.rs:506 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ASYNC_ONCE` | src/runtime/init.rs:561 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ASYNC_ONCE_RET` | src/runtime/init.rs:565 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ASYNC_INITED` | src/runtime/init.rs:568 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ENGINE_DYNAMIC_ONCE` | src/runtime/init.rs:595 | atomic | **BRIDGED** | init / stopped state |
| runtime | `ENGINE_DYNAMIC_ONCE_RET` | src/runtime/init.rs:599 | atomic | **BRIDGED** | init / stopped state |
| runtime | `STOP_HANDLERS` | src/runtime/init.rs:977 | atomic | **BRIDGED** | init / stopped state |
| runtime | `MALLOC_FN` | src/runtime/mem.rs:158 | atomic | **BRIDGED** | allocator table |
| runtime | `REALLOC_FN` | src/runtime/mem.rs:159 | atomic | **BRIDGED** | allocator table |
| runtime | `FREE_FN` | src/runtime/mem.rs:160 | atomic | **BRIDGED** | allocator table |
| runtime | `ALLOW_CUSTOMIZE` | src/runtime/mem.rs:194 | atomic | **BRIDGED** | allocator table |
| runtime | `OBJ_DB` | src/runtime/obj.rs:427 | lock_once | **DUPLICATED** | OBJ database / name registry |
| runtime | `NEXT_NID` | src/runtime/obj.rs:431 | atomic | **DUPLICATED** | OBJ database / name registry |
| runtime | `SIG_ADDED` | src/runtime/obj.rs:1799 | lock_once | **DUPLICATED** | OBJ database / name registry |
| runtime | `NAMES` | src/runtime/obj.rs:2037 | lock_once | **DUPLICATED** | OBJ database / name registry |
| runtime | `HEAP` | src/runtime/secure.rs:218 | lock_once | **DUPLICATED** | secure heap |
| runtime | `DESTRUCTOR_SANE` | src/runtime/thread_events.rs:167 | atomic | **DUPLICATED** | thread-event registry |
| runtime | `DESTRUCTOR_VALUE` | src/runtime/thread_events.rs:182 | cell | **DUPLICATED** | thread-event registry |
| runtime | `INIT_THREAD_RUNONCE` | src/runtime/thread_events.rs:190 | atomic | **DUPLICATED** | thread-event registry |
| runtime | `GLOB_TEVENT_REG` | src/runtime/thread_events.rs:267 | atomic | **DUPLICATED** | thread-event registry |
| runtime | `TEVENT_REGISTER_RUNONCE` | src/runtime/thread_events.rs:273 | atomic | **DUPLICATED** | thread-event registry |
| runtime | `MASTER_KEY` | src/runtime/threads_common.rs:266 | cell | **DUPLICATED** | CRYPTO_THREAD_LOCAL master key |
| runtime | `MASTER_KEY_INIT` | src/runtime/threads_common.rs:272 | atomic | **DUPLICATED** | CRYPTO_THREAD_LOCAL master key |
| runtime | `MASTER_ONCE` | src/runtime/threads_common.rs:278 | atomic | **DUPLICATED** | CRYPTO_THREAD_LOCAL master key |
| sm3 | `SM3_MD` | src/sm3/legacy_sm3.rs:280 | dispatch | **UNREACHABLE_FROM_LIBSSL** | SM3 method table |
| srp | `TABLE` | src/srp/srp_lib.rs:704 | lock_once | **DUPLICATED** | SRP group table cache |
| store | `REGISTRY_ONCE` | src/store/store_register.rs:139 | atomic | **DUPLICATED** | OSSL_STORE loader registry |
| store | `REGISTRY_LOCK` | src/store/store_register.rs:141 | atomic | **DUPLICATED** | OSSL_STORE loader registry |
| store | `LOADER_REGISTER` | src/store/store_register.rs:146 | atomic | **DUPLICATED** | OSSL_STORE loader registry |
| ui | `TTY_ORIG` | src/ui/ui_openssl.rs:99 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `TTY_NEW` | src/ui/ui_openssl.rs:101 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `TTY_IN` | src/ui/ui_openssl.rs:103 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `TTY_OUT` | src/ui/ui_openssl.rs:105 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `IS_A_TTY` | src/ui/ui_openssl.rs:107 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `SAVSIG` | src/ui/ui_openssl.rs:111 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `INTR_SIGNAL` | src/ui/ui_openssl.rs:121 | atomic | **DUPLICATED** | UI method / terminal state |
| ui | `PS` | src/ui/ui_openssl.rs:124 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `UI_OPENSSL` | src/ui/ui_openssl.rs:587 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `DEFAULT_UI_METH` | src/ui/ui_openssl.rs:604 | static_mut | **DUPLICATED** | UI method / terminal state |
| ui | `UI_METHOD_DATA_INDEX` | src/ui/ui_util.rs:133 | atomic | **DUPLICATED** | UI ex_data index |
| ui | `GET_INDEX_ONCE` | src/ui/ui_util.rs:136 | atomic | **DUPLICATED** | UI ex_data index |
| ui | `GET_INDEX_ONCE_RET` | src/ui/ui_util.rs:139 | atomic | **DUPLICATED** | UI ex_data index |

## 4. Dispatch tables (production)

Immutable function-pointer tables, one row per static. They are duplicated code, not mutable state; the family legend above carries the consequence. The load-bearing *selectable* members of these families (`DEFAULT_RAND_METH`, `DEFAULT_RSA_METH`, `DEFAULT_EC_KEY_METHOD`, `DEFAULT_DH_METHOD`, `DEFAULT_DSA_METHOD`, engine slots) are in §3.

| module | symbol | file:line | class | family |
|---|---|---|---|---|
| asn1 | `ASN1_METHOD` | src/asn1/bio_asn1.rs:143 | **DUPLICATED** | BIO method table |
| context | `CORE_BIO_METHOD` | src/context/core_bio.rs:308 | **DUPLICATED** | BIO method table |
| ct | `ossl_v3_ct_scts` | src/ct/ct_x509v3.rs:254 | **DUPLICATED** | X.509 v3 extension method table |
| dh | `ossl_dh_asn1_meth` | src/dh/ameth.rs:1099 | **DUPLICATED** | EVP PKEY method table |
| dh | `ossl_dhx_asn1_meth` | src/dh/ameth.rs:1148 | **DUPLICATED** | EVP PKEY method table |
| dh | `DH_OSSL` | src/dh/key.rs:346 | **DUPLICATED** | method dispatch table |
| dh | `DH_PKEY_METH` | src/dh/pmeth.rs:811 | **DUPLICATED** | EVP PKEY method table |
| dh | `DHX_PKEY_METH` | src/dh/pmeth.rs:848 | **DUPLICATED** | EVP PKEY method table |
| dsa | `ossl_dsa_asn1_meths` | src/dsa/ameth.rs:934 | **DUPLICATED** | EVP PKEY method table |
| dsa | `DSA_OSSL` | src/dsa/ossl.rs:120 | **DUPLICATED** | method dispatch table |
| dsa | `DSA_PKEY_METH` | src/dsa/pmeth.rs:490 | **DUPLICATED** | EVP PKEY method table |
| dso | `DSO_METH_DLFCN` | src/dso/dlfcn.rs:450 | **DUPLICATED** | method dispatch table |
| ec | `ossl_eckey_asn1_meth` | src/ec/ameth.rs:1169 | **DUPLICATED** | EVP PKEY method table |
| ec | `ossl_sm2_asn1_meth` | src/ec/ameth.rs:1219 | **DUPLICATED** | EVP PKEY method table |
| ec | `ossl_ecx25519_asn1_meth` | src/ec/ecx_meth.rs:1082 | **DUPLICATED** | EVP PKEY method table |
| ec | `ossl_ecx448_asn1_meth` | src/ec/ecx_meth.rs:1128 | **DUPLICATED** | EVP PKEY method table |
| ec | `ossl_ed25519_asn1_meth` | src/ec/ecx_meth.rs:1174 | **DUPLICATED** | EVP PKEY method table |
| ec | `ossl_ed448_asn1_meth` | src/ec/ecx_meth.rs:1220 | **DUPLICATED** | EVP PKEY method table |
| ec | `ECX25519_PKEY_METH` | src/ec/ecx_meth.rs:1408 | **DUPLICATED** | EVP PKEY method table |
| ec | `ECX448_PKEY_METH` | src/ec/ecx_meth.rs:1445 | **DUPLICATED** | EVP PKEY method table |
| ec | `ED25519_PKEY_METH` | src/ec/ecx_meth.rs:1719 | **DUPLICATED** | EVP PKEY method table |
| ec | `ED448_PKEY_METH` | src/ec/ecx_meth.rs:1756 | **DUPLICATED** | EVP PKEY method table |
| ec | `OPENSSL_EC_KEY_METHOD` | src/ec/kmeth.rs:230 | **DUPLICATED** | method dispatch table |
| ec | `EC_GFP_MONT_METHOD` | src/ec/mont.rs:70 | **DUPLICATED** | method dispatch table |
| ec | `EC_GFP_NIST_METHOD` | src/ec/nist.rs:63 | **DUPLICATED** | method dispatch table |
| ec | `EC_PKEY_METH` | src/ec/pmeth.rs:871 | **DUPLICATED** | EVP PKEY method table |
| ec | `EC_GFP_SIMPLE_METHOD` | src/ec/smpl.rs:98 | **DUPLICATED** | method dispatch table |
| ec | `EC_GF2M_SIMPLE_METHOD` | src/ec/smpl2.rs:1399 | **DUPLICATED** | method dispatch table |
| evp | `METHODS_B64` | src/evp/bio_enc.rs:319 | **DUPLICATED** | BIO method table |
| evp | `METHODS_ENC` | src/evp/bio_enc.rs:1254 | **DUPLICATED** | BIO method table |
| evp | `METHODS_MD` | src/evp/bio_enc.rs:1987 | **DUPLICATED** | BIO method table |
| evp | `METHODS_OK` | src/evp/bio_ok.rs:120 | **DUPLICATED** | BIO method table |
| evp | `N_CIPHER` | src/evp/cipher.rs:1795 | **DUPLICATED** | legacy EVP method object |
| evp | `N_MD` | src/evp/digest.rs:4251 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CBC` | src/evp/e_aes.rs:2332 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_ECB` | src/evp/e_aes.rs:2344 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_OFB` | src/evp/e_aes.rs:2356 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CFB128` | src/evp/e_aes.rs:2368 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CFB1` | src/evp/e_aes.rs:2380 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CFB8` | src/evp/e_aes.rs:2392 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CTR` | src/evp/e_aes.rs:2404 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CBC` | src/evp/e_aes.rs:2416 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_ECB` | src/evp/e_aes.rs:2428 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_OFB` | src/evp/e_aes.rs:2440 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CFB128` | src/evp/e_aes.rs:2452 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CFB1` | src/evp/e_aes.rs:2464 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CFB8` | src/evp/e_aes.rs:2476 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CTR` | src/evp/e_aes.rs:2488 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CBC` | src/evp/e_aes.rs:2500 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_ECB` | src/evp/e_aes.rs:2512 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_OFB` | src/evp/e_aes.rs:2524 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CFB128` | src/evp/e_aes.rs:2536 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CFB1` | src/evp/e_aes.rs:2548 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CFB8` | src/evp/e_aes.rs:2560 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CTR` | src/evp/e_aes.rs:2572 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_GCM` | src/evp/e_aes.rs:2587 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_GCM` | src/evp/e_aes.rs:2599 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_GCM` | src/evp/e_aes.rs:2611 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_XTS` | src/evp/e_aes.rs:2626 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_XTS` | src/evp/e_aes.rs:2638 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CCM` | src/evp/e_aes.rs:2653 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_CCM` | src/evp/e_aes.rs:2665 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CCM` | src/evp/e_aes.rs:2677 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_WRAP` | src/evp/e_aes.rs:2692 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_WRAP` | src/evp/e_aes.rs:2704 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_WRAP` | src/evp/e_aes.rs:2716 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_WRAP_PAD` | src/evp/e_aes.rs:2728 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_WRAP_PAD` | src/evp/e_aes.rs:2740 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_WRAP_PAD` | src/evp/e_aes.rs:2752 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_OCB` | src/evp/e_aes.rs:2767 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_192_OCB` | src/evp/e_aes.rs:2779 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_OCB` | src/evp/e_aes.rs:2791 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CBC_HMAC_SHA1` | src/evp/e_aes_cbc_hmac_sha1.rs:366 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CBC_HMAC_SHA1` | src/evp/e_aes_cbc_hmac_sha1.rs:368 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_128_CBC_HMAC_SHA256` | src/evp/e_aes_cbc_hmac_sha256.rs:347 | **DUPLICATED** | legacy EVP method object |
| evp | `AES_256_CBC_HMAC_SHA256` | src/evp/e_aes_cbc_hmac_sha256.rs:349 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CBC` | src/evp/e_aria.rs:1582 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_ECB` | src/evp/e_aria.rs:1596 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_OFB` | src/evp/e_aria.rs:1610 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CFB128` | src/evp/e_aria.rs:1624 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CFB1` | src/evp/e_aria.rs:1638 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CFB8` | src/evp/e_aria.rs:1652 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CTR` | src/evp/e_aria.rs:1666 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CBC` | src/evp/e_aria.rs:1680 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_ECB` | src/evp/e_aria.rs:1694 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_OFB` | src/evp/e_aria.rs:1708 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CFB128` | src/evp/e_aria.rs:1722 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CFB1` | src/evp/e_aria.rs:1736 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CFB8` | src/evp/e_aria.rs:1750 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CTR` | src/evp/e_aria.rs:1764 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CBC` | src/evp/e_aria.rs:1778 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_ECB` | src/evp/e_aria.rs:1792 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_OFB` | src/evp/e_aria.rs:1806 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CFB128` | src/evp/e_aria.rs:1820 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CFB1` | src/evp/e_aria.rs:1834 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CFB8` | src/evp/e_aria.rs:1848 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CTR` | src/evp/e_aria.rs:1862 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_GCM` | src/evp/e_aria.rs:1879 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_GCM` | src/evp/e_aria.rs:1893 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_GCM` | src/evp/e_aria.rs:1907 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_128_CCM` | src/evp/e_aria.rs:1921 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_192_CCM` | src/evp/e_aria.rs:1935 | **DUPLICATED** | legacy EVP method object |
| evp | `ARIA_256_CCM` | src/evp/e_aria.rs:1949 | **DUPLICATED** | legacy EVP method object |
| evp | `BF_CBC` | src/evp/e_bf.rs:387 | **DUPLICATED** | legacy EVP method object |
| evp | `BF_CFB64` | src/evp/e_bf.rs:399 | **DUPLICATED** | legacy EVP method object |
| evp | `BF_OFB` | src/evp/e_bf.rs:411 | **DUPLICATED** | legacy EVP method object |
| evp | `BF_ECB` | src/evp/e_bf.rs:423 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_CBC` | src/evp/e_camellia.rs:574 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_ECB` | src/evp/e_camellia.rs:586 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_OFB` | src/evp/e_camellia.rs:598 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_CFB128` | src/evp/e_camellia.rs:610 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_CFB1` | src/evp/e_camellia.rs:622 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_CFB8` | src/evp/e_camellia.rs:634 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_128_CTR` | src/evp/e_camellia.rs:646 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_CBC` | src/evp/e_camellia.rs:658 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_ECB` | src/evp/e_camellia.rs:670 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_OFB` | src/evp/e_camellia.rs:682 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_CFB128` | src/evp/e_camellia.rs:694 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_CFB1` | src/evp/e_camellia.rs:706 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_CFB8` | src/evp/e_camellia.rs:718 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_192_CTR` | src/evp/e_camellia.rs:730 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_CBC` | src/evp/e_camellia.rs:742 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_ECB` | src/evp/e_camellia.rs:754 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_OFB` | src/evp/e_camellia.rs:766 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_CFB128` | src/evp/e_camellia.rs:778 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_CFB1` | src/evp/e_camellia.rs:790 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_CFB8` | src/evp/e_camellia.rs:802 | **DUPLICATED** | legacy EVP method object |
| evp | `CAMELLIA_256_CTR` | src/evp/e_camellia.rs:814 | **DUPLICATED** | legacy EVP method object |
| evp | `CAST5_CBC` | src/evp/e_cast.rs:385 | **DUPLICATED** | legacy EVP method object |
| evp | `CAST5_CFB64` | src/evp/e_cast.rs:397 | **DUPLICATED** | legacy EVP method object |
| evp | `CAST5_OFB` | src/evp/e_cast.rs:409 | **DUPLICATED** | legacy EVP method object |
| evp | `CAST5_ECB` | src/evp/e_cast.rs:421 | **DUPLICATED** | legacy EVP method object |
| evp | `CHACHA20` | src/evp/e_chacha20_poly1305.rs:1031 | **DUPLICATED** | legacy EVP method object |
| evp | `CHACHA20_POLY1305` | src/evp/e_chacha20_poly1305.rs:1045 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_CBC` | src/evp/e_des.rs:593 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_CFB64` | src/evp/e_des.rs:605 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_OFB` | src/evp/e_des.rs:617 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_ECB` | src/evp/e_des.rs:629 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_CFB1` | src/evp/e_des.rs:642 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_CFB8` | src/evp/e_des.rs:655 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE_CBC` | src/evp/e_des3.rs:769 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE_CFB64` | src/evp/e_des3.rs:779 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE_OFB` | src/evp/e_des3.rs:789 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE_ECB` | src/evp/e_des3.rs:799 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_CBC` | src/evp/e_des3.rs:812 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_CFB64` | src/evp/e_des3.rs:822 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_OFB` | src/evp/e_des3.rs:832 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_ECB` | src/evp/e_des3.rs:842 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_CFB1` | src/evp/e_des3.rs:854 | **DUPLICATED** | legacy EVP method object |
| evp | `DES_EDE3_CFB8` | src/evp/e_des3.rs:865 | **DUPLICATED** | legacy EVP method object |
| evp | `DES3_WRAP` | src/evp/e_des3.rs:878 | **DUPLICATED** | legacy EVP method object |
| evp | `IDEA_CBC` | src/evp/e_idea.rs:395 | **DUPLICATED** | legacy EVP method object |
| evp | `IDEA_CFB64` | src/evp/e_idea.rs:406 | **DUPLICATED** | legacy EVP method object |
| evp | `IDEA_OFB` | src/evp/e_idea.rs:417 | **DUPLICATED** | legacy EVP method object |
| evp | `IDEA_ECB` | src/evp/e_idea.rs:428 | **DUPLICATED** | legacy EVP method object |
| evp | `RC2_CBC` | src/evp/e_rc2.rs:594 | **DUPLICATED** | legacy EVP method object |
| evp | `RC2_CFB64` | src/evp/e_rc2.rs:607 | **DUPLICATED** | legacy EVP method object |
| evp | `RC2_OFB` | src/evp/e_rc2.rs:620 | **DUPLICATED** | legacy EVP method object |
| evp | `RC2_ECB` | src/evp/e_rc2.rs:633 | **DUPLICATED** | legacy EVP method object |
| evp | `R2_64_CBC` | src/evp/e_rc2.rs:649 | **DUPLICATED** | legacy EVP method object |
| evp | `R2_40_CBC` | src/evp/e_rc2.rs:662 | **DUPLICATED** | legacy EVP method object |
| evp | `R4_CIPHER` | src/evp/e_rc4.rs:173 | **DUPLICATED** | legacy EVP method object |
| evp | `R4_40_CIPHER` | src/evp/e_rc4.rs:181 | **DUPLICATED** | legacy EVP method object |
| evp | `R4_HMAC_MD5_CIPHER` | src/evp/e_rc4_hmac_md5.rs:321 | **DUPLICATED** | legacy EVP method object |
| evp | `SEED_CBC` | src/evp/e_seed.rs:358 | **DUPLICATED** | legacy EVP method object |
| evp | `SEED_CFB128` | src/evp/e_seed.rs:367 | **DUPLICATED** | legacy EVP method object |
| evp | `SEED_OFB` | src/evp/e_seed.rs:376 | **DUPLICATED** | legacy EVP method object |
| evp | `SEED_ECB` | src/evp/e_seed.rs:385 | **DUPLICATED** | legacy EVP method object |
| evp | `SM4_CBC` | src/evp/e_sm4.rs:427 | **DUPLICATED** | legacy EVP method object |
| evp | `SM4_ECB` | src/evp/e_sm4.rs:436 | **DUPLICATED** | legacy EVP method object |
| evp | `SM4_OFB` | src/evp/e_sm4.rs:445 | **DUPLICATED** | legacy EVP method object |
| evp | `SM4_CFB128` | src/evp/e_sm4.rs:454 | **DUPLICATED** | legacy EVP method object |
| evp | `SM4_CTR` | src/evp/e_sm4.rs:463 | **DUPLICATED** | legacy EVP method object |
| evp | `D_XCBC_CIPHER` | src/evp/e_xcbc_d.rs:190 | **DUPLICATED** | legacy EVP method object |
| evp | `BLAKE2B_MD` | src/evp/legacy_blake2.rs:442 | **DUPLICATED** | legacy EVP method object |
| evp | `BLAKE2S_MD` | src/evp/legacy_blake2.rs:455 | **DUPLICATED** | legacy EVP method object |
| evp | `MD4_MD` | src/evp/legacy_md4.rs:266 | **DUPLICATED** | legacy EVP method object |
| evp | `MD5_MD` | src/evp/legacy_md5.rs:437 | **DUPLICATED** | legacy EVP method object |
| evp | `MD5_SHA1_MD` | src/evp/legacy_md5.rs:451 | **DUPLICATED** | legacy EVP method object |
| evp | `MDC2_MD` | src/evp/legacy_mdc2.rs:276 | **DUPLICATED** | legacy EVP method object |
| evp | `RIPEMD160_MD` | src/evp/legacy_ripemd.rs:269 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA1_MD` | src/evp/legacy_sha.rs:916 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA224_MD` | src/evp/legacy_sha.rs:928 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA256_MD` | src/evp/legacy_sha.rs:940 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA384_MD` | src/evp/legacy_sha.rs:952 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA512_MD` | src/evp/legacy_sha.rs:964 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA512_224_MD` | src/evp/legacy_sha.rs:978 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA512_256_MD` | src/evp/legacy_sha.rs:991 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA3_224_MD` | src/evp/legacy_sha3.rs:482 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA3_256_MD` | src/evp/legacy_sha3.rs:495 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA3_384_MD` | src/evp/legacy_sha3.rs:508 | **DUPLICATED** | legacy EVP method object |
| evp | `SHA3_512_MD` | src/evp/legacy_sha3.rs:521 | **DUPLICATED** | legacy EVP method object |
| evp | `SHAKE128_MD` | src/evp/legacy_sha3.rs:537 | **DUPLICATED** | legacy EVP method object |
| evp | `SHAKE256_MD` | src/evp/legacy_sha3.rs:551 | **DUPLICATED** | legacy EVP method object |
| evp | `WHIRLPOOL_MD` | src/evp/legacy_wp.rs:272 | **DUPLICATED** | legacy EVP method object |
| ocsp | `ossl_v3_ocsp_crlid` | src/ocsp/v3_ocsp.rs:455 | **DUPLICATED** | X.509 v3 extension method table |
| ocsp | `ossl_v3_ocsp_acutoff` | src/ocsp/v3_ocsp.rs:476 | **DUPLICATED** | X.509 v3 extension method table |
| ocsp | `ossl_v3_ocsp_nonce` | src/ocsp/v3_ocsp.rs:498 | **DUPLICATED** | X.509 v3 extension method table |
| ocsp | `ossl_v3_ocsp_nocheck` | src/ocsp/v3_ocsp.rs:519 | **DUPLICATED** | X.509 v3 extension method table |
| ocsp | `ossl_v3_ocsp_serviceloc` | src/ocsp/v3_ocsp.rs:540 | **DUPLICATED** | X.509 v3 extension method table |
| provider | `BASE_DISPATCH_TABLE` | src/provider/base.rs:276 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `NULL_FUNCTIONS` | src/provider/cipher.rs:10896 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `CHACHA20_FUNCTIONS` | src/provider/cipher.rs:15731 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_chacha20_ossl_poly1305_functions` | src/provider/cipher.rs:17304 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `TDES_WRAP_CBC_FUNCTIONS` | src/provider/cipher_tdes_wrap.rs:560 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `CORE_DISPATCH` | src/provider/core_dispatch.rs:897 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ENCRYPTED_PRIVATE_KEY_INFO_DER_FUNCTIONS` | src/provider/decode_epki2pki.rs:474 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `PEM_TO_DER_FUNCTIONS` | src/provider/decode_pem2der.rs:714 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SPKI_TO_TYPESPKI_FUNCTIONS` | src/provider/decode_spki2typespki.rs:378 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:526 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:775 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:1106 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:1348 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:1744 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:1812 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/digest.rs:2286 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DEFLT_DISPATCH` | src/provider/digest.rs:2858 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DSA_KEYMGMT_FUNCTIONS` | src/provider/dsa_kmgmt.rs:1335 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DSA_SIGNATURE_FUNCTIONS` | src/provider/dsa_sig.rs:1371 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `EC_ASYM_KEM_FUNCTIONS` | src/provider/ec_kem.rs:1327 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `EC_KEYMGMT_FUNCTIONS` | src/provider/ec_kmgmt.rs:2251 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SM2_KEYMGMT_FUNCTIONS` | src/provider/ec_kmgmt.rs:2356 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ECDH_KEYEXCH_FUNCTIONS` | src/provider/ecdh_exch.rs:991 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ECDSA_SIGNATURE_FUNCTIONS` | src/provider/ecdsa_sig.rs:1411 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X25519_KEYEXCH_FUNCTIONS` | src/provider/ecx_exch.rs:454 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X448_KEYEXCH_FUNCTIONS` | src/provider/ecx_exch.rs:495 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ECX_ASYM_KEM_FUNCTIONS` | src/provider/ecx_kem.rs:1186 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X25519_KEYMGMT_FUNCTIONS` | src/provider/ecx_kmgmt.rs:1914 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X448_KEYMGMT_FUNCTIONS` | src/provider/ecx_kmgmt.rs:1926 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED25519_KEYMGMT_FUNCTIONS` | src/provider/ecx_kmgmt.rs:1938 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED448_KEYMGMT_FUNCTIONS` | src/provider/ecx_kmgmt.rs:1950 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED25519_SIGNATURE_FUNCTIONS` | src/provider/eddsa_sig.rs:1288 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED25519PH_SIGNATURE_FUNCTIONS` | src/provider/eddsa_sig.rs:1371 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED25519CTX_SIGNATURE_FUNCTIONS` | src/provider/eddsa_sig.rs:1443 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED448_SIGNATURE_FUNCTIONS` | src/provider/eddsa_sig.rs:1507 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ED448PH_SIGNATURE_FUNCTIONS` | src/provider/eddsa_sig.rs:1587 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KDF_TLS1_PRF_KEYEXCH_FUNCTIONS` | src/provider/exchange.rs:459 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KDF_HKDF_KEYEXCH_FUNCTIONS` | src/provider/exchange.rs:503 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KDF_SCRYPT_KEYEXCH_FUNCTIONS` | src/provider/exchange.rs:547 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DH_KEYEXCH_FUNCTIONS` | src/provider/exchange.rs:1395 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_file_store_functions` | src/provider/file_store.rs:1341 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SSKDF_FUNCTIONS` | src/provider/kdf.rs:1753 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X963KDF_FUNCTIONS` | src/provider/kdf.rs:1798 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `X942KDF_FUNCTIONS` | src/provider/kdf.rs:2788 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `PKCS12KDF_FUNCTIONS` | src/provider/kdf.rs:3307 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SSHKDF_FUNCTIONS` | src/provider/kdf.rs:3815 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `PBKDF2_FUNCTIONS` | src/provider/kdf.rs:4468 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HKDF_FUNCTIONS` | src/provider/kdf.rs:5775 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HKDF_SHA256_FUNCTIONS` | src/provider/kdf.rs:5820 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HKDF_SHA384_FUNCTIONS` | src/provider/kdf.rs:5864 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HKDF_SHA512_FUNCTIONS` | src/provider/kdf.rs:5908 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `TLS13_KDF_FUNCTIONS` | src/provider/kdf.rs:5952 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `TLS1_PRF_FUNCTIONS` | src/provider/kdf.rs:6657 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KBKDF_FUNCTIONS` | src/provider/kdf.rs:7442 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SCRYPT_FUNCTIONS` | src/provider/kdf.rs:8258 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KRB5KDF_FUNCTIONS` | src/provider/kdf.rs:8926 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HMACDRBG_KDF_FUNCTIONS` | src/provider/kdf.rs:9415 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ARGON2I_FUNCTIONS` | src/provider/kdf.rs:11885 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ARGON2D_FUNCTIONS` | src/provider/kdf.rs:11925 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ARGON2ID_FUNCTIONS` | src/provider/kdf.rs:11965 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `PBKDF1_FUNCTIONS` | src/provider/kdf.rs:12644 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `PVKKDF_FUNCTIONS` | src/provider/kdf.rs:12998 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KDF_KEYMGMT_FUNCTIONS` | src/provider/keymgmt.rs:301 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DH_KEYMGMT_FUNCTIONS` | src/provider/keymgmt.rs:1670 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `DHX_KEYMGMT_FUNCTIONS` | src/provider/keymgmt.rs:1770 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/legacyprov.rs:437 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/legacyprov.rs:681 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `LEGACY_DISPATCH_TABLE` | src/provider/legacyprov.rs:954 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_cmac_functions` | src/provider/mac.rs:716 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `GMAC_FUNCTIONS` | src/provider/mac.rs:1286 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SIPHASH_FUNCTIONS` | src/provider/mac.rs:1707 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `HMAC_FUNCTIONS` | src/provider/mac.rs:2302 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `FUNCTIONS` | src/provider/mac.rs:2786 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `POLY1305_FUNCTIONS` | src/provider/mac.rs:3150 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KMAC128_FUNCTIONS` | src/provider/mac.rs:4201 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `KMAC256_FUNCTIONS` | src/provider/mac.rs:4249 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MAC_LEGACY_KEYMGMT_FUNCTIONS` | src/provider/mac_legacy_kmgmt.rs:1029 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `CMAC_LEGACY_KEYMGMT_FUNCTIONS` | src/provider/mac_legacy_kmgmt.rs:1108 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MAC_LEGACY_HMAC_SIGNATURE_FUNCTIONS` | src/provider/mac_legacy_sig.rs:559 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MAC_LEGACY_SIPHASH_SIGNATURE_FUNCTIONS` | src/provider/mac_legacy_sig.rs:600 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MAC_LEGACY_POLY1305_SIGNATURE_FUNCTIONS` | src/provider/mac_legacy_sig.rs:641 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MAC_LEGACY_CMAC_SIGNATURE_FUNCTIONS` | src/provider/mac_legacy_sig.rs:681 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ML_KEM_ASYM_KEM_FUNCTIONS` | src/provider/ml_kem_kem.rs:512 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `MLX_ASYM_KEM_FUNCTIONS` | src/provider/mlx_kem.rs:560 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_drbg_ctr_functions` | src/provider/rand.rs:3210 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_drbg_hash_functions` | src/provider/rand.rs:4312 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_drbg_ossl_hmac_functions` | src/provider/rand.rs:5347 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `RSA_ASYM_CIPHER_FUNCTIONS` | src/provider/rsa_enc.rs:1166 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `RSA_ASYM_KEM_FUNCTIONS` | src/provider/rsa_kem.rs:725 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `RSA_KEYMGMT_FUNCTIONS` | src/provider/rsa_kmgmt.rs:1271 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `RSA_PSS_KEYMGMT_FUNCTIONS` | src/provider/rsa_kmgmt.rs:1354 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `RSA_SIGNATURE_FUNCTIONS` | src/provider/rsa_sig.rs:3030 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_seed_src_functions` | src/provider/seed_src.rs:622 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `ossl_test_rng_functions` | src/provider/seed_src.rs:1247 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `GENERIC_SKEYMGMT_FUNCTIONS` | src/provider/skeymgmt.rs:333 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `AES_SKEYMGMT_FUNCTIONS` | src/provider/skeymgmt.rs:358 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SM2_ASYM_CIPHER_FUNCTIONS` | src/provider/sm2_enc.rs:498 | **DUPLICATED** | provider algorithm dispatch table |
| provider | `SM2_SIGNATURE_FUNCTIONS` | src/provider/sm2_sig.rs:1071 | **DUPLICATED** | provider algorithm dispatch table |
| rsa | `ossl_rsa_asn1_meths` | src/rsa/ameth.rs:1708 | **DUPLICATED** | EVP PKEY method table |
| rsa | `ossl_rsa_pss_asn1_meth` | src/rsa/ameth.rs:1799 | **DUPLICATED** | EVP PKEY method table |
| rsa | `RSAS_PKCS1_OSSL_METH` | src/rsa/ossl.rs:293 | **DUPLICATED** | method dispatch table |
| rsa | `RSA_PKEY_METH` | src/rsa/pmeth.rs:1487 | **DUPLICATED** | EVP PKEY method table |
| rsa | `RSA_PSS_PKEY_METH` | src/rsa/pmeth.rs:1591 | **DUPLICATED** | EVP PKEY method table |
| runtime | `BUFFER_METHOD` | src/runtime/bio/bf_buff.rs:100 | **DUPLICATED** | BIO method table |
| runtime | `LINEBUFFER_METHOD` | src/runtime/bio/bf_lbuf.rs:70 | **DUPLICATED** | BIO method table |
| runtime | `NBIOF_METHOD` | src/runtime/bio/bf_nbio.rs:78 | **DUPLICATED** | BIO method table |
| runtime | `NULLF_METHOD` | src/runtime/bio/bf_null.rs:25 | **DUPLICATED** | BIO method table |
| runtime | `PREFIX_METHOD` | src/runtime/bio/bf_prefix.rs:72 | **DUPLICATED** | BIO method table |
| runtime | `READBUFFER_METHOD` | src/runtime/bio/bf_readbuff.rs:44 | **DUPLICATED** | BIO method table |
| runtime | `ACCEPT_METHOD` | src/runtime/bio/bss_acpt.rs:101 | **DUPLICATED** | BIO method table |
| runtime | `PAIR_METHOD` | src/runtime/bio/bss_bio.rs:96 | **DUPLICATED** | BIO method table |
| runtime | `CONNECT_METHOD` | src/runtime/bio/bss_conn.rs:116 | **DUPLICATED** | BIO method table |
| runtime | `DGRAM_METHOD` | src/runtime/bio/bss_dgram.rs:86 | **DUPLICATED** | BIO method table |
| runtime | `DGRAM_PAIR_METHOD` | src/runtime/bio/bss_dgram_pair.rs:276 | **DUPLICATED** | BIO method table |
| runtime | `DGRAM_MEM_METHOD` | src/runtime/bio/bss_dgram_pair.rs:294 | **DUPLICATED** | BIO method table |
| runtime | `FD_METHOD` | src/runtime/bio/bss_fd.rs:38 | **DUPLICATED** | BIO method table |
| runtime | `FILE_METHOD` | src/runtime/bio/bss_file.rs:63 | **DUPLICATED** | BIO method table |
| runtime | `LOG_METHOD` | src/runtime/bio/bss_log.rs:88 | **DUPLICATED** | BIO method table |
| runtime | `MEM_METHOD` | src/runtime/bio/bss_mem.rs:86 | **DUPLICATED** | BIO method table |
| runtime | `SECMEM_METHOD` | src/runtime/bio/bss_mem.rs:104 | **DUPLICATED** | BIO method table |
| runtime | `NULL_METHOD` | src/runtime/bio/bss_null.rs:26 | **DUPLICATED** | BIO method table |
| runtime | `SOCK_METHOD` | src/runtime/bio/bss_sock.rs:39 | **DUPLICATED** | BIO method table |
| runtime | `LIBCRYPTO_HANDLE` | src/runtime/dso_shared.rs:121 | **BRIDGED** | dso_shared mechanism |
| runtime | `LIBCRYPTO_HANDLE_STATE` | src/runtime/dso_shared.rs:122 | **BRIDGED** | dso_shared mechanism |
| runtime | `BRIDGE_LAYOUT` | src/runtime/dso_shared.rs:196 | **BRIDGED** | dso_shared mechanism |
| runtime | `ERR_GET_STATE` | src/runtime/dso_shared.rs:369 | **BRIDGED** | dso_shared mechanism |
| runtime | `CONF_SSL_NAME_FIND` | src/runtime/dso_shared.rs:370 | **BRIDGED** | dso_shared mechanism |
| runtime | `CONF_SSL_GET` | src/runtime/dso_shared.rs:371 | **BRIDGED** | dso_shared mechanism |
| runtime | `CONF_SSL_GET_CMD` | src/runtime/dso_shared.rs:372 | **BRIDGED** | dso_shared mechanism |
| runtime | `OPENSSL_INIT_CRYPTO` | src/runtime/dso_shared.rs:373 | **BRIDGED** | dso_shared mechanism |
| runtime | `OSSL_LIB_CTX_GET0_GLOBAL_DEFAULT` | src/runtime/dso_shared.rs:374 | **BRIDGED** | dso_shared mechanism |
| runtime | `OSSL_LIB_CTX_GET_DATA` | src/runtime/dso_shared.rs:375 | **BRIDGED** | dso_shared mechanism |
| runtime | `OSSL_LIB_CTX_GET_CONF_DIAG` | src/runtime/dso_shared.rs:376 | **BRIDGED** | dso_shared mechanism |
| runtime | `OSSL_LIB_CTX_SET_CONF_DIAG` | src/runtime/dso_shared.rs:377 | **BRIDGED** | dso_shared mechanism |
| runtime | `CRYPTO_MALLOC_SYM` | src/runtime/dso_shared.rs:378 | **BRIDGED** | dso_shared mechanism |
| runtime | `CRYPTO_REALLOC_SYM` | src/runtime/dso_shared.rs:379 | **BRIDGED** | dso_shared mechanism |
| runtime | `CRYPTO_FREE_SYM` | src/runtime/dso_shared.rs:380 | **BRIDGED** | dso_shared mechanism |
| ui | `UI_NULL` | src/ui/ui_null.rs:26 | **DUPLICATED** | method dispatch table |

## 5. `DUPLICATED` families and what a consumer can observe

Two kinds of consequence are reported separately, because the campaign must not treat pointer-identity drift as a behavioural defect: **behavioural** (a consumer can observe different results/state) and **identity-only / no difference** (only an address comparison is possible, or nothing at all).

### 5.1 Behavioural consequence

- **ASN1_STRING_TABLE registry** — `GLOBAL_MASK`, `STABLE` (src/asn1/a_strnid.rs). ASN1_STRING_TABLE_add through libcrypto is invisible to libssl's X509 string handling/printing; a custom string-table constraint does not apply on the TLS path.
- **thread-default libctx** — `DEFAULT_CONTEXT_THREAD_LOCAL` (src/context/mod.rs). OSSL_LIB_CTX_set0_default through libcrypto sets libcrypto's per-thread key; libssl's get_thread_default_context reads its own key. A thread default set through libcrypto is not observed by libssl (the global default is).
- **context liveness registry** — `LIVE_CONTEXTS` (src/context/mod.rs). A non-default OSSL_LIB_CTX created by libcrypto is not in libssl's registry; lib_ctx_get_data returns NULL for it (context/mod.rs:1593-1600), so SSL_CTX_new_ex(ctx, ...) does not see the caller's provider/DRBG/method-store configuration.
- **DH method** — `DEFAULT_DH_METHOD` (src/dh/key.rs). a consumer-installed/default DH method through libcrypto is not used by libssl's DH operations.
- **DSA method** — `DEFAULT_DSA_METHOD` (src/dsa/ossl.rs). a consumer-installed/default DSA method through libcrypto is not used by libssl's DSA operations.
- **EC_KEY method** — `DEFAULT_EC_KEY_METHOD` (src/ec/kmeth.rs). EC_KEY_set_method/EC_KEY_OpenSSL through libcrypto are not seen by libssl's EC operations; a consumer-installed EC_KEY_METHOD is bypassed on the TLS ECDHE/ECDSA path.
- **ENGINE list / per-type table / locks** — `CIPHER_TABLE`, `CLEANUP_STACK`, `DH_TABLE`, `DIGEST_TABLE`, `DSA_TABLE`, `DYNAMIC_EX_DATA_IDX`, `EC_TABLE`, `ENGINE_DYN_LIST_HEAD`, … (21 symbols) (src/engine/eng_cnf.rs). An ENGINE registered or loaded through libcrypto (ENGINE_add/ENGINE_by_id, the default engine APIs) is absent from libssl's ENGINE list and per-type tables. libssl uses an ENGINE only when a caller passes one explicitly to SSL_CTX_set_client_cert_engine; ENGINE_init/finish then run libssl's engine code with libssl's DYNAMIC_EX_DATA_IDX and locks. TLS default-engine lookup through libssl finds no engine.
- **PBE algorithm registry** — `PBE_ALGS`, `PBE_ALGS_LOCK` (src/evp/evp_pbe.rs). EVP_PBE_alg_add through libcrypto is invisible to libssl's PEM/EVP key decryption. A custom PBE scheme is not used when TLS loads an encrypted key via SSL_CTX_use_PrivateKey_file.
- **EVP_PKEY_ASN1 app methods** — `APP_METHODS` (src/evp/pkey_asn1.rs). EVP_PKEY_asn1_add0 through libcrypto is not visible to libssl's EVP_PKEY ASN.1 dispatch; a custom key type's ASN.1 method is not used in TLS key parsing/printing.
- **EVP_PKEY_meth app methods** — `APP_PKEY_METHODS` (src/evp/pkey_ctx.rs). EVP_PKEY_meth_add0 through libcrypto is not visible to libssl; a custom EVP_PKEY_METHOD is not used for TLS signing/derivation.
- **RAND_METHOD table** — `DEFAULT_RAND_METH` (src/rand/rand_lib.rs). RAND_set_rand_method through libcrypto does not reach libssl's RAND_bytes. A consumer-installed RAND_METHOD is not used by TLS nonce/key generation.
- **RAND engine reference** — `FUNCT_REF` (src/rand/rand_lib.rs). RAND_set_rand_engine through libcrypto does not reach libssl; an engine-backed RAND is not used by TLS.
- **per-thread secondary DRBG** — `DRBG_PRIV_SLOT`, `DRBG_PUB_SLOT` (src/rand/rand_lib.rs). libssl's handshake and libcrypto's RAND_bytes draw from different per-thread secondary DRBG children of the shared primary. A consumer-visible consequence is that RAND_get0_public(NULL)/RAND_get0_private(NULL) through libcrypto name a child that the libssl path does not use, and a reseed/state read on that child does not describe the stream TLS drew from. Measured: the shared primary advances across a ClientHello (delta 4; authority 6), while the child streams remain distinct (LIBSSL-EMBEDDED-COPY.md §2a/§5).
- **RSA method** — `DEFAULT_RSA_METH` (src/rsa/ossl.rs). RSA_set_default_method / RSA_PKCS1_OpenSSL through libcrypto are not used by libssl's RSA signing/decryption; a custom/default RSA_METHOD is bypassed for TLS keys.
- **external-KDK secret side table** — `EXT_KDK_STORE`, `EXT_KDK_STORE_CV` (src/rsa/ossl.rs). The per-RSA external-KDK secret side table is per DSO and keyed by the RSA address. The same external RSA object used through libcrypto and through libssl derives two different KDK secrets, so KDK-based external-key operations can disagree depending on the call path.
- **OPENSSL_ia32cap decision cache** — `DECISIONS` (src/runtime/cpu.rs). Conditional: OPENSSL_ia32cap is parsed and cached separately per DSO. It is a documented set-before-init interface, so a consumer that follows that order sees identical decisions; a post-init change is observed by only one DSO.
- **ex_data registry** — `REGISTRY` (src/runtime/ex_data.rs). CRYPTO_get_ex_new_index and the free callbacks registered through libcrypto are absent from libssl's REGISTRY. An ex_data free callback registered for SSL/SSL_CTX objects is not invoked by libssl's SSL_free/SSL_CTX_free (ssl_lib.rs:3211 uses libssl's CRYPTO_free_ex_data), and independently allocated indices can collide.
- **OBJ database / name registry** — `NAMES`, `NEXT_NID`, `OBJ_DB`, `SIG_ADDED` (src/runtime/obj.rs). OBJ_create / OBJ_add_sigid / OBJ_NAME_add through libcrypto are invisible to libssl's embedded OBJ/X509 code. A consumer-added cipher/digest name is not found by SSL_CTX_set_cipher_list; a custom OID/NID or sigid pair resolves differently on the TLS path. Both NEXT_NID counters start at NUM_NID, so independently created objects take colliding NID numbers.
- **secure heap** — `HEAP` (src/runtime/secure.rs). CRYPTO_secure_malloc_init through libcrypto initialises libcrypto's HEAP only. libssl's embedded secure allocations (EVP PEM bridge, ECX private scalars) fall back to the ordinary allocator: CRYPTO_secure_used() under-reports, and the secure-heap locking/zeroisation property does not cover libssl's 'secure' buffers.
- **thread-event registry** — `DESTRUCTOR_SANE`, `DESTRUCTOR_VALUE`, `GLOB_TEVENT_REG`, `INIT_THREAD_RUNONCE`, `TEVENT_REGISTER_RUNONCE` (src/runtime/thread_events.rs). Thread-stop handlers registered by a provider initialised in one DSO are not run by the other DSO's OPENSSL_thread_stop. No difference for stock consumers; a provider's per-thread teardown depends on which DSO initialised it.
- **CRYPTO_THREAD_LOCAL master key** — `MASTER_KEY`, `MASTER_KEY_INIT`, `MASTER_ONCE` (src/runtime/threads_common.rs). Each DSO creates its own pthread_key_t for the master key. CRYPTO_THREAD_LOCAL values stored through libcrypto are not visible to libssl (and vice versa). This is the mechanism behind the per-DSO secondary DRBGs and the per-DSO thread-default libctx.
- **OSSL_STORE loader registry** — `LOADER_REGISTER`, `REGISTRY_LOCK`, `REGISTRY_ONCE` (src/store/store_register.rs). OSSL_STORE loader registrations through libcrypto are absent from libssl's registry. SSL_CTX_load_verify_locations / add_uris_recursive (ssl_cert.rs:725-737) call libssl's OSSL_STORE_open, so a consumer-registered loader for a custom URI scheme is not used on the TLS certificate-store path.
- **UI method / terminal state** — `DEFAULT_UI_METH`, `INTR_SIGNAL`, `IS_A_TTY`, `PS`, `SAVSIG`, `TTY_IN`, `TTY_NEW`, `TTY_ORIG`, … (10 symbols) (src/ui/ui_openssl.rs). The default UI_METHOD and terminal state are per DSO. UI_set_default_method through libcrypto does not change the method libssl uses for a PEM passphrase prompt; two concurrent prompts from the two DSOs do not share termios/signal bookkeeping.
- **UI ex_data index** — `GET_INDEX_ONCE`, `GET_INDEX_ONCE_RET`, `UI_METHOD_DATA_INDEX` (src/ui/ui_util.rs). The ex_data index used for UI-method data is allocated per DSO; a UI_METHOD created through libcrypto and used by libssl would use a different data slot.

### 5.2 Identity-only / no observable difference

- **BIO method table** — `ACCEPT_METHOD`, `ASN1_METHOD`, `BUFFER_METHOD`, `CONNECT_METHOD`, `CORE_BIO_METHOD`, `DGRAM_MEM_METHOD`, `DGRAM_METHOD`, `DGRAM_PAIR_METHOD`, … (25 symbols) (src/asn1/bio_asn1.rs). Identity only: an immutable BIO_METHOD table. BIO_* exports bind to libcrypto; libssl's copy serves libssl-internal BIOs. Method pointer identity differs across DSOs; no behavioural difference in the tested paths.
- **named-group / constant BIGNUM cache** — `CACHE`, `INV_SQRT_2`, `NIST_192`, `NIST_224`, `NIST_256`, `NIST_384`, `NIST_521`, `SMALL_FACTORS` (src/bn/bn_srp.rs). Identity only: lazily built BIGNUM constants (RFC 3526/7919 primes, curve primes) are cached per DSO; BN_get_rfc3526_prime_* / BN_get_rfc7919_* return a different pointer per DSO. The values are identical, the objects must not be mutated or freed by callers, and libssl's copies are not consumer-reachable.
- **X.509 v3 extension method table** — `ossl_v3_ct_scts`, `ossl_v3_ocsp_acutoff`, `ossl_v3_ocsp_crlid`, `ossl_v3_ocsp_nocheck`, `ossl_v3_ocsp_nonce`, `ossl_v3_ocsp_serviceloc` (src/ct/ct_x509v3.rs). Identity only: an immutable X509V3_EXT_METHOD table; libssl's X.509 copy uses its own. The global X509V3_EXT_add registry lives in the x509 layer, outside this census.
- **DES_crypt static buffer** — `DES_CRYPT_BUFF` (src/des/mod.rs). Identity only: the 14-byte static DES_crypt buffer is per DSO; not shared (and not thread-safe in the authority).
- **EVP PKEY method table** — `DHX_PKEY_METH`, `DH_PKEY_METH`, `DSA_PKEY_METH`, `ECX25519_PKEY_METH`, `ECX448_PKEY_METH`, `EC_PKEY_METH`, `ED25519_PKEY_METH`, `ED448_PKEY_METH`, … (21 symbols) (src/dh/ameth.rs). Identity only: a legacy EVP_PKEY_METHOD / EVP_PKEY_ASN1_METHOD table, selected/registered per DSO; pointer identity differs. Consumer-registered methods are the separate APP_PKEY_METHODS / APP_METHODS rows.
- **method dispatch table** — `DH_OSSL`, `DSA_OSSL`, `DSO_METH_DLFCN`, `EC_GF2M_SIMPLE_METHOD`, `EC_GFP_MONT_METHOD`, `EC_GFP_NIST_METHOD`, `EC_GFP_SIMPLE_METHOD`, `OPENSSL_EC_KEY_METHOD`, … (10 symbols) (src/dh/key.rs). Identity only: an immutable method table, one per DSO; address identity differs, behaviour identical.
- **one-shot static output buffer** — `MDC2_ONESHOT_MD`, `STATIC_MD` (src/digest/md4.rs). Identity only: the one-shot static output buffer used by SHA1()/MD5()/... when the caller passes a NULL output pointer is per DSO. A consumer reading libcrypto's buffer is unaffected; libssl's copy is not consumer-reachable (and the authority's buffer is not thread-safe either).
- **P-256 backend selection cache** — `SELECTED` (src/ec/p256.rs). none observable: per-DSO cache of the P-256 backend selected from the same CPU/environment.
- **P-256 Montgomery table cache** — `MONT_TABLE` (src/ec/p256/fixed_base.rs). none observable: immutable computed table, one per DSO; values identical.
- **legacy EVP method object** — `AES_128_CBC`, `AES_128_CBC_HMAC_SHA1`, `AES_128_CBC_HMAC_SHA256`, `AES_128_CCM`, `AES_128_CFB1`, `AES_128_CFB128`, `AES_128_CFB8`, `AES_128_CTR`, … (163 symbols) (src/evp/cipher.rs). Identity only: an immutable compile-time EVP_CIPHER/EVP_MD method object, one per DSO. The address differs, but the EVP_* exports bind to libcrypto, so a consumer does not obtain libssl's copy; there is no mutable state and no behavioural difference.
- **legacy passphrase prompt buffer** — `PROMPT_STRING` (src/evp/p_legacy.rs). none observable: a static prompt buffer used only by the deprecated PEM passphrase prompt; one per DSO.
- **named-group table cache** — `TABLE` (src/ffc/dh.rs). none observable: immutable named-group table cache.
- **panic-guard counter** — `PANICS_CAUGHT` (src/ffi/mod.rs). none observable: a per-DSO count of panics caught at the FFI guard.
- **one-shot static output buffer** — `STATIC_MD` (src/mac/hmac.rs). Identity only: same as the digest one-shot buffer; one per DSO.
- **GCM hardware-width cache** — `WIDTH` (src/modes/gcm.rs). none observable: per-DSO cache of the hardware GCM width.
- **property cache fallback seed** — `GLOBAL_SEED` (src/property/store.rs). none observable: a fallback xorshift seed for the property-definition cache; cache contents are identical.
- **provider algorithm dispatch table** — `AES_SKEYMGMT_FUNCTIONS`, `ARGON2D_FUNCTIONS`, `ARGON2ID_FUNCTIONS`, `ARGON2I_FUNCTIONS`, `BASE_DISPATCH_TABLE`, `CHACHA20_FUNCTIONS`, `CMAC_LEGACY_KEYMGMT_FUNCTIONS`, `CORE_DISPATCH`, … (89 symbols) (src/provider/base.rs). Identity only: an immutable OSSL_DISPATCH table, one per DSO. The provider instance in the shared default-libctx store is initialised by one DSO, so only that copy runs; no mutable state and no behavioural difference.
- **exported-cipher name table** — `EXPORTED_CIPHERS`, `EXPORTED_CIPHERS_INIT` (src/provider/cipher.rs). No behavioural difference: the table is generated per DSO from identical provider tables; no mutable state.
- **any-to-obj algorithm table** — `DER_TO_OBJ_DECODER_FUNCTIONS`, `MSBLOB_TO_OBJ_DECODER_FUNCTIONS`, `PVK_TO_OBJ_DECODER_FUNCTIONS`, `ossl_any_to_obj_algorithm` (src/provider/file_store_any2obj.rs). Identity only: an immutable OsslAlgorithm table (declared mut as in the authority), one copy per DSO.
- **provider core entropy/nonce callbacks** — `C_CLEANUP_ENTROPY`, `C_CLEANUP_NONCE`, `C_CLEANUP_USER_ENTROPY`, `C_CLEANUP_USER_NONCE`, `C_GET_ENTROPY`, `C_GET_NONCE`, `C_GET_USER_ENTROPY`, `C_GET_USER_NONCE` (src/provider/seeding.rs). No behavioural difference: core-dispatch entropy/nonce function pointers are stored per DSO. Only the copy of the DSO that initialised the provider instance is set; the provider instance itself is shared through the default libctx.
- **RAND init-once** — `RAND_INIT`, `RAND_INITED`, `RAND_INIT_RET` (src/rand/rand_lib.rs). No behavioural difference: each DSO runs its own RAND init-once; the primary DRBG is the shared default-libctx slot, so the flags themselves have no separate consumer-visible effect.
- **RAND method/engine locks** — `RAND_ENGINE_LOCK`, `RAND_METH_LOCK` (src/rand/rand_lib.rs). No behavioural difference: they guard the per-DSO method/engine pointer.
- **RAND_METHOD object** — `OSSL_RAND_METH` (src/rand/rand_lib.rs). Identity only: RAND_OpenSSL()/RAND_get_rand_method return a different table address per DSO; the table contents are identical and it is immutable. libssl's copy is not consumer-reachable.
- **OS entropy device cache** — `KEEP_RANDOM_DEVICES_OPEN`, `RANDOM_DEVICES`, `SEEDED`, `SHM_ADDR` (src/rand/unix.rs). none observable: each DSO keeps its own /dev/urandom cache; both read the same OS source.
- **allocator recursion guard** — `QUIET` (src/runtime/alloc.rs). none observable: a per-thread recursion guard for this DSO's own allocation shim.
- **SRP group table cache** — `TABLE` (src/srp/srp_lib.rs). none observable: immutable group table cache.

## 6. Can bridging finish?

Every `DUPLICATED` family is covered below: whether a `dso_shared` bridge is (a) possible through the existing mechanism, (b) impossible, or (c) itself a new protocol — and therefore whether the archive split is the only terminus.

- **ASN1_STRING_TABLE registry** — **Possible but invasive.** `ASN1_STRING_TABLE_add` mutates a stack of caller-owned rows; routing add/get through libcrypto is a protocol with shared ownership. Split is the terminus.
- **BIO method table** — **No bridge required for compatibility.** Identity-only; the split is the terminus that removes the second copy.
- **CRYPTO_THREAD_LOCAL master key** — **Impossible as a per-DSO bridge.** A `pthread_key_t` is process-global; two DSOs cannot both own the same key without one creating it and the other importing it. Routing every `CRYPTO_THREAD_*` call through libcrypto is possible and would make the key namespace shared, but it is a new protocol (all thread-local accessor semantics move). The split is the only terminus that makes the keys trivially one.
- **DES_crypt static buffer** — **No bridge required for compatibility.** Identity-only; the split removes the duplicate.
- **DH method** — **Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus.
- **DSA method** — **Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus.
- **EC_KEY method** — **Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus.
- **ENGINE list / per-type table / locks** — **Possible through a shared registry, but it is a protocol.** Engine objects are caller-owned; sharing the list and per-type tables means shared lifetime and callback ordering. The split is the terminus that makes the tables one.
- **EVP PKEY method table** — **No bridge required for compatibility.** Identity-only; caller-owned method selection is the separate registry rows.
- **EVP_PKEY_ASN1 app methods** — **Same as the PBE registry**: a caller-owned method registry; sharing it is a protocol, the split is the terminus.
- **EVP_PKEY_meth app methods** — **Same as the PBE registry**: a caller-owned method registry; sharing it is a protocol, the split is the terminus.
- **GCM hardware-width cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **OBJ database / name registry** — **Possible but invasive.** `OBJ_*` mutates three containers (`OBJ_DB`, `NAME`, `SIG_ADDED`) and a counter; routing every mutation and every read through libcrypto's exported `OBJ_*` entry points is a full re-entrant protocol, not a symbol alias. The archive split is the clean terminus.
- **OPENSSL_ia32cap decision cache** — **No bridge required when the documented order is followed; a late change is a recorded divergence.** Sharing would require reading the environment once in libcrypto and forwarding the decisions, which is a new protocol. The split is the terminus.
- **OS entropy device cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **OSSL_STORE loader registry** — **Possible as a pointer route; a protocol for lifetime.** The loader objects are caller-owned; sharing the registry means shared ownership/lifetime rules. Split is the terminus.
- **P-256 Montgomery table cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **P-256 backend selection cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **PBE algorithm registry** — **Possible through the existing method-registry route if the registry becomes shared; otherwise a protocol.** As with the other EVP registries, a caller-registered object's lifetime is the caller's, so the bridge must not own it. Split is the terminus.
- **RAND engine reference** — **Possible as part of the RAND_METHOD bridge; otherwise a protocol.** It is a reference to the engine that owns the method; sharing the method without sharing the engine reference leaks or double-releases. Split is the terminus.
- **RAND init-once** — **No bridge required for compatibility.** No behavioural difference; the primary DRBG is already shared.
- **RAND method/engine locks** — **No bridge required for compatibility.** No behavioural difference; they guard the per-DSO method pointer.
- **RAND_METHOD object** — **No bridge required for compatibility.** Identity-only; the selected pointer is the separate RAND_METHOD table row.
- **RAND_METHOD table** — **Possible through a direct route, but semantically a protocol.** `RAND_set_rand_method` must write the same pointer both DSOs read, and the method object itself belongs to the caller or to one DSO; forwarding the pointer alone is not enough because the method's callbacks run in the installing DSO. The split is the terminus that makes the table one.
- **RSA method** — **Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus.
- **SRP group table cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **UI ex_data index** — **Same as the ex_data registry**: an index allocation protocol. Split is the terminus.
- **UI method / terminal state** — **Possible for the method pointer; the terminal state is inherently per-process.** `UI_set_default_method` could be routed; `TTY_*`/`SIGSAVE` are process-global terminal state and cannot be per-DSO at all. Split is the terminus.
- **X.509 v3 extension method table** — **No bridge required for compatibility.** Identity-only; the registration registry is in the x509 layer.
- **allocator recursion guard** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **any-to-obj algorithm table** — **No bridge required for compatibility.** Identity-only.
- **context liveness registry** — **Bridgeable for the global default only; the general case is a new protocol.** Accepting a foreign, non-default `OSSL_LIB_CTX` requires cross-DSO lifetime/ownership validation (the registry would have to be shared or both registries consulted), which is a protocol. The archive split removes it.
- **ex_data registry** — **Possible, but not through `LazySymbol` alone.** A bridge is one exported-owner route for `CRYPTO_get_ex_new_index`/`CRYPTO_free_ex_data` (and the class registry behind them), with the same provenance check. It is a state *protocol* (indices allocated in one DSO must be valid in both, and callbacks must be invoked exactly once), so it is more than a pointer substitution. The split is not the only terminus, but the bridge is a protocol.
- **exported-cipher name table** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **external-KDK secret side table** — **Impossible to bridge safely as data.** The table is keyed by object address and owns secret bytes; sharing it across DSOs would mean one DSO releasing another's secret under a foreign lock. Making both DSOs consult one store is a new ownership protocol. The split is the only terminus that makes the table one.
- **legacy EVP method object** — **No bridge required for compatibility.** Identity-only; the split is the terminus.
- **legacy passphrase prompt buffer** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **method dispatch table** — **No bridge required for compatibility.** Identity-only; the split is the terminus.
- **named-group / constant BIGNUM cache** — **No bridge required for compatibility.** Identity-only; the values are identical and the objects must not be mutated.
- **named-group table cache** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **one-shot static output buffer** — **No bridge required for compatibility.** Identity-only; libssl's buffer is not consumer-reachable. The split removes the duplicate; there is no sound bridge that keeps two copies.
- **panic-guard counter** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **per-thread secondary DRBG** — **Impossible piecewise; it inherits the master-key namespace.** The two children are stored under the per-DSO thread key, so sharing them means sharing that key table (see `CRYPTO_THREAD_LOCAL master key`). Routing every secondary-DRBG access through libcrypto is possible but is the same new protocol, and it would move the per-thread DRBG lifetime across the DSO boundary. The split is the terminus.
- **property cache fallback seed** — **No bridge required for compatibility.** The copy is per-DSO but the consumer contract does not distinguish the two; the archive split is the terminus.
- **provider algorithm dispatch table** — **No bridge required for compatibility.** Identity-only; the shared provider instance selects one copy.
- **provider core entropy/nonce callbacks** — **No bridge required for compatibility.** No behavioural difference; the provider instance is shared.
- **secure heap** — **Impossible without changing allocation ownership.** The heap is a process-global arena with its own bounds and locking; libssl's block must be allocated by the same arena or not call itself 'secure'. A `dso_shared` route for `CRYPTO_secure_malloc` is possible, but it changes every secure-allocation site in libssl into a cross-DSO call. The split is the terminus that removes the question.
- **thread-default libctx** — **Possible only as part of the master-key bridge.** The thread default is one value in the per-thread table; if the key namespace is split, the value is split. Routing `OSSL_LIB_CTX_set0_default` through libcrypto is possible once the key is shared. The split is the terminus.
- **thread-event registry** — **Would itself be a new protocol.** Thread-stop handlers are per DSO and registered by whichever DSO initialised the provider; sharing them needs a shared registry with cross-DSO destructor ordering. The split is the terminus.

**Verdict in three sentences.** Six families are genuinely bridged and measured (allocator table, init/`stopped`, error queue, default lib ctx, DRBG primary, provider store); the remaining consumer-visible splits are per-DSO registries and caller-owned method tables, and almost none of them can be fixed by the existing pointer-alias `dso_shared` pattern — each would be a new ownership/lifetime protocol over caller-owned objects. The per-thread secondary DRBG, the `RAND_METHOD` table, the thread-default lib ctx, the ex_data registry and the per-DSO thread-key namespace form one interlocking cluster that cannot be bridged piecewise. Therefore the split archive (compile the SSL tree against libcrypto's crypto surface, as the authority does) is the only terminus that makes the state trivially single-owner; the current bridge is a correct partial mitigation, not a completable one.

## 7. Obligations

- **Discharged by this unit:** the census itself (the six bridged families are confirmed against the `dso_shared` code paths, not against the exported API names); no bridge claim is made from a name.
- **Retained:** every `DUPLICATED` row above; the archive-split project (`evidence/safe-compatible/BRIDGE-SINGLE-OWNER-DECISION.md`); the existing `SAFE_COMPATIBLE` blockers.
- **Newly introduced:** none — this unit changes no source and adds no runtime mechanism.
- **Hidden:** **0**. Every row has an explicit class and witness; no unsafe assumption was introduced.

