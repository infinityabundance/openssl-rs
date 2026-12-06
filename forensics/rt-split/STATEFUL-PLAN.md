# STATEFUL-PLAN — what the 277 `ssl -> STATEFUL owner` edges actually are

Source identity: `f614bfaaa`. Goal metric: **277 edges** (`ssl -> STATEFUL owner`),
exactly as reported in `RT-ALLOC.md` §12.1 and `SPLIT-OWNER-CLASS.tsv`.

This document is **read-only analysis**. It classifies every distinct
`crate::<stateful-tree>::…` path reached from `src/ssl/` so the 277 can be worked
as bounded batches instead of as one undifferentiated number. No source was
edited to produce it.

## Conversion batches landed since this analysis

The analysis below is bound to `f614bfaaa` (277 edges). This section records
later batches at the source identity named in each row; it does not restate or
replace the figures below.

| source | batch | `ssl -> STATEFUL` |
|---|---|---:|
| `623a7dd2a` | `bn` bucket: ABI declarations for `BigNum` and seven `BN_*` entry points | 237 → **218** |
| `6d4d1ba5c` + wt | `rsa` and `pem` buckets: ABI declarations for six legacy-RSA and nine `PEM_*` entry points | 218 → **198** |

### `bn` bucket (`623a7dd2a`)

All 19 `ssl -> bn` references named either the `BigNum` handle (13 type refs,
direct and grouped) or one of `BN_bin2bn`, `BN_free`, `BN_clear_free`,
`BN_dup`, `BN_copy`, `BN_num_bits`, `BN_bn2bin` (6 call refs across
`ssl_lib.rs`, `statem/statem_clnt.rs` and `tls_srp.rs`). Each function operates
only on its arguments — no registry, initialiser, table or RNG state — so
declaring it at `crypto_abi` is behaviour-preserving. `BigNum` is already the
leaf definition in `crate::evp_leaf` (`bn::bignum` re-exports it), so the ABI
re-export names the same type; no field, layout or `#[repr(C)]` changed. The
definitions remain in `crate::bn::bignum` and are coerced against the
declarations on the crypto side (`#[cfg(not(ossl_rs_artifact_ssl))]`).

Deliberately left counted in this bucket: **none**. The `bn` tree itself stays
`STATEFUL` because `bn_srp.rs` owns state, which is unrelated to these
argument-only entry points; the batch removes references, not the tree's state.

### `rsa` and `pem` buckets (HEAD `6d4d1ba5c`, working tree)

`rsa` (10 refs) mixed six function entry points with one type dependency.
Routed through `crypto_abi`: `RSA_free`/`RSA_up_ref` (`rsa::object`),
`EVP_PKEY_CTX_set_rsa_{padding,mgf1_md,pss_saltlen}` (`rsa::ctrl`) and
`d2i_RSAPrivateKey` (`rsa::asn1`) — each argument-only, with no registry,
initialiser, table or RNG state. **Left counted:** the one `rsa::Rsa` type
reference in `ssl_rsa_legacy.rs:30`. `Rsa` is a genuine stateful key object
(BIGNUM components, atomic reference count, lock) defined in the stateful `rsa`
module, not a leaf re-export; re-exporting it from `crypto_abi` would only
rename the edge, not remove it. Removing the dependency requires relocating the
`#[repr(C)]` struct to a leaf module, which this batch does not attempt; the
existing `d2i_RSAPrivateKey_bio` declaration already depends on the type.

`pem` (11 refs) was nine exported `PEM_*` entry points, all argument-only:
`PEM_read_bio_X509` (three sites), `PEM_read_bio_X509_AUX`,
`PEM_write_bio_X509`, `PEM_read_bio_PrivateKey_ex`,
`PEM_read_bio_RSAPrivateKey`, `PEM_ASN1_read_bio`, `PEM_ASN1_write_bio`,
`PEM_ASN1_read`, `PEM_ASN1_write`. All routed; none left counted. The
`D2iOfVoid`/`I2dOfVoid` callback types and the `PemPasswordCb`, `Bio`, `X509`,
`EvpPkey`, `EvpCipher` pointees are leaf types, so the declarations name leaf
vocabulary — except `Rsa`, noted above. Routing changes only which symbol
provides the call; the secret-touching private-key parse and its clean-up arms
stay in the definitions, so the cleansing/lifetime obligation is unchanged.

Source identity `6d4d1ba5c` + working tree: `ssl -> STATEFUL` fell from **218**
to **198**, with `pem` 11 → 0 and `rsa` 10 → 1.

The `ffi` bucket (19) is larger in isolation but is **not** tractable by this
pattern: `guard_ffi` is a Rust panic helper with no exported ABI equivalent,
and this module's own contract says such Rust-internal helpers stay on the
private module (the `ffi` tree is `STATEFUL` only through its diagnostic
counter).

## Method and scope

For each tree marked `STATEFUL` in `SPLIT-OWNER-CLASS.tsv` the occurrences in
`src/ssl/` were enumerated with

```
grep -rhoE "crate::(asn1|cms|context|crypto_async|ct|dh|digest|dsa|ec|engine|evp|ffi|mac|ml_dsa|ml_kem|modes|ocsp|pem|pkcs12|pkcs7|provider|rand|rsa|runtime|sm2|srp|store|ts|x509|bn)::[A-Za-z0-9_:]*" src/ssl | sort | uniq -c | sort -rn
```

Result: **277 references across 105 distinct paths**. A path ending in `::`
is a `use …::{…}` group; its count is the number of grouped import statements,
and it is classified by the dominant leaves inside the braces (called out where
a group is mixed). A tree being `STATEFUL` does **not** make every item in it
stateful: `runtime` is `STATEFUL` because of `alloc.rs:39`, yet the majority of
its ssl edges land on types and pure accessor functions. Classification is
therefore **per item**, not per tree.

Classes (exactly one per distinct path):

| class | meaning |
|---|---|
| `SHIM` | a function with no local state that can be rewritten as a call to an exported `crypto_abi` entry point (the `raise_with` pattern); the exported call is named where obvious |
| `TYPE` | a struct/enum/alias that is leaf-clean — a duplicated *type*, not duplicated state |
| `CONST` | a constant, NID, flag or size — harmless |
| `STATE` | genuine process/global/queue/initialiser/RNG state that must stay on the libcrypto side and be reached through an export |
| `COMPUTE` | a real cryptographic computation libssl currently executes itself — the evidence-binding problem: if libssl runs it, it is not the computation the crypto gate measures |

## Totals

| class | references | distinct paths | share of 277 |
|---|---:|---:|---:|
| `SHIM` | **109** | 35 | 39.4% |
| `TYPE` | **98** | 27 | 35.4% |
| `CONST` | **16** | 11 | 5.8% |
| `STATE` | **45** | 27 | 16.2% |
| `COMPUTE` | **9** | 5 | 3.2% |
| **total** | **277** | **105** | 100% |

Reading: **~81% of the metric (SHIM + TYPE + CONST = 223) duplicates no
functional state** — it is pure code, leaf-clean types and constants. The
duplicated-state risk is concentrated in **STATE 45** and, for evidence binding,
**COMPUTE 9**.

## Top 15 distinct paths by reference count

| # | path | refs | class | one-line reason |
|---:|---|---:|---|---|
| 1 | `ffi::guard_ffi` | 19 | SHIM | stateless panic guard; `ffi` is `STATEFUL` only from the diagnostic `PANICS_CAUGHT` atomic (`ffi/mod.rs:48`) |
| 2 | `runtime::bio::` | 18 | SHIM | grouped `use`; leaves are `Bio` (TYPE), `BIO_*` accessors (SHIM) and `BIO_*` flags (CONST) |
| 3 | `runtime::mem_coords::SeamFile` | 17 | TYPE | `struct SeamFile(*const c_char)` + `NULL`/`const fn new`; the allocator-seam file coordinate |
| 4 | `runtime::owned_buf::OwnedBuf` | 15 | TYPE | owned byte-buffer type; ownership/lifetime only |
| 5 | `runtime::stack::` | 10 | SHIM | grouped `use`; `OPENSSL_sk_*` + `OpenSslStack`; functions exported by libcrypto |
| 6 | `rand::rand_lib::RAND_bytes` | 9 | STATE | DRBG entry reaching process RNG state — must resolve to libcrypto's export |
| 7 | `bn::bignum::BigNum` | 9 | TYPE | bignum handle type; no global state |
| 8 | `runtime::stack::OPENSSL_sk_num` | 7 | SHIM | pure `(stack)->len`; export `OPENSSL_sk_num` |
| 9 | `runtime::bio::Bio` | 6 | TYPE | BIO handle struct, re-exported from stateless `evp_leaf` |
| 10 | `runtime::stack::OPENSSL_sk_value` | 5 | SHIM | pure `(stack,i)->ptr`; export `OPENSSL_sk_value` |
| 11 | `runtime::owned_str::OwnedCStr` | 5 | TYPE | owned C-string type |
| 12 | `runtime::obj` | 5 | STATE | object/NID table reads (`OBJ_*`) over libcrypto's static table — export the `OBJ_*` entry points |
| 13 | `runtime::bio::iolib::BIO_ctrl` | 5 | SHIM | exports `BIO_ctrl`; the dispatch itself is libcrypto state |
| 14 | `runtime::secret::SecretArray::` | 4 | TYPE | fixed secret buffer type (cleansing obligation, not state duplication) |
| 15 | `runtime::obj::NID_undef` | 4 | CONST | NID constant |

Tied at 4 and just outside the cut: `runtime::ex_data::CryptoExData` (TYPE),
`runtime::bio::bss_file::BIO_s_file` (TYPE), `rsa::ctrl::` (SHIM).

## The `COMPUTE` set — call this out separately

These 9 references are where "libssl executes crypto" matters for **evidence**,
not merely architecture. A green architectural split does not prove these
computations are the ones the crypto gate measured.

| item | refs | where in `src/ssl` | secret reachable? |
|---|---:|---|---|
| `mac::hmac::HMAC` + `mac::hmac::` | 4 | `t1_enc.rs:160,187,207` (TLS 1.2 `P_hash`), `tls13_enc.rs:242,…` (HKDF-Extract/Expand) | **YES.** PRF/HKDF over the pre-master/master secret and handshake secrets; every TLS 1.2 and TLS 1.3 handshake |
| `digest::sha2::SHA256` | 3 | `statem_clnt.rs:4076,4175`, `statem_srvr.rs:4519` | **YES (handshake).** `SHA256(ticket)` session-id derivation during ticket issuance/resumption; input is the ticket, keyed session state is security-relevant |
| `srp::srp_vfy::SRP_create_verifier_BN_ex` | 1 | `tls_srp.rs:398` | **YES when SRP is configured.** Computes the SRP verifier from the user password (a secret) in the server handshake path |
| `ml_kem::key::` (test group) | 1 | `tls13_enc.rs:3368` | **No.** `ossl_ml_kem_genkey/decap/key_new` appear only in the RFC-layout pin test module; the production hybrid-KEM path goes through `crypto_abi::{EVP_PKEY_keygen,…}` |

Headline: **the HMAC and SHA256 items are executed by libssl on handshake
secrets today.** Until they are routed through exported `HMAC_*`/`SHA256`
symbols, the crypto gate's HMAC/digest evidence describes libcrypto's
implementation, not necessarily the code libssl actually ran. This is the
evidence-binding defect, and it is independent of the state-duplication metric.

Secondary secret-handling note (not `COMPUTE`): `rsa::asn1::d2i_RSAPrivateKey`,
`pem::pem_pkey::PEM_read_bio_PrivateKey_ex` and companions parse/decode private
key material inside libssl. They are `SHIM`s (call exported `d2i_*`/`PEM_*`), but
the secret-touching parse is a cleansing/lifetime obligation to preserve.

## Per-owner breakdown

| owner | refs | classes present |
|---|---:|---|
| `runtime` | 166 | TYPE 74, SHIM 58, STATE 23, CONST 11 |
| `ffi` | 19 | SHIM 19 |
| `bn` | 13 | TYPE 12, SHIM 1 |
| `pem` | 11 | SHIM 11 |
| `rand` | 10 | STATE 10 |
| `rsa` | 10 | SHIM 8, TYPE 1, STATE 1 |
| `ec` | 8 | SHIM 6, TYPE 2 |
| `ml_kem` | 8 | CONST 5, TYPE 1, SHIM 1, COMPUTE 1 (test-only) |
| `mac` | 7 | COMPUTE 4, TYPE 2, SHIM 1 |
| `engine` | 5 | STATE 3, TYPE 2 |
| `x509` | 4 | TYPE 3, SHIM 1 |
| `context` | 3 | STATE 3 |
| `digest` | 3 | COMPUTE 3 |
| `provider` | 3 | SHIM 3 |
| `srp` | 2 | COMPUTE 1, STATE 1 |
| `store` | 2 | STATE 2 |
| `crypto_async`, `ct`, `dh` | 1 each | STATE 1 / STATE 1 / TYPE 1 |

## Full item classification

### `SHIM` (35 paths / 109 refs)
`runtime::bio::`(18), `runtime::stack::`(10), `runtime::stack::OPENSSL_sk_num`(7),
`runtime::stack::OPENSSL_sk_value`(5), `runtime::bio::iolib::BIO_ctrl`(5),
`runtime::bio::iolib::`(3), `runtime::refcount::`(3), `runtime::bio::dump::BIO_dump_indent`(2),
`runtime::bio::sys::strlen`(1), `runtime::bio::sys::memcmp`(1), `runtime::bio::print::BIO_printf`(1),
`runtime::bio::print::`(1), `runtime::bio::BIO_read`(1), `ffi::guard_ffi`(19),
`bn::bignum::BN_num_bits`(1), `rsa::ctrl::`(4), `rsa::ctrl::EVP_PKEY_CTX_set_rsa_padding`(2),
`rsa::asn1::d2i_RSAPrivateKey`(2), `x509::x_all::d2i_RSAPrivateKey_bio`(1),
`ec::lib::EC_GROUP_get_curve_name`(2), `ec::key::EC_KEY_get0_group`(2),
`ec::key::EC_KEY_new_by_curve_name`(1), `ec::key::`(1),
`pem::pem_x509::PEM_read_bio_X509`(3), `pem::pem_xaux::PEM_read_bio_X509_AUX`(1),
`pem::pem_x509::PEM_write_bio_X509`(1), `pem::pem_pkey::PEM_read_bio_PrivateKey_ex`(1),
`pem::pem_oth::PEM_ASN1_read_bio`(1), `pem::pem_lib::PEM_ASN1_write_bio`(1),
`pem::pem_lib::PEM_ASN1_write`(1), `pem::pem_lib::PEM_ASN1_read`(1),
`pem::key_legacy::PEM_read_bio_RSAPrivateKey`(1),
`provider::capabilities::tls_group_tls_name`(3), `ml_kem::key::ossl_ml_kem_get_vinfo`(1),
`mac::hmac::HMAC_size`(1).
Exported targets: `OPENSSL_sk_{num,value,new_null,push,free}`, `BIO_ctrl/read/write/puts`,
`OBJ_*`, `EVP_PKEY_CTX_ctrl`, `d2i_*`, `EC_KEY_*`, `PEM_*`, `SHA256`-adjacent size accessors.
`guard_ffi` has no C equivalent and stays a pure Rust helper (it may move to a
stateless module; the `ffi` tree's state token is the diagnostic counter).

### `TYPE` (27 paths / 98 refs)
`runtime::mem_coords::SeamFile`(17), `runtime::owned_buf::OwnedBuf`(15), `runtime::bio::Bio`(6),
`runtime::owned_str::OwnedCStr`(5), `runtime::secret::SecretArray::`(4),
`runtime::ex_data::CryptoExData`(4), `runtime::bio::bss_file::BIO_s_file`(4),
`runtime::stack::OpenSslStack`(3), `runtime::bio::owned::`(3),
`runtime::bio::bss_mem::BIO_s_mem`(3), `runtime::secret::SecretArray`(2),
`runtime::member_slot::CStrSlot`(2), `runtime::foreign::OwnedCtx`(2),
`runtime::bio::method::`(1), `runtime::bio::comp::`(1), `runtime::bio::bss_sock::BIO_s_socket`(1),
`runtime::secret::`(1), `bn::bignum::BigNum`(9), `bn::bignum::`(3), `rsa::Rsa`(1),
`ml_kem::MlKemVinfo`(1), `mac::hmac::HmacCtx`(2), `ec::EcKey`(2),
`engine::eng_lib::Engine`(2), `dh::Dh`(1), `x509::dane`(2), `x509::dane::`(1).

### `CONST` (11 paths / 16 refs)
`runtime::obj::NID_undef`(4), `runtime::bio::BIO_TYPE_SOCKET`(2),
`runtime::ex_data::CRYPTO_EX_INDEX_X509_STORE_CTX`(1),
`runtime::ex_data::CRYPTO_EX_INDEX_SSL_CTX`(1),
`runtime::ex_data::CRYPTO_EX_INDEX_SSL`(1), `runtime::refcount::REF_DESTROYING`(1),
`runtime::bio::BIO_FLAGS_READ`(1), `ml_kem::ML_KEM_SHARED_SECRET_BYTES`(2),
`ml_kem::EVP_PKEY_ML_KEM_768`(1), `ml_kem::EVP_PKEY_ML_KEM_1024`(1), `ml_kem::`(1).

### `STATE` (27 paths / 45 refs)
`rand::rand_lib::RAND_bytes`(9), `rand::rand_lib::RAND_priv_bytes_ex`(1),
`runtime::obj`(5), `runtime::obj::`(2), `runtime::bio::zero_state::zero_state_sweep`(3),
`runtime::thread::`(2), `runtime::secret::cleanse_hooks::events`(2),
`runtime::secret::cleanse_hooks::reset`(1), `runtime::ex_data::`(2),
`runtime::mem::free_probe`(1), `runtime::init::`(1),
`runtime::dso_shared::openssl_init_crypto`(1), `runtime::dso_shared::`(1),
`runtime::dso_shared`(1), `runtime::dir::`(1), `rsa::object::`(1),
`engine::eng_pkey::ENGINE_get_ssl_client_cert_function`(1),
`engine::eng_init::ENGINE_finish`(1), `engine::eng_init::`(1),
`store::store_lib::`(1), `store::`(1), `srp::srp_lib::`(1), `ct::ct_log::`(1),
`crypto_async::async_wait::`(1), `context::OSSL_LIB_CTX_get_data`(1),
`context::dispatch::`(1), `context::`(1).

### `COMPUTE` (5 paths / 9 refs)
`mac::hmac::HMAC`(2), `mac::hmac::`(2), `digest::sha2::SHA256`(3),
`srp::srp_vfy::SRP_create_verifier_BN_ex`(1), `ml_kem::key::`(1, test-only).

## Recommended next three batches

Ordered by (refs retired × safety) ÷ effort. Each is a `use`/call-site repoint
to `crypto_abi` externs with no behavioural change, so FAST evidence suffices —
except batch 3, which must be BOUNDARY evidence.

1. **Stack + BIO function shims (≈48 refs).** Repoint `runtime::stack::OPENSSL_sk_*`
   (22) and the `BIO_*` function leaves behind `runtime::bio::` / `iolib` /
   `dump` / `print` / `sys` (≈26) to `crypto_abi` declarations. Types (`Bio`,
   `OpenSslStack`, `BIO_s_*`) and flag constants move with them as TYPE/CONST.
   Verify: `SPLIT-OWNER-CLASS.tsv` ssl-edge drop, FAST fmt/clippy, focused tests.
2. **PEM / d2i / EVP-control shims (≈28 refs).** `pem::*` (11),
   `rsa::ctrl::*` (6), `rsa::asn1::d2i_RSAPrivateKey` + `x_all::d2i_RSAPrivateKey_bio`
   (3), `ec::*` accessors (6), `provider::capabilities::tls_group_tls_name` (3).
   Preserve secret-touching parse/cleanse behaviour for the private-key paths.
   Verify: FAST + the affected PEM/RSA/EC compatibility tests.
3. **`COMPUTE` evidence batch (9 refs), BOUNDARY.** Route `digest::sha2::SHA256`
   (ticket id) and `mac::hmac::{HMAC,HMAC_*} ` (TLS 1.2 `P_hash`, TLS 1.3
   HKDF) to exported `SHA256`/`HMAC_*`; route `SRP_create_verifier_BN_ex` to its
   exported symbol. This is the evidence-binding fix; run known-answer vectors
   for PRF/HKDF/SRP and record that the HMAC/digest executed is the one measured.
   Keep `ml_kem::key::` test-only and out of the release configuration.

`STATE` (RAND, OBJ tables, engine/store/context registries, init/cleanse hooks)
should follow batch 2 as narrower per-owner batches — each is a genuine libcrypto
global and only needs an exported accessor, not a rewrite.

## Limits of this analysis

- Static, at `f614bfaaa`; counts are the §12 metric and will shift with edits.
- Grouped `use …::{…}` paths count as one edge; their leaf mix is stated where
  relevant. Classification of a couple of `runtime::` groups (`refcount::`,
  `secret::`) is by dominant leaf and should be re-checked when that group is
  actually repointed.
- This is a plan, not evidence. No claim of `SAFETY_DISCHARGED` or
  `SAFE_COMPATIBLE` follows from it (RT-ALLOC §12 and AGENTS.md §7 unchanged).

## Rust-internal cluster classification (2026-12-06, HEAD `6eacab0d9`)

The largest remaining `src/ssl` residuals are Rust-internal helpers and owner
types, not exported C entry points. Each was read at its definition and tested
against one criterion: **is a `static`, `thread_local!`, `OnceLock`/`OnceCell`,
or a module-level allocator-seam/error-queue item reachable?** Relocating a thin
wrapper over such state would only move the reference, so those clusters were
left in place. Full counts and the gated measurement are in
`ARCHIVE-SPLIT-BREAKDOWN-2.md` (2026-12-06 section).

| cluster (gated sites) | state reached | verdict |
|---|---|---|
| `ffi::guard_ffi` (19) | moved 2026-12-06: the guard is now the stateless `crate::ffi_guard`; the `PANICS_CAUGHT` counter stays on `ffi` behind the internal-ABI bump `openssl_rs_ffi_panic_recorded` | LEAFABLE → moved |
| `mem_coords::SeamFile` (17) | none — `*const c_char` newtype, `const` ctors | LEAFABLE, moved to `crate::mem_coords` |
| `owned_buf::OwnedBuf` (15) | `runtime::mem::{CRYPTO_malloc,CRYPTO_zalloc,CRYPTO_malloc_array,CRYPTO_memdup,CRYPTO_free,CRYPTO_clear_free}` (allocator seam); `runtime::secure` | NOT_LEAFABLE |
| `runtime::bio` module (8 module imports; 23 sites) | module calls `CRYPTO_free`/`CRYPTO_zalloc` and owns BIO method tables | NOT_LEAFABLE as a module; `Bio` already leaf (4 sites repointed to `evp_leaf`), integer `BIO_*` constants pure |
| `stack::OpenSslStack` (8) | `runtime::err::{raise_site, raise_site_data}` (thread-local `ERR` queue); `ffi::guard_ffi` (static) | NOT_LEAFABLE |
| `owned_str::OwnedCStr` (5) | `runtime::mem::{CRYPTO_malloc,CRYPTO_strdup,CRYPTO_strndup,CRYPTO_zalloc,CRYPTO_free}` | NOT_LEAFABLE |
| `secret::SecretArray` (6) | `Drop` calls `runtime::mem::cleanse` (gated); under `cfg(test)` `secret::cleanse_hooks` (thread-local) | NOT_LEAFABLE |
| `refcount` (3) | none in the protocol — operates on the caller's `&AtomicI32` | LEAFABLE, moved to `crate::refcount` |

### Real fixes for the clusters left in place

- **`guard_ffi`.** Done 2026-12-06: the generic catch/never-resume boundary
  moved to the stateless `crate::ffi_guard` leaf, and the process counter stays
  on the crypto `ffi` module behind the internal-ABI bump
  `openssl_rs_ffi_panic_recorded`. Return/error-code and `AssertUnwindSafe`
  behaviour are unchanged; no panic handling was added.
- **`OwnedBuf` / `OwnedCStr`.** Re-point the seam calls at the already-declared
  `crypto_abi::CRYPTO_*` entry points (the single-owner accessor) and route the
  `secure`-heap admission the same way; then the owner logic has no gated
  dependency. This is an allocation-routing change, not a type relocation.
- **`runtime::bio`.** `Bio` is already `evp_leaf::Bio`; the remaining leafable
  subset is the integer `BIO_*` constant table, which should move to the shared
  ABI leaf with re-exports from `runtime::bio`. `owned::{CtxDestroy, OwnedCtx}`
  (allocator seam) and `sys::{strlen,memcmp}` (pure libc declarations) need the
  same single-owner routing before they can move.
- **`OpenSslStack`.** Split the layout/reference protocol from the stateful
  error and panic report; route `raise_site*`/`guard_ffi` through the ABI, then
  the type and its stack operations are leafable.
- **`SecretArray`.** Move the pure volatile `mem::cleanse` primitive to a leaf
  and give the leaf its own test observation (or decouple `cleanse_hooks`); then
  the array's `Drop` has no gated dependency and the type can move.
