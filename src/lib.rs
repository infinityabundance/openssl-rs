//! # openssl-rs
//!
//! A native-Rust, custodian-level reconstruction of the externally observable
//! contract of a pinned OpenSSL distribution.
//!
//! This crate is **not** a wrapper, binding or façade. It does not use OpenSSL
//! or any other cryptographic implementation as a backend. Its objective is that
//! unmodified OpenSSL consumers can compile, link, load, execute and behave
//! correctly with `openssl-rs` substituted for OpenSSL, for an explicitly stated
//! authority, build profile and platform.
//!
//! ## Read this first
//!
//! The governing documents are the Phase 0 constitution in `docs/`:
//!
//! * [`docs/CUSTODIAN_CONTRACT.md`] — mission, the single-crate rule, the
//!   definition of "custodian compatible", and what must never be done.
//! * [`docs/PARITY_MODEL.md`] — what a parity obligation is and how it is
//!   promoted. Read this before interpreting any status.
//! * [`docs/AUTHORITY_POLICY.md`] — the admitted authorities and build profiles.
//! * [`docs/RELEASE_GATES.md`] — the phase order and maturity levels.
//! * [`docs/NON_CLAIMS.md`] — what this project explicitly does **not** claim.
//!
//! ## Current state
//!
//! The crate types no current-state counts. A count written into prose has no
//! generator to correct it, and the one that stood here drifted: it named a
//! phase set and a subsystem set the evidence had long since overtaken. The
//! authoritative state is machine-readable instead. `openssl_rs::status` types
//! only the static, dependency-ordered stratum list; `forensics/STATUS.md`
//! renders the derived states; and `forensics/phase-state.json` is that derived
//! truth, produced from artefact existence by `forensics/tools/phase_state.py`.
//!
//! **No symbol is `PARITY_VERIFIED`.** This is a durable non-claim, not a count:
//! "implemented" means the compiled output defines a symbol with that name, and
//! parity is promoted only by courts, dimension by dimension
//! (`docs/PARITY_MODEL.md`). No such promotion has happened.
//!
//! ## Evidence binding
//!
//! `build.rs` refuses to build without the constitution and the admitted
//! authority registry, and exposes the authority identity to the crate:
//!
//! ```
//! use openssl_rs::status;
//! assert_eq!(status::PRODUCTION_AUTHORITY_ID, "openssl-3.6.4-production");
//! assert_eq!(status::AUTHORITY_ARCHIVE_SHA256.len(), 64);
//! ```
//!
//! A binary therefore cannot exist without naming the authority it was built
//! against.
//!
//! [`docs/CUSTODIAN_CONTRACT.md`]: ../docs/CUSTODIAN_CONTRACT.md
//! [`docs/PARITY_MODEL.md`]: ../docs/PARITY_MODEL.md
//! [`docs/AUTHORITY_POLICY.md`]: ../docs/AUTHORITY_POLICY.md
//! [`docs/RELEASE_GATES.md`]: ../docs/RELEASE_GATES.md
//! [`docs/NON_CLAIMS.md`]: ../docs/NON_CLAIMS.md

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

// ---------------------------------------------------------------------------
// Artifact partition (RT-SPLIT-0).
//
// The long-run obligation SPLIT-SINGLE-OWNER-ARCHIVE removes libssl's embedded
// crypto copy by compiling *this one crate* under two configurations and
// linking a crypto artifact and an SSL artifact from the result. The mechanism
// is a pair of explicit cfgs, set by `RUSTFLAGS`, and never by a normal build:
//
//   * `ossl_rs_artifact_crypto` — the crypto artifact's crate build.
//   * `ossl_rs_artifact_ssl`    — the SSL artifact's crate build.
//
// With neither cfg set the build is the existing monolithic crate, byte-for-byte
// unchanged in behaviour and exports. The two flags are mutually exclusive: a
// single crate build belongs to exactly one artifact.
//
// RT-SPLIT-SSL-MILESTONE: the SSL-artifact build also excludes the 71 crypto-only
// module trees below, each marked `#[cfg(not(ossl_rs_artifact_ssl))]`. These are
// committed, declarative source, so the split is reproducible from a clean
// checkout with `RUSTFLAGS="--cfg ossl_rs_artifact_ssl"` and no tree rewriting.
// The gate list and its justification are recorded in
// `forensics/rt-split/SPLIT-MILESTONE.md`.
//
// This is a *structural* partition, not a two-DSO runtime. RT-SPLIT-0 places one
// zero-surface leaf (`src/ssl/ssl_ciph_table.rs`) behind the mechanism; the
// second artifact, the internal crypto boundary and the cross-DSO runtime it
// will need are the remaining increments of the long-run obligation, and are
// not claimed here.
#[cfg(all(ossl_rs_artifact_crypto, ossl_rs_artifact_ssl))]
compile_error!(
    "ossl_rs_artifact_crypto and ossl_rs_artifact_ssl are mutually exclusive: \
     the crate is compiled once per artifact configuration"
);

#[cfg(not(ossl_rs_artifact_ssl))]
pub mod aes;
// Phase 16.4's `apps/`: the `openssl` CLI dispatcher, its option parser and its
// generated tables. The Phase-2 shell's `openssl` executable is built from it.
//
// RT-SPLIT-0: the CLI is a consumer of the `ssl` object model (`apps/ciphers.rs`
// reads `ssl_ciph_table`), not part of either library artifact, so both the
// crypto-artifact and the SSL-artifact build exclude it along with `ssl` below.
#[cfg(all(not(ossl_rs_artifact_crypto), not(ossl_rs_artifact_ssl)))]
pub mod apps;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod aria;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod asn1;
// Dependency-free `ASN1_TFLG_*` leaf: the template flag bits both artifacts need
// to name, kept out of the `asn1` tree so the SSL artifact does not pull it in.
pub mod asn1_flags;
// Dependency-free `ASN1_TEMPLATE`/`ASN1_STRING` leaf: the layout types an artifact
// can name without pulling in the `asn1` tree.
pub mod asn1_leaf;
// Phase 8's `crypto/asn1_dsa.c`: the DER `DSA-Sig-Value` codec. It has no stratum's plan row and
// arrived with the DSA landing, because `dsa_sign.c`'s `i2d_DSA_SIG`/`d2i_DSA_SIG` are its whole
// body (D342).
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod asn1_dsa;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod blowfish;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod bn;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod camellia;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod cast;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod chacha;
// The generated cipher tables (Phase 8.2). `gen_phase8_cipher_tables.py` derives every
// number from the pinned authority's `crypto/` tree; the modules that read them carry the
// structure.
#[forbid(unsafe_code)]
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod cipher_tables;
// Phase 12.3 — `crypto/cms/`: the CMS container, its item groups and the signer/recipient
// engines. `crypto/asn1/asn_mime.c`'s `SMIME_*` hand-off (Phase 12.9) and the ESS item groups
// (Phase 12.7) are reached as the authority's own prototypes rather than re-landed here. See
// `src/cms/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod cms;
// Phase 12.4 — `crypto/cmp/`: the Certificate Management Protocol. The `OSSL_CMP_*` context and
// object model; the CRMF item groups its message engine carries are pulled forward crate-internally
// (the plan orders 12.4 before 12.7). See `src/cmp/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod cmp;
// Phase 23.7's compatibility-policy layer and historical ABI/history façades. The default 3.6.4
// production selection compiles no façade; `build.rs` compiles them only for a historical
// compatibility selection, and the modules are `cfg(test)`-visible so the generated layout
// assertions are exercised by the crate's own gates. See `src/compat/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod compat;
// The crypto artifact's exported memory ABI (`CRYPTO_*`, `OPENSSL_cleanse`), named by
// both the crypto tree and the SSL tree instead of the implementing memory module.
// Declarations only; the definitions remain in `src/runtime/mem.rs`. See
// `forensics/rt-split/RT-ALLOC.md` and `SPLIT-OWNER-INCREMENT-1.md`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod context;
pub(crate) mod crypto_abi;
// Shared BIO leaves, declared at the crate root so both artifacts compile them:
// the `bio.h` constants and BIO type re-exports (`bio_leaf`), the libc/BIO OS
// surface (`bio_sys_leaf`), and the BIO owned-context seam (`bio_owned_leaf`).
// `runtime::bio` re-exports all three so the established paths resolve unchanged.
pub mod bio_leaf;
pub(crate) mod bio_owned_leaf;
pub mod bio_sys_leaf;
// Stateless `ERR_*` shim for the SSL artifact: no statics, no per-thread queue.
pub(crate) mod err_shim;
// The authority's `ERR` reason codes: a stateless table of constants with no
// per-thread state. Declared at the crate root so it is available to both
// artifacts; `runtime::err` re-exports it for the existing paths. The file
// stays under `runtime/` because `forensics/tools/gen_err_reasons.py` writes it
// there.
#[path = "runtime/err_reasons.rs"]
pub(crate) mod err_reasons;
// Phase 13.7 — `crypto/async/`: the ASYNC job-and-wait framework. The directory is named for
// the authority's `crypto/async/`, and its files follow that layout; the module is reachable as
// `crypto_async` because `async` is a Rust keyword. See `src/async/mod.rs`.
#[path = "async/mod.rs"]
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod crypto_async;
// Phase 12.7 — `crypto/crmf/`: the Certificate Request Message Format (RFC 4211). The item groups
// landed crate-internally in 12.4; this stratum publishes the CRMF surface. See `src/crmf/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod crmf;
// Phase 12.7 — `crypto/ess/`: the ESS signing-certificate item groups and library. See
// `src/ess/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ess;
// Phase 10.14.15 — `crypto/ct/`: Certificate Transparency. The directory is new here; it lands
// the units `crypto/x509/v3_x509v3`/`ct_x509v3.c`'s table is blocked on. See `src/ct/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ct;
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod der_writer;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod des;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod dh;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod digest;
// Phase 8.6's `crypto/dsa/` substream: the `DSA` object, its method table and its key, generation
// and signature layers. Its first slice is D333's, and its own module documentation names what is
// landed and what waits — the DER `DSA-Sig-Value` codec behind `DSA_sign`/`DSA_verify`, the ASN.1
// method objects and the EVP controls.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod dsa;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod dso;
// Phase 8.7's `crypto/ec/` substream: the built-in curve parameters, and the curve-name
// lookups over them, as the subphase's first slice. Its own module documentation names the
// boundary — the indivisibility of `ec_lib.c`'s group object with the field arithmetic it
// dispatches to, and the `curve_list[]` method column that is the authority coordinate
// deciding it.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ec;
// Phase 10.9's digest substrate: the `crypto/engine/` registry core (`X509_digest` reaches the
// engine table through `ossl_asn1_item_digest_ex`), transcribed as far as the reachable call
// graph needs it. The `ENGINE_*` exports it defines remain Phase 13's by their `engine.h`
// declaration; no Phase-10 export, row, or Phase-11 evidence is created.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod engine;
// Leaf definitions of the EVP handle structs shared across owner modules (see `evp_leaf`).
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod evp;
pub mod evp_leaf;
// Handle-typed exported definitions of the EC accessor ABI: the symbols
// `crypto_abi` declares `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group` and
// `EC_GROUP_get_curve_name` with, cast to the concrete `ec`/`evp` types inside
// the boundary. Crypto-only, so the SSL artifact never references the gated
// `ec` tree. See `src/ec_abi.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod ec_abi;
// Handle-typed exported definitions of the legacy-RSA ABI: the symbols
// `crypto_abi` declares `d2i_RSAPrivateKey_bio`, `RSA_free`, `RSA_up_ref`,
// `d2i_RSAPrivateKey` and `PEM_read_bio_RSAPrivateKey` with, cast to the
// concrete `rsa`/`x509`/`pem` types inside the boundary. Crypto-only, so the SSL
// artifact never references the gated crypto implementation modules. See
// `src/rsa_abi.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod rsa_abi;
// Handle-typed exported definitions of the `OSSL_PARAM_BLD_*` ABI: the symbols
// `crypto_abi` declares with the opaque `params_leaf` handle, cast to the
// concrete builder inside the boundary. Crypto-only, so the SSL artifact never
// references the gated `params::build` tree. See `src/params_bld_abi.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod params_bld_abi;
// Handle-typed exported definitions of the `ASYNC_WAIT_CTX_*` and
// `CTLOG_STORE_*` ABIs the SSL tree calls. Crypto-only, so the SSL artifact never
// references the gated `async`/`ct` trees. See `src/async_abi.rs` and
// `src/ct_abi.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod async_abi;
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod ct_abi;
// Handle-typed exported definitions of the `OSSL_STORE_*` ABI the SSL
// certificate/URI loaders call. Crypto-only, so the SSL artifact never
// references the gated `store` tree. See `src/store_abi.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod store_abi;
// Dependency-free `OPENSSL_INIT_SETTINGS` layout leaf: the type an artifact names
// without pulling in the `runtime::conf` tree.
pub mod init_leaf;
// Dependency-free `X509_NAME`/`X509_NAME_ENTRY`/`BUF_MEM`/`ASN1_OBJECT` layout
// leaf: the types an artifact names without pulling in the `x509`,
// `runtime::buffer` or `runtime::obj` trees.
pub mod x509_leaf;
// Phase 8.5's `crypto/ffc/` primitives: the FFC domain-parameter object, its generators and
// validators, and the private-key generator and validators DH and DSA are built on. Every name
// in the subtree is internal, so no ledger row moves when it lands.
//
// The `#[allow(dead_code)]` D330 put on this declaration is **gone, as that entry said it would
// be deleted here**: `dh_lib.c`'s object layer, `dh_key.c`'s key layer, `dh_gen.c`'s generator and
// `dh_check.c`'s validators all landed in D331, so every name in the subtree is now reachable from
// the crate root and an allow would be hiding real dead code rather than marking a boundary. The
// names that are still reached by no crate caller — `ossl_ffc_params_print` and the provider-facing
// accessors — carry their own item-level `#[allow(dead_code)]` with the caller they wait for, in
// `src/ffc/` itself, so the annotation no longer covers a whole unit by accident.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod ffc;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ffi;
// Stateless FFI unwind boundary shared across both artifacts: the panic
// counter it bumps is owned by the crypto `ffi` module behind the internal ABI,
// so the SSL artifact can name the boundary without compiling that state.
pub mod ffi_guard;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod hpke;
// Phase 10.14's dependency — `crypto/http/`'s `OSSL_parse_url`, the one name `v3_ncons.c` needs
// from the HTTP tree. See `src/http/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod http;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod idea;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod mac;
// The shared allocator-seam owner leaf: `OwnedBuf`, `OwnedStr`/`OwnedCStr` and
// `SecretArray` reach the exported `CRYPTO_*`/cleanse ABI through `crypto_abi`,
// so both artifacts can compile the owner logic without the `runtime` tree. The
// `runtime` modules re-export these items for the existing crypto-tree paths.
// See `src/owned_leaf/mod.rs`.
pub(crate) mod owned_leaf;
// The shared allocator-coordinate leaf: `SeamFile` is a `*const c_char` newtype
// with `const` constructors and no state, so both artifacts name it without
// pulling in the `runtime` tree. `runtime::mem_coords` re-exports it for the
// existing crypto-tree paths. See `src/mem_coords.rs`.
pub(crate) mod mem_coords;
// The shared scalar leaf for `time_t`: `TimeT` is a pure alias for `long`, with
// no state, so the X.509 leaf names its `check_time` field without the `runtime`
// tree. `runtime::time` re-exports it for the existing crypto-tree paths. See
// `src/time_leaf.rs`.
pub(crate) mod time_leaf;
// The shared member-buffer borrowing handle: `CStrSlot`/`EmptyCStrSlot` enforce
// the one-writer invariant over an object-owned C-string member, reaching the
// allocator ABI through `crypto_abi` and the owner proof through `owned_leaf`, so
// both artifacts can compile it. `runtime::member_slot` re-exports it for the
// existing crypto-tree paths. See `src/member_slot.rs`.
pub(crate) mod member_slot;
// Shared leaves created by the `ssl` residual work. Each holds only pure data or
// a `[u8; 0]` handle and reaches no gated module, so both artifacts compile it;
// the gated crypto-side modules re-export the items for existing paths.
// `foreign_leaf`: the `OwnedCtx<T: FreeOnDrop>` foreign-object owner.
pub(crate) mod foreign_leaf;
// `thread_leaf`: the opaque `CRYPTO_RWLOCK *` handle.
pub(crate) mod thread_leaf;
// `quic_vlint_leaf`: the pure QUIC varint codec `packet_leaf` reaches.
pub(crate) mod quic_vlint_leaf;
// `packet_leaf`: the write-side `WPACKET_*` builder.
pub(crate) mod packet_leaf;
// `ml_kem_leaf`: the pure ML-KEM output-size constants.
pub(crate) mod ml_kem_leaf;
// `nid_leaf`: the authority's `NID_*` numeric constants, generated separately from
// the `obj_table` static data so naming a NID does not name the tables.
pub(crate) mod nid_leaf;
// `dispatch_leaf`: the `OSSL_DISPATCH` type, terminator and id-checked accessors
// (pure; `context::dispatch` re-exports them for the existing paths).
pub(crate) mod dispatch_leaf;
// `mac_leaf`: the `HmacCtx` layout and its `CtxDestroy` member body. The
// `static mut STATIC_MD` and the `HMAC_*` exports stay in the crypto-only
// `mac::hmac`, which re-exports the type from here.
pub(crate) mod mac_leaf;
// `dir_leaf`: the opaque `OpenSslDirCtx` handle whose directory state stays in
// the crypto-only `runtime::dir`.
pub(crate) mod dir_leaf;
// `srp_leaf`: the authority's `SrpGN` row layout; the group table itself stays in
// the gated `srp` tree.
pub(crate) mod srp_leaf;
// `keygen_leaf`: the `evp_pkey_keygen` short-circuit chain, expressed only through
// `crypto_abi` declarations so the SSL tree can call it.
pub(crate) mod keygen_leaf;
// `dso_leaf`: the opaque `SSL_CONF_CMD` handle the `dso_shared` accessors pass
// through without ever dereferencing.
pub(crate) mod dso_leaf;
// `dh_leaf`: the opaque `DH` handle named by the legacy temp-DH callback type;
// the concrete `dh::Dh` stays in the crypto-only `dh` tree.
pub(crate) mod dh_leaf;
// `params_leaf`: the opaque `OSSL_PARAM_BLD` handle the exported wrappers in
// `params_bld_abi` cast at the boundary.
pub(crate) mod params_leaf;
// `async_leaf` / `ct_leaf`: opaque handles for the stateful async-wait and
// log-store trees.
pub(crate) mod async_leaf;
pub(crate) mod ct_leaf;
// `store_leaf`: the opaque store handles and the `OSSL_STORE_INFO_*` numbers.
pub(crate) mod store_leaf;
// Phase 8's `crypto/ml_kem/` (FIPS 203): the single translation unit the six keymgmt and KEM rows
// are built on. The module is new here; no provider row is published by it yet, so it is
// `pub(crate)` like `crypto/slh_dsa/` was, and reached only by its own tests.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod ml_kem;
// Phase 8's `crypto/ml_dsa/` (FIPS 204): the eight translation units the six keymgmt and signature
// rows are built on. Like `crypto/ml_kem/` and `crypto/slh_dsa/`, it is `pub(crate)` and reaches no
// provider row yet, so it is exercised by its own tests until its provider units land.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod ml_dsa;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod modes;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod params;
// Phase 10 (10.14.14) — `crypto/ocsp/`: the OCSP object model and its ASN.1, the first unit of
// the OCSP sub-subphase. `ocsp_asn.c`'s item groups are landed here; the request/response/lookup
// surface is 10.14.14's remaining work. The directory is new here. See `src/ocsp/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ocsp;
// Phase 8.7's `crypto/param_build_set.c`: the two-way key-management writers a provider's
// `export()` and `get_params()` methods share. `crypto/ec/ec_backend.c` is the first caller the
// crate reaches; `crypto/ffc/ffc_backend.c`'s withheld `ossl_ffc_params_todata` reaches the same
// four, so the unit lands whole rather than as the reachable subset (D327's rule).
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod param_build_set;
// Phase 8's `crypto/packet.c`: the write-side packet builder. It has no stratum's plan row and
// arrived with the DSA landing, because `dsa_sign.c`'s `i2d_DSA_SIG` is a `WPACKET` program. It is
// transcribed whole, QUIC half and all (D342).
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod packet;
// Phase 10's `crypto/encode_decode/encoder_meth.c`: the `OSSL_ENCODER` method object and the
// `OSSL_FUNC_ENCODER_*` dispatch scan (D360). It lands ahead of its stratum, as `src/ui/` and
// `src/passphrase.rs` did, because the eight Phase-8 printers reach it through `print_pkey`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod decoder_lib;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod decoder_meth;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod decoder_pkey;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod encoder_lib;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod encoder_meth;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod encoder_pkey;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod passphrase;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod pem;
// Phase 10's `crypto/pkcs12/` substream (D368): `p12_decr.c`'s PBE buffer crypt and the
// ASN.1 decrypt/encrypt pair over it, and `p12_p8d.c`'s two `PKCS8_decrypt` spellings. It
// lands early because `PKCS8_decrypt` is the PKCS#8 reader `pem_read_bio_key_legacy` reaches.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod pkcs12;
// Phase 10's pulled-forward subset of Phase 12's `crypto/pkcs7/`: the `PKCS7` object the `PFX`
// container's `authsafes` column is, on the closure D441 measured. See `src/pkcs7/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod pkcs7;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod property;
// Phase 10.14's dependency — `crypto/punycode.c`'s `ossl_a2ulabel`, the one name `v3_ncons.c`
// needs from the punycode unit.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod provider;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod punycode;
// Phase 8's `crypto/quic_vlint.c`: the QUIC variable-length integer codec, transcribed whole
// because `crypto/packet.c`'s QUIC half calls it and `OPENSSL_NO_QUIC` is absent from the admitted
// profile (D342).
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod quic_vlint;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod rand;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod rc2;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod rc4;
// The shared reference-count protocol leaf: the destroying sentinel and its
// compare-and-swap operate on the caller's `&AtomicI32`, so the leaf holds no
// state and both artifacts compile it. `runtime::refcount` re-exports it for the
// existing crypto-tree paths and keeps the protocol tests. See
// `src/refcount.rs`.
pub(crate) mod refcount;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod rsa;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod runtime;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod seed;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod selftest;
// Phase 8's `crypto/slh_dsa/` (FIPS 205): the ten-unit SLH-DSA core the twelve keymgmt and twelve
// signature rows are built on. The directory is new here; no provider row is published by this
// module yet, so it is `pub(crate)` and reached only by its own tests.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod slh_dsa;
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod sm4;
// Phase 8's `crypto/sm2/` (D406): the SM2 Z-digest/sign pair and the `SM2_Ciphertext` codec, the
// two crypt units the `SM2` signature and asym-cipher rows publish on.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod sm2;
// Phase 12.8 — `crypto/srp/`: the RFC 5054 SRP surface. The arithmetic (`srp_lib`), the
// verifier store and creators (`srp_vfy`) and the group constants (`crypto/bn/bn_srp.c`, as
// `crate::bn::bn_srp`) land here; `SRP_VBASE_init` waits on Phase 13's `TXT_DB_read`. See
// `src/srp/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub(crate) mod srp;
// Phase 14.1 — `ssl/`: the `libssl` (`SSL_CTX`/`SSL`) object model. The directory is new here; its
// first slice lands `ssl_lib.c`'s object/accessor/control/callback/BIO surface and the one method
// constructor that slice's court needs. See `src/ssl/mod.rs` for the slice record and the measured
// divergences.
//
// RT-SPLIT-0: the whole `ssl` tree belongs to the SSL artifact. The crypto-artifact
// build (`ossl_rs_artifact_crypto`) excludes it, so the SSL-owned
// `ssl::ssl_ciph_table` (and every module that reads it) is never referenced by a
// crypto DSO. The default monolithic build and the SSL-artifact build
// (`ossl_rs_artifact_ssl`) both compile it unchanged; the leaf gate in
// `src/ssl/mod.rs` remains as a second line of defence.
#[cfg(not(ossl_rs_artifact_crypto))]
pub mod ssl;
#[forbid(unsafe_code)]
pub mod status;
// Phase 10 (10.5) — `crypto/store/`: the `OSSL_STORE_LOADER` object and its registry, the
// provider-side loader method fetched over slot 15, and `store_lib.c`'s `OSSL_STORE_CTX` state
// machine and `OSSL_STORE_INFO`/`OSSL_STORE_SEARCH` object model. The directory is new here;
// this pass lands all four export-bearing units and names, per function, the three exports and
// two arms it withholds (Phase 11's `X509` graph, and 10.3's `PKCS12_parse` behind
// `ossl_store_handle_load_result`) in its module doc. The `file_store.c` provider row is the
// only whole unit still withheld.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod store;
// Phase 12.5 — `crypto/ts/`: the RFC 3161 timestamping surface. The item groups, accessors,
// print text, verify context and `CONF` readers land here; `TS_RESP_create_response` and the
// verify entry points wait on the Phase 12.7 ESS item group and the two engine-reading `CONF`
// setters wait on Phase 13's `ENGINE_by_id`. See `src/ts/mod.rs`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ts;
// Phase 13.5 — `crypto/txt_db/`: the `TXT_DB` two-dimensional text database the `ca` app
// reads. The directory is new here; the module lands the whole of `include/openssl/txt_db.h`
// (six exports) and records that `SRP_VBASE_init`'s blocker is now removable. The module's
// file is named for its authority unit (`crypto/txt_db/txt_db.c` -> `src/txt_db/txt_db.rs`),
// so it is declared here rather than through a `mod.rs` that would trigger
// `clippy::module_inception`.
#[path = "txt_db/txt_db.rs"]
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod txt_db;
// Phase 13.6d -- `crypto/sm3/legacy_sm3.c`: the deprecated `EVP_MD` static `EVP_sm3()` returns.
// The SM3 primitive itself is `crypto/sm3/sm3.c` and already lives at `src/digest/sm3.rs`, but
// the legacy translation unit is its own unit and the module layout follows the authority, so the
// file is named for it (`crypto/sm3/legacy_sm3.c` -> `src/sm3/legacy_sm3.rs`) and declared here
// rather than through a `mod.rs` that would trigger `clippy::module_inception`.
#[path = "sm3/legacy_sm3.rs"]
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod legacy_sm3;
// Test-only: the one process-wide lock that serialises tests touching the crate's
// process-global state (init/cleanup, the default `OSSL_LIB_CTX`, the memory
// functions, the error registry, the object database, the property/method stores,
// RCU and the thread-event register). A per-module lock could not exclude a test
// in one module from a test in another, so all such tests share this one; the
// module documents the classification rule. Declared here, in the ordinary
// order, and only under `#[cfg(test)]`.
#[cfg(test)]
pub(crate) mod test_support;
// Phase 8.8's `crypto/x509/` substream (D349): the accessor slices of `x_pubkey.c`,
// `x509_set.c` and `t_x509.c` that the ASN.1 method objects call by name. The directory
// is new here; each module is a partial transcription and names what it withholds in
// `forensics/prerequisites.json`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod x509;
// Phase 13 staging — `crypto/ui/`: the `UI` program the password path is built on. It lands
// ahead of its stratum because `EVP_read_pw_string_min` (`crypto/evp/evp_key.c:52`) is `UI_new`,
// two `UI_add_*_string` calls, `UI_process` and `UI_free`, and that function is the whole of
// `PEM_def_callback`'s prompting arm — the hinge the next commit opens. D350 records it.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod ui;
