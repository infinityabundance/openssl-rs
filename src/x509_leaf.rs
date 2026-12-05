//! Leaf definitions of the `X.509` name family and the two structs it embeds.
//!
//! These types sit at the bottom of the `x509` dependency graph. An artifact
//! that only needs to *name* `X509_NAME` — the SSL artifact declares
//! `X509_NAME_print_ex`, `X509_NAME_dup` and friends — can do so without pulling
//! in the `x509`, `runtime::buffer` or `runtime::obj` trees.
//!
//! Each struct keeps the authority's `#[repr(C)]` field order. `X509Name`'s
//! `entries` field names `runtime::stack::OpenSslStack`, a non-leaf type, so it
//! is stored as `*mut c_void` here and reached through a typed `pub(crate)`
//! accessor in `crate::x509::x_name`, the module that owns the invariant. That
//! confines the "this `void *` is a `STACK_OF(X509_NAME_ENTRY)`" assumption to
//! one audited accessor instead of every use site. Every other field is either a
//! scalar or a pointer to a leaf type (`BufMem`, `Asn1Object`, `Asn1String`).
//!
//! **ABI note.** Every erased field was already a pointer, so erasing it
//! preserves the struct's size, alignment and field offsets exactly. No exported
//! signature changes: the accessors return the original `*mut OpenSslStack`.
//!
//! The definitions stay reachable through the re-exports in
//! `crate::runtime::buffer` (`BufMem`), `crate::runtime::obj` (`Asn1Object`) and
//! `crate::x509::x_name` (`X509Name`, `X509NameEntry`), so every established path
//! keeps working.
//!
//! SPDX-License-Identifier: Apache-2.0

#![allow(non_snake_case)]
#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use core::sync::atomic::AtomicI32;

use crate::asn1_leaf::{Asn1String, Asn1Type};
use crate::evp_leaf::{CryptoExData, EvpPkey, OpenSslStack};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::member_slot::{CStrSlot, EmptyCStrSlot};
use crate::runtime::thread::CryptoRwlock;
use crate::runtime::time::TimeT;

/// The C `BUF_MEM` structure (`openssl/buffer.h`).
///
/// Public and caller-inspectable, so the field order, names and types are ABI.
/// `Copy` mirrors C's struct-assignment semantics, which the memory BIO relies on
/// when it copies the write header over the read header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BufMem {
    /// Current number of valid bytes.
    pub length: usize,
    /// The allocation; `NULL` before the first `grow`.
    pub data: *mut c_char,
    /// The allocation size.
    pub max: usize,
    /// `BUF_MEM_FLAG_SECURE` when the block came from the secure heap.
    pub flags: c_ulong,
}

/// The C `ASN1_OBJECT` structure (`include/crypto/asn1.h`).
#[repr(C)]
pub struct Asn1Object {
    /// Short name, or NULL.
    pub(crate) sn: *const c_char,
    /// Long name, or NULL.
    pub(crate) ln: *const c_char,
    /// Numeric id; `NID_undef` (0) means "unnamed".
    pub(crate) nid: c_int,
    /// Number of DER *content* octets in `data`.
    pub(crate) length: c_int,
    /// DER content octets, or NULL when there are none.
    pub(crate) data: *const u8,
    /// `ASN1_OBJECT_FLAG_*` bits.
    pub(crate) flags: c_int,
}

/// `struct X509_name_entry_st` — `X509_NAME_ENTRY`, from `include/crypto/x509.h:31-36`.
#[repr(C)]
pub struct X509NameEntry {
    /// `ASN1_OBJECT *object` — the attribute type.
    pub(crate) object: *mut Asn1Object,
    /// `ASN1_STRING *value` — the attribute value; an `ASN1_PRINTABLE` (a MSTRING).
    pub(crate) value: *mut Asn1String,
    /// `int set` — index of the RDN sequence this entry belongs to.
    pub(crate) set: c_int,
    /// `int size` — a scratch field.
    pub(crate) size: c_int,
}

/// `struct X509_name_st` — `X509_NAME`, from `include/crypto/x509.h:39-46`.
#[repr(C)]
pub struct X509Name {
    /// `STACK_OF(X509_NAME_ENTRY) *entries` — erased; see `X509Name::entries`.
    pub(crate) entries: *mut c_void,
    /// `int modified` — true when `bytes` needs to be rebuilt.
    pub(crate) modified: c_int,
    /// `BUF_MEM *bytes` — the cached encoding; cannot be NULL.
    pub(crate) bytes: *mut BufMem,
    /// `unsigned char *canon_enc` — the canonical encoding used for fast comparison.
    pub(crate) canon_enc: *mut c_uchar,
    /// `int canon_enclen` — the length of `canon_enc`.
    pub(crate) canon_enclen: c_int,
}

/// `struct X509_algor_st` — `X509_ALGOR`, from `include/openssl/x509.h`.
#[repr(C)]
pub struct X509Algor {
    /// `ASN1_OBJECT *algorithm` — the algorithm OID, read by `get0`/`cmp`/`mgf1_decode`.
    pub algorithm: *mut Asn1Object,
    /// `ASN1_TYPE *parameter` — the algorithm parameters, `ASN1_ANY` and optional.
    pub parameter: *mut Asn1Type,
}

const _: () = {
    assert!(core::mem::size_of::<X509Algor>() == 16);
    assert!(core::mem::offset_of!(X509Algor, algorithm) == 0);
    assert!(core::mem::offset_of!(X509Algor, parameter) == 8);
};

/// `struct X509_val_st` — `X509_VAL`, from `include/openssl/x509.h`.
#[repr(C)]
pub struct X509Val {
    /// `ASN1_TIME *notBefore` — the start time.
    pub(crate) notBefore: *mut Asn1String,
    /// `ASN1_TIME *notAfter` — the end time.
    pub(crate) notAfter: *mut Asn1String,
}

const _: () = {
    assert!(core::mem::size_of::<X509Val>() == 16);
    assert!(core::mem::offset_of!(X509Val, notBefore) == 0);
    assert!(core::mem::offset_of!(X509Val, notAfter) == 8);
};

/// `X509_SIG_INFO` — the cached signature strength.
#[repr(C)]
pub struct X509SigInfo {
    /// `int mdnid` — the message-digest NID, or `NID_undef`.
    pub(crate) mdnid: c_int,
    /// `int pknid` — the public-key-algorithm NID, or `NID_undef`.
    pub(crate) pknid: c_int,
    /// `int secbits` — the security strength in bits.
    pub(crate) secbits: c_int,
    /// `uint32_t flags` — the `X509_SIG_INFO_*` words.
    pub(crate) flags: u32,
}

const _: () = {
    assert!(core::mem::size_of::<X509SigInfo>() == 16);
    assert!(core::mem::offset_of!(X509SigInfo, mdnid) == 0);
    assert!(core::mem::offset_of!(X509SigInfo, pknid) == 4);
    assert!(core::mem::offset_of!(X509SigInfo, secbits) == 8);
    assert!(core::mem::offset_of!(X509SigInfo, flags) == 12);
};

/// `ASN1_ENCODING` — a received encoding kept beside a decoded structure.
#[repr(C)]
pub struct Asn1Encoding {
    /// The received bytes, or null.
    pub(crate) enc: *mut c_uchar,
    /// Their length.
    pub(crate) len: c_long,
    /// Non-zero once the structure is modified and `enc` is stale.
    pub(crate) modified: c_int,
}

/// `struct x509_cinf_st` — `X509_CINF`, from `include/crypto/x509.h:160-172`.
#[repr(C)]
pub struct X509Cinf {
    /// `ASN1_INTEGER *version` — `[ 0 ]`, default v1, so nullable.
    pub(crate) version: *mut Asn1String,
    /// `ASN1_INTEGER serialNumber` — embedded.
    pub(crate) serialNumber: Asn1String,
    /// `X509_ALGOR signature` — embedded, the TBS signature algorithm.
    pub(crate) signature: X509Algor,
    /// `X509_NAME *issuer` — mandatory.
    pub(crate) issuer: *mut X509Name,
    /// `X509_VAL validity` — embedded.
    pub(crate) validity: X509Val,
    /// `X509_NAME *subject` — mandatory.
    pub(crate) subject: *mut X509Name,
    /// `X509_PUBKEY *key` — mandatory; erased, see [`X509Cinf::key_ptr`].
    pub(crate) key: *mut c_void,
    /// `ASN1_BIT_STRING *issuerUID` — `[ 1 ]` optional in v2.
    pub(crate) issuerUID: *mut Asn1String,
    /// `ASN1_BIT_STRING *subjectUID` — `[ 2 ]` optional in v2.
    pub(crate) subjectUID: *mut Asn1String,
    /// `STACK_OF(X509_EXTENSION) *extensions` — `[ 3 ]` optional in v3.
    pub(crate) extensions: *mut OpenSslStack,
    /// `ASN1_ENCODING enc` — the received encoding, kept by `ASN1_AFLG_ENCODING`.
    pub(crate) enc: Asn1Encoding,
}

const _: () = {
    assert!(core::mem::size_of::<X509Cinf>() == 136);
    assert!(core::mem::offset_of!(X509Cinf, version) == 0);
    assert!(core::mem::offset_of!(X509Cinf, serialNumber) == 8);
    assert!(core::mem::offset_of!(X509Cinf, signature) == 32);
    assert!(core::mem::offset_of!(X509Cinf, issuer) == 48);
    assert!(core::mem::offset_of!(X509Cinf, validity) == 56);
    assert!(core::mem::offset_of!(X509Cinf, subject) == 72);
    assert!(core::mem::offset_of!(X509Cinf, key) == 80);
    assert!(core::mem::offset_of!(X509Cinf, issuerUID) == 88);
    assert!(core::mem::offset_of!(X509Cinf, subjectUID) == 96);
    assert!(core::mem::offset_of!(X509Cinf, extensions) == 104);
    assert!(core::mem::offset_of!(X509Cinf, enc) == 112);
};

/// `struct x509_st` — `X509`, from `include/crypto/x509.h:174-208`.
#[repr(C)]
pub struct X509 {
    /// `X509_CINF cert_info` — the signed body, embedded.
    pub(crate) cert_info: X509Cinf,
    /// `X509_ALGOR sig_alg` — the outer signature algorithm, embedded.
    pub(crate) sig_alg: X509Algor,
    /// `ASN1_BIT_STRING signature` — the outer signature, embedded.
    pub(crate) signature: Asn1String,
    /// `X509_SIG_INFO siginf` — the cached signature strength.
    pub(crate) siginf: X509SigInfo,
    /// `CRYPTO_REF_COUNT references` — the count `X509_up_ref`/`X509_free` move.
    pub(crate) references: AtomicI32,
    /// `CRYPTO_EX_DATA ex_data` — the application extension block.
    pub(crate) ex_data: CryptoExData,
    /// `long ex_pathlen` — cached path length, or -1.
    pub(crate) ex_pathlen: c_long,
    /// `long ex_pcpathlen` — cached policy-constraints path length, or -1.
    pub(crate) ex_pcpathlen: c_long,
    /// `uint32_t ex_flags` — the `EXFLAG_*` word.
    pub(crate) ex_flags: c_uint,
    /// `uint32_t ex_kusage` — cached key usage.
    pub(crate) ex_kusage: c_uint,
    /// `uint32_t ex_xkusage` — cached extended key usage.
    pub(crate) ex_xkusage: c_uint,
    /// `uint32_t ex_nscert` — cached Netscape certificate type.
    pub(crate) ex_nscert: c_uint,
    /// `ASN1_OCTET_STRING *skid` — cached subject key identifier.
    pub(crate) skid: *mut Asn1String,
    /// `AUTHORITY_KEYID *akid` — cached authority key identifier (type withheld).
    pub(crate) akid: *mut c_void,
    /// `X509_POLICY_CACHE *policy_cache` — cached policy tree (type withheld).
    pub(crate) policy_cache: *mut c_void,
    /// `STACK_OF(DIST_POINT) *crldp` — cached CRL distribution points (type withheld).
    pub(crate) crldp: *mut c_void,
    /// `STACK_OF(GENERAL_NAME) *altname` — cached subject alt names (type withheld).
    pub(crate) altname: *mut c_void,
    /// `NAME_CONSTRAINTS *nc` — cached name constraints (type withheld).
    pub(crate) nc: *mut c_void,
    /// `STACK_OF(IPAddressFamily) *rfc3779_addr` — cached RFC 3779 address blocks.
    pub(crate) rfc3779_addr: *mut c_void,
    /// `struct ASIdentifiers_st *rfc3779_asid` — cached RFC 3779 AS identifiers.
    pub(crate) rfc3779_asid: *mut c_void,
    /// `unsigned char sha1_hash[SHA_DIGEST_LENGTH]` — the certificate's SHA-1 fingerprint.
    pub(crate) sha1_hash: [c_uchar; 20],
    /// `X509_CERT_AUX *aux` — the trust/alias/reject suffix (type withheld).
    pub(crate) aux: *mut c_void,
    /// `CRYPTO_RWLOCK *lock` — the lock guarding the extension cache.
    pub(crate) lock: *mut CryptoRwlock,
    /// `volatile int ex_cached` — non-zero once the cache is built.
    pub(crate) ex_cached: c_int,
    /// `ASN1_OCTET_STRING *distinguishing_id` — the authentication id, or NULL.
    pub(crate) distinguishing_id: *mut Asn1String,
    /// `OSSL_LIB_CTX *libctx` — the object's library context.
    pub(crate) libctx: *mut c_void,
    /// `char *propq` — the object's property query, owned. Private: every read goes through
    /// [`X509::propq`] and every write through [`PropqSlot`], so the member-buffer invariant is
    /// enforced at compile time.
    propq: *mut c_char,
}

const _: () = {
    assert!(core::mem::size_of::<AtomicI32>() == core::mem::size_of::<c_int>());
    assert!(core::mem::align_of::<AtomicI32>() == core::mem::align_of::<c_int>());
    assert!(core::mem::size_of::<X509>() == 384);
    assert!(core::mem::offset_of!(X509, cert_info) == 0);
    assert!(core::mem::offset_of!(X509, sig_alg) == 136);
    assert!(core::mem::offset_of!(X509, signature) == 152);
    assert!(core::mem::offset_of!(X509, siginf) == 176);
    assert!(core::mem::offset_of!(X509, references) == 192);
    assert!(core::mem::offset_of!(X509, ex_data) == 200);
    assert!(core::mem::offset_of!(X509, ex_pathlen) == 216);
    assert!(core::mem::offset_of!(X509, ex_pcpathlen) == 224);
    assert!(core::mem::offset_of!(X509, ex_flags) == 232);
    assert!(core::mem::offset_of!(X509, ex_kusage) == 236);
    assert!(core::mem::offset_of!(X509, ex_xkusage) == 240);
    assert!(core::mem::offset_of!(X509, ex_nscert) == 244);
    assert!(core::mem::offset_of!(X509, skid) == 248);
    assert!(core::mem::offset_of!(X509, akid) == 256);
    assert!(core::mem::offset_of!(X509, policy_cache) == 264);
    assert!(core::mem::offset_of!(X509, crldp) == 272);
    assert!(core::mem::offset_of!(X509, altname) == 280);
    assert!(core::mem::offset_of!(X509, nc) == 288);
    assert!(core::mem::offset_of!(X509, rfc3779_addr) == 296);
    assert!(core::mem::offset_of!(X509, rfc3779_asid) == 304);
    assert!(core::mem::offset_of!(X509, sha1_hash) == 312);
    assert!(core::mem::offset_of!(X509, aux) == 336);
    assert!(core::mem::offset_of!(X509, lock) == 344);
    assert!(core::mem::offset_of!(X509, ex_cached) == 352);
    assert!(core::mem::offset_of!(X509, distinguishing_id) == 360);
    assert!(core::mem::offset_of!(X509, libctx) == 368);
    assert!(core::mem::offset_of!(X509, propq) == 376);
};

impl X509 {
    /// The object-owned property-query string (NULL when unset).
    pub(crate) fn propq(&self) -> *const c_char {
        self.propq
    }
}

/// The `X509::propq` member handle.
pub(crate) struct PropqSlot<'a>(CStrSlot<'a>);

impl<'a> PropqSlot<'a> {
    /// Derive the handle from a live object.
    pub(crate) fn of(x: &'a mut X509) -> PropqSlot<'a> {
        // SAFETY: `x` is live; `propq` is private to this module, constructed NULL by the item
        // layer and written only by this handle, so the invariant holds and the `&mut` borrow is
        // exclusive for `'a`.
        PropqSlot(unsafe { CStrSlot::of(&mut x.propq) })
    }

    /// Release any incumbent at the authority's own site and answer the store token.
    pub(crate) fn clear(&mut self, file: SeamFile, line: c_int) -> EmptyCStrSlot<'_> {
        self.0.clear(file, line)
    }
}

// ---------------------------------------------------------------------------------------------
// `X509_STORE` / `X509_STORE_CTX` / `X509_VERIFY_PARAM` / `X509_LOOKUP` closure
//
// These types are named by the SSL artifact's declarations. Cross-links to the
// non-leaf maintenance types (`X509_OBJECT` and the CRL pointer in the callback
// signatures) are erased to `*void`; every erased member was already a pointer,
// so size, alignment and field offsets are the authority's exactly. The typed
// reads live in the module that owns each invariant (`crate::x509::x509_lu`).
// ---------------------------------------------------------------------------------------------

/// `X509_LOOKUP_TYPE` — `include/openssl/x509_vfy.h:62-68`, an `int`-sized enum.
pub type X509_LOOKUP_TYPE = c_int;
/// `X509_LU_NONE` — `include/openssl/x509_vfy.h:64`.
pub const X509_LU_NONE: X509_LOOKUP_TYPE = 0;
/// `X509_LU_X509` — `include/openssl/x509_vfy.h:65`.
pub const X509_LU_X509: X509_LOOKUP_TYPE = 1;
/// `X509_LU_CRL` — `include/openssl/x509_vfy.h:66`.
pub const X509_LU_CRL: X509_LOOKUP_TYPE = 2;

/// `X509_LOOKUP_ctrl_fn` — `include/openssl/x509_vfy.h:540-541`.
pub type X509_LOOKUP_ctrl_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        cmd: c_int,
        argc: *const c_char,
        argl: c_long,
        ret: *mut *mut c_char,
    ) -> c_int,
>;
/// `X509_LOOKUP_ctrl_ex_fn` — `include/openssl/x509_vfy.h:543-545`.
pub type X509_LOOKUP_ctrl_ex_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        cmd: c_int,
        argc: *const c_char,
        argl: c_long,
        ret: *mut *mut c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int,
>;
/// `X509_LOOKUP_get_by_subject_fn` — the `ret` member is an erased `X509_OBJECT *`.
pub type X509_LOOKUP_get_by_subject_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        type_: X509_LOOKUP_TYPE,
        name: *const X509Name,
        ret: *mut c_void,
    ) -> c_int,
>;
/// `X509_LOOKUP_get_by_subject_ex_fn` — the `ret` member is an erased `X509_OBJECT *`.
pub type X509_LOOKUP_get_by_subject_ex_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        type_: X509_LOOKUP_TYPE,
        name: *const X509Name,
        ret: *mut c_void,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int,
>;
/// `X509_LOOKUP_get_by_issuer_serial_fn` — the `ret` member is an erased `X509_OBJECT *`.
pub type X509_LOOKUP_get_by_issuer_serial_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        type_: X509_LOOKUP_TYPE,
        name: *const X509Name,
        serial: *const Asn1String,
        ret: *mut c_void,
    ) -> c_int,
>;
/// `X509_LOOKUP_get_by_fingerprint_fn` — the `ret` member is an erased `X509_OBJECT *`.
pub type X509_LOOKUP_get_by_fingerprint_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        type_: X509_LOOKUP_TYPE,
        bytes: *const c_uchar,
        len: c_int,
        ret: *mut c_void,
    ) -> c_int,
>;
/// `X509_LOOKUP_get_by_alias_fn` — the `ret` member is an erased `X509_OBJECT *`.
pub type X509_LOOKUP_get_by_alias_fn = Option<
    unsafe extern "C" fn(
        ctx: *mut X509Lookup,
        type_: X509_LOOKUP_TYPE,
        str_: *const c_char,
        len: c_int,
        ret: *mut c_void,
    ) -> c_int,
>;

/// `X509_STORE_CTX_verify_fn` — `include/openssl/x509_vfy.h:159`.
pub type X509_STORE_CTX_verify_fn = Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>;
/// `X509_STORE_CTX_verify_cb` — `include/openssl/x509_vfy.h:157`.
pub type X509_STORE_CTX_verify_cb =
    Option<unsafe extern "C" fn(ok: c_int, ctx: *mut c_void) -> c_int>;
/// `X509_STORE_CTX_get_issuer_fn` — `include/openssl/x509_vfy.h:160-161`.
pub type X509_STORE_CTX_get_issuer_fn =
    Option<unsafe extern "C" fn(issuer: *mut *mut X509, ctx: *mut c_void, x: *mut X509) -> c_int>;
/// `X509_STORE_CTX_check_issued_fn` — `include/openssl/x509_vfy.h:162-163`.
pub type X509_STORE_CTX_check_issued_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, x: *mut X509, issuer: *mut X509) -> c_int>;
/// `X509_STORE_CTX_check_revocation_fn` — `include/openssl/x509_vfy.h:164`.
pub type X509_STORE_CTX_check_revocation_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>;
/// `X509_STORE_CTX_get_crl_fn` — the `crl` slot is an erased `X509_CRL **`.
pub type X509_STORE_CTX_get_crl_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, crl: *mut *mut c_void, x: *mut X509) -> c_int>;
/// `X509_STORE_CTX_check_crl_fn` — the `crl` member is an erased `X509_CRL *`.
pub type X509_STORE_CTX_check_crl_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, crl: *mut c_void) -> c_int>;
/// `X509_STORE_CTX_cert_crl_fn` — the `crl` member is an erased `X509_CRL *`.
pub type X509_STORE_CTX_cert_crl_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, crl: *mut c_void, x: *mut X509) -> c_int>;
/// `X509_STORE_CTX_check_policy_fn` — `include/openssl/x509_vfy.h:170`.
pub type X509_STORE_CTX_check_policy_fn = Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>;
/// `X509_STORE_CTX_lookup_certs_fn` — `include/openssl/x509_vfy.h:172-173`.
pub type X509_STORE_CTX_lookup_certs_fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, nm: *const X509Name) -> *mut OpenSslStack>;
/// `X509_STORE_CTX_lookup_crls_fn` — `include/openssl/x509_vfy.h:175-176`.
pub type X509_STORE_CTX_lookup_crls_fn =
    Option<unsafe extern "C" fn(ctx: *const c_void, nm: *const X509Name) -> *mut OpenSslStack>;
/// `X509_STORE_CTX_cleanup_fn` — `include/openssl/x509_vfy.h:177`.
pub type X509_STORE_CTX_cleanup_fn = Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>;

/// `struct X509_VERIFY_PARAM_st` — `X509_VERIFY_PARAM`. Every member is a scalar or a pointer to
/// a leaf type, so the layout is the authority's exactly.
#[repr(C)]
pub struct X509VerifyParam {
    /// `char *name` — the table key, owned (but not released by `X509_VERIFY_PARAM_free`).
    pub(crate) name: *mut c_char,
    /// `time_t check_time`.
    pub(crate) check_time: TimeT,
    /// `uint32_t inh_flags` — the `X509_VP_FLAG_*` word.
    pub(crate) inh_flags: c_uint,
    /// `unsigned long flags` — the `X509_V_FLAG_*` word.
    pub(crate) flags: c_ulong,
    /// `int purpose`.
    pub(crate) purpose: c_int,
    /// `int trust`.
    pub(crate) trust: c_int,
    /// `int depth`.
    pub(crate) depth: c_int,
    /// `int auth_level`.
    pub(crate) auth_level: c_int,
    /// `STACK_OF(ASN1_OBJECT) *policies`.
    pub(crate) policies: *mut OpenSslStack,
    /// `STACK_OF(OPENSSL_STRING) *hosts`.
    pub(crate) hosts: *mut OpenSslStack,
    /// `unsigned int hostflags`.
    pub(crate) hostflags: c_uint,
    /// `char *peername`.
    pub(crate) peername: *mut c_char,
    /// `char *email`.
    pub(crate) email: *mut c_char,
    /// `size_t emaillen`.
    pub(crate) emaillen: usize,
    /// `unsigned char *ip`.
    pub(crate) ip: *mut c_uchar,
    /// `size_t iplen`.
    pub(crate) iplen: usize,
}

const _: () = {
    assert!(core::mem::size_of::<X509VerifyParam>() == 112);
    assert!(core::mem::offset_of!(X509VerifyParam, name) == 0);
    assert!(core::mem::offset_of!(X509VerifyParam, check_time) == 8);
    assert!(core::mem::offset_of!(X509VerifyParam, inh_flags) == 16);
    assert!(core::mem::offset_of!(X509VerifyParam, flags) == 24);
    assert!(core::mem::offset_of!(X509VerifyParam, purpose) == 32);
    assert!(core::mem::offset_of!(X509VerifyParam, trust) == 36);
    assert!(core::mem::offset_of!(X509VerifyParam, depth) == 40);
    assert!(core::mem::offset_of!(X509VerifyParam, auth_level) == 44);
    assert!(core::mem::offset_of!(X509VerifyParam, policies) == 48);
    assert!(core::mem::offset_of!(X509VerifyParam, hosts) == 56);
    assert!(core::mem::offset_of!(X509VerifyParam, hostflags) == 64);
    assert!(core::mem::offset_of!(X509VerifyParam, peername) == 72);
    assert!(core::mem::offset_of!(X509VerifyParam, email) == 80);
    assert!(core::mem::offset_of!(X509VerifyParam, emaillen) == 88);
    assert!(core::mem::offset_of!(X509VerifyParam, ip) == 96);
    assert!(core::mem::offset_of!(X509VerifyParam, iplen) == 104);
};

/// `struct x509_lookup_method_st` — `X509_LOOKUP_METHOD`.
#[repr(C)]
pub struct X509LookupMethod {
    /// `char *name` — the method's name, owned.
    pub(crate) name: *mut c_char,
    /// `int (*new_item)(X509_LOOKUP *ctx)`.
    pub(crate) new_item: Option<unsafe extern "C" fn(ctx: *mut X509Lookup) -> c_int>,
    /// `void (*free)(X509_LOOKUP *ctx)`.
    pub(crate) free: Option<unsafe extern "C" fn(ctx: *mut X509Lookup)>,
    /// `int (*init)(X509_LOOKUP *ctx)`.
    pub(crate) init: Option<unsafe extern "C" fn(ctx: *mut X509Lookup) -> c_int>,
    /// `int (*shutdown)(X509_LOOKUP *ctx)`.
    pub(crate) shutdown: Option<unsafe extern "C" fn(ctx: *mut X509Lookup) -> c_int>,
    /// `int (*ctrl)(...)`.
    pub(crate) ctrl: X509_LOOKUP_ctrl_fn,
    /// `int (*get_by_subject)(...)`.
    pub(crate) get_by_subject: X509_LOOKUP_get_by_subject_fn,
    /// `int (*get_by_issuer_serial)(...)`.
    pub(crate) get_by_issuer_serial: X509_LOOKUP_get_by_issuer_serial_fn,
    /// `int (*get_by_fingerprint)(...)`.
    pub(crate) get_by_fingerprint: X509_LOOKUP_get_by_fingerprint_fn,
    /// `int (*get_by_alias)(...)`.
    pub(crate) get_by_alias: X509_LOOKUP_get_by_alias_fn,
    /// `int (*get_by_subject_ex)(...)`.
    pub(crate) get_by_subject_ex: X509_LOOKUP_get_by_subject_ex_fn,
    /// `int (*ctrl_ex)(...)`.
    pub(crate) ctrl_ex: X509_LOOKUP_ctrl_ex_fn,
}

const _: () = {
    assert!(core::mem::size_of::<X509LookupMethod>() == 96);
    assert!(core::mem::offset_of!(X509LookupMethod, name) == 0);
    assert!(core::mem::offset_of!(X509LookupMethod, new_item) == 8);
    assert!(core::mem::offset_of!(X509LookupMethod, free) == 16);
    assert!(core::mem::offset_of!(X509LookupMethod, init) == 24);
    assert!(core::mem::offset_of!(X509LookupMethod, shutdown) == 32);
    assert!(core::mem::offset_of!(X509LookupMethod, ctrl) == 40);
    assert!(core::mem::offset_of!(X509LookupMethod, get_by_subject) == 48);
    assert!(core::mem::offset_of!(X509LookupMethod, get_by_issuer_serial) == 56);
    assert!(core::mem::offset_of!(X509LookupMethod, get_by_fingerprint) == 64);
    assert!(core::mem::offset_of!(X509LookupMethod, get_by_alias) == 72);
    assert!(core::mem::offset_of!(X509LookupMethod, get_by_subject_ex) == 80);
    assert!(core::mem::offset_of!(X509LookupMethod, ctrl_ex) == 88);
};

/// `struct x509_lookup_st` — `X509_LOOKUP`.
#[repr(C)]
pub struct X509Lookup {
    /// `int init`.
    pub(crate) init: c_int,
    /// `int skip`.
    pub(crate) skip: c_int,
    /// `X509_LOOKUP_METHOD *method`.
    pub(crate) method: *mut X509LookupMethod,
    /// `void *method_data`.
    pub(crate) method_data: *mut c_void,
    /// `X509_STORE *store_ctx`.
    pub(crate) store_ctx: *mut X509Store,
}

const _: () = {
    assert!(core::mem::size_of::<X509Lookup>() == 32);
    assert!(core::mem::offset_of!(X509Lookup, init) == 0);
    assert!(core::mem::offset_of!(X509Lookup, skip) == 4);
    assert!(core::mem::offset_of!(X509Lookup, method) == 8);
    assert!(core::mem::offset_of!(X509Lookup, method_data) == 16);
    assert!(core::mem::offset_of!(X509Lookup, store_ctx) == 24);
};

/// `struct x509_store_st` — `X509_STORE`.
#[repr(C)]
pub struct X509Store {
    /// `int cache`.
    pub(crate) cache: c_int,
    /// `STACK_OF(X509_OBJECT) *objs`.
    pub(crate) objs: *mut OpenSslStack,
    /// `STACK_OF(X509_LOOKUP) *get_cert_methods`.
    pub(crate) get_cert_methods: *mut OpenSslStack,
    /// `X509_VERIFY_PARAM *param`.
    pub(crate) param: *mut X509VerifyParam,
    /// `int (*verify)(X509_STORE_CTX *ctx)`.
    pub(crate) verify: X509_STORE_CTX_verify_fn,
    /// `int (*verify_cb)(int ok, X509_STORE_CTX *ctx)`.
    pub(crate) verify_cb: X509_STORE_CTX_verify_cb,
    /// `int (*get_issuer)(X509 **issuer, X509_STORE_CTX *ctx, X509 *x)`.
    pub(crate) get_issuer: X509_STORE_CTX_get_issuer_fn,
    /// `int (*check_issued)(X509_STORE_CTX *ctx, X509 *x, X509 *issuer)`.
    pub(crate) check_issued: X509_STORE_CTX_check_issued_fn,
    /// `int (*check_revocation)(X509_STORE_CTX *ctx)`.
    pub(crate) check_revocation: X509_STORE_CTX_check_revocation_fn,
    /// `int (*get_crl)(X509_STORE_CTX *ctx, X509_CRL **crl, X509 *x)`.
    pub(crate) get_crl: X509_STORE_CTX_get_crl_fn,
    /// `int (*check_crl)(X509_STORE_CTX *ctx, X509_CRL *crl)`.
    pub(crate) check_crl: X509_STORE_CTX_check_crl_fn,
    /// `int (*cert_crl)(X509_STORE_CTX *ctx, X509_CRL *crl, X509 *x)`.
    pub(crate) cert_crl: X509_STORE_CTX_cert_crl_fn,
    /// `int (*check_policy)(X509_STORE_CTX *ctx)`.
    pub(crate) check_policy: X509_STORE_CTX_check_policy_fn,
    /// `STACK_OF(X509) *(*lookup_certs)(X509_STORE_CTX *ctx, const X509_NAME *nm)`.
    pub(crate) lookup_certs: X509_STORE_CTX_lookup_certs_fn,
    /// `STACK_OF(X509_CRL) *(*lookup_crls)(const X509_STORE_CTX *ctx, const X509_NAME *nm)`.
    pub(crate) lookup_crls: X509_STORE_CTX_lookup_crls_fn,
    /// `int (*cleanup)(X509_STORE_CTX *ctx)`.
    pub(crate) cleanup: X509_STORE_CTX_cleanup_fn,
    /// `CRYPTO_EX_DATA ex_data`.
    pub(crate) ex_data: CryptoExData,
    /// `CRYPTO_REF_COUNT references`.
    pub(crate) references: AtomicI32,
    /// `CRYPTO_RWLOCK *lock`.
    pub(crate) lock: *mut CryptoRwlock,
}

const _: () = {
    assert!(core::mem::size_of::<X509Store>() == 160);
    assert!(core::mem::offset_of!(X509Store, cache) == 0);
    assert!(core::mem::offset_of!(X509Store, objs) == 8);
    assert!(core::mem::offset_of!(X509Store, get_cert_methods) == 16);
    assert!(core::mem::offset_of!(X509Store, param) == 24);
    assert!(core::mem::offset_of!(X509Store, verify) == 32);
    assert!(core::mem::offset_of!(X509Store, verify_cb) == 40);
    assert!(core::mem::offset_of!(X509Store, get_issuer) == 48);
    assert!(core::mem::offset_of!(X509Store, check_issued) == 56);
    assert!(core::mem::offset_of!(X509Store, check_revocation) == 64);
    assert!(core::mem::offset_of!(X509Store, get_crl) == 72);
    assert!(core::mem::offset_of!(X509Store, check_crl) == 80);
    assert!(core::mem::offset_of!(X509Store, cert_crl) == 88);
    assert!(core::mem::offset_of!(X509Store, check_policy) == 96);
    assert!(core::mem::offset_of!(X509Store, lookup_certs) == 104);
    assert!(core::mem::offset_of!(X509Store, lookup_crls) == 112);
    assert!(core::mem::offset_of!(X509Store, cleanup) == 120);
    assert!(core::mem::offset_of!(X509Store, ex_data) == 128);
    assert!(core::mem::offset_of!(X509Store, references) == 144);
    assert!(core::mem::offset_of!(X509Store, lock) == 152);
    assert!(core::mem::align_of::<X509Store>() == 8);
    assert!(core::mem::size_of::<AtomicI32>() == core::mem::size_of::<c_int>());
    assert!(core::mem::align_of::<AtomicI32>() == core::mem::align_of::<c_int>());
};

/// `struct x509_store_ctx_st` — `X509_STORE_CTX`.
#[repr(C)]
pub struct X509StoreCtx {
    /// `X509_STORE *store`.
    pub(crate) store: *mut X509Store,
    /// `X509 *cert`.
    pub(crate) cert: *mut X509,
    /// `STACK_OF(X509) *untrusted`.
    pub(crate) untrusted: *mut OpenSslStack,
    /// `STACK_OF(X509_CRL) *crls`.
    pub(crate) crls: *mut OpenSslStack,
    /// `STACK_OF(OCSP_RESPONSE) *ocsp_resp`.
    pub(crate) ocsp_resp: *mut OpenSslStack,
    /// `X509_VERIFY_PARAM *param` — erased; see `X509StoreCtx`'s typed reads.
    pub(crate) param: *mut c_void,
    /// `void *other_ctx`.
    pub(crate) other_ctx: *mut c_void,
    /// `int (*verify)(X509_STORE_CTX *ctx)`.
    pub(crate) verify: X509_STORE_CTX_verify_fn,
    /// `int (*verify_cb)(int ok, X509_STORE_CTX *ctx)`.
    pub(crate) verify_cb: X509_STORE_CTX_verify_cb,
    /// `int (*get_issuer)(X509 **issuer, X509_STORE_CTX *ctx, X509 *x)`.
    pub(crate) get_issuer: X509_STORE_CTX_get_issuer_fn,
    /// `int (*check_issued)(X509_STORE_CTX *ctx, X509 *x, X509 *issuer)`.
    pub(crate) check_issued: X509_STORE_CTX_check_issued_fn,
    /// `int (*check_revocation)(X509_STORE_CTX *ctx)`.
    pub(crate) check_revocation: X509_STORE_CTX_check_revocation_fn,
    /// `int (*get_crl)(X509_STORE_CTX *ctx, X509_CRL **crl, X509 *x)`.
    pub(crate) get_crl: X509_STORE_CTX_get_crl_fn,
    /// `int (*check_crl)(X509_STORE_CTX *ctx, X509_CRL *crl)`.
    pub(crate) check_crl: X509_STORE_CTX_check_crl_fn,
    /// `int (*cert_crl)(X509_STORE_CTX *ctx, X509_CRL *crl, X509 *x)`.
    pub(crate) cert_crl: X509_STORE_CTX_cert_crl_fn,
    /// `int (*check_policy)(X509_STORE_CTX *ctx)`.
    pub(crate) check_policy: X509_STORE_CTX_check_policy_fn,
    /// `STACK_OF(X509) *(*lookup_certs)(X509_STORE_CTX *ctx, const X509_NAME *nm)`.
    pub(crate) lookup_certs: X509_STORE_CTX_lookup_certs_fn,
    /// `STACK_OF(X509_CRL) *(*lookup_crls)(const X509_STORE_CTX *ctx, const X509_NAME *nm)`.
    pub(crate) lookup_crls: X509_STORE_CTX_lookup_crls_fn,
    /// `int (*cleanup)(X509_STORE_CTX *ctx)`.
    pub(crate) cleanup: X509_STORE_CTX_cleanup_fn,
    /// `int valid`.
    pub(crate) valid: c_int,
    /// `int num_untrusted`.
    pub(crate) num_untrusted: c_int,
    /// `STACK_OF(X509) *chain`.
    pub(crate) chain: *mut OpenSslStack,
    /// `X509_POLICY_TREE *tree`.
    pub(crate) tree: *mut c_void,
    /// `int explicit_policy`.
    pub(crate) explicit_policy: c_int,
    /// `int error_depth`.
    pub(crate) error_depth: c_int,
    /// `int error`.
    pub(crate) error: c_int,
    /// `X509 *current_cert`.
    pub(crate) current_cert: *mut X509,
    /// `X509 *current_issuer`.
    pub(crate) current_issuer: *mut X509,
    /// `X509_CRL *current_crl` — erased; typed access is `current_crl()` in `x509_lu`.
    pub(crate) current_crl: *mut c_void,
    /// `int current_crl_score`.
    pub(crate) current_crl_score: c_int,
    /// `unsigned int current_reasons`.
    pub(crate) current_reasons: c_uint,
    /// `X509_STORE_CTX *parent`.
    pub(crate) parent: *mut X509StoreCtx,
    /// `CRYPTO_EX_DATA ex_data`.
    pub(crate) ex_data: CryptoExData,
    /// `SSL_DANE *dane`.
    pub(crate) dane: *mut c_void,
    /// `int bare_ta_signed`.
    pub(crate) bare_ta_signed: c_int,
    /// `EVP_PKEY *rpk`.
    pub(crate) rpk: *mut EvpPkey,
    /// `OSSL_LIB_CTX *libctx`.
    pub(crate) libctx: *mut c_void,
    /// `char *propq` — private; reads through [`X509StoreCtx::propq`], writes through
    /// [`StoreCtxPropqSlot`].
    propq: *mut c_char,
}

const _: () = {
    assert!(core::mem::size_of::<X509StoreCtx>() == 288);
    assert!(core::mem::offset_of!(X509StoreCtx, store) == 0);
    assert!(core::mem::offset_of!(X509StoreCtx, cert) == 8);
    assert!(core::mem::offset_of!(X509StoreCtx, untrusted) == 16);
    assert!(core::mem::offset_of!(X509StoreCtx, crls) == 24);
    assert!(core::mem::offset_of!(X509StoreCtx, ocsp_resp) == 32);
    assert!(core::mem::offset_of!(X509StoreCtx, param) == 40);
    assert!(core::mem::offset_of!(X509StoreCtx, other_ctx) == 48);
    assert!(core::mem::offset_of!(X509StoreCtx, verify) == 56);
    assert!(core::mem::offset_of!(X509StoreCtx, verify_cb) == 64);
    assert!(core::mem::offset_of!(X509StoreCtx, get_issuer) == 72);
    assert!(core::mem::offset_of!(X509StoreCtx, check_issued) == 80);
    assert!(core::mem::offset_of!(X509StoreCtx, check_revocation) == 88);
    assert!(core::mem::offset_of!(X509StoreCtx, get_crl) == 96);
    assert!(core::mem::offset_of!(X509StoreCtx, check_crl) == 104);
    assert!(core::mem::offset_of!(X509StoreCtx, cert_crl) == 112);
    assert!(core::mem::offset_of!(X509StoreCtx, check_policy) == 120);
    assert!(core::mem::offset_of!(X509StoreCtx, lookup_certs) == 128);
    assert!(core::mem::offset_of!(X509StoreCtx, lookup_crls) == 136);
    assert!(core::mem::offset_of!(X509StoreCtx, cleanup) == 144);
    assert!(core::mem::offset_of!(X509StoreCtx, valid) == 152);
    assert!(core::mem::offset_of!(X509StoreCtx, num_untrusted) == 156);
    assert!(core::mem::offset_of!(X509StoreCtx, chain) == 160);
    assert!(core::mem::offset_of!(X509StoreCtx, tree) == 168);
    assert!(core::mem::offset_of!(X509StoreCtx, explicit_policy) == 176);
    assert!(core::mem::offset_of!(X509StoreCtx, error_depth) == 180);
    assert!(core::mem::offset_of!(X509StoreCtx, error) == 184);
    assert!(core::mem::offset_of!(X509StoreCtx, current_cert) == 192);
    assert!(core::mem::offset_of!(X509StoreCtx, current_issuer) == 200);
    assert!(core::mem::offset_of!(X509StoreCtx, current_crl) == 208);
    assert!(core::mem::offset_of!(X509StoreCtx, current_crl_score) == 216);
    assert!(core::mem::offset_of!(X509StoreCtx, current_reasons) == 220);
    assert!(core::mem::offset_of!(X509StoreCtx, parent) == 224);
    assert!(core::mem::offset_of!(X509StoreCtx, ex_data) == 232);
    assert!(core::mem::offset_of!(X509StoreCtx, dane) == 248);
    assert!(core::mem::offset_of!(X509StoreCtx, bare_ta_signed) == 256);
    assert!(core::mem::offset_of!(X509StoreCtx, rpk) == 264);
    assert!(core::mem::offset_of!(X509StoreCtx, libctx) == 272);
    assert!(core::mem::offset_of!(X509StoreCtx, propq) == 280);
};

impl X509StoreCtx {
    /// The object-owned property-query string (NULL when unset) — the authoritative read.
    pub(crate) fn propq(&self) -> *const c_char {
        self.propq
    }
}

/// The `X509StoreCtx::propq` member handle (the `X509StoreCtx` analogue of [`PropqSlot`]).
pub(crate) struct StoreCtxPropqSlot<'a>(CStrSlot<'a>);

impl<'a> StoreCtxPropqSlot<'a> {
    /// Derive the handle from a live object.
    pub(crate) fn of(x: &'a mut X509StoreCtx) -> StoreCtxPropqSlot<'a> {
        // SAFETY: `x` is live; `propq` is private to this module, constructed NULL by the zeroing
        // allocation and written only by this handle, so the invariant holds and the `&mut`
        // borrow is exclusive for `'a`.
        StoreCtxPropqSlot(unsafe { CStrSlot::of(&mut x.propq) })
    }

    /// Release any incumbent at the authority's own site and answer the store token.
    pub(crate) fn clear(&mut self, file: SeamFile, line: c_int) -> EmptyCStrSlot<'_> {
        self.0.clear(file, line)
    }

    /// Assert that the freshly zeroed field is empty and answer the store token.
    ///
    /// # Safety
    /// The caller establishes that `x.propq` is currently NULL.
    pub(crate) unsafe fn assume_empty(self) -> EmptyCStrSlot<'a> {
        // SAFETY: the caller establishes the field is NULL.
        unsafe { self.0.assume_empty() }
    }
}
