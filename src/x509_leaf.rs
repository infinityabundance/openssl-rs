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

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use core::sync::atomic::AtomicI32;

use crate::asn1_leaf::{Asn1String, Asn1Type};
use crate::evp_leaf::{CryptoExData, OpenSslStack};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::member_slot::{CStrSlot, EmptyCStrSlot};
use crate::runtime::thread::CryptoRwlock;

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
