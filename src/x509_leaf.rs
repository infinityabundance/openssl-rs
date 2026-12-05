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

use core::ffi::{c_char, c_int, c_uchar, c_ulong, c_void};

use crate::asn1_leaf::Asn1String;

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
