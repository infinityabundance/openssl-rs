//! `ASN1_STRING`, `ASN1_TEMPLATE` and `ASN1_ITEM` — dependency-free ASN.1
//! layout types, plus the handful of dependency-free constants that consumers
//! named here need.
//!
//! The types are plain `#[repr(C)]` data: scalar fields and raw pointers, with no
//! methods and no crate dependency beyond `core::ffi`. They live here, rather
//! than in `crate::asn1::layout`, so an artifact that only needs to name a
//! template, a string layout or an item — the SSL artifact builds a static
//! `[Asn1Template; 26]` and reads `Asn1String` fields directly — does not
//! thereby depend on the ASN.1 tree for those definitions.
//!
//! The types stay reachable through the re-export in `crate::asn1::layout`, so
//! every established `crate::asn1::layout::{Asn1String,Asn1Template}` path keeps
//! working. The layout is still the ABI of the installed `asn1.h`/`asn1t.h`
//! structures: moving the definition changes no field order, size or offset.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void};

/// `ASN1_STRING` — the one string type every other string type is.
///
/// ```text
/// struct asn1_string_st {
///     int length;
///     int type;
///     unsigned char *data;   /* length bytes, which may include NULs */
///     long flags;            /* type-dependent; BIT_STRING's unused bits */
/// };
/// ```
///
/// `data` is owned by the structure and released by `ASN1_STRING_free`, except
/// when `ASN1_STRING_FLAG_EMBED` is set — that flag means `data` points into
/// memory the structure does not own, and it is how the authority avoids a copy in
/// several places.
#[repr(C)]
pub struct Asn1String {
    /// Number of bytes at `data`. Never negative.
    pub(crate) length: c_int,
    /// `V_ASN1_*`, or one of the `V_ASN1_NEG_*` values for the signed types.
    pub(crate) type_: c_int,
    /// The content octets, or null when `length` is 0.
    pub(crate) data: *mut c_uchar,
    /// `ASN1_STRING_FLAG_*` plus, for a bit string, the unused-bit count in the
    /// low three bits.
    pub(crate) flags: c_long,
}

/// `ASN1_TEMPLATE` — one field of a `SEQUENCE`/`CHOICE` template.
///
/// `item` is declared as a pointer to `ASN1_ITEM_EXP`, which is
/// `const ASN1_ITEM *ASN1_ITEM_EXP(void)` — a *function* returning the item. For
/// an `ANY DEFINED BY` field the same slot holds an `ASN1_ADB` cast to the same
/// type, and the `ASN1_TFLG_ADB_*` bits in `flags` say which reading is correct.
/// It is modelled untyped for that reason.
#[repr(C)]
pub struct Asn1Template {
    /// `ASN1_TFLG_*`.
    pub(crate) flags: c_ulong,
    /// The tag number, meaningful only when `ASN1_TFLG_TAG_MASK` is set.
    pub(crate) tag: c_long,
    /// `offsetof(stname, field)`.
    pub(crate) offset: c_ulong,
    /// The field's name, or null.
    pub(crate) field_name: *const c_char,
    /// The field's `ASN1_ITEM_EXP`, or an `ASN1_ADB`.
    pub(crate) item: *mut c_void,
}

// SAFETY: an `Asn1Template` the crate builds is a `static` compiled from
// constants, its fields are scalars and raw pointers, and no interior mutability
// is reachable through a shared reference. It is declared separately from
// `Asn1Item` because the two are distinct types rather than one containing the
// other: an item points at a *function* that answers a template, so the template
// has to be shareable on its own for the item's `static` initialiser to be valid.
unsafe impl Sync for Asn1Template {}

/// `ASN1_ITEM` — a type's template.
///
/// ```text
/// struct ASN1_ITEM_st {
///     char itype;                      /* ASN1_ITYPE_* */
///     long utype;                      /* the underlying V_ASN1_* */
///     const ASN1_TEMPLATE *templates;   /* fields, for SEQUENCE and CHOICE */
///     long tcount;                     /* how many */
///     const void *funcs;               /* AUX*, PRIMITIVE_FUNCS* or EXTERN_FUNCS* */
///     long size;                       /* sizeof the structure, usually */
///     const char *sname;               /* the type's name */
/// };
/// ```
///
/// The most observable structure in the stratum: `X_it()` returns a pointer to a
/// *function-local static*, so two calls compare equal, the fields are readable
/// through that pointer, and `ASN1_item_i2d` on a caller-built template of this
/// exact shape is how a third-party structure gets DER-encoded.
#[repr(C)]
pub struct Asn1Item {
    /// `ASN1_ITYPE_*`.
    pub(crate) itype: c_char,
    /// The underlying `V_ASN1_*`, or a mask of them for `MSTRING`.
    pub(crate) utype: c_long,
    /// The template array, for `SEQUENCE` and `CHOICE`.
    pub(crate) templates: *const Asn1Template,
    /// Number of entries in `templates`.
    pub(crate) tcount: c_long,
    /// `ASN1_AUX *`, `ASN1_PRIMITIVE_FUNCS *` or `ASN1_EXTERN_FUNCS *`.
    pub(crate) funcs: *const c_void,
    /// `sizeof` the described structure; the selector offset for `CHOICE`.
    pub(crate) size: c_long,
    /// The item's name, as the constructing macro spelled it.
    pub(crate) sname: *const c_char,
}

// SAFETY: an `Asn1Item` the crate builds is a `static` compiled from constants —
// every field is written once by the loader and never again — so sharing
// `&Asn1Item` across threads exposes no data race. The fields are scalars and raw
// pointers, with no interior mutability reachable through the reference, which is
// why the automatic impl is absent and why asserting it is sound. A caller can
// build one on its own stack and hand it to the `ASN1_item_*` entry points; that
// value is the caller's to synchronise, exactly as it is in C.
unsafe impl Sync for Asn1Item {}

/// `ASN1_TYPE` — the type/value pair `ANY` is.
#[repr(C)]
pub struct Asn1Type {
    /// `V_ASN1_*`; `V_ASN1_NULL` with a null `value` is the valid null.
    pub(crate) type_: c_int,
    /// The payload, read through [`Asn1TypeValue`].
    pub(crate) value: Asn1TypeValue,
}

/// The `ASN1_TYPE` union. See [`Asn1Type`].
#[repr(C)]
pub union Asn1TypeValue {
    /// Any of the pointer members of the authority's union.
    pub(crate) ptr: *mut c_void,
    /// The `ASN1_BOOLEAN` member, an `int` in the union's first four bytes.
    pub(crate) boolean: c_int,
}

// ---------------------------------------------------------------------------
// `ASN1_ITYPE_*` and `V_ASN1_*` values the SSL session template needs.
// ---------------------------------------------------------------------------

/// A `SEQUENCE`: `templates` is the field list.
pub(crate) const ASN1_ITYPE_SEQUENCE: c_char = 0x1;

/// `data` points at memory this structure does not own.
pub(crate) const ASN1_STRING_FLAG_EMBED: c_long = 0x080;

/// `OCTET STRING`.
pub(crate) const V_ASN1_OCTET_STRING: c_int = 4;

/// `SEQUENCE`.
pub(crate) const V_ASN1_SEQUENCE: c_int = 16;

// ---------------------------------------------------------------------------
// Encoding and name-print values the SSL artifact needs.
// ---------------------------------------------------------------------------

/// `MBSTRING_UTF8` — UTF-8 input, i.e. `MBSTRING_FLAG`.
pub(crate) const MBSTRING_UTF8: c_int = 0x1000;

/// `XN_FLAG_ONELINE` — the one-line `X509_NAME_print_ex` spelling:
/// `ASN1_STRFLGS_RFC2253 | ASN1_STRFLGS_ESC_QUOTE | XN_FLAG_SEP_CPLUS_SPC |
/// XN_FLAG_SPC_EQ | XN_FLAG_FN_SN`.
pub(crate) const XN_FLAG_ONELINE: c_ulong = 0x317 | 0x8 | (2 << 16) | (1 << 23);
