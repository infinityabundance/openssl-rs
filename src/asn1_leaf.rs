//! `ASN1_STRING` and `ASN1_TEMPLATE` — dependency-free ASN.1 layout types.
//!
//! Both are plain `#[repr(C)]` data: scalar fields and raw pointers, with no
//! methods and no crate dependency beyond `core::ffi`. They live here, rather
//! than in `crate::asn1::layout`, so an artifact that only needs to name a
//! template or a string layout — the SSL artifact builds a static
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
