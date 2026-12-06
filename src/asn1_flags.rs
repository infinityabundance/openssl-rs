//! `ASN1_TFLG_*` — the per-field `ASN1_TEMPLATE` flag bits, as a leaf module.
//!
//! These are the authority's `asn1t.h` values, transcribed exactly. They live
//! here, rather than in `crate::asn1::layout`, so an artifact that only needs to
//! name a flag (the SSL artifact names `OPTIONAL`, `EXPLICIT` and `EMBED` when it
//! builds its templates) does not thereby depend on the ASN.1 tree.
//!
//! The module has no crate dependencies and no state: its only import is
//! `core::ffi::c_ulong` for the constants' type. The values stay materialised by
//! the `ABI-CONSTANTS` court via the re-export in `crate::asn1::layout`.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_ulong;

// ---------------------------------------------------------------------------
// `ASN1_TFLG_*` — per-field template flags.
// ---------------------------------------------------------------------------

/// The field may be absent.
pub const ASN1_TFLG_OPTIONAL: c_ulong = 0x1;
/// The field is a `SET OF`.
pub const ASN1_TFLG_SET_OF: c_ulong = 0x1 << 1;
/// The field is a `SEQUENCE OF`.
pub const ASN1_TFLG_SEQUENCE_OF: c_ulong = 0x2 << 1;
/// Mask of the two "of" kinds.
pub const ASN1_TFLG_SK_MASK: c_ulong = 0x3 << 1;
/// Implicit tagging: the underlying tag is replaced.
pub const ASN1_TFLG_IMPTAG: c_ulong = 0x1 << 3;
/// Explicit tagging: the underlying type is wrapped in a constructed one.
pub const ASN1_TFLG_EXPTAG: c_ulong = 0x2 << 3;
/// Mask of the two tagging kinds.
pub const ASN1_TFLG_TAG_MASK: c_ulong = 0x3 << 3;
/// Universal tag class.
pub const ASN1_TFLG_UNIVERSAL: c_ulong = 0x0 << 6;
/// Application tag class.
pub const ASN1_TFLG_APPLICATION: c_ulong = 0x1 << 6;
/// Context-specific tag class.
pub const ASN1_TFLG_CONTEXT: c_ulong = 0x2 << 6;
/// Private tag class.
pub const ASN1_TFLG_PRIVATE: c_ulong = 0x3 << 6;
/// Mask of the tag class bits.
pub const ASN1_TFLG_TAG_CLASS: c_ulong = 0x3 << 6;
/// Mask of the `ANY DEFINED BY` bits.
pub const ASN1_TFLG_ADB_MASK: c_ulong = 0x3 << 8;
/// The selector is an OID; `item` is an `ASN1_ADB`.
pub const ASN1_TFLG_ADB_OID: c_ulong = 0x1 << 8;
/// The selector is an integer; `item` is an `ASN1_ADB`.
pub const ASN1_TFLG_ADB_INT: c_ulong = 0x1 << 9;
/// Encode with indefinite length when required.
pub const ASN1_TFLG_NDEF: c_ulong = 0x1 << 11;
/// The field is embedded in the structure rather than pointed at.
pub const ASN1_TFLG_EMBED: c_ulong = 0x1 << 12;
/// Context-specific implicit tagging, as the macros spell it.
pub const ASN1_TFLG_IMPLICIT: c_ulong = ASN1_TFLG_IMPTAG | ASN1_TFLG_CONTEXT;
/// Context-specific explicit tagging, as the macros spell it.
pub const ASN1_TFLG_EXPLICIT: c_ulong = ASN1_TFLG_EXPTAG | ASN1_TFLG_CONTEXT;
