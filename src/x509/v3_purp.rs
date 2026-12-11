//! `crypto/x509/v3_purp.c` — the certificate purpose table and the X.509 extension cache. Phase
//! 10.14, landed whole.
//!
//! `crypto/x509/v3_purp.c` is 1,147 lines. **This module transcribes all thirty-one
//! externally-linked functions and their nineteen translation-unit-local helpers, with nothing
//! withheld.** The unit's centre of gravity is [`ossl_x509v3_cache_extensions`] (`:440-679`), the
//! function `X509_self_signed` (`x509_vfy.c`, 10.14.12) and the [`X509_cmp`](crate::x509::x509_cmp)
//! family wait on: every one of its callees is landed, so it lands rather than being withheld.
//!
//! * The purpose table lands: [`XSTANDARD`] (`xstandard[]`, `:46-70`) with its ten rows, the
//!   dynamic [`XPTABLE`] (`:75`), [`xp_cmp`] (`:77-80`), [`X509_check_purpose`] (`:88-103`),
//!   [`X509_PURPOSE_set`] (`:106-114`), the six `X509_PURPOSE_get*` accessors (`:116-170`,
//!   `:281-299`), [`X509_PURPOSE_add`] (`:176-260`), `xptable_free` (`:262-273`, its body now the
//!   `CtxDestroy` implementation for [`X509Purpose`]) and [`X509_PURPOSE_cleanup`] (`:275-279`).
//! * The extension-support search lands: [`X509_supported_extension`] (`:309-346`) over the
//!   sorted `supported_nids[]` (`:318-336`), with the generated `OBJ_bsearch_nid` collapsed into
//!   [`obj_bsearch_nid`] over [`nid_cmp`].
//! * The cache lands entire: [`setup_dp`] (`:349-388`), [`setup_crldp`] (`:391-406`),
//!   [`check_sig_alg_match`] (`:409-423`) and [`ossl_x509v3_cache_extensions`] (`:440-679`).
//! * The purpose checks land: [`check_ca`] (`:693-717`), the two proxy setters (`:719-730`),
//!   [`X509_check_ca`] (`:732-739`) and the eleven `check_purpose_*`/`purpose_smime`
//!   callbacks (`:742-975`).
//! * The issuer surface lands: [`X509_check_issued`] (`:990-997`), [`ossl_x509_likely_issued`]
//!   (`:1000-1020`), [`ossl_x509_signing_allowed`] (`:1029-1038`) and [`X509_check_akid`]
//!   (`:1040-1074`).
//! * The cache accessors land: [`X509_get_extension_flags`] (`:1076-1081`), the two usage
//!   getters (`:1083-1097`), the four `X509_get0_*` identifiers (`:1099-1129`) and the two
//!   path-length getters (`:1131-1147`).
//!
//! ## Why nothing is withheld
//!
//! The 10.14.5 landing of `crypto/x509/x509_ext.c` removed four of the six names
//! `ossl_x509v3_cache_extensions` was measured to need (`X509_get_ext`/`_by_NID`/`_count`/
//! `_get_ext_d2i`); the other two are [`ossl_x509_init_sig_info`](crate::x509::x509_set) and
//! [`DIST_POINT_set_dpname`](crate::x509::v3_crld), both already landed. The type layer the cache
//! touches is landed too — [`BasicConstraints`] (`v3_bcons.rs`), [`ProxyCertInfoExtension`]
//! (`v3_pcia.rs`), [`DistPoint`] (`v3_crld.rs`), [`GeneralName`] (`v3_genn.rs`) and
//! [`AuthorityKeyid`] (`v3_akeya.rs`) — and the `X509` struct already models `skid`, `akid`,
//! `crldp`, `altname`, `nc`, `rfc3779_addr` and `rfc3779_asid`. The `X509_STORE_CTX`-shaped names
//! this file never had (`X509_verify_cert` lives in `x509_vfy.c`) are not in the unit.
//!
//! ## Local raise sites
//!
//! `crypto/x509/v3_purp.c` is **not** in `gen_err_raise_sites.py`'s `COVERED_FILES`, so its eleven
//! coordinates are **declared locally** in the `err_sites::ErrSite` shape (as `v3_asid.rs` does),
//! with the reason values read from the authority's `err.h.in`/`x509err.h`/`x509v3err.h` rather
//! than typed from memory: `X509_PURPOSE_set`'s invalid-purpose (`:109`), six in
//! `X509_PURPOSE_add` (`:185`/`:189`/`:202`/`:212`/`:241`/`:245`), `setup_dp`'s invalid
//! distribution point (`:355`) and the three cache refusals (`:484`/`:525`/`:677`). The two
//! composite reasons come from `err.h.in`: `ERR_R_PASSED_INVALID_ARGUMENT` = `262 | ERR_RFLAG_COMMON`
//! (`:360`) and `ERR_R_CRYPTO_LIB` = `ERR_LIB_CRYPTO | ERR_RFLAG_COMMON` (`:330`), with
//! `ERR_RFLAG_COMMON` = `0x2 << 18` (`:241`) and `ERR_LIB_CRYPTO` = 15 (`:89`).
//!
//! ## The two composite-value conventions
//!
//! `x->ex_kusage`/`ex_nscert` pack a DER bit string's first two octets little-endian
//! (`:517-519`, `:578-581`), and `dp->dp_reasons` masks the result down to `CRLDP_ALL_REASONS`
//! (`:363`). `X509_PURPOSE_get_by_id` answers the standard table index directly for the ten
//! reserved ids and otherwise binary-searches the dynamic table (`:161-170`), so a dynamic row's
//! index is offset by `X509_PURPOSE_COUNT`.
//!
//! SPDX-License-Identifier: Apache-2.0

#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void, CStr};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::asn1::layout::{Asn1String, V_ASN1_NEG_INTEGER};
use crate::asn1::prim::{ASN1_INTEGER_cmp, ASN1_INTEGER_get, ASN1_OBJECT_free};
use crate::asn1::string::{ASN1_BIT_STRING_free, ASN1_OCTET_STRING_cmp, ASN1_OCTET_STRING_free};
use crate::crypto_abi::{CRYPTO_free, CRYPTO_malloc, CRYPTO_strdup};
use crate::evp::legacy_sha::EVP_sha1;
use crate::evp::pkey::{EVP_PKEY_is_a, EvpPkey};
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx};
use crate::runtime::bio::sys::strcmp;
use crate::runtime::err::err_reasons::{
    X509V3_R_EMPTY_KEY_USAGE, X509V3_R_INVALID_CERTIFICATE, X509V3_R_INVALID_PURPOSE,
    X509V3_R_NEGATIVE_PATHLEN, X509V3_R_PURPOSE_NOT_UNIQUE, X509_R_INVALID_DISTPOINT,
};
use crate::runtime::err::err_sites::ErrSite;
use crate::runtime::err::{raise_site, ERR_pop_to_mark, ERR_set_mark};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::obj::{
    Asn1Object, NID_OCSP_sign, NID_anyExtendedKeyUsage, NID_authority_key_identifier,
    NID_basic_constraints, NID_certificate_policies, NID_client_auth, NID_code_sign,
    NID_crl_distribution_points, NID_dvcs, NID_email_protect, NID_ext_key_usage, NID_freshest_crl,
    NID_id_pkix_OCSP_noCheck, NID_inhibit_any_policy, NID_issuer_alt_name, NID_key_usage,
    NID_ms_sgc, NID_name_constraints, NID_netscape_cert_type, NID_ns_sgc, NID_policy_constraints,
    NID_policy_mappings, NID_proxyCertInfo, NID_rsassaPss, NID_sbgp_autonomousSysNum,
    NID_sbgp_ipAddrBlock, NID_server_auth, NID_subject_alt_name, NID_subject_key_identifier,
    NID_time_stamp, NID_undef, OBJ_bsearch_, OBJ_find_sigid_algs, OBJ_nid2sn, OBJ_obj2nid,
};
use crate::runtime::owned_str::OwnedStr;
use crate::runtime::stack::{
    OPENSSL_sk_find, OPENSSL_sk_new, OPENSSL_sk_num, OPENSSL_sk_pop_free, OPENSSL_sk_push,
    OPENSSL_sk_set, OPENSSL_sk_value, OpenSslStack,
};
use crate::runtime::thread::{CRYPTO_THREAD_unlock, CRYPTO_THREAD_write_lock};
use crate::x509::v3_addr::{IPAddressFamily_free, IpAddressFamily};
use crate::x509::v3_akeya::{AUTHORITY_KEYID_free, AuthorityKeyid};
use crate::x509::v3_asid::{ASIdentifiers_free, AsIdentifiers};
use crate::x509::v3_bcons::{BASIC_CONSTRAINTS_free, BasicConstraints};
use crate::x509::v3_crld::{ossl_dist_point_name_full, DIST_POINT_free, DistPoint};
use crate::x509::v3_genn::{GENERAL_NAMES_free, GeneralName, GEN_DIRNAME};
use crate::x509::v3_ncons::{NAME_CONSTRAINTS_free, NameConstraints};
use crate::x509::v3_pcia::{PROXY_CERT_INFO_EXTENSION_free, ProxyCertInfoExtension};
use crate::x509::x509_cmp::{
    X509_NAME_cmp, X509_get0_pubkey, X509_get0_serialNumber, X509_get_issuer_name,
    X509_get_subject_name,
};
use crate::x509::x509_ext::{
    X509_get_ext, X509_get_ext_by_NID, X509_get_ext_count, X509_get_ext_d2i,
};
use crate::x509::x509_set::{ossl_x509_init_sig_info, X509_get_version};
use crate::x509::x509_v3::{X509_EXTENSION_get_critical, X509_EXTENSION_get_object};
use crate::x509::x_all::X509_digest;
use crate::x509::x_exten::X509Extension;
use crate::x509::x_name::X509Name;
use crate::x509::x_x509::X509;

// ---------------------------------------------------------------------------------------------
// Local raise coordinates — see the module doc.
// ---------------------------------------------------------------------------------------------

/// `ERR_LIB_X509` — `include/openssl/err.h.in:85`.
const ERR_LIB_X509: c_int = 11;
/// `ERR_LIB_X509V3` — `include/openssl/err.h.in:99`.
const ERR_LIB_X509V3: c_int = 34;
/// `ERR_R_CRYPTO_LIB` — `include/openssl/err.h.in:330`, `ERR_LIB_CRYPTO | ERR_RFLAG_COMMON`
/// (`15 | 0x80000`).
const ERR_R_CRYPTO_LIB: c_int = 524303;
/// `ERR_R_PASSED_INVALID_ARGUMENT` — `include/openssl/err.h.in:360`, `262 | ERR_RFLAG_COMMON`.
const ERR_R_PASSED_INVALID_ARGUMENT: c_int = 524550;

/// One `v3_purp.c` raise coordinate, declared locally (see the module doc).
const fn v3_purp_site(line: c_int, func: &'static CStr, lib: c_int, reason: c_int) -> ErrSite {
    ErrSite {
        file: c"../../src/openssl-3.6.4/crypto/x509/v3_purp.c",
        line,
        func,
        lib,
        reason,
        dynamic_reason: false,
    }
}

/// `X509_PURPOSE_set`'s invalid purpose at `v3_purp.c:109`.
const V3_PURP_109: ErrSite = v3_purp_site(
    109,
    c"X509_PURPOSE_set",
    ERR_LIB_X509V3,
    X509V3_R_INVALID_PURPOSE,
);
/// `X509_PURPOSE_add`'s `id < X509_PURPOSE_MIN` at `v3_purp.c:185`.
const V3_PURP_185: ErrSite = v3_purp_site(
    185,
    c"X509_PURPOSE_add",
    ERR_LIB_X509V3,
    X509V3_R_INVALID_PURPOSE,
);
/// `X509_PURPOSE_add`'s NULL/malformed argument at `v3_purp.c:189`.
const V3_PURP_189: ErrSite = v3_purp_site(
    189,
    c"X509_PURPOSE_add",
    ERR_LIB_X509,
    ERR_R_PASSED_INVALID_ARGUMENT,
);
/// `X509_PURPOSE_add`'s already-taken id for a new entry at `v3_purp.c:202`.
const V3_PURP_202: ErrSite = v3_purp_site(
    202,
    c"X509_PURPOSE_add",
    ERR_LIB_X509V3,
    X509V3_R_PURPOSE_NOT_UNIQUE,
);
/// `X509_PURPOSE_add`'s already-taken id on an id change at `v3_purp.c:212`.
const V3_PURP_212: ErrSite = v3_purp_site(
    212,
    c"X509_PURPOSE_add",
    ERR_LIB_X509V3,
    X509V3_R_PURPOSE_NOT_UNIQUE,
);
/// `X509_PURPOSE_add`'s failed `sk_X509_PURPOSE_new` at `v3_purp.c:241`.
const V3_PURP_241: ErrSite =
    v3_purp_site(241, c"X509_PURPOSE_add", ERR_LIB_X509V3, ERR_R_CRYPTO_LIB);
/// `X509_PURPOSE_add`'s failed `sk_X509_PURPOSE_push` at `v3_purp.c:245`.
const V3_PURP_245: ErrSite =
    v3_purp_site(245, c"X509_PURPOSE_add", ERR_LIB_X509V3, ERR_R_CRYPTO_LIB);
/// `setup_dp`'s distribution point with neither a name nor an issuer at `v3_purp.c:355`.
const V3_PURP_355: ErrSite = v3_purp_site(355, c"setup_dp", ERR_LIB_X509, X509_R_INVALID_DISTPOINT);
/// `ossl_x509v3_cache_extensions`' negative basic-constraints path length at `v3_purp.c:484`.
const V3_PURP_484: ErrSite = v3_purp_site(
    484,
    c"ossl_x509v3_cache_extensions",
    ERR_LIB_X509V3,
    X509V3_R_NEGATIVE_PATHLEN,
);
/// `ossl_x509v3_cache_extensions`' empty key usage at `v3_purp.c:525`.
const V3_PURP_525: ErrSite = v3_purp_site(
    525,
    c"ossl_x509v3_cache_extensions",
    ERR_LIB_X509V3,
    X509V3_R_EMPTY_KEY_USAGE,
);
/// `ossl_x509v3_cache_extensions`' invalid certificate at `v3_purp.c:677`.
const V3_PURP_677: ErrSite = v3_purp_site(
    677,
    c"ossl_x509v3_cache_extensions",
    ERR_LIB_X509V3,
    X509V3_R_INVALID_CERTIFICATE,
);

// ---------------------------------------------------------------------------------------------
// Constants — `include/openssl/x509v3.h`, `include/openssl/x509.h`, `include/openssl/x509_vfy.h`.
// ---------------------------------------------------------------------------------------------

/// `X509_VERSION_1` — `include/openssl/x509.h:845`.
const X509_VERSION_1: c_long = 0;

/// `CRLDP_ALL_REASONS` — `include/openssl/x509v3.h:316`.
const CRLDP_ALL_REASONS: c_int = 0x807f;

/// `EXFLAG_BCONS` — `include/openssl/x509v3.h:668`.
const EXFLAG_BCONS: c_uint = 0x1;
/// `EXFLAG_KUSAGE` — `include/openssl/x509v3.h:669`.
const EXFLAG_KUSAGE: c_uint = 0x2;
/// `EXFLAG_XKUSAGE` — `include/openssl/x509v3.h:670`.
const EXFLAG_XKUSAGE: c_uint = 0x4;
/// `EXFLAG_NSCERT` — `include/openssl/x509v3.h:671`.
const EXFLAG_NSCERT: c_uint = 0x8;
/// `EXFLAG_CA` — `include/openssl/x509v3.h:673`.
const EXFLAG_CA: c_uint = 0x10;
/// `EXFLAG_SI` — `include/openssl/x509v3.h:674`.
const EXFLAG_SI: c_uint = 0x20;
/// `EXFLAG_V1` — `include/openssl/x509v3.h:675`.
const EXFLAG_V1: c_uint = 0x40;
/// `EXFLAG_INVALID` — `include/openssl/x509v3.h:676`.
const EXFLAG_INVALID: c_uint = 0x80;
/// `EXFLAG_SET` — `include/openssl/x509v3.h:678`.
const EXFLAG_SET: c_uint = 0x100;
/// `EXFLAG_CRITICAL` — `include/openssl/x509v3.h:679`.
const EXFLAG_CRITICAL: c_uint = 0x200;
/// `EXFLAG_PROXY` — `include/openssl/x509v3.h:680`.
const EXFLAG_PROXY: c_uint = 0x400;
/// `EXFLAG_FRESHEST` — `include/openssl/x509v3.h:683`.
const EXFLAG_FRESHEST: c_uint = 0x1000;
/// `EXFLAG_SS` — `include/openssl/x509v3.h:684`.
const EXFLAG_SS: c_uint = 0x2000;
/// `EXFLAG_BCONS_CRITICAL` — `include/openssl/x509v3.h:686`.
const EXFLAG_BCONS_CRITICAL: c_uint = 0x10000;
/// `EXFLAG_AKID_CRITICAL` — `include/openssl/x509v3.h:687`.
const EXFLAG_AKID_CRITICAL: c_uint = 0x20000;
/// `EXFLAG_SKID_CRITICAL` — `include/openssl/x509v3.h:688`.
const EXFLAG_SKID_CRITICAL: c_uint = 0x40000;
/// `EXFLAG_SAN_CRITICAL` — `include/openssl/x509v3.h:689`.
const EXFLAG_SAN_CRITICAL: c_uint = 0x80000;
/// `EXFLAG_NO_FINGERPRINT` — `include/openssl/x509v3.h:690`.
const EXFLAG_NO_FINGERPRINT: c_uint = 0x100000;

/// `KU_DIGITAL_SIGNATURE` — `include/openssl/x509.h:178`, `X509v3_KU_DIGITAL_SIGNATURE`.
const KU_DIGITAL_SIGNATURE: c_uint = 0x0080;
/// `KU_NON_REPUDIATION` — `include/openssl/x509.h:179`.
const KU_NON_REPUDIATION: c_uint = 0x0040;
/// `KU_KEY_ENCIPHERMENT` — `include/openssl/x509.h:180`.
const KU_KEY_ENCIPHERMENT: c_uint = 0x0020;
/// `KU_KEY_AGREEMENT` — `include/openssl/x509.h:182`.
const KU_KEY_AGREEMENT: c_uint = 0x0008;
/// `KU_KEY_CERT_SIGN` — `include/openssl/x509.h:183`.
const KU_KEY_CERT_SIGN: c_uint = 0x0004;
/// `KU_CRL_SIGN` — `include/openssl/x509.h:184`.
const KU_CRL_SIGN: c_uint = 0x0002;

/// `NS_SSL_CLIENT` — `include/openssl/x509v3.h:703`.
const NS_SSL_CLIENT: c_uint = 0x80;
/// `NS_SSL_SERVER` — `include/openssl/x509v3.h:704`.
const NS_SSL_SERVER: c_uint = 0x40;
/// `NS_SMIME` — `include/openssl/x509v3.h:705`.
const NS_SMIME: c_uint = 0x20;
/// `NS_SSL_CA` — `include/openssl/x509v3.h:707`.
const NS_SSL_CA: c_uint = 0x04;
/// `NS_SMIME_CA` — `include/openssl/x509v3.h:708`.
const NS_SMIME_CA: c_uint = 0x02;
/// `NS_OBJSIGN_CA` — `include/openssl/x509v3.h:709`.
const NS_OBJSIGN_CA: c_uint = 0x01;
/// `NS_ANY_CA` — `include/openssl/x509v3.h:710`, `NS_SSL_CA | NS_SMIME_CA | NS_OBJSIGN_CA`.
const NS_ANY_CA: c_uint = NS_SSL_CA | NS_SMIME_CA | NS_OBJSIGN_CA;

/// `XKU_SSL_SERVER` — `include/openssl/x509v3.h:712`.
const XKU_SSL_SERVER: c_uint = 0x1;
/// `XKU_SSL_CLIENT` — `include/openssl/x509v3.h:713`.
const XKU_SSL_CLIENT: c_uint = 0x2;
/// `XKU_SMIME` — `include/openssl/x509v3.h:714`.
const XKU_SMIME: c_uint = 0x4;
/// `XKU_CODE_SIGN` — `include/openssl/x509v3.h:715`.
const XKU_CODE_SIGN: c_uint = 0x8;
/// `XKU_SGC` — `include/openssl/x509v3.h:716`.
const XKU_SGC: c_uint = 0x10;
/// `XKU_OCSP_SIGN` — `include/openssl/x509v3.h:717`.
const XKU_OCSP_SIGN: c_uint = 0x20;
/// `XKU_TIMESTAMP` — `include/openssl/x509v3.h:718`.
const XKU_TIMESTAMP: c_uint = 0x40;
/// `XKU_DVCS` — `include/openssl/x509v3.h:719`.
const XKU_DVCS: c_uint = 0x80;
/// `XKU_ANYEKU` — `include/openssl/x509v3.h:720`.
const XKU_ANYEKU: c_uint = 0x100;

/// `X509_PURPOSE_DEFAULT_ANY` — `include/openssl/x509v3.h:765`.
const X509_PURPOSE_DEFAULT_ANY: c_int = 0;
/// `X509_PURPOSE_SSL_CLIENT` — `include/openssl/x509v3.h:766`.
const X509_PURPOSE_SSL_CLIENT: c_int = 1;
/// `X509_PURPOSE_SSL_SERVER` — `include/openssl/x509v3.h:767`.
const X509_PURPOSE_SSL_SERVER: c_int = 2;
/// `X509_PURPOSE_NS_SSL_SERVER` — `include/openssl/x509v3.h:768`.
const X509_PURPOSE_NS_SSL_SERVER: c_int = 3;
/// `X509_PURPOSE_SMIME_SIGN` — `include/openssl/x509v3.h:769`.
const X509_PURPOSE_SMIME_SIGN: c_int = 4;
/// `X509_PURPOSE_SMIME_ENCRYPT` — `include/openssl/x509v3.h:770`.
const X509_PURPOSE_SMIME_ENCRYPT: c_int = 5;
/// `X509_PURPOSE_CRL_SIGN` — `include/openssl/x509v3.h:771`.
const X509_PURPOSE_CRL_SIGN: c_int = 6;
/// `X509_PURPOSE_ANY` — `include/openssl/x509v3.h:772`.
const X509_PURPOSE_ANY: c_int = 7;
/// `X509_PURPOSE_OCSP_HELPER` — `include/openssl/x509v3.h:773`.
const X509_PURPOSE_OCSP_HELPER: c_int = 8;
/// `X509_PURPOSE_TIMESTAMP_SIGN` — `include/openssl/x509v3.h:774`.
const X509_PURPOSE_TIMESTAMP_SIGN: c_int = 9;
/// `X509_PURPOSE_CODE_SIGN` — `include/openssl/x509v3.h:775`.
const X509_PURPOSE_CODE_SIGN: c_int = 10;
/// `X509_PURPOSE_MIN` — `include/openssl/x509v3.h:777`.
const X509_PURPOSE_MIN: c_int = 1;
/// `X509_PURPOSE_MAX` — `include/openssl/x509v3.h:778`.
const X509_PURPOSE_MAX: c_int = 10;
/// `X509_PURPOSE_DYNAMIC` — `include/openssl/x509v3.h:722`.
const X509_PURPOSE_DYNAMIC: c_int = 0x1;
/// `X509_PURPOSE_DYNAMIC_NAME` — `include/openssl/x509v3.h:723`.
const X509_PURPOSE_DYNAMIC_NAME: c_int = 0x2;
/// `X509_PURPOSE_COUNT` — `OSSL_NELEM(xstandard)` (`v3_purp.c:72`).
const X509_PURPOSE_COUNT: c_int = 10;

/// `X509_TRUST_DEFAULT` — `include/openssl/x509_vfy.h:195`.
const X509_TRUST_DEFAULT: c_int = 0;
/// `X509_TRUST_COMPAT` — `include/openssl/x509_vfy.h:196`.
const X509_TRUST_COMPAT: c_int = 1;
/// `X509_TRUST_SSL_CLIENT` — `include/openssl/x509_vfy.h:197`.
const X509_TRUST_SSL_CLIENT: c_int = 2;
/// `X509_TRUST_SSL_SERVER` — `include/openssl/x509_vfy.h:198`.
const X509_TRUST_SSL_SERVER: c_int = 3;
/// `X509_TRUST_EMAIL` — `include/openssl/x509_vfy.h:199`.
const X509_TRUST_EMAIL: c_int = 4;
/// `X509_TRUST_OBJECT_SIGN` — `include/openssl/x509_vfy.h:200`.
const X509_TRUST_OBJECT_SIGN: c_int = 5;
/// `X509_TRUST_TSA` — `include/openssl/x509_vfy.h:203`.
const X509_TRUST_TSA: c_int = 8;

/// `X509_V_OK` — `include/openssl/x509_vfy.h`.
const X509_V_OK: c_int = 0;
/// `X509_V_ERR_UNSPECIFIED` — `include/openssl/x509_vfy.h:213`.
const X509_V_ERR_UNSPECIFIED: c_int = 1;
/// `X509_V_ERR_NO_ISSUER_PUBLIC_KEY` — `include/openssl/x509_vfy.h:236`.
const X509_V_ERR_NO_ISSUER_PUBLIC_KEY: c_int = 24;
/// `X509_V_ERR_SUBJECT_ISSUER_MISMATCH` — `include/openssl/x509_vfy.h:241`.
const X509_V_ERR_SUBJECT_ISSUER_MISMATCH: c_int = 29;
/// `X509_V_ERR_AKID_SKID_MISMATCH` — `include/openssl/x509_vfy.h:242`.
const X509_V_ERR_AKID_SKID_MISMATCH: c_int = 30;
/// `X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH` — `include/openssl/x509_vfy.h:243`.
const X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: c_int = 31;
/// `X509_V_ERR_KEYUSAGE_NO_CERTSIGN` — `include/openssl/x509_vfy.h:244`.
const X509_V_ERR_KEYUSAGE_NO_CERTSIGN: c_int = 32;
/// `X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE` — `include/openssl/x509_vfy.h:251`.
const X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE: c_int = 39;
/// `X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM` — `include/openssl/x509_vfy.h:288`.
const X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM: c_int = 76;
/// `X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH` — `include/openssl/x509_vfy.h:289`.
const X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH: c_int = 77;

/// `OPENSSL_FILE` for this unit's `OPENSSL_malloc`/`OPENSSL_strdup`/`OPENSSL_free` expansions —
/// `crypto/x509/v3_purp.c`.
const FILE: &CStr = c"crypto/x509/v3_purp.c";

/// `X509_PURPOSE_add`'s `OPENSSL_malloc(sizeof(*ptmp))` (`v3_purp.c:205`).
const LINE_ADD_MALLOC: c_int = 205;
/// The same function's `OPENSSL_free(ptmp->name)` of an existing dynamic name (`:219`).
const LINE_ADD_FREE_NAME: c_int = 219;
/// The same function's `OPENSSL_free(ptmp->sname)` (`:220`).
const LINE_ADD_FREE_SNAME: c_int = 220;
/// The same function's `OPENSSL_strdup(name)` (`:223`).
const LINE_ADD_STRDUP_NAME: c_int = 223;
/// The same function's `OPENSSL_strdup(sname)` (`:224`).
const LINE_ADD_STRDUP_SNAME: c_int = 224;
/// The same function's error-path `OPENSSL_free(ptmp->name)` (`:255`).
const LINE_ADD_ERR_NAME: c_int = 255;
/// The same function's error-path `OPENSSL_free(ptmp->sname)` (`:256`).
const LINE_ADD_ERR_SNAME: c_int = 256;
/// The same function's error-path `OPENSSL_free(ptmp)` (`:257`).
const LINE_ADD_ERR_PTMP: c_int = 257;
/// `xptable_free`'s `OPENSSL_free(p->name)` (`:268`).
const LINE_XPFREE_NAME: c_int = 268;
/// The same function's `OPENSSL_free(p->sname)` (`:269`).
const LINE_XPFREE_SNAME: c_int = 269;
/// The same function's `OPENSSL_free(p)` (`:271`).
const LINE_XPFREE_P: c_int = 271;

// ---------------------------------------------------------------------------------------------
// Ownership of the file's heap records and the dynamic rows' names
// ---------------------------------------------------------------------------------------------

/// The authority's `xptable_free` body, without the block release [`OwnedCtx`]'s `Drop` performs:
/// the dynamic row's two owned names.
///
/// [`OwnedCtx::from_raw_at`] is only ever reached for the rows the dynamic `xptable` holds, and every
/// one of those is pushed only after `X509_PURPOSE_add` set `X509_PURPOSE_DYNAMIC`, so the
/// authority's leading `(*p).flags & X509_PURPOSE_DYNAMIC` early return is unobservable here.
// SAFETY: (a) holds: `destroy_body` is the authority's `x509_purpose_free` body -- it releases
// exactly the row's own dynamic `name`/`sname` strings when the DYNAMIC_NAME flag is set (each
// NULL-tolerant) and never the enclosing block. (b) holds: `X509Purpose` is a `#[repr(C)]` record of
// integers, an `Option<fn>` and three raw pointers, so an all-zero block is a valid value; its zero
// `flags` skips both frees.
unsafe impl CtxDestroy for X509Purpose {
    /// # Safety
    ///
    /// `ptr` is a live, fully constructed `X509Purpose` at `size_of::<X509Purpose>()`, allocated by
    /// `X509_PURPOSE_add` through `OwnedCtx::zalloc` (`CRYPTO_zalloc`) and exclusively owned by the
    /// caller, which releases it exactly once. The body is `x509_purpose_free`'s member release:
    /// when `flags` carries `X509_PURPOSE_DYNAMIC_NAME`, `name` and `sname` are this row's own
    /// `CRYPTO_strdup` blocks and each is freed exactly once (NULL-tolerant); otherwise the row owns
    /// no string. It never releases the enclosing block, which `OwnedCtx`'s `Drop` releases. An
    /// all-zero row is valid: zero `flags` skips both frees.
    unsafe fn destroy_body(ptr: *mut X509Purpose) {
        // SAFETY: `ptr` is a live row per the trait contract; `name`/`sname` are NULL or this file's
        // own `CRYPTO_strdup` blocks.
        unsafe {
            if (*ptr).flags & X509_PURPOSE_DYNAMIC_NAME != 0 {
                CRYPTO_free(
                    (*ptr).name.cast::<c_void>(),
                    FILE.as_ptr(),
                    LINE_XPFREE_NAME,
                );
                CRYPTO_free(
                    (*ptr).sname.cast::<c_void>(),
                    FILE.as_ptr(),
                    LINE_XPFREE_SNAME,
                );
            }
        }
    }
}

/// An owned `X509_PURPOSE` block still under construction.
///
/// `X509_PURPOSE_add` allocates the row and fills its members one at a time; until the row is
/// installed its release is the block alone -- the authority's own `OPENSSL_free(ptmp)` at its
/// `err:` label (`:257`) -- so the destructor ([`CtxDestroy::destroy_body`]) over names that may not
/// be set must not run. [`Self::finish`] hands the block to the dynamic table on success.
struct RawPurpose {
    ptr: ptr::NonNull<X509Purpose>,
}

impl RawPurpose {
    /// `CRYPTO_malloc(sizeof(*ptmp), FILE, 205)`, or `None` when it answers NULL.
    fn new() -> Option<RawPurpose> {
        // `CRYPTO_malloc` is a safe function: it answers NULL or a fresh, writable block of
        // `size_of::<X509Purpose>()` bytes, which is exactly `X509_PURPOSE`'s layout.
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(size_of::<X509Purpose>(), FILE.as_ptr(), LINE_ADD_MALLOC)
        }
        .cast::<X509Purpose>();
        ptr::NonNull::new(raw).map(|ptr| RawPurpose { ptr })
    }

    /// The writable start of the block.
    fn as_ptr(&self) -> *mut X509Purpose {
        self.ptr.as_ptr()
    }

    /// Give up ownership of the block to the dynamic table.
    fn finish(self) -> *mut X509Purpose {
        let p = self.ptr.as_ptr();
        core::mem::forget(self);
        p
    }
}

impl Drop for RawPurpose {
    /// The authority's `X509_PURPOSE_add` error-path release (`:257`): the block alone.
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block `new` allocated and has not been handed out; its single
        // release is the authority's own plain `CRYPTO_free` at the `err:` label.
        unsafe {
            CRYPTO_free(
                self.ptr.as_ptr().cast::<c_void>(),
                FILE.as_ptr(),
                LINE_ADD_ERR_PTMP,
            )
        };
    }
}

// ---------------------------------------------------------------------------------------------
// The purpose type and the two tables — `v3_purp.c:46-80`
// ---------------------------------------------------------------------------------------------

/// `struct x509_purpose_st` — `X509_PURPOSE`, from `include/openssl/x509v3.h:725-733`.
///
/// One row of a purpose table: the reserved id, the default trust id, the `X509_PURPOSE_*` flags,
/// the purpose check callback, the long/short names and the application's opaque argument.
#[repr(C)]
pub struct X509Purpose {
    /// `int purpose` — the id, unique among all rows.
    pub(crate) purpose: c_int,
    /// `int trust` — the default trust id the purpose maps to.
    pub(crate) trust: c_int,
    /// `int flags` — `X509_PURPOSE_DYNAMIC`/`X509_PURPOSE_DYNAMIC_NAME`.
    pub(crate) flags: c_int,
    /// `int (*check_purpose)(const X509_PURPOSE *, const X509 *, int)` — the checker.
    pub(crate) check_purpose: Option<CheckPurpose>,
    /// `char *name` — the long name, owned when `X509_PURPOSE_DYNAMIC_NAME` is set.
    pub(crate) name: *mut c_char,
    /// `char *sname` — the short name, likewise owned.
    pub(crate) sname: *mut c_char,
    /// `void *usr_data` — the application's argument.
    pub(crate) usr_data: *mut c_void,
}

/// The `check_purpose` callback the `X509_PURPOSE` struct carries.
type CheckPurpose = unsafe extern "C" fn(*const X509Purpose, *const X509, c_int) -> c_int;

const _: () = {
    assert!(size_of::<X509Purpose>() == 48);
    assert!(core::mem::offset_of!(X509Purpose, purpose) == 0);
    assert!(core::mem::offset_of!(X509Purpose, trust) == 4);
    assert!(core::mem::offset_of!(X509Purpose, flags) == 8);
    assert!(core::mem::offset_of!(X509Purpose, check_purpose) == 16);
    assert!(core::mem::offset_of!(X509Purpose, name) == 24);
    assert!(core::mem::offset_of!(X509Purpose, sname) == 32);
    assert!(core::mem::offset_of!(X509Purpose, usr_data) == 40);
};

// The standard table. **This is a mutable C global, not a `Sync` value.** It is declared
// `static mut` and every access is a raw-pointer access inside an `unsafe` function, so the type
// system makes no thread-safety claim at all. `X509_PURPOSE_add` can rewrite a reserved row in
// place (a short-name match selects a standard row and replaces its names, trust, checker and
// opaque argument) and the accessors hand out `*mut` rows, so single-threaded use is an explicit
// caller obligation carried by each accessor's `# Safety` contract -- exactly the authority's own
// `xstandard[]`/`xptable` contract. Earlier revisions wrapped this in `UnsafeCell` and asserted
// `unsafe impl Sync`; that assertion was only a documented caller obligation dressed as a
// type-system invariant, and it has been removed rather than relabelled.

/// `static X509_PURPOSE xstandard[]` — `v3_purp.c:46-70`.
///
/// The ten reserved purposes, in `purpose` order so index `id - 1` is the row for reserved id `id`.
static mut XSTANDARD: [X509Purpose; 10] = [
    X509Purpose {
        purpose: X509_PURPOSE_SSL_CLIENT,
        trust: X509_TRUST_SSL_CLIENT,
        flags: 0,
        check_purpose: Some(check_purpose_ssl_client),
        name: c"SSL client".as_ptr().cast_mut(),
        sname: c"sslclient".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_SSL_SERVER,
        trust: X509_TRUST_SSL_SERVER,
        flags: 0,
        check_purpose: Some(check_purpose_ssl_server),
        name: c"SSL server".as_ptr().cast_mut(),
        sname: c"sslserver".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_NS_SSL_SERVER,
        trust: X509_TRUST_SSL_SERVER,
        flags: 0,
        check_purpose: Some(check_purpose_ns_ssl_server),
        name: c"Netscape SSL server".as_ptr().cast_mut(),
        sname: c"nssslserver".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_SMIME_SIGN,
        trust: X509_TRUST_EMAIL,
        flags: 0,
        check_purpose: Some(check_purpose_smime_sign),
        name: c"S/MIME signing".as_ptr().cast_mut(),
        sname: c"smimesign".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_SMIME_ENCRYPT,
        trust: X509_TRUST_EMAIL,
        flags: 0,
        check_purpose: Some(check_purpose_smime_encrypt),
        name: c"S/MIME encryption".as_ptr().cast_mut(),
        sname: c"smimeencrypt".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_CRL_SIGN,
        trust: X509_TRUST_COMPAT,
        flags: 0,
        check_purpose: Some(check_purpose_crl_sign),
        name: c"CRL signing".as_ptr().cast_mut(),
        sname: c"crlsign".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_ANY,
        trust: X509_TRUST_DEFAULT,
        flags: 0,
        check_purpose: Some(no_check_purpose),
        name: c"Any Purpose".as_ptr().cast_mut(),
        sname: c"any".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_OCSP_HELPER,
        trust: X509_TRUST_COMPAT,
        flags: 0,
        check_purpose: Some(check_purpose_ocsp_helper),
        name: c"OCSP helper".as_ptr().cast_mut(),
        sname: c"ocsphelper".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_TIMESTAMP_SIGN,
        trust: X509_TRUST_TSA,
        flags: 0,
        check_purpose: Some(check_purpose_timestamp_sign),
        name: c"Time Stamp signing".as_ptr().cast_mut(),
        sname: c"timestampsign".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
    X509Purpose {
        purpose: X509_PURPOSE_CODE_SIGN,
        trust: X509_TRUST_OBJECT_SIGN,
        flags: 0,
        check_purpose: Some(check_purpose_code_sign),
        name: c"Code signing".as_ptr().cast_mut(),
        sname: c"codesign".as_ptr().cast_mut(),
        usr_data: ptr::null_mut(),
    },
];

/// `static STACK_OF(X509_PURPOSE) *xptable` — `v3_purp.c:75`.
///
/// The dynamic rows an application adds through [`X509_PURPOSE_add`]. The authority stores a bare
/// pointer and never locks it; this models the same single-threaded slot as an `AtomicPtr` so the
/// static is sound, without adding synchronisation the authority does not have.
///
/// `AtomicPtr` orders the publication of the *stack pointer* only. It makes neither the stack's
/// elements nor a standard row reached through the table safe to mutate concurrently; the
/// single-threaded contract stated on [`XSTANDARD`] covers those.
static XPTABLE: AtomicPtr<OpenSslStack> = AtomicPtr::new(ptr::null_mut());

/// `static int xp_cmp(const X509_PURPOSE *const *a, const X509_PURPOSE *const *b)` —
/// `v3_purp.c:77-80`.
///
/// The `STACK` comparator receives pointers to the element pointers, so both arguments are cast to
/// `*const *const X509Purpose` before the id is read.
///
/// # Safety
///
/// `a` and `b` must each point at a live `X509_PURPOSE *` slot.
unsafe extern "C" fn xp_cmp(a: *const c_void, b: *const c_void) -> c_int {
    // SAFETY: both arguments are pointer-to-element-pointer slots per the stack's contract.
    unsafe {
        (**a.cast::<*const X509Purpose>()).purpose - (**b.cast::<*const X509Purpose>()).purpose
    }
}

/// The `X509_PURPOSE` destructor [`X509_PURPOSE_cleanup`] passes to `OPENSSL_sk_pop_free`.
///
/// Takes the raw element the stack hands back and reclaims it as an [`OwnedCtx`], whose `Drop`
/// runs the authority's own `xptable_free` body (`:268`/`:269`) and its single block release
/// (`:271`).
///
/// # Safety
///
/// `elem` must be NULL or a dynamic `X509_PURPOSE` this module allocated.
unsafe extern "C" fn xptable_free_thunk(elem: *mut c_void) {
    // SAFETY: `elem` is NULL or a dynamic row this module allocated; `from_raw` reclaims it and
    // `Drop` runs the authority's own free body and block release.
    drop(unsafe {
        OwnedCtx::<X509Purpose>::from_raw_at(elem.cast(), SeamFile::new(FILE), LINE_XPFREE_P)
    });
}

/// The `ASN1_OBJECT` destructor the extended-key-usage `pop_free` passes.
///
/// # Safety
///
/// `elem` must be NULL or an `ASN1_OBJECT` the stack owns.
unsafe extern "C" fn asn1_object_free_thunk(elem: *mut c_void) {
    // SAFETY: `elem` is NULL or a live object per the contract; `ASN1_OBJECT_free` accepts NULL.
    unsafe { ASN1_OBJECT_free(elem.cast::<Asn1Object>()) };
}

// ---------------------------------------------------------------------------------------------
// The purpose table accessors — `v3_purp.c:88-299`
// ---------------------------------------------------------------------------------------------

/// `int X509_check_purpose(X509 *x, int id, int non_leaf)` — `v3_purp.c:88-103`.
///
/// Caches the certificate's extensions first, then dispatches to the row's `check_purpose`
/// callback. With `id == -1` it only runs the cache and answers 1; an unknown `id` answers -1.
///
/// # Safety
///
/// `x` must be a live, unlocked `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_check_purpose(x: *mut X509, id: c_int, non_leaf: c_int) -> c_int {
    // SAFETY: `x` is live per the contract.
    if unsafe { ossl_x509v3_cache_extensions(x) } == 0 {
        return -1;
    }
    if id == -1 {
        return 1;
    }
    // SAFETY: `x` is live; the id is an arbitrary caller value.
    let idx = unsafe { X509_PURPOSE_get_by_id(id) };
    if idx == -1 {
        return -1;
    }
    // SAFETY: `idx` is a valid index per `X509_PURPOSE_get_by_id`.
    let pt = unsafe { X509_PURPOSE_get0(idx) };
    // SAFETY: `pt` is a live row; `x` is live. A row without a checker cannot be dispatched, which
    // the authority cannot construct either.
    match unsafe { (*pt).check_purpose } {
        // SAFETY: `check` is the row's own checker and both are live.
        Some(check) => unsafe { check(pt, x, non_leaf) },
        None => -1,
    }
}

/// `int X509_PURPOSE_set(int *p, int purpose)` — `v3_purp.c:106-114`.
///
/// Validates `purpose` against the table (allowing the reserved "any" zero) and stores it.
///
/// # Safety
///
/// `p` must be writable.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_set(p: *mut c_int, purpose: c_int) -> c_int {
    // SAFETY: the table is a module-owned static.
    if purpose != X509_PURPOSE_DEFAULT_ANY && unsafe { X509_PURPOSE_get_by_id(purpose) } == -1 {
        // SAFETY: the site is a compiled-in constant.
        unsafe { raise_site(&V3_PURP_109) };
        return 0;
    }
    // SAFETY: `p` is writable per the contract.
    unsafe { *p = purpose };
    1
}

/// `int X509_PURPOSE_get_count(void)` — `v3_purp.c:116-121`.
///
/// The standard row count plus the dynamic table's length.
///
/// # Safety
///
/// No pointer arguments; the dynamic table is read under the module's single-threaded contract.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_count() -> c_int {
    let table = XPTABLE.load(Ordering::Acquire);
    if table.is_null() {
        return X509_PURPOSE_COUNT;
    }
    // SAFETY: `table` is the module's own list.
    let count = unsafe { OPENSSL_sk_num(table) };
    count + X509_PURPOSE_COUNT
}

/// `int X509_PURPOSE_get_unused_id(OSSL_LIB_CTX *libctx)` — `v3_purp.c:124-131`.
///
/// The smallest id above `X509_PURPOSE_MAX` not already taken.
///
/// # Safety
///
/// No pointer arguments are read; the dynamic table is read under the module's contract.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_unused_id(_libctx: *mut c_void) -> c_int {
    let mut id = X509_PURPOSE_MAX + 1;
    // SAFETY: the table is a module-owned static.
    while unsafe { X509_PURPOSE_get_by_id(id) } != -1 {
        id += 1;
    }
    id
}

/// `X509_PURPOSE *X509_PURPOSE_get0(int idx)` — `v3_purp.c:133-140`.
///
/// A standard row for `idx < X509_PURPOSE_COUNT`, otherwise the dynamic table's
/// `idx - X509_PURPOSE_COUNT` entry. A negative index answers NULL, as does an out-of-range
/// dynamic index (through `OPENSSL_sk_value`).
///
/// # Safety
///
/// The dynamic table, if present, is the module's own list.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get0(idx: c_int) -> *mut X509Purpose {
    if idx < 0 {
        return ptr::null_mut();
    }
    if idx < X509_PURPOSE_COUNT {
        // SAFETY: `idx` is within the standard table, whose storage is this module's own and is
        // reached only through raw pointers under the table's single-threaded contract.
        return unsafe { (&raw mut XSTANDARD).cast::<X509Purpose>().add(idx as usize) };
    }
    let table = XPTABLE.load(Ordering::Acquire);
    // SAFETY: `table` is the module's own list; `OPENSSL_sk_value` accepts NULL and any index.
    unsafe { OPENSSL_sk_value(table, idx - X509_PURPOSE_COUNT) }.cast::<X509Purpose>()
}

/// `int X509_PURPOSE_get_by_sname(const char *sname)` — `v3_purp.c:142-153`.
///
/// The index of the row whose short name equals `sname`, or -1.
///
/// # Safety
///
/// `sname` must be a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_by_sname(sname: *const c_char) -> c_int {
    // SAFETY: the table is a module-owned static.
    for i in 0..unsafe { X509_PURPOSE_get_count() } {
        // SAFETY: `i` is a valid index per the count.
        let xptmp = unsafe { X509_PURPOSE_get0(i) };
        // SAFETY: `xptmp` is a live row and `sname` is NUL-terminated per the contract.
        if unsafe { strcmp((*xptmp).sname, sname) } == 0 {
            return i;
        }
    }
    -1
}

/// `int X509_PURPOSE_get_by_id(int purpose)` — `v3_purp.c:156-170`.
///
/// The reserved range answers its index directly; otherwise the dynamic table is binary-searched by
/// id, and a hit is offset by `X509_PURPOSE_COUNT`. A miss answers -1.
///
/// # Safety
///
/// The dynamic table, if present, is the module's own list.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_by_id(purpose: c_int) -> c_int {
    if (X509_PURPOSE_MIN..=X509_PURPOSE_MAX).contains(&purpose) {
        return purpose - X509_PURPOSE_MIN;
    }
    let table = XPTABLE.load(Ordering::Acquire);
    if table.is_null() {
        return -1;
    }
    // Only `purpose` is read from the key, so the zeroed remainder is never observed.
    let tmp = X509Purpose {
        purpose,
        trust: 0,
        flags: 0,
        check_purpose: None,
        name: ptr::null_mut(),
        sname: ptr::null_mut(),
        usr_data: ptr::null_mut(),
    };
    // SAFETY: `table` is the module's own list and `&tmp` is a live key its comparator reads.
    let idx = unsafe { OPENSSL_sk_find(table, (&raw const tmp).cast::<c_void>()) };
    if idx < 0 {
        return -1;
    }
    idx + X509_PURPOSE_COUNT
}

/// `int X509_PURPOSE_add(int id, int trust, int flags, int (*ck)(...), const char *name,
/// const char *sname, void *arg)` — `v3_purp.c:176-260`.
///
/// Adds a dynamic row, or modifies an existing row (including changing its id). The row's names are
/// copied; the flags field's `X509_PURPOSE_DYNAMIC` bit is application-controlled off and the
/// `X509_PURPOSE_DYNAMIC_NAME` bit is forced on.
///
/// # Safety
///
/// `name` and `sname` must be NUL-terminated C strings; `ck` must be a valid checker. This
/// function mutates the table without a lock, and a short-name match rewrites a **reserved** row
/// of [`XSTANDARD`] in place, so no other thread may use any purpose-table entry concurrently.
/// That single-threaded obligation is the authority's own and is not enforced by the type system.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_add(
    id: c_int,
    trust: c_int,
    flags: c_int,
    ck: Option<CheckPurpose>,
    name: *const c_char,
    sname: *const c_char,
    arg: *mut c_void,
) -> c_int {
    let mut old_id = 0;
    // `raw` owns the fresh row this call allocates; an existing row (`idx != -1`) is the reserved
    // or dynamic table's and is left raw.
    let raw: Option<RawPurpose>;
    let ptmp: *mut X509Purpose;

    if id < X509_PURPOSE_MIN {
        // SAFETY: the site is a compiled-in constant.
        unsafe { raise_site(&V3_PURP_185) };
        return 0;
    }
    if trust < X509_TRUST_DEFAULT || name.is_null() || sname.is_null() || ck.is_none() {
        // SAFETY: the site is a compiled-in constant.
        unsafe { raise_site(&V3_PURP_189) };
        return 0;
    }

    // This is set according to what we change: application can't set it.
    // This will always be set for application modified trust entries.
    let flags = (flags & !X509_PURPOSE_DYNAMIC) | X509_PURPOSE_DYNAMIC_NAME;

    // SAFETY: `sname` is NUL-terminated per the contract.
    let idx = unsafe { X509_PURPOSE_get_by_sname(sname) };
    if idx == -1 {
        // SAFETY: the table is a module-owned static.
        if unsafe { X509_PURPOSE_get_by_id(id) } != -1 {
            // SAFETY: the site is a compiled-in constant.
            unsafe { raise_site(&V3_PURP_202) };
            return 0;
        }
        let Some(r) = RawPurpose::new() else {
            return 0;
        };
        // SAFETY: `r` is this call's own fresh row.
        unsafe { (*r.as_ptr()).flags = X509_PURPOSE_DYNAMIC };
        ptmp = r.as_ptr();
        raw = Some(r);
    } else {
        // SAFETY: `idx` is a valid index returned by the lookup above.
        ptmp = unsafe { X509_PURPOSE_get0(idx) };
        // SAFETY: `ptmp` is a live row.
        old_id = unsafe { (*ptmp).purpose };
        // SAFETY: the table is a module-owned static.
        if id != old_id && unsafe { X509_PURPOSE_get_by_id(id) } != -1 {
            // SAFETY: the site is a compiled-in constant.
            unsafe { raise_site(&V3_PURP_212) };
            return 0;
        }
        raw = None;
    }

    // OPENSSL_free existing name if dynamic
    // SAFETY: `ptmp` is live; its name fields are its own.
    if (unsafe { (*ptmp).flags } & X509_PURPOSE_DYNAMIC_NAME) != 0 {
        // The row owned two names; handing each to an owner makes its `Drop` the authority's own
        // `OPENSSL_free` at `:219`/`:220`.
        // SAFETY: `name`/`sname` are the row's own dynamic strings; no other owner will release
        // them.
        unsafe {
            drop(OwnedStr::adopt(
                (*ptmp).name,
                SeamFile::new(FILE),
                LINE_ADD_FREE_NAME,
            ));
            drop(OwnedStr::adopt(
                (*ptmp).sname,
                SeamFile::new(FILE),
                LINE_ADD_FREE_SNAME,
            ));
        }
    }
    // Dup supplied name
    // SAFETY: `name` is NUL-terminated per the contract; the allocator takes file/line only.
    let dup_name = unsafe {
        OwnedStr::adopt(
            CRYPTO_strdup(name, FILE.as_ptr(), LINE_ADD_STRDUP_NAME),
            SeamFile::new(FILE),
            LINE_ADD_ERR_NAME,
        )
    };
    // SAFETY: `sname` is NUL-terminated per the contract; the allocator takes file/line only.
    let dup_sname = unsafe {
        OwnedStr::adopt(
            CRYPTO_strdup(sname, FILE.as_ptr(), LINE_ADD_STRDUP_SNAME),
            SeamFile::new(FILE),
            LINE_ADD_ERR_SNAME,
        )
    };
    // SAFETY: `ptmp` is live and writable.
    unsafe {
        (*ptmp).name = dup_name.as_ref().map_or(ptr::null_mut(), |s| s.as_ptr());
        (*ptmp).sname = dup_sname.as_ref().map_or(ptr::null_mut(), |s| s.as_ptr());
    }

    let mut result = 1;
    if dup_name.is_none() || dup_sname.is_none() {
        // goto err
        result = 0;
    } else {
        // SAFETY: `ptmp` is a live row whose fields are writable.
        unsafe {
            // Keep the dynamic flag of the existing entry, then set all other flags.
            (*ptmp).flags &= X509_PURPOSE_DYNAMIC;
            (*ptmp).flags |= flags;
            (*ptmp).purpose = id;
            (*ptmp).trust = trust;
            (*ptmp).check_purpose = ck;
            (*ptmp).usr_data = arg;
        }

        if idx == -1 {
            let mut table = XPTABLE.load(Ordering::Acquire);
            if table.is_null() {
                // SAFETY: `xp_cmp` is the module's own comparator.
                table = OPENSSL_sk_new(Some(xp_cmp));
                if table.is_null() {
                    // SAFETY: the site is a compiled-in constant.
                    unsafe { raise_site(&V3_PURP_241) };
                    result = 0;
                } else {
                    XPTABLE.store(table, Ordering::Release);
                }
            }
            // SAFETY: `table` is the module's own list and `ptmp` is a fresh dynamic row.
            if result == 1 && unsafe { OPENSSL_sk_push(table, ptmp.cast::<c_void>()) } == 0 {
                // SAFETY: the site is a compiled-in constant.
                unsafe { raise_site(&V3_PURP_245) };
                result = 0;
            }
        } else if id != old_id {
            // on changing existing entry id, make sure to reset 'sorted'
            let table = XPTABLE.load(Ordering::Acquire);
            // SAFETY: `table` is the module's own list (NULL matches the authority's direct pass)
            // and `idx` is the index the row was found at.
            unsafe { OPENSSL_sk_set(table, idx, ptmp.cast::<c_void>()) };
        }
    }

    if result == 0 {
        if idx == -1 {
            // The authority's `err:` tail (`:255`-`:257`): a fresh row is not installed, so release
            // it and the names the strdups left in it.
            drop(dup_name);
            drop(dup_sname);
            drop(raw);
        } else {
            // The authority leaves an existing row owning whatever the strdups installed, so hand
            // the names over rather than releasing them.
            if let Some(s) = dup_name {
                let _ = s.into_raw();
            }
            if let Some(s) = dup_sname {
                let _ = s.into_raw();
            }
        }
        return 0;
    }
    // The row owns the names now, and a fresh row that was pushed is the dynamic table's.
    if let Some(s) = dup_name {
        let _ = s.into_raw();
    }
    if let Some(s) = dup_sname {
        let _ = s.into_raw();
    }
    if let Some(r) = raw {
        let _ = r.finish();
    }
    1
}

/// `void X509_PURPOSE_cleanup(void)` — `v3_purp.c:275-279`.
///
/// Drops the dynamic table, freeing each dynamic row.
///
/// # Safety
///
/// Must not race another `X509_PURPOSE_add`; the authority's table is unlocked, so this is the same
/// single-threaded contract the authority documents.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_cleanup() {
    let table = XPTABLE.swap(ptr::null_mut(), Ordering::AcqRel);
    // SAFETY: `table` is NULL or the list this module built; `xptable_free_thunk` handles NULL.
    unsafe { OPENSSL_sk_pop_free(table, Some(xptable_free_thunk)) };
}

/// `int X509_PURPOSE_get_id(const X509_PURPOSE *xp)` — `v3_purp.c:281-284`.
///
/// # Safety
///
/// `xp` must be a live purpose row.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_id(xp: *const X509Purpose) -> c_int {
    // SAFETY: `xp` is live per the contract.
    unsafe { (*xp).purpose }
}

/// `char *X509_PURPOSE_get0_name(const X509_PURPOSE *xp)` — `v3_purp.c:286-289`.
///
/// # Safety
///
/// `xp` must be a live purpose row; the answer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get0_name(xp: *const X509Purpose) -> *mut c_char {
    // SAFETY: `xp` is live per the contract.
    unsafe { (*xp).name }
}

/// `char *X509_PURPOSE_get0_sname(const X509_PURPOSE *xp)` — `v3_purp.c:291-294`.
///
/// # Safety
///
/// `xp` must be a live purpose row; the answer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get0_sname(xp: *const X509Purpose) -> *mut c_char {
    // SAFETY: `xp` is live per the contract.
    unsafe { (*xp).sname }
}

/// `int X509_PURPOSE_get_trust(const X509_PURPOSE *xp)` — `v3_purp.c:296-299`.
///
/// # Safety
///
/// `xp` must be a live purpose row.
#[no_mangle]
pub unsafe extern "C" fn X509_PURPOSE_get_trust(xp: *const X509Purpose) -> c_int {
    // SAFETY: `xp` is live per the contract.
    unsafe { (*xp).trust }
}

// ---------------------------------------------------------------------------------------------
// The supported-extension search — `v3_purp.c:301-346`
// ---------------------------------------------------------------------------------------------

/// `static int nid_cmp(const int *a, const int *b)` — `v3_purp.c:301-304`.
///
/// # Safety
///
/// `a` and `b` must point at live `int`s.
unsafe fn nid_cmp(a: *const c_int, b: *const c_int) -> c_int {
    // SAFETY: both arguments are live `int`s per the contract.
    unsafe { *a - *b }
}

/// The adapter `IMPLEMENT_OBJ_BSEARCH_CMP_FN(int, int, nid)` emits around [`nid_cmp`]
/// (`objects.h:120-132`): a `const void *` comparator over `int` array slots.
///
/// # Safety
///
/// `a_` and `b_` must each point at a live `int`.
unsafe extern "C" fn nid_cmp_bsearch(a_: *const c_void, b_: *const c_void) -> c_int {
    // SAFETY: both arguments point at `int` slots per the contract.
    unsafe { nid_cmp(a_.cast::<c_int>(), b_.cast::<c_int>()) }
}

/// The `OBJ_bsearch_nid` the authority generates (`objects.h:127-131`) over the same comparator.
///
/// # Safety
///
/// `key` must point at a live `int`; `base` must point at `num` live `int`s in ascending order.
unsafe fn obj_bsearch_nid(key: *const c_int, base: *const c_int, num: c_int) -> *const c_int {
    // SAFETY: the table and comparator match per the contract.
    unsafe {
        OBJ_bsearch_(
            key.cast::<c_void>(),
            base.cast::<c_void>(),
            num,
            size_of::<c_int>() as c_int,
            Some(nid_cmp_bsearch),
        )
    }
    .cast::<c_int>()
}

/// `int X509_supported_extension(X509_EXTENSION *ex)` — `v3_purp.c:309-346`.
///
/// Answers 1 when the extension's NID is one the verify process understands, else 0. The table
/// (`v3_purp.c:318-336`) is ascending, so a binary search decides it.
///
/// # Safety
///
/// `ex` must be a live `X509_EXTENSION`.
#[no_mangle]
pub unsafe extern "C" fn X509_supported_extension(ex: *mut X509Extension) -> c_int {
    // The authority's `supported_nids[]` (`v3_purp.c:318-336`), ascending.
    const SUPPORTED_NIDS: [c_int; 15] = [
        NID_netscape_cert_type,      // 71
        NID_key_usage,               // 83
        NID_subject_alt_name,        // 85
        NID_basic_constraints,       // 87
        NID_certificate_policies,    // 89
        NID_crl_distribution_points, // 103
        NID_ext_key_usage,           // 126
        NID_sbgp_ipAddrBlock,        // 290
        NID_sbgp_autonomousSysNum,   // 291
        NID_id_pkix_OCSP_noCheck,    // 369
        NID_policy_constraints,      // 401
        NID_proxyCertInfo,           // 663
        NID_name_constraints,        // 666
        NID_policy_mappings,         // 747
        NID_inhibit_any_policy,      // 748
    ];

    // SAFETY: `ex` is live per the contract.
    let ex_nid = unsafe { OBJ_obj2nid(X509_EXTENSION_get_object(ex)) };
    if ex_nid == NID_undef {
        return 0;
    }
    // SAFETY: `ex_nid` and the static table are live `int`s.
    if !unsafe { obj_bsearch_nid(&raw const ex_nid, SUPPORTED_NIDS.as_ptr(), 15) }.is_null() {
        return 1;
    }
    0
}

// ---------------------------------------------------------------------------------------------
// Building the extension cache — `v3_purp.c:349-679`
// ---------------------------------------------------------------------------------------------

/// The authority's release for one decoded cache value.
type Release<T> = unsafe extern "C" fn(*mut T);

/// One decoded value, owned until the cache is published (or released if construction is
/// abandoned).
///
/// `ptr` is always a value the matching decoder produced, and `release` is that value's authority
/// destructor. `Drop` runs the release exactly once; [`Self::into_raw`] transfers the value to the
/// certificate's cache slot without releasing it. This is the **single** owner type for both the
/// construction slots and the teardown path, so no value can be released twice.
struct CacheValue<T> {
    ptr: ptr::NonNull<T>,
    release: Release<T>,
}

impl<T> CacheValue<T> {
    /// Adopt a decoded value (NULL is the absent-extension case and answers `None`).
    ///
    /// # Safety
    ///
    /// `ptr` must be NULL or a live value produced by the decoder whose `release` is passed, and
    /// no other owner may release it.
    unsafe fn adopt(ptr: *mut T, release: Release<T>) -> Option<Self> {
        ptr::NonNull::new(ptr).map(|ptr| CacheValue { ptr, release })
    }

    fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Transfer ownership to the caller without releasing the value.
    fn into_raw(self) -> *mut T {
        let p = self.ptr.as_ptr();
        core::mem::forget(self);
        p
    }
}

impl<T> Drop for CacheValue<T> {
    fn drop(&mut self) {
        // SAFETY: `adopt`'s contract says `release` matches this value, and `Drop` runs once.
        unsafe { (self.release)(self.ptr.as_ptr()) };
    }
}

/// Drop one teardown value, recording its address in the test-only release audit.
#[inline]
fn release_cache_value<T>(value: Option<CacheValue<T>>) {
    #[cfg(test)]
    if let Some(value) = value.as_ref() {
        release_audit::record(value.as_ptr() as usize);
    }
    drop(value);
}

/// The `sk_DIST_POINT_pop_free(..., DIST_POINT_free)` release for a decoded CRLDP stack.
///
/// # Safety
///
/// `stack` must be NULL or a stack of `DIST_POINT` values this module's decoder produced.
unsafe extern "C" fn release_dist_points(stack: *mut OpenSslStack) {
    // SAFETY: `stack` owns its points; the thunk releases each one.
    unsafe { OPENSSL_sk_pop_free(stack, Some(dist_point_free_thunk)) };
}

/// # Safety
///
/// `elem` must be NULL or a `DIST_POINT` the stack owns.
unsafe extern "C" fn dist_point_free_thunk(elem: *mut c_void) {
    // SAFETY: the stack holds `DIST_POINT *` values per its declaration.
    unsafe { DIST_POINT_free(elem.cast::<DistPoint>()) };
}

/// The `sk_IPAddressFamily_pop_free(..., IPAddressFamily_free)` release for RFC 3779 address
/// blocks.
///
/// # Safety
///
/// `stack` must be NULL or a stack of `IPAddressFamily` values this module's decoder produced.
unsafe extern "C" fn release_address_families(stack: *mut OpenSslStack) {
    // SAFETY: `stack` owns its families; the thunk releases each one.
    unsafe { OPENSSL_sk_pop_free(stack, Some(ip_address_family_free_thunk)) };
}

/// # Safety
///
/// `elem` must be NULL or an `IPAddressFamily` the stack owns.
unsafe extern "C" fn ip_address_family_free_thunk(elem: *mut c_void) {
    // SAFETY: the stack holds `IPAddressFamily *` values per its declaration.
    unsafe { IPAddressFamily_free(elem.cast::<IpAddressFamily>()) };
}

/// The `sk_ASN1_OBJECT_pop_free(..., ASN1_OBJECT_free)` release for a decoded extended-key-usage
/// stack.
///
/// # Safety
///
/// `stack` must be NULL or a stack of `ASN1_OBJECT` values this module's decoder produced.
unsafe extern "C" fn release_extended_key_usage(stack: *mut OpenSslStack) {
    // SAFETY: `stack` owns its objects; the thunk releases each one.
    unsafe { OPENSSL_sk_pop_free(stack, Some(asn1_object_free_thunk)) };
}

/// Test-only accounting of the cache values released by [`ossl_x509v3_cache_free`], keyed by
/// address.
///
/// The normal suite cannot install a counting allocator (that is a process-global act reserved
/// for the `adv_alloc` probes), so the teardown records each address it releases here. The map is
/// thread-local so tests running in parallel cannot contribute, and a test resets it before it
/// builds the cache. Nothing here exists in a non-test build.
#[cfg(test)]
mod release_audit {
    use std::cell::RefCell;

    thread_local! {
        static RELEASES: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    }

    /// Forget every observation made on this thread.
    pub(super) fn reset() {
        RELEASES.with(|releases| releases.borrow_mut().clear());
    }

    /// Record one teardown release of `ptr`.
    pub(super) fn record(ptr: usize) {
        RELEASES.with(|releases| {
            let mut releases = releases.borrow_mut();
            match releases.iter_mut().find(|(p, _)| *p == ptr) {
                Some((_, count)) => *count += 1,
                None => releases.push((ptr, 1)),
            }
        });
    }

    /// How many times this thread's teardown released `ptr`.
    pub(super) fn count(ptr: usize) -> usize {
        RELEASES.with(|releases| {
            releases
                .borrow()
                .iter()
                .find(|(p, _)| *p == ptr)
                .map_or(0, |(_, count)| *count)
        })
    }
}

/// The result of decoding one cache slot: the value (owned here until publication) and whether
/// the authority considers the extension well formed.
struct Decoded<T> {
    value: Option<CacheValue<T>>,
    valid: bool,
}

/// Every output of one cache construction, owned locally until the single publication point.
struct CacheBuild {
    flags: c_uint,
    pathlen: c_long,
    pcpathlen: c_long,
    kusage: c_uint,
    xkusage: c_uint,
    nscert: c_uint,
    sha1_hash: [c_uchar; 20],
    skid: Option<CacheValue<Asn1String>>,
    akid: Option<CacheValue<AuthorityKeyid>>,
    crldp: Option<CacheValue<OpenSslStack>>,
    altname: Option<CacheValue<OpenSslStack>>,
    nc: Option<CacheValue<NameConstraints>>,
    rfc3779_addr: Option<CacheValue<OpenSslStack>>,
    rfc3779_asid: Option<CacheValue<AsIdentifiers>>,
}

impl CacheBuild {
    /// Decode and derive the whole cache **without writing any cache member of `x`**.
    ///
    /// Each slot is owned by a [`CacheValue`] until [`Self::publish`] transfers it to the
    /// certificate; a slot whose decode fails is `None`, never a partially built object. The
    /// resulting cache is a complete invalid state when `EXFLAG_INVALID` is set, which is the
    /// authority's own contract: `x509_vfy` may still consume the slots that decoded successfully
    /// after a cache failure.
    ///
    /// # Safety
    ///
    /// `x` must be live and write-locked, and its cache slots must be NULL (true on every path
    /// that reaches here: `EXFLAG_SET` was clear and `d2i_X509`'s pre-operation clears them).
    unsafe fn build(x: *mut X509) -> CacheBuild {
        // SAFETY: the enclosing function's contract is the contract for every pointer below.
        unsafe {
            let mut flags = (*x).ex_flags & !EXFLAG_SET;
            let mut pathlen: c_long = -1;
            let mut pcpathlen = (*x).ex_pcpathlen;
            let mut kusage = (*x).ex_kusage;
            let mut xkusage: c_uint;
            let mut nscert = (*x).ex_nscert;
            let mut sha1_hash = (*x).sha1_hash;

            // Cache the SHA1 digest of the cert.
            if X509_digest(x, EVP_sha1(), sha1_hash.as_mut_ptr(), ptr::null_mut()) == 0 {
                flags |= EXFLAG_NO_FINGERPRINT;
            }

            // V1 should mean no extensions ...
            if X509_get_version(x) == X509_VERSION_1 {
                flags |= EXFLAG_V1;
            }

            let mut i: c_int = 0;

            // Handle basic constraints.
            let bs = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_basic_constraints, &raw mut i, ptr::null_mut())
                    .cast::<BasicConstraints>(),
                BASIC_CONSTRAINTS_free,
            );
            if let Some(bs) = bs {
                let bs = bs.as_ptr();
                if (*bs).ca != 0 {
                    flags |= EXFLAG_CA;
                }
                if !(*bs).pathlen.is_null() {
                    if (*(*bs).pathlen).type_ == V_ASN1_NEG_INTEGER {
                        raise_site(&V3_PURP_484);
                        flags |= EXFLAG_INVALID;
                    } else {
                        pathlen = ASN1_INTEGER_get((*bs).pathlen);
                    }
                }
                flags |= EXFLAG_BCONS;
            } else if i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle proxy certificates.
            let pci = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_proxyCertInfo, &raw mut i, ptr::null_mut())
                    .cast::<ProxyCertInfoExtension>(),
                PROXY_CERT_INFO_EXTENSION_free,
            );
            if let Some(pci) = pci {
                let pci = pci.as_ptr();
                let has_ca_flag = (flags & EXFLAG_CA) != 0;
                let has_san = X509_get_ext_by_NID(x, NID_subject_alt_name, -1) >= 0;
                let has_ian = X509_get_ext_by_NID(x, NID_issuer_alt_name, -1) >= 0;
                if has_ca_flag || has_san || has_ian {
                    flags |= EXFLAG_INVALID;
                }
                if !(*pci).pcPathLengthConstraint.is_null() {
                    pcpathlen = ASN1_INTEGER_get((*pci).pcPathLengthConstraint);
                } else {
                    pcpathlen = -1;
                }
                flags |= EXFLAG_PROXY;
            } else if i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle (basic) key usage.
            let usage = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_key_usage, &raw mut i, ptr::null_mut())
                    .cast::<Asn1String>(),
                ASN1_BIT_STRING_free,
            );
            if let Some(usage) = usage {
                let usage = usage.as_ptr();
                kusage = 0;
                let length = (*usage).length;
                if length > 0 {
                    kusage = *(*usage).data as c_uint;
                    if length > 1 {
                        kusage |= (*(*usage).data.add(1) as c_uint) << 8;
                    }
                }
                flags |= EXFLAG_KUSAGE;
                // Check for empty key usage according to RFC 5280 section 4.2.1.3.
                if kusage == 0 {
                    raise_site(&V3_PURP_525);
                    flags |= EXFLAG_INVALID;
                }
            } else if i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle extended key usage.
            xkusage = 0;
            let extusage = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_ext_key_usage, &raw mut i, ptr::null_mut())
                    .cast::<OpenSslStack>(),
                release_extended_key_usage,
            );
            if let Some(extusage) = extusage {
                let extusage = extusage.as_ptr();
                flags |= EXFLAG_XKUSAGE;
                let n = OPENSSL_sk_num(extusage);
                for j in 0..n {
                    let nid = OBJ_obj2nid(OPENSSL_sk_value(extusage, j).cast::<Asn1Object>());
                    match nid {
                        NID_server_auth => xkusage |= XKU_SSL_SERVER,
                        NID_client_auth => xkusage |= XKU_SSL_CLIENT,
                        NID_email_protect => xkusage |= XKU_SMIME,
                        NID_code_sign => xkusage |= XKU_CODE_SIGN,
                        NID_ms_sgc | NID_ns_sgc => xkusage |= XKU_SGC,
                        NID_OCSP_sign => xkusage |= XKU_OCSP_SIGN,
                        NID_time_stamp => xkusage |= XKU_TIMESTAMP,
                        NID_dvcs => xkusage |= XKU_DVCS,
                        NID_anyExtendedKeyUsage => xkusage |= XKU_ANYEKU,
                        // Ignore unknown extended key usage.
                        _ => {}
                    }
                }
            } else if i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle legacy Netscape extension.
            let ns = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_netscape_cert_type, &raw mut i, ptr::null_mut())
                    .cast::<Asn1String>(),
                ASN1_BIT_STRING_free,
            );
            if let Some(ns) = ns {
                let ns = ns.as_ptr();
                nscert = if (*ns).length > 0 {
                    *(*ns).data as c_uint
                } else {
                    0
                };
                flags |= EXFLAG_NSCERT;
            } else if i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle subject key identifier and issuer/authority key identifier.
            let skid = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_subject_key_identifier, &raw mut i, ptr::null_mut())
                    .cast::<Asn1String>(),
                ASN1_OCTET_STRING_free,
            );
            if skid.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            let akid = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_authority_key_identifier, &raw mut i, ptr::null_mut())
                    .cast::<AuthorityKeyid>(),
                AUTHORITY_KEYID_free,
            );
            if akid.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Check if subject name matches issuer.
            if X509_NAME_cmp(X509_get_subject_name(x), X509_get_issuer_name(x)) == 0 {
                flags |= EXFLAG_SI; // Cert is self-issued
                let akid_ptr: *const AuthorityKeyid = akid
                    .as_ref()
                    .map_or(ptr::null(), |v| v.as_ptr().cast_const());
                let skid_ptr: *const Asn1String = skid
                    .as_ref()
                    .map_or(ptr::null(), |v| v.as_ptr().cast_const());
                let akid_ok =
                    akid_ptr.is_null() || check_akid_with_skid(x, akid_ptr, skid_ptr) == X509_V_OK;
                let sig_ok = check_sig_alg_match(X509_get0_pubkey(x), x) == X509_V_OK;
                // .. and the signature alg matches the PUBKEY alg.
                if akid_ok && sig_ok {
                    flags |= EXFLAG_SS; // indicate self-signed
                }
            }

            // Handle subject alternative names and various other extensions.
            let altname = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_subject_alt_name, &raw mut i, ptr::null_mut())
                    .cast::<OpenSslStack>(),
                GENERAL_NAMES_free,
            );
            if altname.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            let nc = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_name_constraints, &raw mut i, ptr::null_mut())
                    .cast::<NameConstraints>(),
                NAME_CONSTRAINTS_free,
            );
            if nc.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            // Handle CRL distribution point entries. No relative name is expanded here: see
            // [`setup_crldp`] and CVE-2026-35189.
            let crldp = setup_crldp(x);
            if !crldp.valid {
                flags |= EXFLAG_INVALID;
            }

            let rfc3779_addr = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_sbgp_ipAddrBlock, &raw mut i, ptr::null_mut())
                    .cast::<OpenSslStack>(),
                release_address_families,
            );
            if rfc3779_addr.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            let rfc3779_asid = CacheValue::adopt(
                X509_get_ext_d2i(x, NID_sbgp_autonomousSysNum, &raw mut i, ptr::null_mut())
                    .cast::<AsIdentifiers>(),
                ASIdentifiers_free,
            );
            if rfc3779_asid.is_none() && i != -1 {
                flags |= EXFLAG_INVALID;
            }

            let ext_count = X509_get_ext_count(x);
            for k in 0..ext_count {
                let ex = X509_get_ext(x, k);
                let nid = OBJ_obj2nid(X509_EXTENSION_get_object(ex));

                if nid == NID_freshest_crl {
                    flags |= EXFLAG_FRESHEST;
                }
                if X509_EXTENSION_get_critical(ex) == 0 {
                    continue;
                }
                if X509_supported_extension(ex) == 0 {
                    flags |= EXFLAG_CRITICAL;
                    break;
                }
                match nid {
                    NID_basic_constraints => flags |= EXFLAG_BCONS_CRITICAL,
                    NID_authority_key_identifier => flags |= EXFLAG_AKID_CRITICAL,
                    NID_subject_key_identifier => flags |= EXFLAG_SKID_CRITICAL,
                    NID_subject_alt_name => flags |= EXFLAG_SAN_CRITICAL,
                    _ => {}
                }
            }

            CacheBuild {
                flags,
                pathlen,
                pcpathlen,
                kusage,
                xkusage,
                nscert,
                sha1_hash,
                skid,
                akid,
                crldp: crldp.value,
                altname,
                nc,
                rfc3779_addr,
                rfc3779_asid,
            }
        }
    }

    /// Install every decoded value and scalar in one place, under the caller's write lock, and
    /// return the flag word for the caller to store last.
    ///
    /// # Safety
    ///
    /// `x` must be live and write-locked; its cache slots must be NULL; called once per build.
    unsafe fn publish(self, x: *mut X509) -> c_uint {
        let CacheBuild {
            flags,
            pathlen,
            pcpathlen,
            kusage,
            xkusage,
            nscert,
            sha1_hash,
            skid,
            akid,
            crldp,
            altname,
            nc,
            rfc3779_addr,
            rfc3779_asid,
        } = self;
        // SAFETY: `x` is live and write-locked per the contract; each `into_raw` transfers one
        // value exactly once and every absent slot writes NULL.
        unsafe {
            debug_assert!(
                (*x).skid.is_null()
                    && (*x).akid.is_null()
                    && (*x).crldp.is_null()
                    && (*x).altname.is_null()
                    && (*x).nc.is_null()
                    && (*x).rfc3779_addr.is_null()
                    && (*x).rfc3779_asid.is_null(),
                "a cache slot was already installed before publication"
            );
            (*x).ex_pathlen = pathlen;
            (*x).ex_pcpathlen = pcpathlen;
            (*x).ex_kusage = kusage;
            (*x).ex_xkusage = xkusage;
            (*x).ex_nscert = nscert;
            (*x).sha1_hash = sha1_hash;
            (*x).skid = skid.map_or(ptr::null_mut(), |v| v.into_raw());
            (*x).set_akid(akid.map_or(ptr::null_mut(), |v| v.into_raw()));
            (*x).crldp = crldp.map_or(ptr::null_mut(), |v| v.into_raw());
            (*x).altname = altname.map_or(ptr::null_mut(), |v| v.into_raw());
            (*x).set_nc(nc.map_or(ptr::null_mut(), |v| v.into_raw()));
            (*x).rfc3779_addr =
                rfc3779_addr.map_or(ptr::null_mut(), |v| v.into_raw().cast::<c_void>());
            (*x).rfc3779_asid =
                rfc3779_asid.map_or(ptr::null_mut(), |v| v.into_raw().cast::<c_void>());
        }
        flags
    }
}

/// `static int setup_dp(DIST_POINT *dp)` — `v3_purp.c:357-376` (3.6.5).
///
/// Validates one distribution point and unpacks its reason flags. **The full relative name is not
/// computed here**: 3.6.5 moved that to [`crldp_full_name`], which the CRL-checking code calls only
/// when a CRL is actually matched against the certificate. Constructing it eagerly cost an
/// `X509_NAME_dup` of the issuer name per relative distribution point, which a certificate with
/// many such points could turn into hundreds of megabytes of heap on a plain handshake (CVE-2026-
/// 35189). Answers 1 on success and 0 for an invalid point.
///
/// # Safety
///
/// `dp` must be a live `DIST_POINT` whose `distpoint`, `reasons` and `CRLissuer` members are its
/// own.
unsafe fn setup_dp(dp: *mut DistPoint) -> c_int {
    // SAFETY: `dp` is live per the contract.
    if unsafe { (*dp).distpoint.is_null() && OPENSSL_sk_num((*dp).CRLissuer) <= 0 } {
        // SAFETY: the site is a compiled-in constant.
        unsafe { raise_site(&V3_PURP_355) };
        return 0;
    }
    // SAFETY: `dp` is live; its reason bit string is NULL or live.
    if !unsafe { (*dp).reasons.is_null() } {
        // SAFETY: `reasons` is non-NULL and live.
        let reasons = unsafe { (*dp).reasons };
        // SAFETY: `reasons` is a live ASN1_BIT_STRING.
        let length = unsafe { (*reasons).length };
        if length > 0 {
            // SAFETY: the bit string has at least one octet.
            unsafe { (*dp).dp_reasons = *(*reasons).data as c_int };
        }
        if length > 1 {
            // SAFETY: the bit string has at least two octets.
            unsafe { (*dp).dp_reasons |= (*(*reasons).data.add(1) as c_int) << 8 };
        }
        // SAFETY: `dp` is live and writable.
        unsafe { (*dp).dp_reasons &= CRLDP_ALL_REASONS };
    } else {
        // SAFETY: `dp` is live and writable.
        unsafe { (*dp).dp_reasons = CRLDP_ALL_REASONS };
    }
    1
}

/// `static X509_NAME *crldp_full_name(const X509 *x, const DIST_POINT *dp)` —
/// `x509_vfy.c:1756-1782` (3.6.5).
///
/// The full name of a `nameRelativeToCRLIssuer` distribution point: the CRL issuer name (the
/// `directoryName` in `dp->CRLissuer` when there is one, else the certificate's issuer) with the
/// relative fragment appended. The result is a **fresh** `X509_NAME` owned by the caller and is
/// deliberately not stored in `dp->distpoint->dpname`: once the extension cache is published the
/// certificate is shared without locking, and naming it here rather than at parse time is the
/// CVE-2026-35189 repair. NULL on error.
///
/// The issuer choice is the 3.6.4 reader's, including its non-compliance note: RFC 5280 §4.2.1.13
/// says `CRLissuer` has at most one `GEN_DIRNAME`, and this takes the first one that is one.
///
/// # Safety
///
/// `x` must be a live `X509` whose `crldp` holds `dp`; `dp` must be a live `DIST_POINT` of
/// `relativename` type.
pub(crate) unsafe fn crldp_full_name(x: *const X509, dp: *const DistPoint) -> *mut X509Name {
    let mut iname: *const X509Name = ptr::null();
    // SAFETY: `dp` is live; `CRLissuer` is a live stack.
    let n = unsafe { OPENSSL_sk_num((*dp).CRLissuer) };
    for i in 0..n {
        // SAFETY: `i` is a valid index and `CRLissuer` is the live stack.
        let gen = unsafe { OPENSSL_sk_value((*dp).CRLissuer, i) }.cast::<GeneralName>();
        // SAFETY: `gen` is a live general name.
        if unsafe { (*gen).type_ } == GEN_DIRNAME {
            // SAFETY: a `GEN_DIRNAME` name carries its directory name in the union.
            iname = unsafe { (*gen).d.directoryName };
            break;
        }
    }
    if iname.is_null() {
        // SAFETY: `x` is live per the contract.
        iname = unsafe { X509_get_issuer_name(x) };
    }
    // SAFETY: `dp` is a live `relativename` and `iname` is a live name.
    unsafe { ossl_dist_point_name_full((*dp).distpoint, iname) }
}

/// `static int setup_crldp(X509 *x)` — `v3_purp.c:376-395` (3.6.5).
///
/// Decodes and validates the certificate's CRL distribution points, returning the stack as an owned
/// [`CacheValue`] for the caller to publish, but **does not expand any relative name**. Answers a
/// value whose `valid` is false when the extension is malformed or a point is invalid.
///
/// The decoded stack is returned even on an invalid point, because that is the authority's cache
/// state: `EXFLAG_INVALID` is published alongside the successfully decoded stack.
///
/// # Safety
///
/// `x` must be a live `X509` whose `crldp` cache slot is NULL.
unsafe fn setup_crldp(x: *mut X509) -> Decoded<OpenSslStack> {
    let mut i: c_int = 0;
    // SAFETY: `x` is live; `&i` is a writable crit out-param and the decoded stack is this call's.
    let value = unsafe {
        CacheValue::adopt(
            X509_get_ext_d2i(x, NID_crl_distribution_points, &raw mut i, ptr::null_mut())
                .cast::<OpenSslStack>(),
            release_dist_points,
        )
    };
    let mut valid = !(value.is_none() && i != -1);
    if let Some(stack) = value.as_ref() {
        // SAFETY: `stack` is the stack `X509_get_ext_d2i` produced.
        let n = unsafe { OPENSSL_sk_num(stack.as_ptr()) };
        for k in 0..n {
            // SAFETY: `k` is a valid index and `stack` is the decoded stack.
            let dp = unsafe { OPENSSL_sk_value(stack.as_ptr(), k) }.cast::<DistPoint>();
            // SAFETY: `dp` is a live distribution point.
            if unsafe { setup_dp(dp) } == 0 {
                valid = false;
                break;
            }
        }
    }
    Decoded { value, valid }
}

/// `static int check_sig_alg_match(const EVP_PKEY *issuer_key, const X509 *subject)` —
/// `v3_purp.c:409-423`.
///
/// Matches the subject's signature algorithm against the issuer's public-key algorithm, answering
/// the `X509_V_*` reason for a mismatch.
///
/// # Safety
///
/// `issuer_key` must be NULL or a live `EVP_PKEY`; `subject` must be a live `X509`.
unsafe fn check_sig_alg_match(issuer_key: *const EvpPkey, subject: *const X509) -> c_int {
    if issuer_key.is_null() {
        return X509_V_ERR_NO_ISSUER_PUBLIC_KEY;
    }
    // SAFETY: `subject` is live per the contract.
    let signid = unsafe { OBJ_obj2nid((*subject).cert_info.signature.algorithm) };
    let mut subj_sig_nid: c_int = 0;
    // SAFETY: `&subj_sig_nid` is writable; the pkey out-param is unused.
    if unsafe { OBJ_find_sigid_algs(signid, ptr::null_mut(), &raw mut subj_sig_nid) } == 0 {
        return X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM;
    }
    // SAFETY: `issuer_key` is non-NULL and live; the short name is a static string.
    if unsafe { EVP_PKEY_is_a(issuer_key, OBJ_nid2sn(subj_sig_nid)) } != 0 {
        return X509_V_OK;
    }
    // SAFETY: as above; the `RSA` spelling is a static string.
    if unsafe { EVP_PKEY_is_a(issuer_key, c"RSA".as_ptr()) } != 0 && subj_sig_nid == NID_rsassaPss {
        return X509_V_OK;
    }
    X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH
}

/// `int ossl_x509v3_cache_extensions(X509 *x)` — `v3_purp.c:440-679`.
///
/// Caches the certificate's SHA-1 fingerprint, extension flags, key-usage words, key identifiers,
/// alternative names, name constraints, CRL distribution points and RFC 3779 blocks, and derives
/// the self-issued/self-signed flags. Answers 1 on success and 0 when the certificate is invalid.
///
/// Every decoded value is built into a local owner and installed in one publication step at the
/// end, so a reader that observes the completed cache never observes a half-built one. The cache
/// is immutable after publication; the deliberate exception to that rule is the lazy CRLDP name
/// (see [`crldp_full_name`]), which is never written into the cached distribution point.
///
/// ## Concurrency: why the unlocked readers are ordered
///
/// `EXFLAG_SET` is stored **last**, while the `X509` write lock is held, and every cache member is
/// written only before it in that same critical section. A second builder observes `EXFLAG_SET` and
/// writes nothing. `x509_vfy` reads `ex_flags`, `altname`, `akid`, `skid`, `nc` and `crldp` without
/// the lock, but every such read is dominated, in the same thread, by a cache-building call on that
/// certificate: `X509_self_signed`, `X509_check_ca`, `X509_check_purpose` and
/// `ossl_x509_likely_issued`/`check_issued` all acquire and release this lock. If the reader built
/// the cache first, the writes are its own; if another thread built it first, the reader's lock
/// acquire is the happens-before edge after that thread's release. `build_chain` supplies that edge
/// for every chain member before `check_extensions` and the later revocation/policy stages read
/// anything, and `get0_best_issuer_sk`'s pre-`check_extensions` read is ordered by its own
/// `ossl_x509v3_cache_extensions(x)` call (S70), which is also what covers the
/// `X509_STORE_CTX_set0_trusted_stack` path where no earlier `check_issued` builds `x`. S70
/// exercises the real verify path and the trusted-stack path under TSan; see
/// `atlas-refresh/s70-concurrency.json`.
///
/// Scope of that argument: it covers the extension-cache fields above. `X509_set_proxy_pathlen`
/// still writes `ex_pcpathlen` without the lock (the authority does too), and the lazily built
/// `policy_cache` can set `EXFLAG_INVALID_POLICY` under this lock after a reader has already
/// released it; neither is covered here.
///
/// # Safety
///
/// `x` must be a live, unlocked `X509` with a live `lock` (or a NULL lock, which the authority's
/// `CRYPTO_THREAD_write_lock` refuses by answering 0).
#[no_mangle]
pub unsafe extern "C" fn ossl_x509v3_cache_extensions(x: *mut X509) -> c_int {
    // SAFETY: `x` is live per the contract; its lock field is NULL or live.
    if unsafe { CRYPTO_THREAD_write_lock((*x).lock.cast::<crate::runtime::thread::CryptoRwlock>()) }
        == 0
    {
        return 0;
    }
    // SAFETY: `x` is live and now write-locked.
    if (unsafe { (*x).ex_flags } & EXFLAG_SET) != 0 {
        // SAFETY: the lock is held.
        unsafe { CRYPTO_THREAD_unlock((*x).lock.cast::<crate::runtime::thread::CryptoRwlock>()) };
        // SAFETY: `x` is live.
        return c_int::from(unsafe { ((*x).ex_flags & EXFLAG_INVALID) == 0 });
    }

    // ERR_set_mark is a safe entry point with no pointer arguments.
    ERR_set_mark();

    // Decode and derive everything into local owners. `x`'s cache members stay untouched until
    // the publication step below, so no reader can see a partially built cache.
    // SAFETY: `x` is live and write-locked; its slots are NULL (see `CacheBuild::build`).
    let build = unsafe { CacheBuild::build(x) };
    // SAFETY: as above; `publish` transfers each staged value exactly once.
    let flags = unsafe { build.publish(x) };

    // Set x->siginf, ignoring errors due to unsupported algos. `siginf` owns nothing and is not
    // part of the staged ownership, but it must be complete before `EXFLAG_SET` publishes the
    // cache to a lock-free reader.
    // SAFETY: `x` is live.
    let _ = unsafe { ossl_x509_init_sig_info(x) };

    // The single publication point: every slot and scalar is installed, and `EXFLAG_SET` makes the
    // completed state visible. (A certificate whose extensions were invalid publishes the same
    // complete invalid state the authority does -- the slots that decoded successfully plus
    // `EXFLAG_INVALID` -- because `x509_vfy` still consumes those slots.)
    // SAFETY: `x` is live and write-locked.
    unsafe { (*x).ex_flags = flags | EXFLAG_SET };

    ERR_pop_to_mark();

    // SAFETY: `x` is live and write-locked.
    let invalid = (unsafe { (*x).ex_flags } & EXFLAG_INVALID) != 0;
    // SAFETY: the lock is held.
    unsafe { CRYPTO_THREAD_unlock((*x).lock.cast::<crate::runtime::thread::CryptoRwlock>()) };
    if invalid {
        // SAFETY: the site is a compiled-in constant.
        unsafe { raise_site(&V3_PURP_677) };
        0
    } else {
        1
    }
}

/// Release every cache value [`ossl_x509v3_cache_extensions`] installed and clear the slots.
///
/// Each non-NULL slot is re-adopted by the same [`CacheValue`] owner the construction path uses,
/// so the release runs through one audited implementation and a second call is a no-op. The
/// function is the cache's **teardown**; it is called when the certificate is freed or re-decoded,
/// not after publication while the cache is in use.
///
/// # Safety
///
/// `x` must be live and not concurrently read or built. Every non-NULL slot must be a value this
/// module installed (the cache invariant), not a value another owner still holds.
pub(crate) unsafe fn ossl_x509v3_cache_free(x: *mut X509) {
    // SAFETY: `x` is live per the contract; each `replace` removes the slot before the owner is
    // dropped, so the block is released exactly once even if a later slot's release runs.
    unsafe {
        release_cache_value(CacheValue::adopt(
            core::mem::replace(&mut (*x).skid, ptr::null_mut()),
            ASN1_OCTET_STRING_free,
        ));
        release_cache_value(CacheValue::adopt((*x).take_akid(), AUTHORITY_KEYID_free));
        release_cache_value(CacheValue::adopt(
            core::mem::replace(&mut (*x).crldp, ptr::null_mut()),
            release_dist_points,
        ));
        release_cache_value(CacheValue::adopt(
            core::mem::replace(&mut (*x).altname, ptr::null_mut()),
            GENERAL_NAMES_free,
        ));
        release_cache_value(CacheValue::adopt((*x).take_nc(), NAME_CONSTRAINTS_free));
        release_cache_value(CacheValue::adopt(
            core::mem::replace(&mut (*x).rfc3779_addr, ptr::null_mut()).cast::<OpenSslStack>(),
            release_address_families,
        ));
        release_cache_value(CacheValue::adopt(
            core::mem::replace(&mut (*x).rfc3779_asid, ptr::null_mut()).cast::<AsIdentifiers>(),
            ASIdentifiers_free,
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// CA and purpose checks — `v3_purp.c:693-975`
// ---------------------------------------------------------------------------------------------

/// The `ku_reject` macro (`v3_purp.c:426-427`): true when a key-usage extension is present and the
/// requested bits are absent.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn ku_reject(x: *const X509, usage: c_uint) -> bool {
    // SAFETY: `x` is live per the contract.
    unsafe { ((*x).ex_flags & EXFLAG_KUSAGE) != 0 && ((*x).ex_kusage & usage) == 0 }
}

/// The `xku_reject` macro (`v3_purp.c:428-429`).
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn xku_reject(x: *const X509, usage: c_uint) -> bool {
    // SAFETY: `x` is live per the contract.
    unsafe { ((*x).ex_flags & EXFLAG_XKUSAGE) != 0 && ((*x).ex_xkusage & usage) == 0 }
}

/// The `ns_reject` macro (`v3_purp.c:430-431`).
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn ns_reject(x: *const X509, usage: c_uint) -> bool {
    // SAFETY: `x` is live per the contract.
    unsafe { ((*x).ex_flags & EXFLAG_NSCERT) != 0 && ((*x).ex_nscert & usage) == 0 }
}

/// `static int check_ca(const X509 *x)` — `v3_purp.c:693-717`.
///
/// The CA check common to every purpose: 0 for not-a-CA, 1 for a CA, 3 for an absent
/// `basicConstraints` on a self-signed V1, 4 when key usage carries `keyCertSign`, and 5 for the
/// Netscape CA type.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn check_ca(x: *const X509) -> c_int {
    // keyUsage if present should allow cert signing
    // SAFETY: `x` is live per the contract.
    if unsafe { ku_reject(x, KU_KEY_CERT_SIGN) } {
        return 0;
    }
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & EXFLAG_BCONS) != 0 {
        // If basicConstraints says not a CA then say so
        // SAFETY: `x` is live.
        return c_int::from(unsafe { ((*x).ex_flags & EXFLAG_CA) != 0 });
    }
    // We support V1 roots for...  uh, I don't really know why.
    /// `V1_ROOT` — `EXFLAG_V1 | EXFLAG_SS` (`v3_purp.c:425`).
    const V1_ROOT: c_uint = EXFLAG_V1 | EXFLAG_SS;
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & V1_ROOT) == V1_ROOT {
        return 3;
    }
    // If key usage present it must have certSign so tolerate it
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & EXFLAG_KUSAGE) != 0 {
        return 4;
    }
    // Older certificates could have Netscape-specific CA types
    // SAFETY: `x` is live.
    let is_nscert = (unsafe { (*x).ex_flags } & EXFLAG_NSCERT) != 0;
    // SAFETY: `x` is live.
    let is_ns_ca = (unsafe { (*x).ex_nscert } & NS_ANY_CA) != 0;
    if is_nscert && is_ns_ca {
        return 5;
    }
    // Can this still be regarded a CA certificate?  I doubt it.
    0
}

/// `void X509_set_proxy_flag(X509 *x)` — `v3_purp.c:719-725`.
///
/// # Safety
///
/// `x` must be a live `X509` with a live `lock`.
#[no_mangle]
pub unsafe extern "C" fn X509_set_proxy_flag(x: *mut X509) {
    // SAFETY: `x` is live; its lock is live per the contract.
    if unsafe { CRYPTO_THREAD_write_lock((*x).lock.cast::<crate::runtime::thread::CryptoRwlock>()) }
        != 0
    {
        // SAFETY: `x` is live and now write-locked.
        unsafe { (*x).ex_flags |= EXFLAG_PROXY };
        // SAFETY: the lock is held.
        unsafe { CRYPTO_THREAD_unlock((*x).lock.cast::<crate::runtime::thread::CryptoRwlock>()) };
    }
}

/// `void X509_set_proxy_pathlen(X509 *x, long l)` — `v3_purp.c:727-730`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_set_proxy_pathlen(x: *mut X509, l: c_long) {
    // SAFETY: `x` is live and its field is writable.
    unsafe { (*x).ex_pcpathlen = l };
}

/// `int X509_check_ca(X509 *x)` — `v3_purp.c:732-739`.
///
/// Builds the cache and runs [`check_ca`]; 0 means either "not a CA" or an internal error, as the
/// authority documents.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_check_ca(x: *mut X509) -> c_int {
    // SAFETY: `x` is live per the contract.
    if unsafe { ossl_x509v3_cache_extensions(x) } == 0 {
        return 0;
    }
    // SAFETY: `x` is live and cached.
    unsafe { check_ca(x) }
}

/// `static int check_ssl_ca(const X509 *x)` — `v3_purp.c:742-750`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn check_ssl_ca(x: *const X509) -> c_int {
    // SAFETY: `x` is live per the contract.
    let ca_ret = unsafe { check_ca(x) };
    if ca_ret == 0 {
        return 0;
    }
    // Check nsCertType if present
    // SAFETY: `x` is live.
    c_int::from(ca_ret != 5 || (unsafe { (*x).ex_nscert } & NS_SSL_CA) != 0)
}

/// `static int check_purpose_ssl_client(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:752-766`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_ssl_client(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    // SAFETY: `x` is live per the contract.
    if unsafe { xku_reject(x, XKU_SSL_CLIENT) } {
        return 0;
    }
    if non_leaf != 0 {
        // SAFETY: `x` is live.
        return unsafe { check_ssl_ca(x) };
    }
    // We need to do digital signatures or key agreement
    // SAFETY: `x` is live.
    if unsafe { ku_reject(x, KU_DIGITAL_SIGNATURE | KU_KEY_AGREEMENT) } {
        return 0;
    }
    // nsCertType if present should allow SSL client use
    // SAFETY: `x` is live.
    if unsafe { ns_reject(x, NS_SSL_CLIENT) } {
        return 0;
    }
    1
}

/// `KU_TLS` — `KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT | KU_KEY_AGREEMENT` (`v3_purp.c:773-774`).
const KU_TLS: c_uint = KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT | KU_KEY_AGREEMENT;

/// `static int check_purpose_ssl_server(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:776-790`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_ssl_server(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    // SAFETY: `x` is live per the contract.
    if unsafe { xku_reject(x, XKU_SSL_SERVER | XKU_SGC) } {
        return 0;
    }
    if non_leaf != 0 {
        // SAFETY: `x` is live.
        return unsafe { check_ssl_ca(x) };
    }
    // SAFETY: `x` is live.
    if unsafe { ns_reject(x, NS_SSL_SERVER) } {
        return 0;
    }
    // SAFETY: `x` is live.
    if unsafe { ku_reject(x, KU_TLS) } {
        return 0;
    }
    1
}

/// `static int check_purpose_ns_ssl_server(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:792-801`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_ns_ssl_server(
    xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    // SAFETY: `x` is live per the contract.
    let ret = unsafe { check_purpose_ssl_server(xp, x, non_leaf) };
    if ret == 0 || non_leaf != 0 {
        return ret;
    }
    // We need to encipher or Netscape complains
    // SAFETY: `x` is live.
    if unsafe { ku_reject(x, KU_KEY_ENCIPHERMENT) } {
        0
    } else {
        ret
    }
}

/// `static int purpose_smime(const X509 *x, int non_leaf)` — `v3_purp.c:804-826`.
///
/// The common S/MIME check: an extended key usage must allow S/MIME, and a leaf may also derive 2
/// from the Netscape SSL-client workaround.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe fn purpose_smime(x: *const X509, non_leaf: c_int) -> c_int {
    // SAFETY: `x` is live per the contract.
    if unsafe { xku_reject(x, XKU_SMIME) } {
        return 0;
    }
    if non_leaf != 0 {
        // SAFETY: `x` is live.
        let ca_ret = unsafe { check_ca(x) };
        if ca_ret == 0 {
            return 0;
        }
        // Check nsCertType if present
        // SAFETY: `x` is live.
        if ca_ret != 5 || (unsafe { (*x).ex_nscert } & NS_SMIME_CA) != 0 {
            return ca_ret;
        }
        return 0;
    }
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & EXFLAG_NSCERT) != 0 {
        // SAFETY: `x` is live.
        if (unsafe { (*x).ex_nscert } & NS_SMIME) != 0 {
            return 1;
        }
        // Workaround for some buggy certificates
        // SAFETY: `x` is live.
        return if (unsafe { (*x).ex_nscert } & NS_SSL_CLIENT) != 0 {
            2
        } else {
            0
        };
    }
    1
}

/// `static int check_purpose_smime_sign(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:828-836`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_smime_sign(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    // SAFETY: `x` is live per the contract.
    let ret = unsafe { purpose_smime(x, non_leaf) };
    if ret == 0 || non_leaf != 0 {
        return ret;
    }
    // SAFETY: `x` is live.
    if unsafe { ku_reject(x, KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION) } {
        0
    } else {
        ret
    }
}

/// `static int check_purpose_smime_encrypt(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:838-846`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_smime_encrypt(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    // SAFETY: `x` is live per the contract.
    let ret = unsafe { purpose_smime(x, non_leaf) };
    if ret == 0 || non_leaf != 0 {
        return ret;
    }
    // SAFETY: `x` is live.
    if unsafe { ku_reject(x, KU_KEY_ENCIPHERMENT) } {
        0
    } else {
        ret
    }
}

/// `static int check_purpose_crl_sign(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:848-857`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_crl_sign(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    if non_leaf != 0 {
        // SAFETY: `x` is live per the contract.
        let ca_ret = unsafe { check_ca(x) };
        return if ca_ret == 2 { 0 } else { ca_ret };
    }
    // SAFETY: `x` is live.
    c_int::from(!unsafe { ku_reject(x, KU_CRL_SIGN) })
}

/// `static int check_purpose_ocsp_helper(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:863-874`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_ocsp_helper(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    if non_leaf != 0 {
        // SAFETY: `x` is live per the contract.
        return unsafe { check_ca(x) };
    }
    // Leaf certificate is checked in OCSP_verify()
    1
}

/// `static int check_purpose_timestamp_sign(const X509_PURPOSE *xp, const X509 *x, int non_leaf)`
/// — `v3_purp.c:876-916`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_timestamp_sign(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    if non_leaf != 0 {
        // SAFETY: `x` is live per the contract.
        return unsafe { check_ca(x) };
    }
    // SAFETY: `x` is live per the contract.
    let (flags, kusage, xkusage) = unsafe { ((*x).ex_flags, (*x).ex_kusage, (*x).ex_xkusage) };
    let sig_bits = KU_NON_REPUDIATION | KU_DIGITAL_SIGNATURE;
    if (flags & EXFLAG_KUSAGE) != 0 && ((kusage & !sig_bits) != 0 || (kusage & sig_bits) == 0) {
        return 0;
    }
    // Only timestamp key usage is permitted and it's required.
    if (flags & EXFLAG_XKUSAGE) == 0 || xkusage != XKU_TIMESTAMP {
        return 0;
    }
    // Extended Key Usage MUST be critical
    // SAFETY: `x` is live.
    let i_ext = unsafe { X509_get_ext_by_NID(x, NID_ext_key_usage, -1) };
    if i_ext >= 0
        // SAFETY: `i_ext` is a valid index and `x` is live.
        && unsafe { X509_EXTENSION_get_critical(X509_get_ext(x, i_ext)) } == 0
    {
        return 0;
    }
    1
}

/// `static int check_purpose_code_sign(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:918-969`.
///
/// # Safety
///
/// `x` must be a live `X509` whose cache has been built.
unsafe extern "C" fn check_purpose_code_sign(
    _xp: *const X509Purpose,
    x: *const X509,
    non_leaf: c_int,
) -> c_int {
    if non_leaf != 0 {
        // SAFETY: `x` is live per the contract.
        return unsafe { check_ca(x) };
    }
    // SAFETY: `x` is live per the contract.
    let (flags, kusage, xkusage) = unsafe { ((*x).ex_flags, (*x).ex_kusage, (*x).ex_xkusage) };
    // Key Usage
    if (flags & EXFLAG_KUSAGE) == 0 {
        return 0;
    }
    if (kusage & KU_DIGITAL_SIGNATURE) == 0 {
        return 0;
    }
    if (kusage & (KU_KEY_CERT_SIGN | KU_CRL_SIGN)) != 0 {
        return 0;
    }
    // Key Usage MUST be critical
    // SAFETY: `x` is live.
    let i_ext = unsafe { X509_get_ext_by_NID(x, NID_key_usage, -1) };
    if i_ext < 0 {
        return 0;
    }
    if i_ext >= 0 {
        // SAFETY: `i_ext` is a valid index and `x` is live.
        let ext = unsafe { X509_get_ext(x, i_ext) };
        // SAFETY: `ext` is a live extension.
        if unsafe { X509_EXTENSION_get_critical(ext) } == 0 {
            return 0;
        }
    }
    // Extended Key Usage
    if (flags & EXFLAG_XKUSAGE) == 0 {
        return 0;
    }
    if (xkusage & XKU_CODE_SIGN) == 0 {
        return 0;
    }
    if (xkusage & (XKU_ANYEKU | XKU_SSL_SERVER)) != 0 {
        return 0;
    }
    1
}

/// `static int no_check_purpose(const X509_PURPOSE *xp, const X509 *x, int non_leaf)` —
/// `v3_purp.c:971-975`.
///
/// # Safety
///
/// The arguments are ignored; no contract is required.
unsafe extern "C" fn no_check_purpose(
    _xp: *const X509Purpose,
    _x: *const X509,
    _non_leaf: c_int,
) -> c_int {
    1
}

// ---------------------------------------------------------------------------------------------
// The issuer checks — `v3_purp.c:990-1074`
// ---------------------------------------------------------------------------------------------

/// `int X509_check_issued(X509 *issuer, X509 *subject)` — `v3_purp.c:990-997`.
///
/// The name/AKID/signature-algorithm match followed by the issuer's key-usage signing allowance.
/// Answers 0 when `issuer` may have issued `subject`, else an `X509_V_*` reason.
///
/// # Safety
///
/// `issuer` and `subject` must each be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_check_issued(issuer: *mut X509, subject: *mut X509) -> c_int {
    // SAFETY: both are live per the contract.
    let ret = unsafe { ossl_x509_likely_issued(issuer, subject) };
    if ret != X509_V_OK {
        return ret;
    }
    // SAFETY: both are live per the contract.
    unsafe { ossl_x509_signing_allowed(issuer, subject) }
}

/// `int ossl_x509_likely_issued(X509 *issuer, X509 *subject)` — `v3_purp.c:1000-1020`.
///
/// Checks 1. (issuer name matches subject's issuer name), 2. (AKID matches) and 3. (signature
/// algorithm matches the issuer's public key), building both caches first.
///
/// # Safety
///
/// `issuer` and `subject` must each be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn ossl_x509_likely_issued(issuer: *mut X509, subject: *mut X509) -> c_int {
    // SAFETY: both are live per the contract.
    if unsafe { X509_NAME_cmp(X509_get_subject_name(issuer), X509_get_issuer_name(subject)) } != 0 {
        return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
    }
    // set issuer->skid and subject->akid
    // SAFETY: `issuer` is live per the contract.
    if unsafe { ossl_x509v3_cache_extensions(issuer) } == 0 {
        return X509_V_ERR_UNSPECIFIED;
    }
    // SAFETY: `subject` is live per the contract.
    if unsafe { ossl_x509v3_cache_extensions(subject) } == 0 {
        return X509_V_ERR_UNSPECIFIED;
    }
    // SAFETY: both are live and now cached.
    let ret = unsafe { X509_check_akid(issuer, (*subject).akid()) };
    if ret != X509_V_OK {
        return ret;
    }
    // Check if the subject signature alg matches the issuer's PUBKEY alg
    // SAFETY: both are live and cached.
    unsafe { check_sig_alg_match(X509_get0_pubkey(issuer), subject) }
}

/// `int ossl_x509_signing_allowed(const X509 *issuer, const X509 *subject)` — `v3_purp.c:1029-1038`.
///
/// Applies the issuer's key usage to the subject kind: a proxy subject needs `digitalSignature`,
/// anything else needs `keyCertSign`.
///
/// # Safety
///
/// `issuer` and `subject` must each be a live `X509` whose caches have been built.
#[no_mangle]
pub unsafe extern "C" fn ossl_x509_signing_allowed(
    issuer: *const X509,
    subject: *const X509,
) -> c_int {
    // SAFETY: both are live per the contract.
    if (unsafe { (*subject).ex_flags } & EXFLAG_PROXY) != 0 {
        // SAFETY: `issuer` is live.
        if unsafe { ku_reject(issuer, KU_DIGITAL_SIGNATURE) } {
            return X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE;
        }
    } else {
        // SAFETY: `issuer` is live.
        if unsafe { ku_reject(issuer, KU_KEY_CERT_SIGN) } {
            return X509_V_ERR_KEYUSAGE_NO_CERTSIGN;
        }
    }
    X509_V_OK
}

/// `int X509_check_akid(const X509 *issuer, const AUTHORITY_KEYID *akid)` — `v3_purp.c:1040-1074`.
///
/// Matches an authority key identifier against the issuer: the key ids, then the serial, then the
/// first directory name in the issuer sequence. A NULL `akid` is an unconditional OK.
///
/// # Safety
///
/// `issuer` must be a live `X509`; `akid` must be NULL or a live `AUTHORITY_KEYID`.
#[no_mangle]
pub unsafe extern "C" fn X509_check_akid(
    issuer: *const X509,
    akid: *const AuthorityKeyid,
) -> c_int {
    if akid.is_null() {
        return X509_V_OK;
    }
    // SAFETY: `issuer` is live per the contract, so its cached subject key id is NULL or live.
    let skid = unsafe { (*issuer).skid };
    // SAFETY: `issuer` is live and `akid` is non-NULL per the checks above.
    unsafe { check_akid_with_skid(issuer, akid, skid) }
}

/// The body of [`X509_check_akid`] with the issuer's subject key id supplied explicitly.
///
/// The cache builder calls this before publication, when the decoded `skid` lives in its staging
/// owner rather than in `issuer`'s slot; the exported entry point passes the installed slot. The
/// result is identical in both cases.
///
/// # Safety
///
/// `issuer` must be a live `X509`; `akid` must be a live `AUTHORITY_KEYID`; `skid` must be NULL or
/// a live `ASN1_OCTET_STRING`.
unsafe fn check_akid_with_skid(
    issuer: *const X509,
    akid: *const AuthorityKeyid,
    skid: *const Asn1String,
) -> c_int {
    // Check key ids (if present)
    // SAFETY: `akid` and `issuer` are live; `skid` is NULL or live per the contract.
    if !unsafe { (*akid).keyid.is_null() } && !skid.is_null() {
        // SAFETY: both key ids are live octet strings.
        if unsafe { ASN1_OCTET_STRING_cmp((*akid).keyid, skid) } != 0 {
            return X509_V_ERR_AKID_SKID_MISMATCH;
        }
    }
    // Check serial number
    // SAFETY: `akid` is live.
    if !unsafe { (*akid).serial.is_null() } {
        // SAFETY: `issuer` and `akid->serial` are live integers.
        if unsafe { ASN1_INTEGER_cmp(X509_get0_serialNumber(issuer), (*akid).serial) } != 0 {
            return X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH;
        }
    }
    // Check issuer name
    // SAFETY: `akid` is live.
    if !unsafe { (*akid).issuer.is_null() } {
        // SAFETY: `akid->issuer` is a live stack of general names.
        let gens = unsafe { (*akid).issuer };
        let mut nm: *mut X509Name = ptr::null_mut();
        // SAFETY: `gens` is the live stack.
        let n = unsafe { OPENSSL_sk_num(gens) };
        for i in 0..n {
            // SAFETY: `i` is a valid index and `gens` is the live stack.
            let gen = unsafe { OPENSSL_sk_value(gens, i) }.cast::<GeneralName>();
            // SAFETY: `gen` is a live general name.
            if unsafe { (*gen).type_ } == GEN_DIRNAME {
                // SAFETY: a `GEN_DIRNAME` name carries its directory name in the union.
                nm = unsafe { (*gen).d.directoryName };
                break;
            }
        }
        // SAFETY: `nm` is NULL or live and `issuer` is live.
        if !nm.is_null() && unsafe { X509_NAME_cmp(nm, X509_get_issuer_name(issuer)) } != 0 {
            return X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH;
        }
    }
    X509_V_OK
}

// ---------------------------------------------------------------------------------------------
// The cache accessors — `v3_purp.c:1076-1147`
// ---------------------------------------------------------------------------------------------

/// `uint32_t X509_get_extension_flags(X509 *x)` — `v3_purp.c:1076-1081`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get_extension_flags(x: *mut X509) -> c_uint {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    unsafe { X509_check_purpose(x, -1, 0) };
    // SAFETY: `x` is live.
    unsafe { (*x).ex_flags }
}

/// `uint32_t X509_get_key_usage(X509 *x)` — `v3_purp.c:1083-1089`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get_key_usage(x: *mut X509) -> c_uint {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return 0;
    }
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & EXFLAG_KUSAGE) != 0 {
        // SAFETY: `x` is live and its key-usage word is set.
        unsafe { (*x).ex_kusage }
    } else {
        c_uint::MAX
    }
}

/// `uint32_t X509_get_extended_key_usage(X509 *x)` — `v3_purp.c:1091-1097`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get_extended_key_usage(x: *mut X509) -> c_uint {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return 0;
    }
    // SAFETY: `x` is live.
    if (unsafe { (*x).ex_flags } & EXFLAG_XKUSAGE) != 0 {
        // SAFETY: `x` is live and its extended-key-usage word is set.
        unsafe { (*x).ex_xkusage }
    } else {
        c_uint::MAX
    }
}

/// `const ASN1_OCTET_STRING *X509_get0_subject_key_id(X509 *x)` — `v3_purp.c:1099-1105`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get0_subject_key_id(
    x: *mut X509,
) -> *const crate::asn1::layout::Asn1String {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return ptr::null();
    }
    // SAFETY: `x` is live.
    unsafe { (*x).skid }
}

/// `const ASN1_OCTET_STRING *X509_get0_authority_key_id(X509 *x)` — `v3_purp.c:1107-1113`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get0_authority_key_id(
    x: *mut X509,
) -> *const crate::asn1::layout::Asn1String {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return ptr::null();
    }
    // SAFETY: `x` is live; its akid cache slot is NULL or a live AUTHORITY_KEYID.
    if !unsafe { (*x).akid.is_null() } {
        // SAFETY: the akid is non-NULL and live.
        unsafe { (*(*x).akid()).keyid }
    } else {
        ptr::null()
    }
}

/// `const GENERAL_NAMES *X509_get0_authority_issuer(X509 *x)` — `v3_purp.c:1115-1121`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get0_authority_issuer(x: *mut X509) -> *const OpenSslStack {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return ptr::null();
    }
    // SAFETY: `x` is live; its akid cache slot is NULL or a live AUTHORITY_KEYID.
    if !unsafe { (*x).akid.is_null() } {
        // SAFETY: the akid is non-NULL and live.
        unsafe { (*(*x).akid()).issuer }
    } else {
        ptr::null()
    }
}

/// `const ASN1_INTEGER *X509_get0_authority_serial(X509 *x)` — `v3_purp.c:1123-1129`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get0_authority_serial(
    x: *mut X509,
) -> *const crate::asn1::layout::Asn1String {
    // Call for side-effect of computing hash and caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return ptr::null();
    }
    // SAFETY: `x` is live; its akid cache slot is NULL or a live AUTHORITY_KEYID.
    if !unsafe { (*x).akid.is_null() } {
        // SAFETY: the akid is non-NULL and live.
        unsafe { (*(*x).akid()).serial }
    } else {
        ptr::null()
    }
}

/// `long X509_get_pathlen(X509 *x)` — `v3_purp.c:1131-1138`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get_pathlen(x: *mut X509) -> c_long {
    // Called for side effect of caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return -1;
    }
    // SAFETY: `x` is live and cached.
    if (unsafe { (*x).ex_flags } & EXFLAG_BCONS) == 0 {
        return -1;
    }
    // SAFETY: `x` is live and cached.
    unsafe { (*x).ex_pathlen }
}

/// `long X509_get_proxy_pathlen(X509 *x)` — `v3_purp.c:1140-1147`.
///
/// # Safety
///
/// `x` must be a live `X509`.
#[no_mangle]
pub unsafe extern "C" fn X509_get_proxy_pathlen(x: *mut X509) -> c_long {
    // Called for side effect of caching extensions
    // SAFETY: `x` is live per the contract.
    if unsafe { X509_check_purpose(x, -1, 0) } != 1 {
        return -1;
    }
    // SAFETY: `x` is live and cached.
    if (unsafe { (*x).ex_flags } & EXFLAG_PROXY) == 0 {
        return -1;
    }
    // SAFETY: `x` is live and cached.
    unsafe { (*x).ex_pcpathlen }
}

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(X509Purpose => zero_state_sweep_x509_purpose);

#[cfg(test)]
mod crldp_lazy_tests {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::asn1::layout::MBSTRING_UTF8;
    use crate::asn1::string::{ASN1_OCTET_STRING_new, ASN1_OCTET_STRING_set};
    use crate::x509::v3_crld::DIST_POINT_set_dpname;
    use crate::x509::x509_ext::X509_add_ext;
    use crate::x509::x509_set::{X509_set_issuer_name, X509_set_subject_name, X509_set_version};
    use crate::x509::x509_v3::X509_EXTENSION_create_by_NID;
    use crate::x509::x509name::X509_NAME_add_entry_by_txt;
    use crate::x509::x_exten::X509_EXTENSION_free;
    use crate::x509::x_x509::{X509_free, X509_new, X509};
    use core::ffi::c_int;

    const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    const OID_O: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0a];

    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend_from_slice(&der_len(body.len()));
        v.extend_from_slice(body);
        v
    }

    fn atv(oid: &[u8], value: &[u8]) -> Vec<u8> {
        let mut body = oid.to_vec();
        body.extend_from_slice(&tlv(0x0c, value)); // UTF8String
        tlv(0x30, &body)
    }

    /// `DistributionPoint ::= SEQUENCE { distributionPoint [0] EXPLICIT DistributionPointName }`
    /// with `DistributionPointName ::= [1] IMPLICIT SET OF AttributeTypeAndValue`.
    fn relative_dp(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut rdn = Vec::new();
        for e in entries {
            rdn.extend_from_slice(e);
        }
        tlv(0x30, &tlv(0xA0, &tlv(0xA1, &rdn)))
    }

    /// `CRLDistributionPoints ::= SEQUENCE OF DistributionPoint`.
    fn crldp_der(points: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in points {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    /// A certificate whose issuer name is `rdns` entries of `value_len` bytes and whose CRLDP
    /// extension is `der`. Subject differs from issuer so the self-signed arm is not taken.
    ///
    /// # Safety
    /// The caller owns the returned certificate and releases it with `X509_free`.
    unsafe fn cert_with_crldp(rdns: usize, value_len: usize, der: &[u8]) -> *mut X509 {
        // SAFETY: every object is created here; the extension takes over its octet string.
        unsafe {
            let x = X509_new();
            assert!(!x.is_null());
            assert_eq!(X509_set_version(x, 2), 1);
            let issuer = crate::x509::x_name::X509_NAME_new();
            let subject = crate::x509::x_name::X509_NAME_new();
            assert!(!issuer.is_null() && !subject.is_null());
            let long = vec![b'i'; value_len];
            for _ in 0..rdns {
                assert_eq!(
                    X509_NAME_add_entry_by_txt(
                        issuer,
                        c"O".as_ptr(),
                        MBSTRING_UTF8,
                        long.as_ptr(),
                        long.len() as c_int,
                        -1,
                        0,
                    ),
                    1
                );
            }
            assert_eq!(
                X509_NAME_add_entry_by_txt(
                    subject,
                    c"CN".as_ptr(),
                    MBSTRING_UTF8,
                    c"leaf".as_ptr().cast::<u8>(),
                    4,
                    -1,
                    0,
                ),
                1
            );
            assert_eq!(X509_set_issuer_name(x, issuer), 1);
            assert_eq!(X509_set_subject_name(x, subject), 1);
            crate::x509::x_name::X509_NAME_free(issuer);
            crate::x509::x_name::X509_NAME_free(subject);
            let os = ASN1_OCTET_STRING_new();
            assert!(!os.is_null());
            assert_eq!(
                ASN1_OCTET_STRING_set(os, der.as_ptr(), der.len() as c_int),
                1
            );
            let ext =
                X509_EXTENSION_create_by_NID(ptr::null_mut(), NID_crl_distribution_points, 0, os);
            assert!(!ext.is_null(), "the CRLDP extension must build");
            assert_eq!(X509_add_ext(x, ext, -1), 1);
            X509_EXTENSION_free(ext);
            x
        }
    }

    /// # Safety
    /// `x` must be a live certificate whose extensions were cached.
    unsafe fn dp_at(x: *mut X509, i: c_int) -> *mut DistPoint {
        // SAFETY: `x` is live; `crldp` is its cached stack.
        let stack = unsafe { (*x).crldp };
        // SAFETY: `i` is in range per the caller.
        unsafe { OPENSSL_sk_value(stack, i) }.cast::<DistPoint>()
    }

    /// Add one extension whose DER-encoded `extnValue` is `der`.
    ///
    /// # Safety
    /// `x` must be a live `X509`.
    unsafe fn add_der_ext(x: *mut X509, nid: c_int, der: &[u8]) {
        // SAFETY: every object is created here; the extension takes over its octet string.
        unsafe {
            let os = ASN1_OCTET_STRING_new();
            assert!(!os.is_null());
            assert_eq!(
                ASN1_OCTET_STRING_set(os, der.as_ptr(), der.len() as c_int),
                1
            );
            let ext = X509_EXTENSION_create_by_NID(ptr::null_mut(), nid, 0, os);
            assert!(!ext.is_null(), "the extension must build");
            assert_eq!(X509_add_ext(x, ext, -1), 1);
            X509_EXTENSION_free(ext);
        }
    }

    /// The pre-fix (3.6.4) eager expansion, kept only as a negative control.
    ///
    /// It performs the name expansion `setup_crldp` used to do at parse time, so a test can show
    /// that the lazy-cache assertion (every `dpname` NULL after caching) actually detects it.
    ///
    /// # Safety
    /// `x` must be live and cached; every relative distribution point must be live.
    unsafe fn canary_eager_expand(x: *mut X509) -> usize {
        // SAFETY: `x` is live and cached per the contract.
        unsafe {
            let stack = (*x).crldp;
            let n = OPENSSL_sk_num(stack);
            let mut expanded = 0;
            for i in 0..n {
                let dp = OPENSSL_sk_value(stack, i).cast::<DistPoint>();
                let dpn = (*dp).distpoint;
                if !dpn.is_null() && (*dpn).type_ == 1 {
                    assert_eq!(DIST_POINT_set_dpname(dpn, X509_get_issuer_name(x)), 1);
                    expanded += 1;
                }
            }
            expanded
        }
    }

    /// The whole point of the 3.6.5 repair: caching a certificate expands no relative name.
    #[test]
    fn v3_purp_lazy_crldp_expands_no_relative_name_at_parse() {
        let _g = crate::test_support::lock_global_state();
        // The allocation the attacker controls is `distribution points x issuer size`: each
        // relative point is expanded against the whole issuer name. `organizationName`
        // is capped at 64 bytes by the string table, so 64 RDNs of 64 bytes is the largest
        // legal issuer this fixture can build; 64 points therefore request 64 issuer
        // duplicates (~64 x 64 entries) at cache time.
        const DPS: usize = 64;
        const RDNS: usize = 64;
        let points: Vec<Vec<u8>> = (0..DPS)
            .map(|i| {
                let mut v = b"dp".to_vec();
                v.extend_from_slice(i.to_string().as_bytes());
                relative_dp(&[atv(OID_CN, &v)])
            })
            .collect();
        let der = crldp_der(&points);
        // SAFETY: the certificate is created and released in this frame.
        unsafe {
            let x = cert_with_crldp(RDNS, 64, &der);
            assert_eq!(ossl_x509v3_cache_extensions(x), 1);
            // SAFETY: `x` is live and cached.
            let stack = (*x).crldp;
            // SAFETY: the stack is live.
            assert_eq!(OPENSSL_sk_num(stack), DPS as c_int);
            let mut expanded = 0usize;
            for i in 0..DPS as c_int {
                let dp = dp_at(x, i);
                // SAFETY: `dp` is live.
                let dpn = (*dp).distpoint;
                assert!(!dpn.is_null());
                // SAFETY: `dpn` is live.
                assert_eq!((*dpn).type_, 1, "the fixture is a relative name");
                // SAFETY: `dpn` is live; the cache field is NULL until a CRL match builds it.
                assert!(
                    (*dpn).dpname.is_null(),
                    "dp {i} was expanded during certificate parsing"
                );
                expanded += 1;
            }
            assert_eq!(expanded, DPS);
            // Measure what the eager path would have materialised: one name of this exact DER
            // size per point. `i2d` with a NULL out-param reports the length without encoding.
            // SAFETY: `x` is live and cached; `dp0` is in range.
            let dp0 = dp_at(x, 0);
            // SAFETY: `dp0` is live and relative; `x` is live.
            let full = crldp_full_name(x, dp0);
            assert!(!full.is_null());
            // SAFETY: `full` is a live name; a NULL out-param asks only for the length.
            let name_len = crate::x509::x_name::i2d_X509_NAME(full, ptr::null_mut());
            // SAFETY: `full` is this frame's own name.
            crate::x509::x_name::X509_NAME_free(full);
            assert!(name_len > 0);
            let eager_bytes = name_len as usize * DPS;
            eprintln!(
                "fixture: {DPS} relative DPs x {name_len} B expanded issuer name = {eager_bytes} B"
            );
            assert!(
                eager_bytes > 256 * 1024,
                "the fixture must be large enough to be meaningful"
            );
            X509_free(x);
        }
    }

    /// Querying a relative point on demand yields exactly the name the eager path produced.
    #[test]
    fn v3_purp_on_demand_full_name_matches_the_eager_expansion() {
        let _g = crate::test_support::lock_global_state();
        let der = crldp_der(&[relative_dp(&[atv(OID_CN, b"dp1"), atv(OID_O, b"org")])]);
        // SAFETY: the certificate is created and released in this frame.
        unsafe {
            let x = cert_with_crldp(3, 40, &der);
            assert_eq!(ossl_x509v3_cache_extensions(x), 1);
            let dp = dp_at(x, 0);
            // SAFETY: `dp` is live and relative; `x` is live.
            let full = crldp_full_name(x, dp);
            assert!(!full.is_null(), "an on-demand name must be available");
            // SAFETY: `x` is live.
            let issuer = crate::x509::x509_cmp::X509_get_issuer_name(x);
            // SAFETY: `issuer` is live.
            let issuer_entries = crate::x509::x509name::X509_NAME_entry_count(issuer);
            // SAFETY: `full` is live.
            assert_eq!(
                crate::x509::x509name::X509_NAME_entry_count(full),
                issuer_entries + 2,
                "issuer entries plus the two-entry fragment"
            );
            // The eager path, still used for the CRL's own issuing distribution point, is the
            // reference result.
            // SAFETY: `dp` is live; `issuer` is live; the cache belongs to `dp`.
            assert_eq!(DIST_POINT_set_dpname((*dp).distpoint, issuer), 1);
            // SAFETY: both names are live.
            assert_eq!(
                crate::x509::x509_cmp::X509_NAME_cmp(full, (*(*dp).distpoint).dpname),
                0
            );
            crate::x509::x_name::X509_NAME_free(full);
            X509_free(x);
        }
    }

    /// A malformed CRLDP encoding is still refused by the cache (the decode fails, so the
    /// certificate is marked invalid), and nothing is expanded.
    #[test]
    fn v3_purp_malformed_crldp_is_refused_without_expansion() {
        let _g = crate::test_support::lock_global_state();
        // A relative-name point whose outer [0] wrapper is truncated.
        let bad = tlv(0x30, &[0xA0, 0x05, 0xA1, 0x01, 0x30]);
        let der = tlv(0x30, &bad);
        // SAFETY: the certificate is created and released in this frame.
        unsafe {
            let x = cert_with_crldp(1, 4, &der);
            let _ = ossl_x509v3_cache_extensions(x);
            // SAFETY: `x` is live.
            assert!(
                (*x).crldp.is_null(),
                "the malformed extension must not decode"
            );
            // SAFETY: `x` is live.
            assert_ne!((*x).ex_flags & EXFLAG_INVALID, 0);
            X509_free(x);
        }
    }

    /// A slot whose decode fails is absent -- NULL, not a stale or partially built address.
    ///
    /// The valid certificate supplies a non-NULL address for the same slot, so the negative
    /// assertion is an address-identity comparison, not a release count.
    #[test]
    fn v3_purp_decode_failure_installs_no_slot() {
        let _g = crate::test_support::lock_global_state();
        let good_der = crldp_der(&[relative_dp(&[atv(OID_CN, b"dp")])]);
        // The outer [0] wrapper is truncated, so the CRLDP decode fails.
        let bad = tlv(0x30, &[0xA0, 0x05, 0xA1, 0x01, 0x30]);
        let bad_der = tlv(0x30, &bad);
        // SAFETY: both certificates are created and released in this frame.
        unsafe {
            let good = cert_with_crldp(1, 4, &good_der);
            assert_eq!(ossl_x509v3_cache_extensions(good), 1);
            let installed = (*good).crldp as usize;
            assert_ne!(installed, 0, "the valid fixture must install the slot");
            X509_free(good);

            let bad_x = cert_with_crldp(1, 4, &bad_der);
            // A slot that decodes successfully before the failing extension is still installed;
            // the failing slot itself is not.
            add_der_ext(bad_x, NID_subject_key_identifier, &tlv(0x04, b"\xaa\xbb"));
            assert_eq!(ossl_x509v3_cache_extensions(bad_x), 0);
            assert_ne!((*bad_x).ex_flags & EXFLAG_INVALID, 0);
            assert!(!(*bad_x).skid.is_null(), "the SKID slot decoded");
            let failed = (*bad_x).crldp as usize;
            assert_eq!(failed, 0, "the failed CRLDP slot must be NULL");
            assert_ne!(
                failed, installed,
                "no stale address may survive the failure"
            );
            X509_free(bad_x);
        }
    }

    /// The standard purpose table answers the authority's ids, trusts and short names.
    #[test]
    fn v3_purp_purpose_table_answers() {
        let _g = crate::test_support::lock_global_state();
        // (purpose id, default trust id, short name) -- `xstandard[]`, `v3_purp.c:46-70`.
        const ROWS: [(c_int, c_int, &str); 10] = [
            (1, 2, "sslclient"),
            (2, 3, "sslserver"),
            (3, 3, "nssslserver"),
            (4, 4, "smimesign"),
            (5, 4, "smimeencrypt"),
            (6, 1, "crlsign"),
            (7, 0, "any"),
            (8, 1, "ocsphelper"),
            (9, 8, "timestampsign"),
            (10, 5, "codesign"),
        ];
        // SAFETY: every accessor is called on the module's own static table.
        unsafe {
            for (idx, &(id, trust, sname)) in ROWS.iter().enumerate() {
                assert_eq!(X509_PURPOSE_get_by_id(id), idx as c_int);
                let row = X509_PURPOSE_get0(idx as c_int);
                assert!(!row.is_null());
                assert_eq!((*row).purpose, id);
                assert_eq!((*row).trust, trust);
                assert_eq!(X509_PURPOSE_get_id(row), id);
                assert_eq!(X509_PURPOSE_get_trust(row), trust);
                assert_eq!(CStr::from_ptr((*row).sname).to_str().unwrap(), sname);
            }

            // The reserved setter accepts the zero "default any" and every reserved id, and
            // refuses an id that is not in the table.
            let mut p: c_int = -1;
            assert_eq!(X509_PURPOSE_set(&raw mut p, 0), 1);
            assert_eq!(p, 0);
            assert_eq!(X509_PURPOSE_set(&raw mut p, 10), 1);
            assert_eq!(p, 10);
            assert_eq!(X509_PURPOSE_set(&raw mut p, -1), 0);
            assert_eq!(p, 10, "a refused purpose leaves the slot unchanged");
        }
    }

    /// A cached certificate that installs every owned cache slot this module manages.
    ///
    /// # Safety
    /// The caller owns the returned certificate and releases it with `X509_free`.
    unsafe fn cert_with_all_cached_slots() -> *mut X509 {
        let crldp = crldp_der(&[relative_dp(&[atv(OID_CN, b"dp")])]);
        // SAFETY: every object is created here and owned by `x` after the calls.
        unsafe {
            let x = cert_with_crldp(1, 4, &crldp);
            add_der_ext(x, NID_subject_key_identifier, &tlv(0x04, b"\xaa\xbb"));
            add_der_ext(
                x,
                NID_authority_key_identifier,
                &tlv(0x30, &tlv(0x80, b"\xaa\xbb")),
            );
            add_der_ext(
                x,
                NID_subject_alt_name,
                &tlv(0x30, &tlv(0x82, b"example.com")),
            );
            add_der_ext(x, NID_name_constraints, &tlv(0x30, &[]));
            add_der_ext(x, NID_sbgp_ipAddrBlock, &tlv(0x30, &[]));
            add_der_ext(x, NID_sbgp_autonomousSysNum, &tlv(0x30, &[]));
            assert_eq!(ossl_x509v3_cache_extensions(x), 1);
            x
        }
    }

    /// The cached slot addresses of a certificate built by [`cert_with_all_cached_slots`].
    ///
    /// # Safety
    /// `x` must be live with a built cache.
    unsafe fn cached_slot_addresses(x: *mut X509) -> [usize; 7] {
        // SAFETY: `x` is live and cached per the contract.
        unsafe {
            [
                (*x).skid as usize,
                (*x).akid as usize,
                (*x).crldp as usize,
                (*x).altname as usize,
                (*x).nc as usize,
                (*x).rfc3779_addr as usize,
                (*x).rfc3779_asid as usize,
            ]
        }
    }

    /// Every cached value is released exactly once, by address, across teardown and free.
    #[test]
    fn v3_purp_cache_values_released_exactly_once() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every certificate is created and released in this frame.
        unsafe {
            let x = cert_with_all_cached_slots();
            let slots = cached_slot_addresses(x);
            for &slot in &slots {
                assert_ne!(slot, 0, "the fixture must install every cache slot");
            }

            release_audit::reset();
            ossl_x509v3_cache_free(x);
            for &slot in &slots {
                assert_eq!(release_audit::count(slot), 1, "released exactly once");
            }
            assert!((*x).skid.is_null() && (*x).crldp.is_null() && (*x).nc.is_null());

            // A second teardown is a no-op: the slots are already NULL and nothing is released.
            ossl_x509v3_cache_free(x);
            for &slot in &slots {
                assert_eq!(release_audit::count(slot), 1);
            }

            // `X509_free` runs the same teardown on the cleared slots, releasing nothing again.
            X509_free(x);
            for &slot in &slots {
                assert_eq!(release_audit::count(slot), 1);
            }

            // The destructor path alone releases every installed slot exactly once.
            let y = cert_with_all_cached_slots();
            let slots = cached_slot_addresses(y);
            release_audit::reset();
            X509_free(y);
            for &slot in &slots {
                assert_eq!(
                    release_audit::count(slot),
                    1,
                    "the destructor releases once"
                );
            }
        }
    }

    /// Negative control for the lazy-CRLDP assertion: replaying the pre-fix eager expansion makes
    /// the positive observable (`dpname.is_null()` after caching) false. Test-only.
    #[test]
    fn v3_purp_negative_control_eager_crldp_is_detectable() {
        let _g = crate::test_support::lock_global_state();
        const DPS: usize = 4;
        let points: Vec<Vec<u8>> = (0..DPS)
            .map(|i| relative_dp(&[atv(OID_CN, format!("dp{i}").as_bytes())]))
            .collect();
        let der = crldp_der(&points);
        // SAFETY: the certificate is created and released in this frame.
        unsafe {
            let x = cert_with_crldp(2, 8, &der);
            assert_eq!(ossl_x509v3_cache_extensions(x), 1);
            for i in 0..DPS as c_int {
                let dp = dp_at(x, i);
                assert!((*(*dp).distpoint).dpname.is_null());
            }

            let expanded = canary_eager_expand(x);
            assert_eq!(expanded, DPS, "the canary must expand every relative point");
            for i in 0..DPS as c_int {
                let dp = dp_at(x, i);
                assert!(
                    !(*(*dp).distpoint).dpname.is_null(),
                    "the eager expansion is observable in dpname"
                );
            }
            eprintln!(
                "negative control: the 3.6.4 eager path wrote {} dpname values; the cache leaves them NULL",
                expanded
            );
            X509_free(x);
        }
    }
}
