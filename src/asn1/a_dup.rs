//! Phase 5 — `a_dup.c`: duplicate a value by encoding and decoding it.
//!
//! There is no structural copy here and there deliberately is not one. The authority's
//! own comment says so: "At some point this could be rewritten to directly dup the
//! underlying structure instead of doing an encode and decode." Until then the
//! duplicate is whatever the round trip produces, which is observable: a structure whose
//! cached encoding is stale, or one whose `ASN1_AUX` callback transforms it, duplicates
//! as the *encoded* form rather than as the in-memory form.
//!
//! ## The callbacks are given the original, not the copy
//!
//! `ASN1_ITEM_DUP_PRE` is told about the input, and `ASN1_OP_GET0_LIBCTX` /
//! `ASN1_OP_GET0_PROPQ` are how the value hands its library context and property query to
//! the decode — so a duplicate of a value fetched with a non-default context is decoded
//! under that same context. `ASN1_OP_DUP_POST` is handed **both**: the new value as
//! `pval` and the original as the callback's `exarg`. A callback that only looks at
//! `pval` therefore sees the copy, and one that also uses `exarg` can compare the two.
//!
//! The callback is only fetched for the three item types that can carry one, and that
//! check is not an optimisation: for a `PRIMITIVE` or `EXTERN` item `funcs` is a
//! different structure, so reading `asn1_cb` out of it would be reading another type's
//! field.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_int, c_long, c_uchar, c_void};

use crate::asn1::d2i::ASN1_item_d2i_ex;
use crate::asn1::fre::ASN1_item_free;
use crate::asn1::i2d::ASN1_item_i2d;
use crate::asn1::layout::*;
use crate::ffi::guard_ffi;
use crate::runtime::err::err_sites;
use crate::runtime::err::{raise_site, raise_site_data};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::owned_buf::OwnedBuf;
use crate::runtime::str::OPENSSL_strnlen;

/// The authority translation unit for the duplication path.
pub(crate) const FILE: &core::ffi::CStr = c"crypto/asn1/a_dup.c";
/// The authority passes `__LINE__`, inert under `OPENSSL_NO_CRYPTO_MDEBUG`.
pub(crate) const LINE: c_int = 0;

/// How many bytes precede the NUL of a C string, via the crate's own `OPENSSL_strnlen`.
///
/// # Safety
///
/// `s` must be null or point to a NUL-terminated string.
unsafe fn c_strlen(s: *const core::ffi::c_char) -> usize {
    if s.is_null() {
        return 0;
    }
    // SAFETY: the caller's contract.
    unsafe { OPENSSL_strnlen(s, usize::MAX) }
}

/// `void *ASN1_dup(i2d_of_void *i2d, d2i_of_void *d2i, const void *x)`
///
/// The legacy `xnew`-less pair: the encode and the decode are the caller's, and the
/// buffer between them is a plain allocation of the encoded length **plus ten** — the
/// slack is the authority's and is not used by anything, which is why a caller cannot
/// observe it beyond the allocation succeeding where a tighter one might have.
///
/// **Typed form.** [`ASN1_dup_typed`] is the same body with the callbacks' pointee type
/// carried in the signature, so a caller never has to cast a function pointer to the
/// `void` spelling. It is the form every in-crate caller uses.
///
/// # Safety
///
/// `i2d` and `d2i` must be live functions matching each other's type; neither is checked
/// for null, here or in the authority. `x` must be null or a live value of that type.
#[no_mangle]
pub unsafe extern "C" fn ASN1_dup(i2d: I2dOfVoid, d2i: D2iOfVoid, x: *const c_void) -> *mut c_void {
    guard_ffi(core::ptr::null_mut(), || {
        if x.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `i2d` is the caller's live function and a null destination is the
        // sizing convention it shares with `ASN1_item_i2d`.
        let sized = unsafe { i2d(x, core::ptr::null_mut()) };
        if sized <= 0 {
            return core::ptr::null_mut();
        }
        // The scratch is this frame's own block: the constructor performs the authority's
        // `CRYPTO_malloc(sized + 10, FILE, LINE)` -- the `+ 10` slack reproduced because the
        // allocation either succeeds or does not, and a caller can observe which -- and `Drop`
        // is its single release.
        let Some(buf) = OwnedBuf::new_plain_released(
            sized as usize + 10,
            SeamFile::new(FILE),
            LINE,
            SeamFile::new(FILE),
            LINE,
        ) else {
            return core::ptr::null_mut();
        };
        let mut p = buf.as_ptr();
        // SAFETY: `p` has room for the length the sizing pass reported, and `i2d` is
        // the caller's function.
        let written = unsafe { i2d(x, &mut p) };
        let mut p2: *const c_uchar = buf.as_ptr();
        // SAFETY: the block holds `written` bytes and `d2i` is the caller's function.
        // `buf`'s `Drop` is the authority's own `CRYPTO_free(b, FILE, LINE)` tail, after this
        // decode has read the block.
        unsafe { d2i(core::ptr::null_mut(), &mut p2, c_long::from(written)) }
    })
}

/// The typed form of [`ASN1_dup`]: the same encode/decode with the callbacks' pointee type in the
/// signature, so no caller needs a function-pointer transmute.
///
/// The two signatures are the authority's own pair for the type; nothing is reinterpreted here.
///
/// # Safety
/// `i2d` and `d2i` must be live functions matching each other's type. `x` must be null or a live
/// value of that type.
#[allow(non_snake_case)] // the authority's `ASN1_dup` spelling, with the typed suffix
pub(crate) unsafe fn ASN1_dup_typed<T>(
    i2d: unsafe extern "C" fn(*const T, *mut *mut c_uchar) -> c_int,
    d2i: unsafe extern "C" fn(*mut *mut T, *mut *const c_uchar, c_long) -> *mut T,
    x: *const T,
) -> *mut T {
    guard_ffi(core::ptr::null_mut(), || {
        if x.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `i2d` is the caller's live function and a null destination is the sizing
        // convention it shares with `ASN1_item_i2d`.
        let sized = unsafe { i2d(x, core::ptr::null_mut()) };
        if sized <= 0 {
            return core::ptr::null_mut();
        }
        // SAFETY: `sized > 0`, so the seam request is non-zero and cannot wrap with the slack.
        let Some(buf) = OwnedBuf::new_plain_released(
            sized as usize + 10,
            SeamFile::new(FILE),
            LINE,
            SeamFile::new(FILE),
            LINE,
        ) else {
            return core::ptr::null_mut();
        };
        let mut p = buf.as_ptr();
        // SAFETY: `p` has room for the length the sizing pass reported.
        let written = unsafe { i2d(x, &mut p) };
        let mut p2: *const c_uchar = buf.as_ptr();
        // SAFETY: the block holds `written` bytes; `buf`'s `Drop` is the release tail, after the
        // decode has read it.
        unsafe { d2i(core::ptr::null_mut(), &mut p2, c_long::from(written)) }
    })
}

/// `void *ASN1_item_dup(const ASN1_ITEM *it, const void *x)`
///
/// The item-driven form, which allocates no intermediate buffer of its own:
/// `ASN1_item_i2d` with a null `out` allocates exactly the encoding, and the decode reads
/// from it.
///
/// The three `ASN1_AUX` callbacks are only consulted for the item types that can carry
/// one. When any of them fails the whole call reports `ASN1_R_AUX_ERROR` with
/// `Type=<sname>` as additional data, which is the same tail `asn1_item_embed_d2i` uses.
/// A `DUP_POST` veto releases the duplicate before raising, exactly as the authority's
/// `ASN1_item_free(ret, it)` arm does; a `DUP_PRE`/`GET0_*` veto happens before any
/// duplicate exists, so there is nothing to release there.
///
/// # Safety
///
/// `it` must be a live item. `x` must be null or a live value of `it`'s type.
#[no_mangle]
pub unsafe extern "C" fn ASN1_item_dup(it: *const Asn1Item, x: *const c_void) -> *mut c_void {
    guard_ffi(core::ptr::null_mut(), || {
        if x.is_null() || it.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `it` is non-null per the check above.
        let item = unsafe { &*it };

        // Only a `CHOICE` or a `SEQUENCE` item can carry an `ASN1_AUX`: for the other
        // types `funcs` is a different structure, so this guard is what keeps the read
        // below from being a read of another type's field.
        let mut cb: Option<Asn1AuxCb> = None;
        if matches!(
            item.itype,
            ASN1_ITYPE_SEQUENCE | ASN1_ITYPE_CHOICE | ASN1_ITYPE_NDEF_SEQUENCE
        ) {
            let aux = item.funcs.cast::<Asn1Aux>();
            if !aux.is_null() {
                // SAFETY: for these three item types `funcs` is the `ASN1_AUX`.
                cb = unsafe { (*aux).asn1_cb };
            }
        }

        // The callbacks are given the *original*, and the library context and property
        // query come out of it, so the decode below happens under the context the value
        // was fetched with rather than the default one.
        let mut libctx: *mut c_void = core::ptr::null_mut();
        let mut propq: *const core::ffi::c_char = core::ptr::null();
        if let Some(f) = cb {
            // The authority passes the address of its own `x` parameter, so a callback
            // that writes through the slot replaces the value this call duplicates.
            let mut xslot: *const c_void = x;
            // SAFETY: the callback is the caller's, with the authority's signature, and
            // every output is this frame's own slot.
            let ok = unsafe {
                f(
                    ASN1_OP_DUP_PRE,
                    (&mut xslot as *mut *const c_void).cast::<*mut c_void>(),
                    it,
                    core::ptr::null_mut(),
                ) != 0
                    && f(
                        ASN1_OP_GET0_LIBCTX,
                        (&mut xslot as *mut *const c_void).cast::<*mut c_void>(),
                        it,
                        (&mut libctx as *mut *mut c_void).cast::<c_void>(),
                    ) != 0
                    && f(
                        ASN1_OP_GET0_PROPQ,
                        (&mut xslot as *mut *const c_void).cast::<*mut c_void>(),
                        it,
                        (&mut propq as *mut *const core::ffi::c_char).cast::<c_void>(),
                    ) != 0
            };
            if !ok {
                return aux_error(item);
            }
        }

        let mut b: *mut c_uchar = core::ptr::null_mut();
        // SAFETY: `x` is a live value of the item's type and `b` is a null slot, which
        // is what asks for an allocation.
        let n = unsafe { ASN1_item_i2d(x, &mut b, it) };
        if n < 0 || b.is_null() {
            // SAFETY: a compile-time-constant site.
            unsafe { raise_site(&err_sites::A_DUP_79) };
            return core::ptr::null_mut();
        }
        // The encode's buffer is this frame's own; the handle has no `Drop` of its own beyond
        // the release, so it is dropped (below) at the authority's own tail rather than at scope
        // end, keeping the free ahead of the `DUP_POST` callback.
        // SAFETY: `b` is the block `ASN1_item_i2d` allocated for this call and no other owner
        // will release it.
        let buf = unsafe { OwnedBuf::adopt_plain(b, SeamFile::new(FILE), LINE) };
        let mut p: *const c_uchar = b;
        // SAFETY: the block holds `n` bytes and `p` is advanced by the decode.
        let ret = unsafe {
            ASN1_item_d2i_ex(
                core::ptr::null_mut(),
                &mut p,
                c_long::from(n),
                it,
                libctx,
                propq,
            )
        };
        // The buffer's single release, at the authority's own `CRYPTO_free(b, FILE, LINE)` tail.
        drop(buf);

        if let Some(f) = cb {
            let mut retslot: *mut c_void = ret;
            // `exarg` is the original here, not null, which is the only callback in this
            // file that gets one.
            // SAFETY: the callback is the caller's.
            if unsafe {
                f(
                    ASN1_OP_DUP_POST,
                    &mut retslot,
                    it,
                    x.cast_mut().cast::<c_void>(),
                )
            } == 0
            {
                // The authority releases the duplicate here, before raising:
                // `ASN1_item_free(ret, it); ERR_raise_data(...)`. The callback was handed
                // `&ret`, so the slot names the value the authority frees, including any
                // replacement it installed.
                // SAFETY: `retslot` is NULL or the value `ASN1_item_d2i_ex` produced for
                // this item (or the callback's replacement), owned unambiguously by this
                // frame; `it` is the same live item the decode used.
                unsafe { ASN1_item_free(retslot, it) };
                return aux_error(item);
            }
            // The callback may have replaced the value it was handed.
            return retslot;
        }

        ret
    })
}

/// The authority's `auxerr:` tail: `ASN1_R_AUX_ERROR` with the item's name as data.
///
/// It is `ERR_raise_data`, not `ERR_raise`, so the entry carries `Type=<sname>` and a
/// caller reading `ERR_get_error_all` sees it — which is what makes a callback failure
/// distinguishable from the decode failure it would otherwise look like.
fn aux_error(item: &Asn1Item) -> *mut c_void {
    // SAFETY: `item.sname` is the item's own static NUL-terminated name.
    let n = unsafe { c_strlen(item.sname) };
    // SAFETY: `sname` is NUL-terminated, so `n` bytes are readable.
    let sname = unsafe { core::slice::from_raw_parts(item.sname.cast::<u8>(), n) };
    let msg = format!("Type={}\0", String::from_utf8_lossy(sname));
    // SAFETY: `msg` is NUL-terminated and outlives the call; the site is a
    // compile-time constant.
    unsafe { raise_site_data(&err_sites::A_DUP_93, msg.as_ptr().cast()) };
    core::ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::x_algor::{X509_ALGOR_free, X509_ALGOR_it, X509_ALGOR_new, X509_ALGOR_set0};
    use crate::runtime::err::{peek_last_lib, peek_last_reason, ERR_clear_error};
    use crate::runtime::mem::CRYPTO_set_mem_functions;
    use crate::runtime::obj::OBJ_nid2obj;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    extern "C" {
        fn malloc(n: usize) -> *mut c_void;
        fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
        fn free(p: *mut c_void);
    }

    /// The duplicate the `DUP_POST` callback was handed, recorded just before it vetoes.
    static DUP: AtomicUsize = AtomicUsize::new(0);
    /// Set when the seam's free arm releases exactly that block.
    static DUP_FREED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn hook_malloc(
        n: usize,
        _file: *const core::ffi::c_char,
        _line: c_int,
    ) -> *mut c_void {
        // SAFETY: `malloc` has no preconditions.
        unsafe { malloc(n) }
    }

    unsafe extern "C" fn hook_realloc(
        p: *mut c_void,
        n: usize,
        _file: *const core::ffi::c_char,
        _line: c_int,
    ) -> *mut c_void {
        // SAFETY: `p` is NULL or a block from `hook_malloc`.
        unsafe { realloc(p, n) }
    }

    unsafe extern "C" fn hook_free(p: *mut c_void, _file: *const core::ffi::c_char, _line: c_int) {
        if !p.is_null() && p as usize == DUP.load(Ordering::SeqCst) {
            DUP_FREED.store(true, Ordering::SeqCst);
        }
        // SAFETY: `p` is NULL or a block from `hook_malloc`.
        unsafe { free(p) }
    }

    /// Approve `DUP_PRE`/`GET0_*` but veto `DUP_POST`, recording the duplicate's pointer.
    unsafe extern "C" fn veto_dup_post(
        op: c_int,
        pval: *mut *mut c_void,
        _it: *const Asn1Item,
        _exarg: *mut c_void,
    ) -> c_int {
        if op == ASN1_OP_DUP_POST {
            if !pval.is_null() {
                // SAFETY: `pval` is the `&ret` slot `ASN1_item_dup` passes the callback.
                DUP.store(unsafe { *pval } as usize, Ordering::SeqCst);
            }
            0
        } else {
            1
        }
    }

    const CHILD_ENV: &str = "OPENSSL_RS_A_DUP_HOOK_CHILD";

    /// The allocator seam latches shut after a process's first `CRYPTO_*` allocation, and
    /// the hook is process-global, so the observation runs in a fresh process in which this
    /// is the only test — otherwise another test could allocate first or race the counter.
    #[test]
    fn a_vetoed_dup_post_releases_the_duplicate() {
        if std::env::var_os(CHILD_ENV).is_some() {
            run_probe();
            return;
        }

        let exe = std::env::current_exe().unwrap_or_default();
        assert!(!exe.as_os_str().is_empty(), "the test binary has no path");
        let ran_and_passed = std::process::Command::new(exe)
            .args([
                "--exact",
                "asn1::a_dup::tests::a_vetoed_dup_post_releases_the_duplicate",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        assert!(ran_and_passed, "the isolated hook probe failed");
    }

    fn run_probe() {
        // SAFETY: the hooks forward to libc and stay valid for the process; this process
        // runs exactly this test, so the seam has not latched shut.
        let installed = unsafe {
            CRYPTO_set_mem_functions(Some(hook_malloc), Some(hook_realloc), Some(hook_free))
        };
        assert_eq!(installed, 1, "the allocator seam refused installation");

        // A real `SEQUENCE` value for the round trip: `X509_ALGOR` carries an OID and an
        // explicit `NULL` parameter, both of which the decode re-allocates.
        let alg = X509_ALGOR_new();
        assert!(!alg.is_null(), "the input value must exist");
        assert_eq!(
            // SAFETY: `alg` is live; `OBJ_nid2obj` answers the shared static object that
            // the crate's own `X509_ALGOR_set0` callers adopt.
            unsafe { X509_ALGOR_set0(alg, OBJ_nid2obj(64), V_ASN1_NULL, core::ptr::null_mut()) },
            1
        );

        // The real item's templates and layout, with our `ASN1_AUX` substituted so the
        // callback is consulted. The descriptor is copied field by field so the crate's
        // static is borrowed rather than moved.
        // SAFETY: `X509_ALGOR_it()` answers the crate's own static descriptor.
        let desc = unsafe { &*X509_ALGOR_it() };
        let mut item = Asn1Item {
            itype: desc.itype,
            utype: desc.utype,
            templates: desc.templates,
            tcount: desc.tcount,
            funcs: desc.funcs,
            size: desc.size,
            sname: desc.sname,
        };
        let aux = Asn1Aux {
            app_data: core::ptr::null_mut(),
            flags: 0,
            ref_offset: 0,
            ref_lock: 0,
            asn1_cb: Some(veto_dup_post),
            enc_offset: 0,
            asn1_const_cb: None,
        };
        item.funcs = (&aux as *const Asn1Aux).cast::<c_void>();

        ERR_clear_error();
        // SAFETY: `item` is a live descriptor for `alg` and the callback vetoes only
        // `DUP_POST`.
        let out = unsafe { ASN1_item_dup(&item, alg.cast::<c_void>()) };
        assert!(out.is_null(), "a vetoed DUP_POST must answer NULL");
        assert_eq!(peek_last_lib(), 13, "the failure stays an ASN1 error");
        assert_eq!(
            peek_last_reason(),
            u64::from(crate::runtime::err::err_reasons::ASN1_R_AUX_ERROR as u32)
        );

        let dup = DUP.load(Ordering::SeqCst);
        assert_ne!(dup, 0, "the callback saw the decoded duplicate");
        assert!(
            DUP_FREED.load(Ordering::SeqCst),
            "the vetoed duplicate ({dup:#x}) must reach the seam's free arm"
        );

        ERR_clear_error();
        // SAFETY: `alg` is this test's own value.
        unsafe { X509_ALGOR_free(alg) };
    }
}
