//! Phase 8 — `crypto/dsa/dsa_lib.c`: the `DSA` object layer.
//!
//! `dsa_new_intern` and its three entry points, `DSA_free`, `DSA_up_ref`, the ex-data pair, the
//! flag trio, `DSA_set_method`/`DSA_get_method`, `DSA_dup_DH`, every `DSA_get0_*`/`DSA_set0_*`
//! accessor, the three readers `DSA_bits`/`DSA_size`/`DSA_security_bits` (the first and third here;
//! `DSA_size` is `dsa_sign.c`'s), and the internal `ossl_dsa_new`/`ossl_dsa_set0_libctx`/
//! `ossl_dsa_get0_params` — twenty-four exports and three internals, in authority order.
//!
//! ## The cycle this file and `dsa_ossl.c` close together
//!
//! `dsa_new_intern` (`:153`) reads `DSA_get_default_method()`, whose `default_DSA_method` is
//! `&openssl_dsa_meth` — and `openssl_dsa_meth` is `crypto/dsa/dsa_ossl.c:53-67`, not this file. So
//! the constructor cannot be transcribed before that table exists, and the table cannot be built
//! before its five member functions' addresses do. D329 named the cycle for DH, D331 closed it, and
//! this slice closes it for DSA, which is why [`crate::dsa::ossl`] exists in the same commit.
//!
//! ## The `ENGINE_*` block, transcribed
//!
//! `DSA_set_method` and `DSA_free` call `ENGINE_finish(dsa->engine)` (`:117`, `:228`);
//! `dsa_new_intern` calls `ENGINE_init`, `ENGINE_get_default_DSA` and `ENGINE_get_DSA`
//! (`:157`, `:163`, `:165`). All five are landed in `src/engine/`, and `DSA_new_method(engine)` is
//! a public constructor an application-backed key uses to supply a custom `DSA_METHOD`. An earlier
//! revision reduced the block to "`dsa->engine` is NULL" on the assumption that no caller could
//! build an `ENGINE`; that is the same defect class S18 repaired for RSA, so the constructor now
//! adopts the engine, `DSA_free`/`DSA_set_method` release its functional reference exactly once, and
//! `DSA_get0_engine` returns it. The two `ERR_R_ENGINE_LIB` sites (`DSA_LIB_158`/`DSA_LIB_167`) are
//! live again.
//!
//! ## One internal was withheld until D351, and it was the same blocker `DH_KDF_X9_42` named
//!
//! `ossl_dsa_ffc_params_fromdata` (`:352-361`) is `ossl_ffc_params_fromdata` plus a `dirty_cnt`
//! bump, and that function is `crypto/ffc/ffc_backend.c`'s — a unit that had **no crate module**,
//! for the reason D330 and D332 record: it calls `crypto/param_build_set.c`'s four
//! `ossl_param_build_set_*`, a unit no stratum's plan row named. **D340 landed
//! `crypto/param_build_set.c` and D351 lands `crypto/ffc/ffc_backend.c` with its two callers**, so
//! this function is transcribed below, its `forensics/prerequisites.json` deferral row is retired,
//! and the `ossl_ffc_params_todata` divergence row that named the same blocker is retired too.
//!
//! ## Ordering, where the authority's is load-bearing
//!
//! * [`dsa_new_intern`] acquires the lock, then the reference, then stores `libctx` and the method,
//!   and only then installs the ex-data: the `err:` label answers `DSA_free(ret)`, so every field
//!   set on the way in must be one `DSA_free` already knows how to release. The reference is stored
//!   **before** the ex-data so that the failure path's `DSA_free` decrements from 1 to 0 and
//!   reaches the release rather than returning early.
//! * [`DSA_free`] decrements first and returns **without touching anything** on a positive
//!   remainder; then the method's `finish`, then the ex-data, the lock and the (empty)
//!   `CRYPTO_FREE_REF`, then the FFC parameters, then the two key `BIGNUM`s and finally the object.
//!   `BN_clear_free` is used for both keys because both are secret material.
//! * [`DSA_set_method`] runs the outgoing table's `finish` before it stores the incoming one, and
//!   the incoming table's `init` after.
//!
//! ## Macro spellings, checked rather than assumed
//!
//! * `OPENSSL_free`/`OPENSSL_zalloc` are `CRYPTO_free`/`CRYPTO_zalloc` with this unit's own file
//!   string, and `CRYPTO_zalloc` is a *safe* function in this crate (D113), so the constructor's
//!   allocation needs no guard.
//! * `CRYPTO_NEW_REF`/`CRYPTO_FREE_REF`/`CRYPTO_UP_REF`/`CRYPTO_DOWN_REF` and
//!   `REF_ASSERT_ISNT`/`REF_PRINT_COUNT` are `include/internal/refcount.h`. This profile takes the
//!   `__GNUC__` arm: `CRYPTO_NEW_REF`'s fallback is the plain store the constructor writes,
//!   `CRYPTO_UP_REF` is a relaxed fetch-add, `CRYPTO_DOWN_REF` a release fetch-sub with an acquire
//!   fence at zero, `CRYPTO_FREE_REF` is empty, `REF_ASSERT_ISNT` is `NDEBUG`-gated and empty, and
//!   `REF_PRINT_COUNT` is an `OSSL_TRACE3` omitted with this sentence as its record.
//! * The authority's constructor calls `ossl_crypto_new_ex_data_ex(libctx, …)`, the internal behind
//!   the `CRYPTO_new_ex_data` macro. This crate reaches the same behaviour through
//!   `CRYPTO_new_ex_data`, which is what `src/dh/object.rs` does and for the same reason: the
//!   `libctx` argument only selects which ex-data implementation is consulted, and this crate has
//!   one registry.
//! * `#ifndef FIPS_MODULE` and `#ifndef OPENSSL_NO_DH` both hold on this profile, so `DSA_dup_DH`
//!   and every `#ifndef FIPS_MODULE` block below is compiled.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::Ordering;

use crate::bn::bignum::{BN_clear_free, BN_dup, BN_free, BN_num_bits, BN_security_bits, BigNum};
use crate::dh::object::{ossl_dh_get0_params, DH_free, DH_new, DH_set0_key};
use crate::engine::eng_lib::Engine;
use crate::ffc::params::{
    ossl_ffc_params_cleanup, ossl_ffc_params_copy, ossl_ffc_params_get0_pqg, ossl_ffc_params_init,
    ossl_ffc_params_set0_pqg,
};
use crate::ffc::FfcParams;
use crate::params::OsslParam;
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx, RawCtx};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;
use crate::runtime::ex_data::{
    CRYPTO_free_ex_data, CRYPTO_get_ex_data, CRYPTO_new_ex_data, CRYPTO_set_ex_data,
    CRYPTO_EX_INDEX_DSA,
};
use crate::runtime::thread::{CRYPTO_THREAD_lock_free, CRYPTO_THREAD_lock_new};

use super::ossl::DSA_get_default_method;
use super::{Dsa, DsaMethod, DSA_FLAG_NON_FIPS_ALLOW};

/// The allocation-tracking `file` argument for this unit's allocations.
///
/// `crypto/dsa/dsa_lib.c` is a **source-tree** file, so its `__FILE__` carries the
/// `../../src/openssl-3.6.4/` prefix — the check D280 applied to the cipher units and D329/D331 to
/// the two DH units. It reaches an application through `CRYPTO_set_mem_functions`, so it is part
/// of the contract and `RT-DSA` compares it.
const FILE_DSA_LIB: *const c_char = c"../../src/openssl-3.6.4/crypto/dsa/dsa_lib.c".as_ptr();

/// `__LINE__`, inert under `OPENSSL_NO_CRYPTO_MDEBUG`.
const LINE: c_int = 0;

/// `DSA *DSA_new(void)` — `dsa_lib.c:194-197`. `dsa_new_intern(NULL, NULL)`: no engine, and the
/// library context the default one.
///
/// # Safety
///
/// Takes no pointer.
#[no_mangle]
pub unsafe extern "C" fn DSA_new() -> *mut Dsa {
    // SAFETY: neither argument is read by the constructor beyond the store of `libctx`, which is
    // NULL here.
    unsafe { dsa_new_intern(ptr::null_mut(), ptr::null_mut()) }
}

/// `DSA *DSA_new_method(ENGINE *engine)` — `dsa_lib.c:190-193`.
///
/// `engine` is honoured exactly as the authority honours it: a non-NULL argument takes a
/// functional reference through `ENGINE_init` and supplies the `DSA_METHOD`, while NULL consults
/// `ENGINE_get_default_DSA()`.
///
/// # Safety
///
/// `engine` is NULL or a live engine the caller keeps alive for this call.
#[no_mangle]
pub unsafe extern "C" fn DSA_new_method(engine: *mut Engine) -> *mut Dsa {
    // SAFETY: `engine` is not read; the library context is NULL as the authority passes it.
    unsafe { dsa_new_intern(engine, ptr::null_mut()) }
}

/// `DSA *ossl_dsa_new(OSSL_LIB_CTX *libctx)` — `dsa_lib.c:199-202`. Internal.
///
/// `#[allow(dead_code)]`'s reason: **its callers are the provider paths** — `dsa_backend.c` and
/// the decode/import units — none of which is in this slice. It is transcribed with the rest of
/// the object because the file defines it and D327's rule is that a unit is whole.
///
/// # Safety
///
/// `libctx` is NULL or a live library context that outlives the object.
#[allow(dead_code)] // read by `crypto/dsa/dsa_backend.c`, which is a later slice
pub(crate) unsafe fn ossl_dsa_new(libctx: *mut c_void) -> *mut Dsa {
    // SAFETY: neither argument is read by the constructor beyond the store of `libctx`.
    unsafe { dsa_new_intern(ptr::null_mut(), libctx) }
}

/// `static DSA *dsa_new_intern(ENGINE *engine, OSSL_LIB_CTX *libctx)` — `dsa_lib.c:139-188`.
///
/// `OPENSSL_zalloc(sizeof(*ret))` is a zeroed 200-byte allocation, which is why every member the
/// authority does not assign here — `pad`, `version`, `pub_key`, `priv_key`, `method_mont_p`,
/// `dirty_cnt` — is NULL or zero and why `DSA_free` may release any of them.
///
/// # Safety
///
/// `engine` is NULL or a live engine the caller keeps alive for this call; `libctx` is NULL or a
/// live library context.
unsafe fn dsa_new_intern(engine: *mut Engine, libctx: *mut c_void) -> *mut Dsa {
    // `OPENSSL_zalloc` is `CRYPTO_zalloc(.., OPENSSL_FILE, OPENSSL_LINE)`. The window between the
    // allocation and the point where the block is a valid `Dsa` is a `RawCtx`: its `Drop` releases
    // the block alone, so a refusal before validation never runs a destructor.
    let Some(raw) = RawCtx::<Dsa>::zalloc() else {
        return ptr::null_mut();
    };
    let ret = raw.as_ptr();

    // SAFETY: `CRYPTO_THREAD_lock_new` reads no caller pointer.
    let lock = CRYPTO_THREAD_lock_new();
    // SAFETY: `ret` is this call's own allocation.
    unsafe { (*ret).lock = lock };
    if lock.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_LIB_141) };
        // `raw` drops here, releasing the block alone -- exactly the authority's bare
        // `CRYPTO_free(ret, FILE, LINE)` before an object exists.
        return ptr::null_mut();
    }

    // `if (!CRYPTO_NEW_REF(&ret->references, 1))` — the header's fallback arm on this profile is
    // `refcnt->val = n; return 1;`, so the test is the assignment and the branch is unreachable
    // rather than omitted.
    // SAFETY: `references` is a field of this call's own allocation.
    unsafe { (*ret).references.store(1, Ordering::Relaxed) };

    // The authority's `err:` label (`:186`), reached by the failures below and by none above it. It
    // answers `DSA_free(ret)`; every field set on the way in is one `DSA_free` releases.
    let built = 'build: {
        // SAFETY: `ret` is this call's own allocation; `libctx` is the caller's, stored as the
        // authority stores it and never read here.
        unsafe { (*ret).libctx = libctx };
        // SAFETY: `DSA_get_default_method` takes no pointers.
        let meth = DSA_get_default_method();
        // SAFETY: `ret` is this call's own allocation.
        unsafe { (*ret).meth = meth };

        // `#if !defined(FIPS_MODULE) && !defined(OPENSSL_NO_ENGINE)` — compiled here. The
        // `ret->flags = ret->meth->flags & ~DSA_FLAG_NON_FIPS_ALLOW;` the authority writes first
        // is the "early default init".
        // SAFETY: `meth` is the table the getter answered, read exactly as the authority reads it.
        unsafe { (*ret).flags = (*meth).flags & !DSA_FLAG_NON_FIPS_ALLOW };
        // `if (engine) { if (!ENGINE_init(engine)) goto err; ret->engine = engine; }
        //  else ret->engine = ENGINE_get_default_DSA();
        //  if (ret->engine) { ret->meth = ENGINE_get_DSA(ret->engine); if NULL goto err; }`
        // SAFETY: `engine` is NULL or a live engine; `ENGINE_init` takes the functional reference
        // that `DSA_free`/`DSA_set_method` release.
        let engine_ref = if engine.is_null() {
            // The select takes no caller pointer and answers a functional reference (or NULL when
            // no engine is registered for DSA). It is a safe `extern "C"` entry point.
            crate::engine::tb_dsa::ENGINE_get_default_DSA()
        } else {
            // SAFETY: `engine` is the caller's live engine.
            if unsafe { crate::engine::eng_init::ENGINE_init(engine) } == 0 {
                // SAFETY: a compile-time-constant site (`dsa_lib.c:158`, ERR_R_ENGINE_LIB).
                unsafe { raise_site(&err_sites::DSA_LIB_158) };
                break 'build false;
            }
            engine
        };
        // SAFETY: `ret` is this call's own allocation; `engine_ref` is the functional reference.
        unsafe { (*ret).engine = engine_ref };
        if !engine_ref.is_null() {
            // SAFETY: `engine_ref` is the functional reference acquired above.
            let engine_meth =
                unsafe { crate::engine::tb_dsa::ENGINE_get_DSA(engine_ref) }.cast::<DsaMethod>();
            if engine_meth.is_null() {
                // SAFETY: a compile-time-constant site (`dsa_lib.c:167`, ERR_R_ENGINE_LIB).
                unsafe { raise_site(&err_sites::DSA_LIB_167) };
                break 'build false;
            }
            // SAFETY: `ret` is this call's own allocation.
            unsafe { (*ret).meth = engine_meth };
        }

        // The second assignment, and the one that matters when an engine replaced the table.
        // SAFETY: `ret` is this call's own allocation and `meth` its own member.
        unsafe { (*ret).flags = (*(*ret).meth).flags & !DSA_FLAG_NON_FIPS_ALLOW };

        // SAFETY: `ret` is this call's own allocation and `ex_data` is a field of it.
        if unsafe {
            CRYPTO_new_ex_data(
                CRYPTO_EX_INDEX_DSA,
                ret.cast(),
                ptr::addr_of_mut!((*ret).ex_data),
            )
        } == 0
        {
            break 'build false;
        }

        // SAFETY: `ret` is this call's own allocation and `params` is a field of it.
        unsafe { ossl_ffc_params_init(ptr::addr_of_mut!((*ret).params)) };

        // SAFETY: `ret` is this call's own allocation and `meth` is a member of it.
        if let Some(init) = unsafe { (*(*ret).meth).init } {
            // SAFETY: the table's own initialiser, handed this object as the authority hands it.
            if unsafe { init(ret) } == 0 {
                // SAFETY: a compile-time-constant site.
                unsafe { raise_site(&err_sites::DSA_LIB_184) };
                break 'build false;
            }
        }
        true
    };

    if !built {
        // SAFETY: every field `Dsa`'s destructor reads is written. The block is zeroed, and
        // `references`, `meth`, `lock`, `libctx` and `engine` are set before the label; `params`,
        // `ex_data` and the two key slots are either the authority's zero state (which its own
        // `DSA_free` accepts) or the values its failure point left. Consuming `raw` as an
        // `OwnedCtx` runs the destructor body and then releases the block -- exactly the
        // authority's `DSA_free(ret)` at its `err:` label.
        unsafe { drop(raw.assume_init()) };
        return ptr::null_mut();
    }
    raw.into_raw()
}

// SAFETY: (a) `destroy_body` is the member-release half of `DSA_free` -- the method's `finish`,
// the ex-data, the lock, the embedded FFC parameters and the two key `BIGNUM`s -- run exactly once
// and never the enclosing block, which `OwnedCtx`'s `Drop` releases. Every releaser accepts the
// NULL/zero state a refused constructor leaves. (b) an all-zero `Dsa` is the state
// `OPENSSL_zalloc` produces, and the authority's own `DSA_free` accepts it.
unsafe impl CtxDestroy for Dsa {
    const FILE: *const c_char = FILE_DSA_LIB;
    const LINE_ALLOC: c_int = LINE;
    const LINE_FREE: c_int = LINE;

    /// `CtxDestroy::destroy_body` for `Dsa`: the method table's `finish` hook,
    /// then the functional `ENGINE` reference.
    ///
    /// # Safety
    /// `ptr` must be a live `Dsa` this crate allocated and not yet released. `meth`
    /// is the object's own table and `finish` its destructor; the engine reference
    /// is NULL or the single one the constructor adopted. Never releases the
    /// enclosing block, which `OwnedCtx`'s `Drop` frees.
    unsafe fn destroy_body(ptr: *mut Dsa) {
        // The authority's `if (r->meth != NULL && r->meth->finish != NULL)`.
        // SAFETY: `ptr` is live per the trait contract.
        let meth = unsafe { (*ptr).meth };
        if !meth.is_null() {
            // SAFETY: `meth` is the object's own table, alive until this statement.
            if let Some(finish) = unsafe { (*meth).finish } {
                // SAFETY: `finish` is that table's own destructor for this object.
                unsafe { finish(ptr) };
            }
        }

        // The authority's `ENGINE_finish(r->engine)`: NULL unless the constructor adopted an
        // engine, in which case this is the functional reference's single release.
        // SAFETY: `ptr` is live and `engine` is NULL or the functional reference this object took.
        unsafe { crate::engine::eng_init::ENGINE_finish((*ptr).engine) };

        // SAFETY: `ptr` is live and `ex_data` is a field of it.
        unsafe {
            CRYPTO_free_ex_data(
                CRYPTO_EX_INDEX_DSA,
                ptr.cast(),
                ptr::addr_of_mut!((*ptr).ex_data),
            )
        };
        // SAFETY: `ptr` is live and `lock` is the lock the constructor created.
        unsafe { CRYPTO_THREAD_lock_free((*ptr).lock) };

        // SAFETY: `params` is the object's own embedded parameters, whose four `BIGNUM`s and seed
        // are each NULL or owned by it.
        unsafe { ossl_ffc_params_cleanup(ptr::addr_of_mut!((*ptr).params)) };
        // SAFETY: both keys are NULL or the object's own `BIGNUM`s, and both are secret material,
        // so the clearing form the authority spells is used.
        unsafe {
            BN_clear_free((*ptr).pub_key);
            BN_clear_free((*ptr).priv_key);
        }
    }
}

/// `void DSA_free(DSA *r)` — `dsa_lib.c:204-231`.
///
/// NULL is a no-op. The release order is the contract and is transcribed statement for statement;
/// see the module documentation for the omitted `ENGINE_finish`. `REF_ASSERT_ISNT(i < 0)` is empty
/// under this profile's `NDEBUG`.
///
/// # Safety
///
/// `r` is NULL or a live object, and must not be used again after this call unless a reference
/// remains.
#[no_mangle]
pub unsafe extern "C" fn DSA_free(r: *mut Dsa) {
    if r.is_null() {
        return;
    }

    // `CRYPTO_DOWN_REF(&r->references, &i)` — the shared gate claims the last reference with
    // the destroying sentinel, so a re-entrant `DSA_free` from the method's `finish` hook or an
    // ex-data callback is a defined no-op instead of a second teardown.
    // SAFETY: `r` is live per the contract and this frame owns the reference it releases;
    // on `Last` it is the unique destructor runner.
    match unsafe { crate::runtime::refcount::down_ref(&(*r).references) } {
        crate::runtime::refcount::DownRef::Last => {}
        crate::runtime::refcount::DownRef::Remaining
        | crate::runtime::refcount::DownRef::Retired => return,
    }

    // `CRYPTO_FREE_REF(&r->references)` is empty on this profile's arm of the header.

    // SAFETY: `r` is the last reference and a live block this crate allocated; `from_raw`
    // reclaims it and `Drop` runs `destroy_body` (the authority's member releases) followed by
    // the block release, in the authority's order.
    unsafe { drop(OwnedCtx::<Dsa>::from_raw(r)) };
}

/// `int DSA_up_ref(DSA *r)` — `dsa_lib.c:233-243`.
///
/// Answers **1** for any object a caller can legitimately hold; the `i > 1` test is the authority's
/// own and the only way to answer 0 is a count already at zero. `REF_ASSERT_ISNT(i < 2)` is empty
/// here.
///
/// # Safety
///
/// `r` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_up_ref(r: *mut Dsa) -> c_int {
    // The shared protocol uses the authority's relaxed increment on a live count and refuses a
    // zero, destroying or `i32::MAX` count without changing it.
    // SAFETY: `r` is live per the contract; this call acts for the caller's existing
    // reference and acquires exactly one new reference.
    unsafe { crate::runtime::refcount::up_ref(&(*r).references) }
}

/// `void ossl_dsa_set0_libctx(DSA *d, OSSL_LIB_CTX *libctx)` — `dsa_lib.c:245-248`. Internal.
///
/// A bare store with no reference taken. `#[allow(dead_code)]`'s reason: **its callers are the
/// provider decode paths** (`decode_der2key.c.in`), which are beyond this phase.
///
/// # Safety
///
/// `d` is a live object; `libctx` is NULL or live for as long as it is read.
#[allow(dead_code)] // read by the provider decode paths, which are a later stratum
pub(crate) unsafe fn ossl_dsa_set0_libctx(d: *mut Dsa, libctx: *mut c_void) {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).libctx = libctx };
}

/// `int DSA_set_ex_data(DSA *d, int idx, void *arg)` — `dsa_lib.c:29-32`.
///
/// # Safety
///
/// `d` is a live object; `arg` is whatever the index's own free callback expects.
#[no_mangle]
pub unsafe extern "C" fn DSA_set_ex_data(d: *mut Dsa, idx: c_int, arg: *mut c_void) -> c_int {
    // SAFETY: `d` is live and `ex_data` is a field of it.
    unsafe { CRYPTO_set_ex_data(ptr::addr_of_mut!((*d).ex_data), idx, arg) }
}

/// `void *DSA_get_ex_data(const DSA *d, int idx)` — `dsa_lib.c:34-37`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is whatever was stored, or NULL.
#[no_mangle]
pub unsafe extern "C" fn DSA_get_ex_data(d: *const Dsa, idx: c_int) -> *mut c_void {
    // SAFETY: `d` is live and `ex_data` is a field of it.
    unsafe { CRYPTO_get_ex_data(ptr::addr_of!((*d).ex_data), idx) }
}

/// `DH *DSA_dup_DH(const DSA *r)` — `dsa_lib.c:40-79`.
///
/// A `DSA`'s `p`/`q`/`g` are a superset of a `DH`'s: the authority's own comment lists both
/// ("DSA has p, q, g, optional pub_key, optional priv_key. DH has p, optional length, g, optional
/// pub_key, optional priv_key, optional q"), and this function copies the parameter block through
/// `ossl_ffc_params_copy` and the two keys through `DH_set0_key`.
///
/// **The `else if (r->priv_key != NULL)` arm is the interesting one**: a `DSA` with a private key
/// and no public key is a state the authority calls "Shouldn't happen" and refuses with the `err:`
/// label rather than dropping the private key silently.
///
/// # Safety
///
/// `r` is NULL or a live object. The answer is a fresh `DH` the caller owns, or NULL.
#[no_mangle]
pub unsafe extern "C" fn DSA_dup_DH(r: *const Dsa) -> *mut crate::dh::Dh {
    /*
     * DSA has p, q, g, optional pub_key, optional priv_key.
     * DH has p, optional length, g, optional pub_key,
     * optional priv_key, optional q.
     */
    let mut ret: *mut crate::dh::Dh = ptr::null_mut();
    let mut pub_key: *mut BigNum = ptr::null_mut();
    let mut priv_key: *mut BigNum = ptr::null_mut();

    if r.is_null() {
        // SAFETY: every argument is NULL and `DH_free(NULL)` is a no-op.
        return unsafe { dup_dh_err(pub_key, priv_key, ret) };
    }
    // SAFETY: `DH_new` takes no pointer.
    ret = unsafe { DH_new() };
    if ret.is_null() {
        // SAFETY: `pub_key` and `priv_key` are NULL and `ret` is NULL.
        return unsafe { dup_dh_err(pub_key, priv_key, ret) };
    }

    // SAFETY: `ret` is this call's own object and `r` is live; both parameter blocks are live.
    if unsafe { ossl_ffc_params_copy(ossl_dh_get0_params(ret), ptr::addr_of!((*r).params)) } == 0 {
        // SAFETY: both keys are NULL and `ret` is this call's own object.
        return unsafe { dup_dh_err(pub_key, priv_key, ret) };
    }

    // SAFETY: `r` is live per the contract.
    unsafe {
        if !(*r).pub_key.is_null() {
            // SAFETY: `BN_dup` reads the live source and allocates the answer.
            pub_key = BN_dup((*r).pub_key);
            if pub_key.is_null() {
                return dup_dh_err(pub_key, priv_key, ret);
            }
            if !(*r).priv_key.is_null() {
                // SAFETY: as above.
                priv_key = BN_dup((*r).priv_key);
                if priv_key.is_null() {
                    return dup_dh_err(pub_key, priv_key, ret);
                }
            }
            // SAFETY: `ret` is this call's own object and both keys are this call's own.
            if DH_set0_key(ret, pub_key, priv_key) == 0 {
                return dup_dh_err(pub_key, priv_key, ret);
            }
        } else if !(*r).priv_key.is_null() {
            /* Shouldn't happen */
            return dup_dh_err(pub_key, priv_key, ret);
        }
    }

    ret
}

/// `DSA_dup_DH`'s `err:` label (`dsa_lib.c:74-78`): both keys are released, then the object.
///
/// # Safety
///
/// Each pointer is NULL or live and owned by the caller of this function.
unsafe fn dup_dh_err(
    pub_key: *mut BigNum,
    priv_key: *mut BigNum,
    ret: *mut crate::dh::Dh,
) -> *mut crate::dh::Dh {
    // SAFETY: `BN_free` accepts NULL, and both keys are this call's own or NULL.
    unsafe {
        BN_free(pub_key);
        BN_free(priv_key);
        DH_free(ret);
    }
    ptr::null_mut()
}

/// `void DSA_clear_flags(DSA *d, int flags)` — `dsa_lib.c:82-85`.
///
/// # Safety
///
/// `d` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_clear_flags(d: *mut Dsa, flags: c_int) {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).flags &= !flags };
}

/// `int DSA_test_flags(const DSA *d, int flags)` — `dsa_lib.c:87-90`.
///
/// Answers the masked word, not a boolean: a caller that passes a multi-bit mask gets the bits that
/// were set. That asymmetry with a `!= 0` test is the authority's.
///
/// # Safety
///
/// `d` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_test_flags(d: *const Dsa, flags: c_int) -> c_int {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).flags & flags }
}

/// `void DSA_set_flags(DSA *d, int flags)` — `dsa_lib.c:92-95`.
///
/// # Safety
///
/// `d` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_set_flags(d: *mut Dsa, flags: c_int) {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).flags |= flags };
}

/// `ENGINE *DSA_get0_engine(DSA *d)` — `dsa_lib.c:97-100`.
///
/// The engine the constructor adopted, or NULL for a key built without one. `DSA_new_method(engine)`
/// and `DSA_new()` (when a default DSA engine is registered) answer non-NULL.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_engine(d: *mut Dsa) -> *mut Engine {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).engine }
}

/// `int DSA_set_method(DSA *dsa, const DSA_METHOD *meth)` — `dsa_lib.c:102-122`.
///
/// **Always answers 1, and the old method is shut down before the new one is installed.** The
/// outgoing engine's functional reference is released with `ENGINE_finish(dsa->engine)` and the slot
/// cleared, exactly as the authority writes it.
///
/// # Safety
///
/// `dsa` is a live object; `meth` is a live table that outlives its use.
#[no_mangle]
pub unsafe extern "C" fn DSA_set_method(dsa: *mut Dsa, meth: *const DsaMethod) -> c_int {
    // SAFETY: `dsa` is live per the contract.
    let mtmp = unsafe { (*dsa).meth };
    // SAFETY: `mtmp` is the object's own table and is live.
    if let Some(finish) = unsafe { (*mtmp).finish } {
        // SAFETY: `finish` is that table's own destructor for this object.
        unsafe { finish(dsa) };
    }
    // The authority's `ENGINE_finish(dsa->engine)` — the single release of the functional
    // reference the constructor took when it adopted an engine.
    // SAFETY: `dsa` is live and `engine` is NULL or the functional reference it holds.
    unsafe { crate::engine::eng_init::ENGINE_finish((*dsa).engine) };
    // SAFETY: `dsa` is live per the contract.
    unsafe { (*dsa).engine = ptr::null_mut() };
    // SAFETY: `dsa` is live per the contract.
    unsafe { (*dsa).meth = meth };
    // SAFETY: `meth` is live per the contract.
    if let Some(init) = unsafe { (*meth).init } {
        // SAFETY: `init` is that table's own initialiser for this object.
        unsafe { init(dsa) };
    }
    1
}

/// `const DSA_METHOD *DSA_get_method(DSA *d)` — `dsa_lib.c:126-129`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get_method(d: *mut Dsa) -> *const DsaMethod {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).meth }
}

/// `void DSA_get0_pqg(const DSA *d, const BIGNUM **p, const BIGNUM **q, const BIGNUM **g)` —
/// `dsa_lib.c:252-256`.
///
/// A one-line delegation to the FFC accessor, which owns the three NULL-able out-parameters.
///
/// # Safety
///
/// `d` is live; each out-parameter is NULL or writable for a `*const BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_pqg(
    d: *const Dsa,
    p: *mut *const BigNum,
    q: *mut *const BigNum,
    g: *mut *const BigNum,
) {
    // SAFETY: `d` is live and `params` is a field of it; each out-parameter is NULL or writable per
    // the contract, and the FFC accessor writes exactly one `*mut BigNum` through each.
    unsafe {
        ossl_ffc_params_get0_pqg(
            ptr::addr_of!((*d).params),
            p.cast::<*mut BigNum>(),
            q.cast::<*mut BigNum>(),
            g.cast::<*mut BigNum>(),
        )
    };
}

/// `int DSA_set0_pqg(DSA *d, BIGNUM *p, BIGNUM *q, BIGNUM *g)` — `dsa_lib.c:258-270`.
///
/// **Three refusals before anything is stored**, one per slot: `p`, `q` and `g` are each required
/// when the object's own slot is empty. That is `DH_set0_pqg`'s two refusals plus one — the
/// authority's DH accessor lets `q` stay NULL, this one does not, because a `DSA` cannot verify
/// without it. On success `dirty_cnt` is bumped and the parameters are stored.
///
/// # Safety
///
/// `d` is live; each of `p`, `q` and `g` is NULL or a live `BIGNUM` whose ownership the caller
/// transfers on the success path.
#[no_mangle]
pub unsafe extern "C" fn DSA_set0_pqg(
    d: *mut Dsa,
    p: *mut BigNum,
    q: *mut BigNum,
    g: *mut BigNum,
) -> c_int {
    /* If the fields p, q and g in d are NULL, the corresponding input
     * parameters MUST be non-NULL.
     */
    // SAFETY: `d` is live per the contract.
    unsafe {
        if ((*d).params.p.is_null() && p.is_null())
            || ((*d).params.q.is_null() && q.is_null())
            || ((*d).params.g.is_null() && g.is_null())
        {
            return 0;
        }

        ossl_ffc_params_set0_pqg(ptr::addr_of_mut!((*d).params), p, q, g);
        (*d).dirty_cnt += 1;
    }

    1
}

/// `const BIGNUM *DSA_get0_p(const DSA *d)` — `dsa_lib.c:272-275`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_p(d: *const Dsa) -> *const BigNum {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).params.p }
}

/// `const BIGNUM *DSA_get0_q(const DSA *d)` — `dsa_lib.c:277-280`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_q(d: *const Dsa) -> *const BigNum {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).params.q }
}

/// `const BIGNUM *DSA_get0_g(const DSA *d)` — `dsa_lib.c:282-285`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_g(d: *const Dsa) -> *const BigNum {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).params.g }
}

/// `const BIGNUM *DSA_get0_pub_key(const DSA *d)` — `dsa_lib.c:287-290`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_pub_key(d: *const Dsa) -> *const BigNum {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).pub_key }
}

/// `const BIGNUM *DSA_get0_priv_key(const DSA *d)` — `dsa_lib.c:292-295`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_priv_key(d: *const Dsa) -> *const BigNum {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).priv_key }
}

/// `void DSA_get0_key(const DSA *d, const BIGNUM **pub_key, const BIGNUM **priv_key)` —
/// `dsa_lib.c:297-303`.
///
/// # Safety
///
/// `d` is live; each out-parameter is NULL or writable for a `*const BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn DSA_get0_key(
    d: *const Dsa,
    pub_key: *mut *const BigNum,
    priv_key: *mut *const BigNum,
) {
    // SAFETY: `d` is live and each out-parameter is NULL or writable per the contract.
    unsafe {
        if !pub_key.is_null() {
            *pub_key = (*d).pub_key;
        }
        if !priv_key.is_null() {
            *priv_key = (*d).priv_key;
        }
    }
}

/// `int DSA_set0_key(DSA *d, BIGNUM *pub_key, BIGNUM *priv_key)` — `dsa_lib.c:305-318`.
///
/// Each slot is replaced **only when the argument is non-NULL**, and the outgoing value is released
/// through `BN_clear_free` rather than the authority's `BN_free`. That is a deliberate safety
/// improvement — the outgoing value is key material — and is observable only to a reader of freed
/// memory, which is not a contract. Always answers 1, including for a NULL pair.
///
/// # Safety
///
/// `d` is live; each argument is NULL or a live `BIGNUM` whose ownership the caller transfers.
#[no_mangle]
pub unsafe extern "C" fn DSA_set0_key(
    d: *mut Dsa,
    pub_key: *mut BigNum,
    priv_key: *mut BigNum,
) -> c_int {
    // SAFETY: `d` is live per the contract; the outgoing values are the object's own.
    unsafe {
        if !pub_key.is_null() {
            BN_clear_free((*d).pub_key);
            (*d).pub_key = pub_key;
        }
        if !priv_key.is_null() {
            BN_clear_free((*d).priv_key);
            (*d).priv_key = priv_key;
        }

        (*d).dirty_cnt += 1;
    }

    1
}

/// `int DSA_security_bits(const DSA *d)` — `dsa_lib.c:320-326`.
///
/// The modulus-and-subgroup table, through the landed [`BN_security_bits`] — **not**
/// `ossl_ifc_ffc_compute_security_bits`, which is the *RSA* reader (`RSA_security_bits` calls it
/// when `n` is set) and lives in `src/rsa/object.rs`. `DH_security_bits` and `DSA_security_bits`
/// both call `BN_security_bits`, and the two functions answer differently above 3072 bits, which
/// is D320's measurement and the reason the two are not interchangeable.
///
/// Answers **-1** with no modulus or no subgroup order, which is the authority's sentinel rather
/// than a strength of zero.
///
/// # Safety
///
/// `d` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_security_bits(d: *const Dsa) -> c_int {
    // SAFETY: `d` is live per the contract, and each read is guarded by the NULL test the authority
    // writes.
    unsafe {
        if !(*d).params.p.is_null() && !(*d).params.q.is_null() {
            return BN_security_bits(BN_num_bits((*d).params.p), BN_num_bits((*d).params.q));
        }
    }
    -1
}

/// `int DSA_bits(const DSA *dsa)` — `dsa_lib.c:328-333`.
///
/// Answers **-1** rather than 0 for an object with no modulus.
///
/// # Safety
///
/// `dsa` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DSA_bits(dsa: *const Dsa) -> c_int {
    // SAFETY: `dsa` is live per the contract.
    unsafe {
        if !(*dsa).params.p.is_null() {
            return BN_num_bits((*dsa).params.p);
        }
    }
    -1
}

/// `FFC_PARAMS *ossl_dsa_get0_params(DSA *dsa)` — `dsa_lib.c:335-338`. Internal.
///
/// The bridge the key layer, the generator, the verifier and the provider all use to reach the
/// embedded parameters. It is reached here by [`crate::dsa::key`], [`crate::dsa::gen`] and
/// [`crate::dsa::ossl`] through the object's own fields, and its `pub(crate)` callers outside this
/// module are the provider backend's.
///
/// # Safety
///
/// `dsa` is a live object. The returned pointer is borrowed from it.
#[allow(dead_code)] // read by the provider backend/import paths, which are later slices
pub(crate) unsafe fn ossl_dsa_get0_params(dsa: *mut Dsa) -> *mut FfcParams {
    // SAFETY: `dsa` is live per the contract.
    unsafe { ptr::addr_of_mut!((*dsa).params) }
}

/// `int ossl_dsa_ffc_params_fromdata(DSA *dsa, const OSSL_PARAM params[])` —
/// `dsa_lib.c:352-361`. Internal, declared in `include/crypto/dsa.h`.
///
/// The DSA member of the FFC-import trio, and the **only difference from the DH twin is what gets
/// bumped**: where `crypto/dh/dh_backend.c`'s `dh_ffc_params_fromdata` refreshes the named-group
/// cache (whose own body increments `dh->dirty_cnt`), this one increments `dsa->dirty_cnt`
/// directly, because DSA has no named-group cache to refresh. Both call the same
/// [`crate::ffc::backend::ossl_ffc_params_fromdata`].
///
/// The `dirty_cnt` bump is **on success only**: the authority's `if (ret)` wraps it, so a failed
/// import leaves the counter alone and a caller's cached state is not invalidated by a refusal.
///
/// `#[allow(dead_code)]`'s reason: **the provider keymgmt's `import`/`import_from` are its
/// readers**, and 8.8's `dsa_ameth.c` reaches the same layer through `dsa_pmeth.c`. The
/// `forensics/prerequisites.json` deferral row that named this function is **retired** by this
/// commit: the name is built now, and its own reason named the two units it waited for, both of
/// which are in the crate.
///
/// # Safety
/// `dsa` is a live object; `params` is a key-terminated descriptor array.
#[allow(dead_code)] // read by the provider keymgmt's `import`/`import_from`
pub(crate) unsafe fn ossl_dsa_ffc_params_fromdata(
    dsa: *mut Dsa,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: `dsa` is live per the contract; `ossl_dsa_get0_params` answers the embedded params.
    unsafe {
        let ffc = ossl_dsa_get0_params(dsa);

        let ret = crate::ffc::backend::ossl_ffc_params_fromdata(ffc, params);
        if ret != 0 {
            (*dsa).dirty_cnt += 1;
        }
        ret
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{OSSL_PARAM_construct_BN, OSSL_PARAM_construct_end};
    use crate::runtime::obj::NID_undef;

    /// A live `DSA`, freed on drop.
    struct OwnedDsa(*mut Dsa);

    impl OwnedDsa {
        fn new() -> Self {
            // SAFETY: `DSA_new` answers a fresh object or NULL; the assertion covers the second
            // case.
            let dsa = unsafe { DSA_new() };
            assert!(!dsa.is_null());
            OwnedDsa(dsa)
        }
    }

    impl Drop for OwnedDsa {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a live object this test owns.
            unsafe { DSA_free(self.0) };
        }
    }

    /// `ossl_dsa_ffc_params_fromdata`'s whole difference from the DH twin: it bumps `dirty_cnt`
    /// **on success only**. Both directions are asserted here, because the guard around the bump
    /// is what makes a failed import non-invalidating.
    #[test]
    fn the_params_import_bumps_the_dirty_counter_only_when_it_succeeds() {
        let mut p_buf = [0x17u8];
        // SAFETY: the buffer outlives the array.
        let params = unsafe {
            [
                OSSL_PARAM_construct_BN(
                    crate::evp::pkey_ctx::OSSL_PKEY_PARAM_FFC_P,
                    p_buf.as_mut_ptr(),
                    p_buf.len(),
                ),
                OSSL_PARAM_construct_end(),
            ]
        };

        let dsa = OwnedDsa::new();
        // SAFETY: the object is live and the array is key-terminated.
        unsafe {
            let before = (*dsa.0).dirty_cnt;
            assert_eq!(ossl_dsa_ffc_params_fromdata(dsa.0, params.as_ptr()), 1);
            assert_eq!((*dsa.0).dirty_cnt, before + 1);
            assert!(!(*dsa.0).params.p.is_null());
            assert_eq!((*dsa.0).params.nid, NID_undef);
        }

        /* A refusal: a group name that resolves to no row. The counter must not move. */
        let mut bogus = *b"no-such-group\0";
        // SAFETY: the buffer outlives the array.
        let params = unsafe {
            [
                crate::params::OSSL_PARAM_construct_utf8_string(
                    crate::evp::pkey_ctx::OSSL_PKEY_PARAM_GROUP_NAME,
                    bogus.as_mut_ptr().cast(),
                    0,
                ),
                OSSL_PARAM_construct_end(),
            ]
        };
        // SAFETY: as above.
        unsafe {
            let before = (*dsa.0).dirty_cnt;
            assert_eq!(ossl_dsa_ffc_params_fromdata(dsa.0, params.as_ptr()), 0);
            assert_eq!((*dsa.0).dirty_cnt, before);
        }
    }
}

/// Allocator-refusal boundary court for [`ossl_dsa_new`] (§16 negative controls).
///
/// The arm is size-only, because the constructor allocates at
/// `(FILE_DSA_LIB, LINE)` rather than at the `(NULL, 0)` coordinate the SSL ticket probes use.
#[cfg(test)]
mod adv_probe {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use core::sync::atomic::AtomicUsize;

    use super::*;
    use crate::dsa::ossl::DSA_set_default_method;
    use crate::ssl::adv_alloc::{self, Ev};

    /// The partially built object `init` was handed, and the one `finish` then saw. Stored as
    /// addresses so the probe can compare them with the release the allocator hook recorded
    /// without reading the freed block.
    static INIT_CTX: AtomicUsize = AtomicUsize::new(0);
    static FINISH_CTX: AtomicUsize = AtomicUsize::new(0);
    /// How many times the method table's `finish` ran. The failure path must run it exactly once.
    static FINISH_CALLS: AtomicUsize = AtomicUsize::new(0);
    /// The object's seam-visible lock, recorded while the object is still live so the probe can
    /// match its release without reading the freed block.
    static LOCK_CTX: AtomicUsize = AtomicUsize::new(0);

    /// `int (*init)(DSA *)` that refuses after the constructor has allocated and populated the
    /// object. It records the object it was handed and the lock it owns at that point, then answers
    /// 0, reaching `dsa_new_intern`'s `err:` label rather than the pre-validation refusal arms.
    unsafe extern "C" fn fail_init(dsa: *mut Dsa) -> c_int {
        INIT_CTX.store(dsa as usize, Ordering::SeqCst);
        // SAFETY: `dsa` is the live object the constructor allocated and populated before calling
        // this hook; its `lock` member is readable here and is recorded by address only.
        LOCK_CTX.store(unsafe { (*dsa).lock as usize }, Ordering::SeqCst);
        0
    }

    /// `int (*finish)(DSA *)` that records the object the destructor body was handed and succeeds.
    unsafe extern "C" fn finish_counter(dsa: *mut Dsa) -> c_int {
        FINISH_CTX.store(dsa as usize, Ordering::SeqCst);
        FINISH_CALLS.fetch_add(1, Ordering::SeqCst);
        1
    }

    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn dsa_new_refused_alloc_returns_null_without_free() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        let size = core::mem::size_of::<Dsa>();

        adv_alloc::reset();
        adv_alloc::arm_any(size);
        // SAFETY: `ossl_dsa_new(NULL)` takes no live pointer beyond the NULL library context.
        let dsa = unsafe { ossl_dsa_new(ptr::null_mut()) };
        adv_alloc::disarm_any();

        assert!(
            dsa.is_null(),
            "a refused Dsa block must make the constructor answer NULL"
        );
        let ev = adv_alloc::events();
        assert_eq!(
            ev.iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: true, .. } if *n == size))
                .count(),
            1,
            "exactly the Dsa-sized request is refused"
        );
        assert_eq!(
            ev.iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size))
                .count(),
            0,
            "the refused request must never be forwarded"
        );
        assert!(
            !ev.iter().any(|e| matches!(e, Ev::Free { .. })),
            "a refusal before the block exists must not release anything"
        );
        adv_alloc::assert_no_double_free();

        // The harness must not perturb the success path: an unarmed constructor still produces a
        // live object, and its single release is observed exactly once.
        adv_alloc::reset();
        // SAFETY: reads no caller pointer beyond the NULL library context.
        let live = unsafe { ossl_dsa_new(ptr::null_mut()) };
        assert!(
            !live.is_null(),
            "an unarmed Dsa allocation must succeed under the hook"
        );
        assert!(
            adv_alloc::events()
                .iter()
                .any(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size)),
            "the success path must be recorded as a forwarded allocation"
        );
        // SAFETY: `live` is this probe's own object and holds one reference.
        unsafe { DSA_free(live) };
        adv_alloc::assert_no_double_free();
    }

    /// Later-initialisation failure court: the context allocation succeeds, then the method's
    /// `init` refuses, so `dsa_new_intern` must run the method's `finish` and release the same
    /// partially built block exactly once.
    ///
    /// The allocation-refusal arm is `dsa_new_refused_alloc_returns_null_without_free`. The
    /// lock-null arm is reachable only by refusing the 56-byte lock allocation through the CRYPTO
    /// hook on the measured target; this probe does not inject that refusal, and
    /// `CRYPTO_new_ex_data` failure is likewise not injectable. Neither is claimed here.
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn dsa_method_init_failure_runs_partial_cleanup() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        let size = core::mem::size_of::<Dsa>();
        INIT_CTX.store(0, Ordering::SeqCst);
        FINISH_CTX.store(0, Ordering::SeqCst);
        FINISH_CALLS.store(0, Ordering::SeqCst);
        LOCK_CTX.store(0, Ordering::SeqCst);

        // A hand-built, fully initialised table: every unused slot is NULL/None and `flags` is the
        // authority's zero. It lives on this frame and is uninstalled before this test returns.
        let method = DsaMethod {
            name: ptr::null_mut(),
            dsa_do_sign: None,
            dsa_sign_setup: None,
            dsa_do_verify: None,
            dsa_mod_exp: None,
            bn_mod_exp: None,
            init: Some(fail_init),
            finish: Some(finish_counter),
            flags: 0,
            app_data: ptr::null_mut(),
            dsa_paramgen: None,
            dsa_keygen: None,
        };

        // SAFETY: the getter takes no pointers.
        let saved = DSA_get_default_method();
        // SAFETY: `method` is a live table with the authority's layout, every member initialised,
        // and it outlives the install/restore window below.
        unsafe { DSA_set_default_method(&method) };

        adv_alloc::reset();
        // SAFETY: `ossl_dsa_new(NULL)` reads no caller pointer beyond the NULL library context and
        // the default table installed immediately above.
        let dsa = unsafe { ossl_dsa_new(ptr::null_mut()) };
        // Restore the process-global default immediately, before any assertion can fail.
        // SAFETY: `saved` is the live table the getter answered before the install above.
        unsafe { DSA_set_default_method(saved) };

        assert!(
            dsa.is_null(),
            "a refused method init must make the constructor answer NULL"
        );
        // SAFETY: the getter takes no pointers.
        assert!(
            core::ptr::eq(DSA_get_default_method(), saved),
            "the default method must be restored before assertions"
        );
        assert_eq!(
            FINISH_CALLS.load(Ordering::SeqCst),
            1,
            "the method's finish must run exactly once on the partially built object"
        );

        let init_ctx = INIT_CTX.load(Ordering::SeqCst);
        assert_ne!(init_ctx, 0, "init must be handed the allocated object");
        assert_eq!(
            FINISH_CTX.load(Ordering::SeqCst),
            init_ctx,
            "finish must run on the same object init refused"
        );

        let ev = adv_alloc::events();
        // The method's `init` failure also raises an error site, whose debug strings allocate at the
        // `(NULL, 0)` coordinate. Those are error-queue bookkeeping, not context blocks, so the
        // assertion is scoped to the context's own size and to the identity of the context release.
        assert_eq!(
            ev.iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size))
                .count(),
            1,
            "the failed constructor must forward exactly one Dsa-sized allocation"
        );
        let freed: Vec<usize> = ev
            .iter()
            .filter_map(|e| match e {
                Ev::Free { p } => Some(*p),
                _ => None,
            })
            .collect();
        // The failing `init` also raises the authority's error site. Formatting that entry allocates
        // and releases a transient block at the `(NULL, 0)` coordinate, so counting every release in
        // the window would count error-queue bookkeeping as if it were an object member. The object's
        // releases are identified by address instead: the context block and the seam-visible lock
        // recorded while the object was live. (The earlier form asserted a total of two releases,
        // which stopped being true when the error path gained that transient allocation; a total
        // never described the ownership requirement in the first place.)
        let lock_ctx = LOCK_CTX.load(Ordering::SeqCst);
        assert_ne!(
            lock_ctx, 0,
            "the object must own a seam-visible lock before the method's init runs"
        );
        assert_eq!(
            freed.iter().filter(|p| **p == init_ctx).count(),
            1,
            "the partially built Dsa block must be released exactly once"
        );
        assert_eq!(
            freed.iter().filter(|p| **p == lock_ctx).count(),
            1,
            "the context's seam-visible lock must be released exactly once"
        );
        adv_alloc::assert_no_double_free();

        // The restoration must leave a fully functional default path, not merely a stored pointer.
        adv_alloc::reset();
        // SAFETY: `DSA_new` takes no arguments and reads the restored default table.
        let live = unsafe { DSA_new() };
        assert!(
            !live.is_null(),
            "the restored default method must still construct a Dsa"
        );
        assert_eq!(
            adv_alloc::events()
                .iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size))
                .count(),
            1,
            "the restored success path must allocate the Dsa block once"
        );
        // Record the live object's own lock and address before releasing it, so the releases are
        // identified by identity rather than by a platform-dependent total.
        let live_addr = live as usize;
        // SAFETY: `live` is this probe's own live object.
        let live_lock = unsafe { (*live).lock as usize };
        // SAFETY: `live` is this probe's own object and holds one reference.
        unsafe { DSA_free(live) };
        let ev = adv_alloc::events();
        let freed: Vec<usize> = ev
            .iter()
            .filter_map(|e| match e {
                Ev::Free { p } => Some(*p),
                _ => None,
            })
            .collect();
        assert_eq!(
            freed.iter().filter(|p| **p == live_addr).count(),
            1,
            "the success path must release the Dsa block exactly once"
        );
        assert_eq!(
            freed.iter().filter(|p| **p == live_lock).count(),
            1,
            "the success path must release the context's seam-visible lock exactly once"
        );
        adv_alloc::assert_no_double_free();
    }
}

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(Dsa => zero_state_sweep_dsa);

#[cfg(test)]
mod engine_adoption_tests {
    use core::ffi::c_int;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static DSA_SIGN_CALLED: AtomicUsize = AtomicUsize::new(0);

    /// The engine table's `dsa_do_sign` column. It proves `DSA_do_sign` reached the engine's method
    /// and returns a real (empty) `DSA_SIG` so the caller can release it normally.
    unsafe extern "C" fn engine_test_dsa_sign(
        _dgst: *const core::ffi::c_uchar,
        _dlen: c_int,
        _dsa: *mut Dsa,
    ) -> *mut crate::dsa::DsaSig {
        DSA_SIGN_CALLED.fetch_add(1, Ordering::SeqCst);
        // SAFETY: no caller pointer is read.
        unsafe { crate::dsa::sign::DSA_SIG_new() }
    }

    /// **`DSA_new_method(engine)` adopts the engine's `DSA_METHOD`, and `DSA_do_sign` dispatches
    /// to it.** Before the constructor honoured the argument, `DSA_get0_engine` answered NULL,
    /// `DSA_get_method` answered the default table, and the callback below was never entered.
    #[test]
    fn dsa_new_method_adopts_the_engine_method_and_dsa_do_sign_dispatches_to_it() {
        use crate::dsa::sign::{DSA_SIG_free, DSA_do_sign};
        use crate::dsa::{DSA_meth_free, DSA_meth_new, DSA_meth_set_sign};
        use crate::engine::eng_lib::{ENGINE_free, ENGINE_new, ENGINE_set_id, ENGINE_set_name};
        use crate::engine::tb_dsa::ENGINE_set_DSA;

        // SAFETY: every pointer below is a value this test constructed and keeps alive until its
        // matching release; the engine is not registered in the global table.
        unsafe {
            let meth = DSA_meth_new(c"unit-test-dsa-engine".as_ptr(), 0);
            assert!(!meth.is_null());
            assert_eq!(DSA_meth_set_sign(meth, Some(engine_test_dsa_sign)), 1);

            let engine = ENGINE_new();
            assert!(!engine.is_null());
            assert_eq!(ENGINE_set_id(engine, c"unit-test-dsa-engine".as_ptr()), 1);
            assert_eq!(ENGINE_set_name(engine, c"unit test dsa engine".as_ptr()), 1);
            assert_eq!(ENGINE_set_DSA(engine, meth as *const c_void), 1);

            let dsa = DSA_new_method(engine);
            assert!(!dsa.is_null());
            assert_eq!(DSA_get0_engine(dsa), engine);
            assert_eq!(DSA_get_method(dsa), meth as *const DsaMethod);

            DSA_SIGN_CALLED.store(0, Ordering::SeqCst);
            let dgst = [0x42u8; 32];
            let sig = DSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, dsa);
            assert!(!sig.is_null());
            assert_eq!(DSA_SIGN_CALLED.load(Ordering::SeqCst), 1);
            DSA_SIG_free(sig);

            DSA_free(dsa);
            assert_eq!(ENGINE_free(engine), 1);
            DSA_meth_free(meth);
        }
    }
}
