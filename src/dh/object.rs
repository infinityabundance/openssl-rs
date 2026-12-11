//! Phase 8 — `crypto/dh/dh_lib.c`: the `DH` object layer.
//!
//! `DH_new`/`DH_new_method` and their static `dh_new_intern`, `DH_free`, `DH_up_ref`, the
//! ex-data pair, every `DH_get0_*`/`DH_set0_*` accessor, the four `DH_bits`/`DH_size`/
//! `DH_security_bits`/`DH_get_length` readers, the flag trio, `DH_get0_engine`, and the two
//! internal accessors `ossl_dh_get0_params`/`ossl_dh_get0_nid` — twenty-five exports and five
//! internals, in authority order.
//!
//! ## The cycle this file and `dh_key.c` close together
//!
//! `dh_new_intern` (`:95`) reads `DH_get_default_method()`, whose `default_DH_method` is
//! `&dh_ossl` — and `dh_ossl` is `crypto/dh/dh_key.c:165-175`, not this file. So the constructor
//! cannot be transcribed before that table exists, and the table cannot be built before its
//! three member functions' addresses do. D329 named the cycle; this commit lands both halves at
//! once, which is why [`crate::dh::key`] exists in the same slice.
//!
//! ## One reduction, and the `ENGINE_*` block
//!
//! **1. `ENGINE_*`.** [`DH_set_method`] and [`DH_free`] call `ENGINE_finish(dh->engine)`
//! (`:43`, `:153`); `dh_new_intern` calls `ENGINE_init`, `ENGINE_get_default_DH` and
//! `ENGINE_get_DH` (`:99`, `:105`, `:107`). All five are landed in `src/engine/`, and
//! `DH_new_method(engine)` is a public constructor an application-backed key uses to supply a
//! custom `DH_METHOD`. An earlier revision reduced the block to "`dh->engine` is NULL" on the
//! assumption that no caller could build an `ENGINE`; that is the same defect class S18 repaired
//! for RSA, so the constructor now adopts the engine, `DH_free`/`DH_set_method` release its
//! functional reference exactly once, and `DH_get0_engine` returns it. The two `ERR_R_ENGINE_LIB`
//! raise sites (`DH_LIB_100`/`DH_LIB_109`) are live again.
//!
//! **2. `ossl_dh_cache_named_group` — the reduction D329, D330 and D331 recorded, now a
//! real call.** [`DH_set0_pqg`] calls it (`:242`), and it lives in
//! `crypto/dh/dh_group_params.c`, the named-group unit whose two tables (the
//! `ossl_bignum_*` constants and `ffc_dh.c`'s `dh_named_groups[]`) D329/D330 left as a
//! separable data transcription. Both tables are landed now
//! ([`crate::bn::dh`], [`crate::ffc::dh`], [`crate::dh::group_params`]), so the call is
//! [`crate::dh::group_params::ossl_dh_cache_named_group`] and the three `DH_get_nid`
//! reads in `dh_key.c`/`dh_check.c` are real calls too. **What the reduction had to say
//! is still worth keeping**, because it is why the call is observable at all: until this
//! slice `params.nid` had *no* writer in the crate — the field's only two writers are
//! `dh_param_init` and `ossl_dh_cache_named_group`, both in that unit — so the cache's
//! whole effect on a crate-built object was the flush of a field that already held the
//! flushed value. `RT-DH` now observes the other half: a `DH` built from a group's own
//! numbers acquires that group's `nid`, `q` and key length.
//!
//! ## Ordering, where the authority's is load-bearing
//!
//! * [`dh_new_intern`] acquires the lock, then the reference, then stores `libctx` and the
//!   method, and only then installs the ex-data: the `err:` label answers `DH_free(ret)`, so every
//!   field set on the way in must be one `DH_free` already knows how to release. The reference is
//!   stored **before** the ex-data so that the failure path's `DH_free` decrements from 1 to 0
//!   and reaches the release rather than returning early.
//! * [`DH_free`] decrements first and returns **without touching anything** on a positive
//!   remainder; then the method's `finish`, then the ex-data, the lock and the (empty)
//!   `CRYPTO_FREE_REF`, then the FFC parameters, then the two key `BIGNUM`s and finally the
//!   object. `curl`-style `BN_clear_free` is used for both keys because both are secret material.
//! * [`DH_set_method`] runs the outgoing table's `finish` before it stores the incoming one, and
//!   runs the incoming table's `init` after. An object whose method was set by hand must not hold
//!   a *functional* engine reference it no longer has a table for.
//!
//! ## Macro spellings, checked rather than assumed
//!
//! * `BN_num_bytes(a)` (`include/openssl/bn.h`) is `((BN_num_bits(a) + 7) / 8)`, so [`DH_size`] is
//!   written as the body behind it, exactly as `src/rsa/object.rs` writes [`crate::rsa::RSA_size`].
//! * `CRYPTO_NEW_REF`/`CRYPTO_FREE_REF`/`CRYPTO_UP_REF`/`CRYPTO_DOWN_REF` and
//!   `REF_ASSERT_ISNT`/`REF_PRINT_COUNT` are `include/internal/refcount.h`. This profile takes the
//!   `__GNUC__` arm: `CRYPTO_NEW_REF`'s fallback is the plain store the constructor writes,
//!   `CRYPTO_UP_REF` is a relaxed fetch-add, `CRYPTO_DOWN_REF` a release fetch-sub with an acquire
//!   fence at zero, `CRYPTO_FREE_REF` is empty, `REF_ASSERT_ISNT` is `NDEBUG`-gated and empty, and
//!   `REF_PRINT_COUNT` is an `OSSL_TRACE3` omitted with this sentence as its record.
//! * `OPENSSL_free`/`OPENSSL_zalloc` are `CRYPTO_free`/`CRYPTO_zalloc` with this unit's own file
//!   string (`CRYPTO_free(p, OPENSSL_FILE, OPENSSL_LINE)`), and `CRYPTO_zalloc` is a safe function
//!   in this crate (D113), so the constructor's allocation needs no guard.
//! * `#ifndef OPENSSL_PEDANTIC_ZEROIZATION` holds — no `-DOPENSSL_PEDANTIC_ZEROIZATION` appears in
//!   the pinned Configure line — so `ossl_ffc_params_cleanup` inside [`DH_free`] is the
//!   `BN_free`/`OPENSSL_free` arm, as `src/ffc/params.rs` already records.
//! * `#ifndef FIPS_MODULE` holds throughout, so every `#ifndef FIPS_MODULE` block is compiled and
//!   its `#ifdef FIPS_MODULE` twin is not.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::Ordering;

use crate::bn::bignum::{magnitude, BN_clear_free, BN_num_bits, BN_security_bits, BigNum};
use crate::dh::group_params::ossl_dh_cache_named_group;
use crate::engine::eng_lib::Engine;
use crate::ffc::params::{
    ossl_ffc_params_cleanup, ossl_ffc_params_get0_pqg, ossl_ffc_params_init,
    ossl_ffc_params_set0_pqg,
};
use crate::ffc::FfcParams;
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx, RawCtx};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;
use crate::runtime::ex_data::{
    CRYPTO_free_ex_data, CRYPTO_get_ex_data, CRYPTO_new_ex_data, CRYPTO_set_ex_data,
    CRYPTO_EX_INDEX_DH,
};
use crate::runtime::thread::{CRYPTO_THREAD_lock_free, CRYPTO_THREAD_lock_new};

use super::key::DH_get_default_method;
use super::{Dh, DhMethod};

/// The allocation-tracking `file` argument for this unit's allocations.
///
/// `crypto/dh/dh_lib.c` is a **source-tree** file, so its `__FILE__` carries the
/// `../../src/openssl-3.6.4/` prefix — read out of the authority's own
/// `build/.../crypto/dh/libcrypto-lib-dh_lib.o`, the check D280 applied to the cipher units. It
/// reaches an application through `CRYPTO_set_mem_functions`, so it is part of the contract and
/// `RT-DH` compares it.
const FILE_DH_LIB: *const c_char = c"../../src/openssl-3.6.4/crypto/dh/dh_lib.c".as_ptr();

/// `__LINE__`, inert under `OPENSSL_NO_CRYPTO_MDEBUG`.
const LINE: c_int = 0;

/// The saturation sentinel [`Dh::priv_limbs`] carries when a key's normalised limb count does not
/// fit in `u32` (PFP-39). Unreachable for any allocatable key; the operation path refuses it rather
/// than truncating the width.
pub(crate) const PRIV_LIMBS_SATURATED: u32 = u32::MAX;

/// The private key's normalised limb count, saturated to [`PRIV_LIMBS_SATURATED`] rather than
/// truncated when it does not fit `u32` (PFP-39).
///
/// A [`BigNum`]'s magnitude carries no trailing zero limbs (see `BigNum::d`'s contract and
/// `src/bn/bignum.rs`'s note that a fixed top cannot be expressed), so its slice length is exactly
/// the normalised limb count the ladder resolver consumes.
pub(crate) fn priv_limb_count(priv_key: &BigNum) -> u32 {
    u32::try_from(magnitude(Some(priv_key)).len()).unwrap_or(PRIV_LIMBS_SATURATED)
}

/// `int DH_set_method(DH *dh, const DH_METHOD *meth)` — `dh_lib.c:32-50`.
///
/// **Always answers 1, and the old method is shut down before the new one is installed.** The
/// outgoing engine's functional reference is released with `ENGINE_finish(dh->engine)` and the slot
/// cleared, exactly as the authority writes it.
///
/// # Safety
///
/// `dh` is a live object; `meth` is a live table that outlives its use.
#[no_mangle]
pub unsafe extern "C" fn DH_set_method(dh: *mut Dh, meth: *const DhMethod) -> c_int {
    // SAFETY: `dh` is live per the contract.
    let mtmp = unsafe { (*dh).meth() };
    // SAFETY: `mtmp` is the object's own table and is live.
    if let Some(finish) = unsafe { (*mtmp).finish } {
        // SAFETY: `finish` is that table's own destructor for this object.
        unsafe { finish(dh) };
    }
    // The authority's `ENGINE_finish(dh->engine)` — the single release of the functional
    // reference the constructor took when it adopted an engine.
    // SAFETY: `dh` is live and `engine` is NULL or the functional reference it holds.
    unsafe { crate::engine::eng_init::ENGINE_finish((*dh).engine) };
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).engine = ptr::null_mut() };
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).set_meth(meth) };
    // SAFETY: `meth` is live per the contract.
    if let Some(init) = unsafe { (*meth).init } {
        // SAFETY: `init` is that table's own initialiser for this object.
        unsafe { init(dh) };
    }
    1
}

/// `const DH_METHOD *ossl_dh_get_method(const DH *dh)` — `dh_lib.c:52-55`. Internal
/// (`include/crypto/dh.h:47`), so `pub(crate)`.
///
/// `#[allow(dead_code)]`'s reason: **its callers are the provider backend's.**
/// `crypto/dh/dh_backend.c:125` is the only caller in the authority, and that unit is beyond this
/// slice; the accessor is transcribed with the rest of the object rather than left out as the one
/// member of the file with no body.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[allow(dead_code)] // read by `crypto/dh/dh_backend.c`, which is a later slice
pub(crate) unsafe fn ossl_dh_get_method(dh: *const Dh) -> *const DhMethod {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).meth() }
}

/// `DH *DH_new(void)` — `dh_lib.c:57-60`. `dh_new_intern(NULL, NULL)`: no engine, and the library
/// context the default one.
///
/// # Safety
///
/// Takes no pointer.
#[no_mangle]
pub unsafe extern "C" fn DH_new() -> *mut Dh {
    // SAFETY: neither argument is read by the constructor beyond the store of `libctx`, which is
    // NULL here.
    unsafe { dh_new_intern(ptr::null_mut(), ptr::null_mut()) }
}

/// `DH *DH_new_method(ENGINE *engine)` — `dh_lib.c:63-66`.
///
/// `engine` is honoured exactly as the authority honours it: a non-NULL argument takes a
/// functional reference through `ENGINE_init` and supplies the `DH_METHOD`, while NULL consults
/// `ENGINE_get_default_DH()`.
///
/// # Safety
///
/// `engine` is NULL or a live engine the caller keeps alive for this call.
#[no_mangle]
pub unsafe extern "C" fn DH_new_method(engine: *mut Engine) -> *mut Dh {
    // SAFETY: `engine` is NULL or live per the contract; the library context is NULL as the
    // authority passes it.
    unsafe { dh_new_intern(engine, ptr::null_mut()) }
}

/// `DH *ossl_dh_new_ex(OSSL_LIB_CTX *libctx)` — `dh_lib.c:69-72`. Internal.
///
/// Read by `dh_group_params.c`'s `dh_param_init` ([`crate::dh::group_params`]) and by the
/// provider backend's `dh_backend.c`; the first is landed.
///
/// # Safety
///
/// `libctx` is NULL or a live library context that outlives the object.
pub(crate) unsafe fn ossl_dh_new_ex(libctx: *mut c_void) -> *mut Dh {
    // SAFETY: neither argument is read by the constructor beyond the store of `libctx`.
    unsafe { dh_new_intern(ptr::null_mut(), libctx) }
}

/// `static DH *dh_new_intern(ENGINE *engine, OSSL_LIB_CTX *libctx)` — `dh_lib.c:74-134`.
///
/// `OPENSSL_zalloc(sizeof(*ret))` is a zeroed 208-byte allocation, which is why every member the
/// authority does not assign here — `pad`, `version`, `length`, `pub_key`, `priv_key`,
/// `method_mont_p`, `dirty_cnt` — is NULL or zero and why `DH_free` may release any of them.
///
/// The authority writes `ret->lock` and tests it in one bracket; the transcription splits the
/// assignment out so the null test reads the local, which is the same object.
///
/// # Safety
///
/// `engine` is NULL or a live engine the caller keeps alive for this call; `libctx` is NULL or a
/// live library context.
unsafe fn dh_new_intern(engine: *mut Engine, libctx: *mut c_void) -> *mut Dh {
    // `OPENSSL_zalloc` is `CRYPTO_zalloc(.., OPENSSL_FILE, OPENSSL_LINE)`. The window between the
    // allocation and the point where the block is a valid `Dh` is a `RawCtx`: its `Drop` releases
    // the block alone, so a refusal before validation never runs a destructor.
    let Some(raw) = RawCtx::<Dh>::zalloc() else {
        return ptr::null_mut();
    };
    let ret = raw.as_ptr();

    // SAFETY: `CRYPTO_THREAD_lock_new` reads no caller pointer.
    let lock = CRYPTO_THREAD_lock_new();
    // SAFETY: `ret` is this call's own allocation.
    unsafe {
        (*ret).lock = lock.cast::<crate::evp_leaf::CryptoRwlockHandle>();
        // PFP-39: `OPENSSL_zalloc` already zeroes this cache, but the constructor states its
        // postcondition explicitly: a fresh object has no private key, so the stored limb count is 0.
        (*ret).priv_limbs = 0;
    }
    if lock.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DH_LIB_83) };
        // `raw` drops here, releasing the block alone -- exactly the authority's bare
        // `CRYPTO_free(ret, FILE, LINE)` before an object exists.
        return ptr::null_mut();
    }

    // `if (!CRYPTO_NEW_REF(&ret->references, 1))` — the header's fallback arm on this profile is
    // `refcnt->val = n; return 1;`, so the test is the assignment and the branch is unreachable
    // rather than omitted. The store is `Relaxed` because the fallback arm's write is a plain
    // store into a field nothing else can see yet.
    // SAFETY: `references` is a field of this call's own allocation.
    unsafe { (*ret).references.store(1, Ordering::Relaxed) };

    // The authority's `err:` label (`:131`), reached by the failures below and by none above it.
    // It answers `DH_free(ret)`; every field set on the way in is one `DH_free` releases.
    let built = 'build: {
        // SAFETY: `ret` is this call's own allocation; `libctx` is the caller's, stored as the
        // authority stores it and never read here.
        unsafe { (*ret).libctx = libctx };
        // SAFETY: `DH_get_default_method` takes no pointers.
        let meth = DH_get_default_method();
        // SAFETY: `ret` is this call's own allocation.
        unsafe { (*ret).set_meth(meth) };

        // `#if !defined(FIPS_MODULE) && !defined(OPENSSL_NO_ENGINE)` — compiled here. The
        // `ret->flags = ret->meth->flags;` the authority writes first is the "early default init".
        // SAFETY: `meth` is the table the getter answered, read exactly as the authority reads it.
        unsafe { (*ret).flags = (*meth).flags };
        // `if (engine) { if (!ENGINE_init(engine)) goto err; ret->engine = engine; }
        //  else ret->engine = ENGINE_get_default_DH();
        //  if (ret->engine) { ret->meth = ENGINE_get_DH(ret->engine); if NULL goto err; }`
        // SAFETY: `engine` is NULL or a live engine; `ENGINE_init` takes the functional reference
        // that `DH_free`/`DH_set_method` release.
        let engine_ref = if engine.is_null() {
            // The select takes no caller pointer and answers a functional reference (or NULL when
            // no engine is registered for DH). It is a safe `extern "C"` entry point.
            crate::engine::tb_dh::ENGINE_get_default_DH()
        } else {
            // SAFETY: `engine` is the caller's live engine.
            if unsafe { crate::engine::eng_init::ENGINE_init(engine) } == 0 {
                // SAFETY: a compile-time-constant site (`dh_lib.c:100`, ERR_R_ENGINE_LIB).
                unsafe { raise_site(&err_sites::DH_LIB_100) };
                break 'build false;
            }
            engine
        };
        // SAFETY: `ret` is this call's own allocation; `engine_ref` is the functional reference.
        unsafe { (*ret).engine = engine_ref };
        if !engine_ref.is_null() {
            // SAFETY: `engine_ref` is the functional reference acquired above.
            let engine_meth =
                unsafe { crate::engine::tb_dh::ENGINE_get_DH(engine_ref) }.cast::<DhMethod>();
            if engine_meth.is_null() {
                // SAFETY: a compile-time-constant site (`dh_lib.c:109`, ERR_R_ENGINE_LIB).
                unsafe { raise_site(&err_sites::DH_LIB_109) };
                break 'build false;
            }
            // SAFETY: `ret` is this call's own allocation.
            unsafe { (*ret).set_meth(engine_meth) };
        }

        // The second assignment, and the one that matters when an engine replaced the table.
        // SAFETY: `ret` is this call's own allocation and `meth` its own member.
        unsafe { (*ret).flags = (*(*ret).meth()).flags };

        // SAFETY: `ret` is this call's own allocation and `ex_data` is a field of it.
        if unsafe {
            CRYPTO_new_ex_data(
                CRYPTO_EX_INDEX_DH,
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
        if let Some(init) = unsafe { (*(*ret).meth()).init } {
            // SAFETY: the table's own initialiser, handed this object as the authority hands it.
            if unsafe { init(ret) } == 0 {
                // SAFETY: a compile-time-constant site.
                unsafe { raise_site(&err_sites::DH_LIB_125) };
                break 'build false;
            }
        }
        true
    };

    if !built {
        // SAFETY: every field `Dh`'s destructor reads is written. The block is zeroed, and
        // `references`, `meth`, `lock`, `libctx` and `engine` are set before the label; `params`,
        // `ex_data` and the two key slots are either the authority's zero state (which its own
        // `DH_free` accepts) or the values its failure point left. Consuming `raw` as an
        // `OwnedCtx` runs the destructor body and then releases the block -- exactly the
        // authority's `DH_free(ret)` at its `err:` label.
        unsafe { drop(raw.assume_init()) };
        return ptr::null_mut();
    }
    raw.into_raw()
}

// SAFETY: (a) `destroy_body` is the member-release half of `DH_free` -- the method's `finish`,
// the ex-data, the lock, the embedded FFC parameters and the two key `BIGNUM`s -- run exactly once
// and never the enclosing block, which `OwnedCtx`'s `Drop` releases. Every releaser accepts the
// NULL/zero state a refused constructor leaves. (b) an all-zero `Dh` is the state
// `OPENSSL_zalloc` produces, and the authority's own `DH_free` accepts it.
unsafe impl CtxDestroy for Dh {
    const FILE: *const c_char = FILE_DH_LIB;
    const LINE_ALLOC: c_int = LINE;
    const LINE_FREE: c_int = LINE;

    /// `CtxDestroy::destroy_body` for `Dh`: the method table's `finish` hook,
    /// then the functional `ENGINE` reference.
    ///
    /// # Safety
    /// `ptr` must be a live `Dh` this crate allocated and not yet released. `meth`
    /// is the object's own table and `finish` its destructor; the engine reference
    /// is NULL or the single one the constructor adopted. Never releases the
    /// enclosing block, which `OwnedCtx`'s `Drop` frees.
    unsafe fn destroy_body(ptr: *mut Dh) {
        // The authority's `if (r->meth != NULL && r->meth->finish != NULL)`.
        // SAFETY: `ptr` is live per the trait contract.
        let meth = unsafe { (*ptr).meth() };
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
                CRYPTO_EX_INDEX_DH,
                ptr.cast(),
                ptr::addr_of_mut!((*ptr).ex_data),
            )
        };
        // SAFETY: `ptr` is live and `lock` is the lock the constructor created.
        unsafe {
            CRYPTO_THREAD_lock_free((*ptr).lock.cast::<crate::runtime::thread::CryptoRwlock>())
        };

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

/// `void DH_free(DH *r)` — `dh_lib.c:136-165`.
///
/// NULL is a no-op. The release order is the contract and is transcribed statement for statement,
/// including `ENGINE_finish(r->engine)`. `REF_ASSERT_ISNT(i < 0)` is empty under this profile's
/// `NDEBUG`.
///
/// # Safety
///
/// `r` is NULL or a live object, and must not be used again after this call unless a reference
/// remains.
#[no_mangle]
pub unsafe extern "C" fn DH_free(r: *mut Dh) {
    if r.is_null() {
        return;
    }

    // `CRYPTO_DOWN_REF(&r->references, &i)` — the shared gate claims the last reference with
    // the destroying sentinel, so a re-entrant `DH_free` from the method's `finish` hook or an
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
    unsafe { drop(OwnedCtx::<Dh>::from_raw(r)) };
}

/// `int DH_up_ref(DH *r)` — `dh_lib.c:167-177`.
///
/// Answers **1** for any object a caller can legitimately hold; the `i > 1` test is the
/// authority's own and the only way to answer 0 is a count already at zero. `REF_ASSERT_ISNT(i < 2)`
/// is empty here.
///
/// # Safety
///
/// `r` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_up_ref(r: *mut Dh) -> c_int {
    // The shared protocol uses the authority's relaxed increment on a live count and refuses a
    // zero, destroying or `i32::MAX` count without changing it.
    // SAFETY: `r` is live per the contract; this call acts for the caller's existing
    // reference and acquires exactly one new reference.
    unsafe { crate::runtime::refcount::up_ref(&(*r).references) }
}

/// `void ossl_dh_set0_libctx(DH *d, OSSL_LIB_CTX *libctx)` — `dh_lib.c:179-182`. Internal.
///
/// A bare store with no reference taken. `#[allow(dead_code)]`'s reason: **its callers are the
/// provider decode paths** (`decode_der2key.c.in:435`), which are beyond this phase.
///
/// # Safety
///
/// `d` is a live object; `libctx` is NULL or live for as long as it is read.
#[allow(dead_code)] // read by the provider decode paths, which are a later stratum
pub(crate) unsafe fn ossl_dh_set0_libctx(d: *mut Dh, libctx: *mut c_void) {
    // SAFETY: `d` is live per the contract.
    unsafe { (*d).libctx = libctx };
}

/// `int DH_set_ex_data(DH *d, int idx, void *arg)` — `dh_lib.c:185-188`.
///
/// # Safety
///
/// `d` is a live object; `arg` is whatever the index's own free callback expects.
#[no_mangle]
pub unsafe extern "C" fn DH_set_ex_data(d: *mut Dh, idx: c_int, arg: *mut c_void) -> c_int {
    // SAFETY: `d` is live and `ex_data` is a field of it.
    unsafe { CRYPTO_set_ex_data(ptr::addr_of_mut!((*d).ex_data), idx, arg) }
}

/// `void *DH_get_ex_data(const DH *d, int idx)` — `dh_lib.c:190-193`.
///
/// # Safety
///
/// `d` is a live object. The returned pointer is whatever was stored, or NULL.
#[no_mangle]
pub unsafe extern "C" fn DH_get_ex_data(d: *const Dh, idx: c_int) -> *mut c_void {
    // SAFETY: `d` is live and `ex_data` is a field of it.
    unsafe { CRYPTO_get_ex_data(ptr::addr_of!((*d).ex_data), idx) }
}

/// `int DH_bits(const DH *dh)` — `dh_lib.c:196-201`.
///
/// Answers **-1** rather than 0 for an object with no modulus, which is the authority's sentinel.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_bits(dh: *const Dh) -> c_int {
    // SAFETY: `dh` is live per the contract.
    unsafe {
        if !(*dh).params.p.is_null() {
            return BN_num_bits((*dh).params.p);
        }
    }
    -1
}

/// `int DH_size(const DH *dh)` — `dh_lib.c:203-208`.
///
/// `BN_num_bytes(p)` is `(BN_num_bits(p) + 7) / 8`, written as its body. Answers -1 with no
/// modulus.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_size(dh: *const Dh) -> c_int {
    // SAFETY: `dh` is live per the contract.
    unsafe {
        if !(*dh).params.p.is_null() {
            return (BN_num_bits((*dh).params.p) + 7) / 8;
        }
    }
    -1
}

/// `int DH_security_bits(const DH *dh)` — `dh_lib.c:210-223`.
///
/// The subgroup order decides `N` when it is present; otherwise the object's own `length` does;
/// otherwise `N` is -1, which makes `BN_security_bits` fall back to its modulus-only table.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_security_bits(dh: *const Dh) -> c_int {
    // SAFETY: `dh` is live per the contract, and each reader below is reached only with the
    // matching slot non-NULL.
    unsafe {
        let n = if !(*dh).params.q.is_null() {
            BN_num_bits((*dh).params.q)
        } else if (*dh).length != 0 {
            (*dh).length
        } else {
            -1
        };
        if !(*dh).params.p.is_null() {
            return BN_security_bits(BN_num_bits((*dh).params.p), n);
        }
    }
    -1
}

/// `void DH_get0_pqg(const DH *dh, const BIGNUM **p, const BIGNUM **q, const BIGNUM **g)` —
/// `dh_lib.c:225-229`.
///
/// A one-line delegation to the FFC accessor, which owns the three NULL-able out-parameters.
///
/// # Safety
///
/// `dh` is live; each out-parameter is NULL or writable for a `*const BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_pqg(
    dh: *const Dh,
    p: *mut *const BigNum,
    q: *mut *const BigNum,
    g: *mut *const BigNum,
) {
    // SAFETY: `dh` is live and `params` is a field of it; each out-parameter is NULL or writable
    // per the contract, and the FFC accessor writes exactly one `*mut BigNum` through each.
    unsafe {
        ossl_ffc_params_get0_pqg(
            ptr::addr_of!((*dh).params),
            p.cast::<*mut BigNum>(),
            q.cast::<*mut BigNum>(),
            g.cast::<*mut BigNum>(),
        )
    };
}

/// `int DH_set0_pqg(DH *dh, BIGNUM *p, BIGNUM *q, BIGNUM *g)` — `dh_lib.c:231-245`.
///
/// **Two refusals before anything is stored**: a NULL `p` on an object with no `p`, and a NULL `g`
/// on an object with no `g`. `q` is explicitly allowed to stay NULL. On success the authority also
/// refreshes the named-group cache and bumps `dirty_cnt`, and both are here: the cache is
/// [`crate::dh::group_params::ossl_dh_cache_named_group`], whose effect on a `DH` built from a
/// group's own numbers is what `RT-DH` observes.
///
/// # Safety
///
/// `dh` is live; each of `p`, `q` and `g` is NULL or a live `BIGNUM` whose ownership the caller
/// transfers on the success path.
#[no_mangle]
pub unsafe extern "C" fn DH_set0_pqg(
    dh: *mut Dh,
    p: *mut BigNum,
    q: *mut BigNum,
    g: *mut BigNum,
) -> c_int {
    // SAFETY: `dh` is live per the contract.
    unsafe {
        if ((*dh).params.p.is_null() && p.is_null()) || ((*dh).params.g.is_null() && g.is_null()) {
            return 0;
        }

        ossl_ffc_params_set0_pqg(ptr::addr_of_mut!((*dh).params), p, q, g);
        ossl_dh_cache_named_group(dh);
        (*dh).dirty_cnt += 1;
    }
    1
}

/// `long DH_get_length(const DH *dh)` — `dh_lib.c:247-250`.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_get_length(dh: *const Dh) -> core::ffi::c_long {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).length as core::ffi::c_long }
}

/// `int DH_set_length(DH *dh, long length)` — `dh_lib.c:252-257`.
///
/// A store plus a `dirty_cnt` bump; always answers 1.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_set_length(dh: *mut Dh, length: core::ffi::c_long) -> c_int {
    // SAFETY: `dh` is live per the contract. The authority assigns a `long` to an `int32_t`
    // member, and the narrowing is the authority's own.
    unsafe {
        (*dh).length = length as i32;
        (*dh).dirty_cnt += 1;
    }
    1
}

/// `void DH_get0_key(const DH *dh, const BIGNUM **pub_key, const BIGNUM **priv_key)` —
/// `dh_lib.c:259-265`.
///
/// # Safety
///
/// `dh` is live; each out-parameter is NULL or writable for a `*const BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_key(
    dh: *const Dh,
    pub_key: *mut *const BigNum,
    priv_key: *mut *const BigNum,
) {
    // SAFETY: `dh` is live and each out-parameter is NULL or writable per the contract.
    unsafe {
        if !pub_key.is_null() {
            *pub_key = (*dh).pub_key;
        }
        if !priv_key.is_null() {
            *priv_key = (*dh).priv_key;
        }
    }
}

/// `int DH_set0_key(DH *dh, BIGNUM *pub_key, BIGNUM *priv_key)` — `dh_lib.c:267-280`.
///
/// Each slot is replaced **only when the argument is non-NULL**, and the outgoing value is cleared
/// rather than freed — this is key material. Always answers 1.
///
/// # Safety
///
/// `dh` is live; each argument is NULL or a live `BIGNUM` whose ownership the caller transfers.
#[no_mangle]
pub unsafe extern "C" fn DH_set0_key(
    dh: *mut Dh,
    pub_key: *mut BigNum,
    priv_key: *mut BigNum,
) -> c_int {
    // SAFETY: `dh` is live per the contract; the outgoing values are the object's own.
    unsafe {
        if !pub_key.is_null() {
            BN_clear_free((*dh).pub_key);
            (*dh).pub_key = pub_key;
        }
        if !priv_key.is_null() {
            BN_clear_free((*dh).priv_key);
            (*dh).priv_key = priv_key;
        }

        // PFP-39: refresh from the slot the object actually holds, so a replacement updates the
        // cache and a cleared slot (had one been reachable) would reset it to 0. The policy is not
        // cached here: `DH_set_length`/`DH_set0_pqg` are read fresh by `dh_policy_limbs`.
        let current_priv = (*dh).priv_key;
        (*dh).priv_limbs = if current_priv.is_null() {
            0
        } else {
            priv_limb_count(&*current_priv)
        };

        (*dh).dirty_cnt += 1;
    }
    1
}

/// `const BIGNUM *DH_get0_p(const DH *dh)` — `dh_lib.c:282-285`.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_p(dh: *const Dh) -> *const BigNum {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).params.p }
}

/// `const BIGNUM *DH_get0_q(const DH *dh)` — `dh_lib.c:287-290`.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_q(dh: *const Dh) -> *const BigNum {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).params.q }
}

/// `const BIGNUM *DH_get0_g(const DH *dh)` — `dh_lib.c:292-295`.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_g(dh: *const Dh) -> *const BigNum {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).params.g }
}

/// `const BIGNUM *DH_get0_priv_key(const DH *dh)` — `dh_lib.c:297-300`.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_priv_key(dh: *const Dh) -> *const BigNum {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).priv_key }
}

/// `const BIGNUM *DH_get0_pub_key(const DH *dh)` — `dh_lib.c:302-305`.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_pub_key(dh: *const Dh) -> *const BigNum {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).pub_key }
}

/// `void DH_clear_flags(DH *dh, int flags)` — `dh_lib.c:307-310`.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_clear_flags(dh: *mut Dh, flags: c_int) {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).flags &= !flags };
}

/// `int DH_test_flags(const DH *dh, int flags)` — `dh_lib.c:312-315`.
///
/// Answers the masked word, not a boolean: a caller that passes a multi-bit mask gets the bits
/// that were set. That asymmetry with a `!= 0` test is the authority's.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_test_flags(dh: *const Dh, flags: c_int) -> c_int {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).flags & flags }
}

/// `void DH_set_flags(DH *dh, int flags)` — `dh_lib.c:317-320`.
///
/// # Safety
///
/// `dh` is a live object.
#[no_mangle]
pub unsafe extern "C" fn DH_set_flags(dh: *mut Dh, flags: c_int) {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).flags |= flags };
}

/// `ENGINE *DH_get0_engine(DH *dh)` — `dh_lib.c:322-327`.
///
/// The engine the constructor adopted, or NULL for a key built without one. `DH_new_method(engine)`
/// and `DH_new()` (when a default DH engine is registered) answer non-NULL.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
#[no_mangle]
pub unsafe extern "C" fn DH_get0_engine(dh: *mut Dh) -> *mut Engine {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).engine }
}

/// `FFC_PARAMS *ossl_dh_get0_params(DH *dh)` — `dh_lib.c:329-332`. Internal.
///
/// The bridge the key layer, the validator, the provider and 8.6's `DSA_dup_DH` use to reach the
/// embedded parameters. **D333 is when the annotation came off**: its stated reader was "the
/// provider backend/keymgmt", and `crypto/dsa/dsa_lib.c`'s `DSA_dup_DH` — a core-side unit, not a
/// provider one — is the first crate caller, so the allow would now be hiding real dead code
/// rather than marking a boundary (D327's rule, the same reasoning that removed D330's
/// subtree-wide allow in D331). The provider callers of `dh_backend.c` are still later slices, and
/// this accessor's `dh`-shaped half of them is what 8.6's `DSA_dup_DH` stands in for.
///
/// # Safety
///
/// `dh` is a live object. The returned pointer is borrowed from it.
pub(crate) unsafe fn ossl_dh_get0_params(dh: *mut Dh) -> *mut FfcParams {
    // SAFETY: `dh` is live per the contract.
    unsafe { ptr::addr_of_mut!((*dh).params) }
}

/// `int ossl_dh_get0_nid(const DH *dh)` — `dh_lib.c:333-336`. Internal.
///
/// `#[allow(dead_code)]`'s reason: **its callers are the provider backend/keymgmt units.** It is
/// the read of `params.nid` that `DH_get_nid` (`dh_group_params.c`) wraps with a NULL test.
///
/// # Safety
///
/// `dh` is a live object.
#[allow(dead_code)] // read by the provider backend/keymgmt, which are later slices
pub(crate) unsafe fn ossl_dh_get0_nid(dh: *const Dh) -> c_int {
    // SAFETY: `dh` is live per the contract.
    unsafe { (*dh).params.nid }
}

/// Allocator-refusal boundary court for [`ossl_dh_new_ex`] (§16 negative controls).
///
/// The arm is size-only, because the constructor allocates at
/// `(FILE_DH_LIB, LINE)` rather than at the `(NULL, 0)` coordinate the SSL ticket probes use.
#[cfg(test)]
mod adv_probe {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use core::sync::atomic::AtomicUsize;

    use super::*;
    use crate::dh::key::DH_set_default_method;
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

    /// `int (*init)(DH *)` that refuses after the constructor has allocated and populated the
    /// object. It records the object it was handed and the lock it owns at that point, then answers
    /// 0, reaching `dh_new_intern`'s `err:` label rather than the pre-validation refusal arms.
    unsafe extern "C" fn fail_init(dh: *mut Dh) -> c_int {
        INIT_CTX.store(dh as usize, Ordering::SeqCst);
        // SAFETY: `dh` is the live object the constructor allocated and populated before calling
        // this hook; its `lock` member is readable here and is recorded by address only.
        LOCK_CTX.store(unsafe { (*dh).lock as usize }, Ordering::SeqCst);
        0
    }

    /// `int (*finish)(DH *)` that records the object the destructor body was handed and succeeds.
    unsafe extern "C" fn finish_counter(dh: *mut Dh) -> c_int {
        FINISH_CTX.store(dh as usize, Ordering::SeqCst);
        FINISH_CALLS.fetch_add(1, Ordering::SeqCst);
        1
    }

    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn dh_new_refused_alloc_returns_null_without_free() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        let size = core::mem::size_of::<Dh>();

        adv_alloc::reset();
        adv_alloc::arm_any(size);
        // SAFETY: `ossl_dh_new_ex(NULL)` takes no live pointer beyond the NULL library context.
        let dh = unsafe { ossl_dh_new_ex(ptr::null_mut()) };
        adv_alloc::disarm_any();

        assert!(
            dh.is_null(),
            "a refused Dh block must make the constructor answer NULL"
        );
        let ev = adv_alloc::events();
        assert_eq!(
            ev.iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: true, .. } if *n == size))
                .count(),
            1,
            "exactly the Dh-sized request is refused"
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
        let live = unsafe { ossl_dh_new_ex(ptr::null_mut()) };
        assert!(
            !live.is_null(),
            "an unarmed Dh allocation must succeed under the hook"
        );
        assert!(
            adv_alloc::events()
                .iter()
                .any(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size)),
            "the success path must be recorded as a forwarded allocation"
        );
        // SAFETY: `live` is this probe's own object and holds one reference.
        unsafe { DH_free(live) };
        adv_alloc::assert_no_double_free();
    }

    /// Later-initialisation failure court: the context allocation succeeds, then the method's
    /// `init` refuses, so `dh_new_intern` must run the method's `finish` and release the same
    /// partially built block exactly once.
    ///
    /// The allocation-refusal arm is `dh_new_refused_alloc_returns_null_without_free`. The
    /// lock-null arm is reachable only by refusing the 56-byte lock allocation through the CRYPTO
    /// hook on the measured target; this probe does not inject that refusal, and
    /// `CRYPTO_new_ex_data` failure is likewise not injectable. Neither is claimed here.
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn dh_method_init_failure_runs_partial_cleanup() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        let size = core::mem::size_of::<Dh>();
        INIT_CTX.store(0, Ordering::SeqCst);
        FINISH_CTX.store(0, Ordering::SeqCst);
        FINISH_CALLS.store(0, Ordering::SeqCst);
        LOCK_CTX.store(0, Ordering::SeqCst);

        // A hand-built, fully initialised table: every unused slot is NULL/None and `flags` is the
        // authority's zero. It lives on this frame and is uninstalled before this test returns.
        let method = DhMethod {
            name: ptr::null_mut(),
            generate_key: None,
            compute_key: None,
            bn_mod_exp: None,
            init: Some(fail_init),
            finish: Some(finish_counter),
            flags: 0,
            app_data: ptr::null_mut(),
            generate_params: None,
        };

        // SAFETY: the getter takes no pointers.
        let saved = DH_get_default_method();
        // SAFETY: `method` is a live table with the authority's layout, every member initialised,
        // and it outlives the install/restore window below.
        unsafe { DH_set_default_method(&method) };

        adv_alloc::reset();
        // SAFETY: `ossl_dh_new_ex(NULL)` reads no caller pointer beyond the NULL library context
        // and the default table installed immediately above.
        let dh = unsafe { ossl_dh_new_ex(ptr::null_mut()) };
        // Restore the process-global default immediately, before any assertion can fail.
        // SAFETY: `saved` is the live table the getter answered before the install above.
        unsafe { DH_set_default_method(saved) };

        assert!(
            dh.is_null(),
            "a refused method init must make the constructor answer NULL"
        );
        // SAFETY: the getter takes no pointers.
        assert!(
            core::ptr::eq(DH_get_default_method(), saved),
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
            "the failed constructor must forward exactly one Dh-sized allocation"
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
            "the partially built Dh block must be released exactly once"
        );
        assert_eq!(
            freed.iter().filter(|p| **p == lock_ctx).count(),
            1,
            "the context's seam-visible lock must be released exactly once"
        );
        adv_alloc::assert_no_double_free();

        // The restoration must leave a fully functional default path, not merely a stored pointer.
        adv_alloc::reset();
        // SAFETY: `DH_new` takes no arguments and reads the restored default table.
        let live = unsafe { DH_new() };
        assert!(
            !live.is_null(),
            "the restored default method must still construct a Dh"
        );
        assert_eq!(
            adv_alloc::events()
                .iter()
                .filter(|e| matches!(e, Ev::Malloc { n, refused: false, .. } if *n == size))
                .count(),
            1,
            "the restored success path must allocate the Dh block once"
        );
        // Record the live object's own lock and address before releasing it, so the releases are
        // identified by identity rather than by a platform-dependent total.
        let live_addr = live as usize;
        // SAFETY: `live` is this probe's own live object.
        let live_lock = unsafe { (*live).lock as usize };
        // SAFETY: `live` is this probe's own object and holds one reference.
        unsafe { DH_free(live) };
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
            "the success path must release the Dh block exactly once"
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
crate::runtime::bio::zero_state::zero_state_sweep!(Dh => zero_state_sweep_dh);

#[cfg(test)]
mod engine_adoption_tests {
    use core::ffi::c_int;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static DH_GENERATE_CALLED: AtomicUsize = AtomicUsize::new(0);

    /// The engine table's `generate_key` column. DH has no sign/verify pair, so this is the
    /// dispatch the constructor's adopted method is observed through.
    unsafe extern "C" fn engine_test_dh_generate_key(_dh: *mut Dh) -> c_int {
        DH_GENERATE_CALLED.fetch_add(1, Ordering::SeqCst);
        1
    }

    /// **`DH_new_method(engine)` adopts the engine's `DH_METHOD`, and `DH_generate_key` dispatches
    /// to it.** Before the constructor honoured the argument, `DH_get0_engine` answered NULL,
    /// `ossl_dh_get_method` answered the default table, and the callback below was never entered.
    #[test]
    fn dh_new_method_adopts_the_engine_method_and_dh_generate_key_dispatches_to_it() {
        use crate::dh::key::DH_generate_key;
        use crate::dh::{DH_meth_free, DH_meth_new, DH_meth_set_generate_key};
        use crate::engine::eng_lib::{ENGINE_free, ENGINE_new, ENGINE_set_id, ENGINE_set_name};
        use crate::engine::tb_dh::ENGINE_set_DH;

        // SAFETY: every pointer below is a value this test constructed and keeps alive until its
        // matching release; the engine is not registered in the global table.
        unsafe {
            let meth = DH_meth_new(c"unit-test-dh-engine".as_ptr(), 0);
            assert!(!meth.is_null());
            assert_eq!(
                DH_meth_set_generate_key(meth, Some(engine_test_dh_generate_key)),
                1
            );

            let engine = ENGINE_new();
            assert!(!engine.is_null());
            assert_eq!(ENGINE_set_id(engine, c"unit-test-dh-engine".as_ptr()), 1);
            assert_eq!(ENGINE_set_name(engine, c"unit test dh engine".as_ptr()), 1);
            assert_eq!(ENGINE_set_DH(engine, meth as *const c_void), 1);

            let dh = DH_new_method(engine);
            assert!(!dh.is_null());
            assert_eq!(DH_get0_engine(dh), engine);
            assert_eq!(ossl_dh_get_method(dh), meth as *const DhMethod);

            DH_GENERATE_CALLED.store(0, Ordering::SeqCst);
            assert_eq!(DH_generate_key(dh), 1);
            assert_eq!(DH_GENERATE_CALLED.load(Ordering::SeqCst), 1);

            DH_free(dh);
            assert_eq!(ENGINE_free(engine), 1);
            DH_meth_free(meth);
        }
    }
}
