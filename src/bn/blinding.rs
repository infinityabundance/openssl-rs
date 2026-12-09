//! Phase 5 — `BN_BLINDING`, the blinding context RSA uses to keep a private
//! exponentiation from being a timing oracle.
//!
//! The type is opaque, so the representation is ours; what is reproduced is the
//! observable state machine, and it has three parts worth naming:
//!
//! * **`counter == -1` means "fresh, never used"**, and that is not the same as
//!   `counter == 0`: a fresh context is not updated before its first use, and
//!   `BN_BLINDING_convert_ex` is where the distinction is spent.
//! * **The lock and the owning thread are part of the object.** `BN_BLINDING_lock`
//!   takes the internal write lock and `BN_BLINDING_is_current_thread` compares the
//!   recorded `CRYPTO_THREAD_ID` with the caller's, so a caller can use both to
//!   decide whether this context is its own.
//! * **A null modulus is not a crash.** `BN_BLINDING_new` stores a duplicate of the
//!   modulus and a `BN_dup(NULL)` is NULL, so a null modulus takes the error path and
//!   returns NULL — the authority's `bn_check_top` is a debug-only assertion, so in
//!   the shipped build that is the behaviour a caller sees.
//!
//! The use counter and the exponent are deliberately **not** fields here. Their only
//! readers are the four Phase 9 functions below, and a field nothing can read is not
//! state this stratum maintains — it arrives with the code that reads it, which is
//! also the only way to keep `counter == -1` meaning "fresh" rather than just being
//! another integer.
//!
//! ## The four functions Phase 9 owed, and the three fields they read
//!
//! `BN_BLINDING_create_param`, `BN_BLINDING_update`, `BN_BLINDING_convert` and
//! `BN_BLINDING_convert_ex` complete the file. `update` re-creates the blinding
//! factor through `create_param` once `counter` reaches `BN_BLINDING_COUNTER`
//! (`32`), and `create_param` draws that factor with `BN_priv_rand_range_ex`; that
//! is why the family could not be reproduced before the RAND stratum landed.
//!
//! Three fields arrived with them, and each is read by exactly one of the four:
//! `counter` (the `-1`/`0`/`32` state machine), `m_ctx` (the Montgomery context
//! `create_param`'s caller may hand in) and `bn_mod_exp` (the exponentiation
//! function pointer of the same call).
//!
//! `BN_BLINDING_new` also grew one line of its own body that had been left out:
//! the authority copies `BN_FLG_CONSTTIME` from the caller's modulus onto its own
//! duplicate (`bn_blind.c:62-63`), and that flag is what `int_bn_mod_inverse`
//! below branches on.

use core::ffi::{c_int, c_ulong};

use crate::bn::arith::{BN_mod_exp, BN_mod_mul};
use crate::bn::bignum::{
    as_mut, as_ref, parts_fallible, store, store_consttime_fixed, BN_clear_free, BN_copy, BN_dup,
    BN_free, BN_get_flags, BN_new, BN_set_flags, BN_swap, BigNum,
};
use crate::bn::ctx::BnCtx;
use crate::bn::limbs;
use crate::bn::mont::{
    bn_mod_exp_mont_impl, bn_mod_mul_montgomery_fixed_top, to_montgomery_fixed_width_store,
    BN_mod_exp_mont, BN_to_montgomery, LadderWidth, MontCtx,
};
use crate::bn::rand::BN_priv_rand_range_ex;
use crate::ffi::guard_ffi;
use crate::runtime::err::err_sites::{
    BN_BLIND_138, BN_BLIND_172, BN_BLIND_283, BN_BLIND_41, BN_BLIND_96,
};
use crate::runtime::err::raise_site;
use crate::runtime::thread::{
    CRYPTO_THREAD_compare_id, CRYPTO_THREAD_get_current_id, CRYPTO_THREAD_lock_free,
    CRYPTO_THREAD_lock_new, CRYPTO_THREAD_unlock, CRYPTO_THREAD_write_lock, CryptoRwlock,
    CryptoThreadId,
};

/// `BN_BLINDING_COUNTER` — `crypto/bn/bn_blind.c:14`. The use count at which
/// `BN_BLINDING_update` re-creates the factor.
const BN_BLINDING_COUNTER: c_int = 32;
/// `BN_BLINDING_NO_UPDATE` — `include/openssl/bn.h:421`.
const BN_BLINDING_NO_UPDATE: c_ulong = 0x0000_0001;
/// `BN_BLINDING_NO_RECREATE` — `include/openssl/bn.h:422`.
const BN_BLINDING_NO_RECREATE: c_ulong = 0x0000_0002;
/// `BN_FLG_CONSTTIME` — `include/openssl/bn.h:67`.
const BN_FLG_CONSTTIME: c_int = 0x04;

// PFP-58 measurement hook. Test-only: selects the pre-admission binary GCD in
// place of the divstep so the end-to-end comparison can be replayed in one
// process. The release path always uses the divstep when the modulus is inside
// divstep's verified iteration-bound domain.
//
// Thread-local (PFP-74). It was process-global in an `AtomicBool`, which let two
// concurrently running tests change each other's inverse; a per-thread `Cell`
// keeps each test's choice private to its own call path.
#[cfg(test)]
std::thread_local! {
    static PFP58_USE_DIVSTEP: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
}

#[cfg(test)]
pub(crate) fn pfp58_set_use_divstep(on: bool) {
    PFP58_USE_DIVSTEP.with(|v| v.set(on));
}

#[cfg(test)]
fn pfp58_use_divstep() -> bool {
    PFP58_USE_DIVSTEP.with(core::cell::Cell::get)
}

/// Which inverse mechanism an odd-modulus call actually selected.
///
/// Test-only: the admission tests assert this instead of inferring the route
/// from a timing or a side effect.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InverseRoute {
    Divstep,
    Consttime,
}

// Test-only, thread-local for the same reason as the selector above.
#[cfg(test)]
std::thread_local! {
    static LAST_INVERSE_ROUTE: core::cell::Cell<Option<InverseRoute>> =
        const { core::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn take_inverse_route() -> Option<InverseRoute> {
    LAST_INVERSE_ROUTE.with(|v| v.replace(None))
}

/// The bare signature of the authority's `bn_mod_exp` member, named so the
/// default-hook test can compare against `BN_mod_exp_mont` without spelling the
/// function-pointer type at the call site.
pub(crate) type BnModExpFn = unsafe extern "C" fn(
    *mut BigNum,
    *const BigNum,
    *const BigNum,
    *const BigNum,
    *mut BnCtx,
    *mut MontCtx,
) -> c_int;

/// The authority's `bn_mod_exp` member: `int (*)(BIGNUM *r, const BIGNUM *a,
/// const BIGNUM *p, const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *m_ctx)`, the sixth
/// parameter of `BN_BLINDING_create_param` (`include/openssl/bn.h:440-446`).
/// `BN_mod_exp_mont` has exactly this signature.
pub type BnModExp = Option<
    unsafe extern "C" fn(
        *mut BigNum,
        *const BigNum,
        *const BigNum,
        *const BigNum,
        *mut BnCtx,
        *mut MontCtx,
    ) -> c_int,
>;

/// The authority's `BN_BLINDING`.
///
/// The field names follow `struct bn_blinding_st` (`crypto/bn/bn_local.h`) so the
/// structure stays reviewable against its origin, even though no caller can see it.
pub struct Blinding {
    /// `A` — the blinding factor.
    a: *mut BigNum,
    /// `Ai` — its inverse, which is what `BN_BLINDING_invert_ex` multiplies by.
    ai: *mut BigNum,
    /// `e` — the exponent the factor was derived with, when the caller set one.
    e: *mut BigNum,
    /// `mod` — the modulus, owned because the authority duplicates it too.
    mod_: *mut BigNum,
    /// `tid` — the thread that created or last claimed this context.
    tid: CryptoThreadId,
    /// `counter` — the use count. `-1` is "fresh, never used", which is *not*
    /// `0`: a fresh context is not updated before its first use.
    counter: c_int,
    /// `flags` — `BN_BLINDING_NO_UPDATE` and `BN_BLINDING_NO_RECREATE` live here.
    flags: c_ulong,
    /// `m_ctx` — the Montgomery context the factor was derived in, when the caller
    /// passed one to `BN_BLINDING_create_param`. It is the caller's object, not
    /// this context's, so it is not freed here; it selects the Montgomery spelling
    /// of the three multiplications `update`, `convert_ex` and `invert_ex` make.
    m_ctx: *mut MontCtx,
    /// `bn_mod_exp` — the exponentiation `create_param` uses when both this and
    /// `m_ctx` are set, and `BN_mod_exp` otherwise.
    bn_mod_exp: BnModExp,
    /// `lock` — the context's own lock.
    lock: *mut CryptoRwlock,
}

#[cfg(test)]
impl Blinding {
    /// Test-only view of the installed factor pair `(A, Ai)`.
    ///
    /// The ctgrind blinding-factor gate marks the magnitude limbs of the factor
    /// this context actually installed, which the exported functions do not
    /// expose. No release caller reads the pair this way; both are NULL before
    /// `create_param` publishes them.
    pub(crate) fn factor_pair(&self) -> (*mut BigNum, *mut BigNum) {
        (self.a, self.ai)
    }
}

/// Read a `*mut Blinding` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `Blinding`.
unsafe fn as_mut_blinding<'a>(p: *mut Blinding) -> Option<&'a mut Blinding> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

/// Read a `*const Blinding` as a shared reference.
///
/// # Safety
///
/// `p` must be null or point to a live `Blinding`.
unsafe fn as_ref_blinding<'a>(p: *const Blinding) -> Option<&'a Blinding> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live.
        Some(unsafe { &*p })
    }
}

// ---------------------------------------------------------------------------------------------
// Failure-atomic publication helpers
// ---------------------------------------------------------------------------------------------

/// A `BIGNUM` this frame owns until it is either published into the blinding
/// context or released by `Drop`.
///
/// The blinding factor and its inverse are secret, so **every** exit (return,
/// early refusal, or a panic caught at the FFI boundary) has to cleanse the
/// temporary rather than merely free it. `Drop` is the one exit that covers all
/// three. A temporary is handed over with [`Self::take`] only at the commit
/// point, after every fallible step has succeeded.
struct TempBn(*mut BigNum);

impl TempBn {
    /// Own a freshly allocated value (ownership of `p` transfers to the guard).
    fn new(p: *mut BigNum) -> Self {
        Self(p)
    }

    /// The value, for the fallible steps that run before publication.
    fn get(&self) -> *mut BigNum {
        self.0
    }

    /// Give the value up to the caller, leaving this guard empty.
    fn take(&mut self) -> *mut BigNum {
        let p = self.0;
        self.0 = core::ptr::null_mut();
        p
    }
}

impl Drop for TempBn {
    fn drop(&mut self) {
        // SAFETY: `self.0` is NULL or a value this guard still owns; `BN_clear_free`
        // accepts NULL and cleanses the limbs it releases.
        unsafe { BN_clear_free(self.0) };
    }
}

/// Allocate one temporary `BIGNUM`, honouring the test-only allocation-failure injection.
///
/// The injection is `#[cfg(test)]`-only and thread-local; in a release build this is exactly
/// `BN_new()`. A `NULL` answer is a normal fallible-allocation result that every caller below
/// already translates into a refusal before any publication.
fn temp_bn_new() -> *mut BigNum {
    #[cfg(test)]
    if test_hooks::take_bn_alloc_failure() {
        return core::ptr::null_mut();
    }
    // SAFETY: `BN_new` takes no pointers.
    unsafe { BN_new() }
}

/// Publish `src` into the member `slot` points at.
///
/// The old value (when there is one) is swapped into `src` and cleansed. The
/// operation itself cannot fail, so a caller that reaches it has completed every
/// fallible step and may treat publication as atomic.
///
/// # Safety
///
/// `slot` points at a `*mut BigNum` member of a live `Blinding`; `src` is a live
/// `BIGNUM` whose ownership transfers to this function.
unsafe fn publish_member(slot: *mut *mut BigNum, src: *mut BigNum) {
    // SAFETY: `slot` is a live member per this function's contract.
    let old = unsafe { *slot };
    if old.is_null() {
        // SAFETY: as above.
        unsafe { *slot = src };
    } else {
        // SAFETY: `old` and `src` are distinct, live values; the swap is total
        // and cannot panic, so the member never holds a half-written value.
        unsafe { BN_swap(old, src) };
        // `src` now holds the value that was published before; it is secret and
        // is cleansed rather than merely freed.
        // SAFETY: `src` is still owned by this frame.
        unsafe { BN_clear_free(src) };
    }
}

// ---------------------------------------------------------------------------------------------
// Ownership seam
// ---------------------------------------------------------------------------------------------

/// An owned `BN_BLINDING` block — the authority's opaque `struct bn_blinding_st`.
///
/// The type is opaque, so its representation is the crate's own `Box`, exactly as
/// [`crate::bn::bignum`]'s `BigNum` is. Only its *ownership* is this type: [`Self::new`] allocates
/// the block, `Drop` runs the authority's own destructor body (the five member releases, each of
/// which accepts NULL) and then the block's single `Box` release, and
/// [`Self::into_raw`]/[`Self::from_raw`] are the C-ABI boundary. The raw-pointer accessors above
/// remain for the exported functions that only borrow the object for one call.
struct OwnedCtx {
    ptr: *mut Blinding,
}

impl OwnedCtx {
    /// A fresh `Blinding`, exactly as `BN_BLINDING_new` builds it before any member is set: every
    /// pointer NULL, `counter == -1` (fresh, never used), and no flags.
    fn new() -> OwnedCtx {
        OwnedCtx {
            ptr: Box::into_raw(Box::new(Blinding {
                a: core::ptr::null_mut(),
                ai: core::ptr::null_mut(),
                e: core::ptr::null_mut(),
                mod_: core::ptr::null_mut(),
                tid: 0,
                counter: -1,
                flags: 0,
                m_ctx: core::ptr::null_mut(),
                bn_mod_exp: None,
                lock: core::ptr::null_mut(),
            })),
        }
    }

    /// The block's stable address, for the member accesses the exported functions make.
    fn as_ptr(&self) -> *mut Blinding {
        self.ptr
    }

    /// Give up ownership of the block to the C caller.
    fn into_raw(self) -> *mut Blinding {
        let p = self.ptr;
        core::mem::forget(self);
        p
    }

    /// Reclaim a block an exported function holds.
    ///
    /// # Safety
    /// `ptr` is NULL or a live block this crate allocated and has not released.
    unsafe fn from_raw(ptr: *mut Blinding) -> Option<OwnedCtx> {
        if ptr.is_null() {
            None
        } else {
            Some(OwnedCtx { ptr })
        }
    }
}

impl Drop for OwnedCtx {
    /// The authority's own `BN_BLINDING_free` body (the five member releases), then the block's
    /// single `Box` release.
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block this handle owns and has not released; every member is
        // NULL or a live object this context owns, and each releaser accepts NULL.
        unsafe {
            BN_free((*self.ptr).a);
            BN_free((*self.ptr).ai);
            BN_free((*self.ptr).e);
            BN_free((*self.ptr).mod_);
            CRYPTO_THREAD_lock_free((*self.ptr).lock);
            drop(Box::from_raw(self.ptr));
        }
    }
}

/// `BN_BLINDING *BN_BLINDING_new(const BIGNUM *A, const BIGNUM *Ai, BIGNUM *mod)`
///
/// # Safety
///
/// `a` and `ai` must each be null or live; `m` must be null or a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_new(
    a: *const BigNum,
    ai: *const BigNum,
    m: *mut BigNum,
) -> *mut Blinding {
    guard_ffi(core::ptr::null_mut(), || {
        // The block is owned by the handle from the start, so every failure arm below releases it
        // exactly once -- the members set so far, then the block -- through `Drop`.
        let ctx = OwnedCtx::new();
        let fresh = ctx.as_ptr();

        // SAFETY: the lock constructor takes no pointers, so this call needs no
        // `unsafe`.
        let lock = CRYPTO_THREAD_lock_new();
        // SAFETY: as above.
        unsafe { (*fresh).lock = lock };
        if lock.is_null() {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_BLIND_41) };
            // `ctx` is unpublished, so the handle releases the block (every member is NULL).
            return core::ptr::null_mut();
        }

        // SAFETY: `fresh` is live and uniquely owned.
        unsafe { BN_BLINDING_set_current_thread(fresh) };

        if !a.is_null() {
            // SAFETY: `a` is live per this function's contract.
            let dup = unsafe { BN_dup(a) };
            // SAFETY: as above.
            unsafe { (*fresh).a = dup };
            if dup.is_null() {
                // `ctx` is unpublished; the handle releases the block and the members set so far.
                return core::ptr::null_mut();
            }
        }
        if !ai.is_null() {
            // SAFETY: `ai` is live per this function's contract.
            let dup = unsafe { BN_dup(ai) };
            // SAFETY: as above.
            unsafe { (*fresh).ai = dup };
            if dup.is_null() {
                return core::ptr::null_mut();
            }
        }
        // The modulus is duplicated unconditionally, so a null one fails here —
        // which is what the authority's `BN_dup(NULL)` does in the shipped build.
        // SAFETY: `m` is null or live per this function's contract.
        let mdup = unsafe { BN_dup(m) };
        // SAFETY: `fresh` is live and uniquely owned.
        unsafe { (*fresh).mod_ = mdup };
        if mdup.is_null() {
            return core::ptr::null_mut();
        }
        // `bn_blind.c:62-63`: the caller's consttime request is carried onto the
        // duplicate, and it is what selects the branch-free inversion in
        // `BN_BLINDING_create_param` below.
        // SAFETY: `m` is null or live per this function's contract, and `mdup` is
        // live; both take null-or-live.
        unsafe {
            if BN_get_flags(m, BN_FLG_CONSTTIME) != 0 {
                BN_set_flags(mdup, BN_FLG_CONSTTIME);
            }
        }
        ctx.into_raw()
    })
}

/// `void BN_BLINDING_free(BN_BLINDING *b)`
///
/// A null pointer is a no-op.
///
/// # Safety
///
/// `b` must be null or a pointer returned by `BN_BLINDING_new`, and not already
/// freed.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_free(b: *mut Blinding) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section. The reclaimed handle's
        // `Drop` runs the authority's own destructor body (the five member releases) and then the
        // block's single `Box` release.
        drop(unsafe { OwnedCtx::from_raw(b) });
    });
}

/// `int BN_BLINDING_invert(BIGNUM *n, BN_BLINDING *b, BN_CTX *ctx)`
///
/// # Safety
///
/// `n` must be a live, uniquely-owned `BIGNUM`; `b` must be null or a live
/// `BN_BLINDING`; `ctx` is unused.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_invert(
    n: *mut BigNum,
    b: *mut Blinding,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: `BN_BLINDING_invert_ex`'s contract is this function's contract.
    unsafe { BN_BLINDING_invert_ex(n, core::ptr::null(), b, ctx) }
}

/// `int BN_BLINDING_invert_ex(BIGNUM *n, const BIGNUM *r, BN_BLINDING *b,`
/// `BN_CTX *ctx)`
///
/// A null `r` means "use the context's own inverse", and a context that has none is
/// the `NOT_INITIALIZED` failure.
///
/// The `m_ctx` branch multiplies through the context's Montgomery form, which is the
/// only shape in which `BN_BLINDING_create_param` can have left `A`/`Ai` when the
/// caller passed a Montgomery context. The authority's body writes that branch with
/// `bn_mul_mont_fixed_top` plus a hand-rolled `dmax`/`top` fix-up and a closing
/// `bn_correct_top_consttime`. Here it is `bn_mod_mul_montgomery_fixed_top`, which
/// keeps the product at the modulus' public limb count instead of trimming it, so
/// `BN_mod_mul_montgomery`'s value-dependent `while v.last() == 0` `normalise` loop —
/// a timing oracle on the secret-derived `(blinded_result * Ai) mod n` — is never
/// reached. The value is unchanged; the representation keeps the public width (as
/// the crate's RSA CRT result does), a recorded divergence from the authority's trim.
///
/// # Safety
///
/// `n` must be a live, uniquely-owned `BIGNUM`; `r` must be null or live; `b` must be
/// null or a live `BN_BLINDING`; `ctx` must be null or a live `BN_CTX`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_invert_ex(
    n: *mut BigNum,
    r: *const BigNum,
    b: *mut Blinding,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let bc = unsafe { as_ref_blinding(b) };
        let Some(bc) = bc else {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_BLIND_172) };
            return 0;
        };
        let factor = if r.is_null() { bc.ai } else { r.cast_mut() };
        if factor.is_null() {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_BLIND_172) };
            return 0;
        }
        if !bc.m_ctx.is_null() {
            // SAFETY: `n` and `factor` are live per this function's contract and the
            // Montgomery context belongs to the caller; the operands are reduced
            // residues (`n` is a Montgomery result, `factor` is `Ai`).
            return unsafe { bn_mod_mul_montgomery_fixed_top(n, n, factor, bc.m_ctx) };
        }
        // SAFETY: `BN_mod_mul`'s contract is this function's contract.
        unsafe { BN_mod_mul(n, n, factor, bc.mod_, ctx) }
    })
}

/// `int BN_BLINDING_is_current_thread(BN_BLINDING *b)`
///
/// # Safety
///
/// `b` must be null or a live `BN_BLINDING`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_is_current_thread(b: *mut Blinding) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let Some(bc) = (unsafe { as_ref_blinding(b) }) else {
            return 0;
        };
        CRYPTO_THREAD_compare_id(CRYPTO_THREAD_get_current_id(), bc.tid)
    })
}

/// `void BN_BLINDING_set_current_thread(BN_BLINDING *b)`
///
/// # Safety
///
/// `b` must be null or a live, uniquely-owned `BN_BLINDING`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_set_current_thread(b: *mut Blinding) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(bc) = unsafe { as_mut_blinding(b) } {
            bc.tid = CRYPTO_THREAD_get_current_id();
        }
    });
}

/// `int BN_BLINDING_lock(BN_BLINDING *b)`
///
/// # Safety
///
/// `b` must be null or a live `BN_BLINDING` whose lock is live.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_lock(b: *mut Blinding) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let Some(bc) = (unsafe { as_ref_blinding(b) }) else {
            return 0;
        };
        // SAFETY: the lock is created with the context and freed only with it.
        unsafe { CRYPTO_THREAD_write_lock(bc.lock) }
    })
}

/// `int BN_BLINDING_unlock(BN_BLINDING *b)`
///
/// # Safety
///
/// As `BN_BLINDING_lock`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_unlock(b: *mut Blinding) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let Some(bc) = (unsafe { as_ref_blinding(b) }) else {
            return 0;
        };
        // SAFETY: as above.
        unsafe { CRYPTO_THREAD_unlock(bc.lock) }
    })
}

/// `unsigned long BN_BLINDING_get_flags(const BN_BLINDING *b)`
///
/// # Safety
///
/// `b` must be null or a live `BN_BLINDING`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_get_flags(b: *const Blinding) -> c_ulong {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref_blinding(b) } {
            Some(bc) => bc.flags,
            None => 0,
        }
    })
}

/// `void BN_BLINDING_set_flags(BN_BLINDING *b, unsigned long flags)`
///
/// # Safety
///
/// `b` must be null or a live, uniquely-owned `BN_BLINDING`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_set_flags(b: *mut Blinding, flags: c_ulong) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(bc) = unsafe { as_mut_blinding(b) } {
            bc.flags = flags;
        }
    });
}

/// `int BN_BLINDING_update(BN_BLINDING *b, BN_CTX *ctx)` —
/// `crypto/bn/bn_blind.c:91-124`.
///
/// Three arms, and the order they are written in is the contract:
///
/// * `counter == -1` becomes `0` first, so a **fresh** context is not updated
///   before its first use (this is the whole reason `-1` and `0` are distinct).
/// * the counter is then pre-incremented; reaching `BN_BLINDING_COUNTER` with an
///   exponent set and `NO_RECREATE` clear **re-creates** the factor through
///   [`BN_BLINDING_create_param`], drawing a new one.
/// * otherwise, unless `NO_UPDATE` is set, the factor and its inverse are squared.
///   Note that the `else` is reached when the counter does reach `32` but the
///   re-creation is suppressed, so a `NO_RECREATE` context squares instead — the
///   authority's own shape, kept.
///
/// ## Failure atomicity (HAZ-16)
///
/// The authority squares `Ai` and then `A` in place. If the second multiplication
/// fails, or a defect panics between them, `Ai` holds the squared inverse while
/// `A` still holds the unsquared factor: the pair is no longer an inverse pair,
/// the factor's square has not been applied to the exponentiation, and the context
/// still returns success. A later `convert`/`invert` pair then produces a value
/// that is not the intended one while every call reports success — the strongest
/// form of the hazard, because the object *looks* usable.
///
/// Both squares are therefore computed into temporary `BIGNUM`s and published only
/// after both have succeeded. A failure or a panic before publication leaves the
/// pair unchanged and rolls the counter back, so the next call sees the state it
/// would have seen had this call not been attempted. The temporaries are
/// `TempBn`s, so all three exits (success publication, early refusal, unwind)
/// cleanse the secret values.
///
/// A failed re-creation is detected through the internal `create_param_impl`
/// rather than through the exported wrapper's return pointer: for a non-null `b`
/// the exported wrapper answers `b` even on failure, so the authority's
/// `== NULL` test cannot see a failed re-creation at all.
///
/// A null `b` is a null dereference in the authority (`b->A`). This crate refuses
/// it at the site's own `NOT_INITIALIZED`, which is a graceful extension rather
/// than a claim about the crash — the same convention `src/bn/rand.rs` records for
/// a null range.
///
/// # Safety
///
/// `b` must be null or a live, uniquely-owned `BN_BLINDING`; `ctx` must be null or a
/// live `BN_CTX`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_update(b: *mut Blinding, ctx: *mut BnCtx) -> c_int {
    guard_ffi(0, || {
        if b.is_null() {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_BLIND_96) };
            return 0;
        }
        // SAFETY: `b` is non-null and live per this function's `# Safety` section;
        // the body below reads and writes its fields through this pointer only.
        let bp = b;
        // SAFETY: as above; every read is of a null-or-live member or a plain scalar.
        unsafe {
            if (*bp).a.is_null() || (*bp).ai.is_null() {
                raise_site(&BN_BLIND_96);
                return 0;
            }

            // The counter is a member of the object too, so it is committed (or
            // rolled back) with the factor rather than before the fallible work.
            let old_counter = (*bp).counter;
            let next_counter = if old_counter == -1 { 0 } else { old_counter } + 1;
            let mut ok = true;
            if next_counter == BN_BLINDING_COUNTER
                && !(*bp).e.is_null()
                && ((*bp).flags & BN_BLINDING_NO_RECREATE) == 0
            {
                // The authority's `BN_BLINDING_create_param(b, NULL, NULL, ctx,
                // NULL, NULL)`: the exponent and modulus stay this context's own.
                // The internal form reports failure directly; the exported wrapper
                // answers `b` for a non-null `b` and so cannot be used here.
                ok = create_param_impl(bp, core::ptr::null(), None, core::ptr::null_mut(), ctx);
            } else if ((*bp).flags & BN_BLINDING_NO_UPDATE) == 0 {
                let mut sq = TempBn::new(temp_bn_new());
                let mut inv_sq = TempBn::new(temp_bn_new());
                if sq.get().is_null() || inv_sq.get().is_null() {
                    ok = false;
                } else {
                    let first = if !(*bp).m_ctx.is_null() {
                        // Fixed-top: the squared factors are secret-derived reduced
                        // residues, so keep the modulus' public width instead of the
                        // value-dependent `normalise` trim (see the helper contract).
                        bn_mod_mul_montgomery_fixed_top(
                            inv_sq.get(),
                            (*bp).ai,
                            (*bp).ai,
                            (*bp).m_ctx,
                        ) != 0
                    } else {
                        BN_mod_mul(inv_sq.get(), (*bp).ai, (*bp).ai, (*bp).mod_, ctx) != 0
                    };
                    #[cfg(test)]
                    test_hooks::maybe_panic_between_blinding_squares();
                    let second = first
                        && if !(*bp).m_ctx.is_null() {
                            bn_mod_mul_montgomery_fixed_top(sq.get(), (*bp).a, (*bp).a, (*bp).m_ctx)
                                != 0
                        } else {
                            BN_mod_mul(sq.get(), (*bp).a, (*bp).a, (*bp).mod_, ctx) != 0
                        };
                    if second {
                        // Publication is the first observable change; it cannot
                        // fail, so the pair is never half-updated.
                        publish_member(core::ptr::addr_of_mut!((*bp).ai), inv_sq.take());
                        publish_member(core::ptr::addr_of_mut!((*bp).a), sq.take());
                    } else {
                        ok = false;
                    }
                }
            }

            if ok {
                (*bp).counter = if next_counter == BN_BLINDING_COUNTER {
                    0
                } else {
                    next_counter
                };
            } else {
                // Failure-atomic: the counter did not advance for work that did
                // not commit. The authority advances it on its error path, which
                // makes a later retry skip a generation.
                (*bp).counter = old_counter;
            }
            c_int::from(ok)
        }
    })
}

/// `int BN_BLINDING_convert(BIGNUM *n, BN_BLINDING *b, BN_CTX *ctx)` —
/// `crypto/bn/bn_blind.c:126-129`.
///
/// # Safety
///
/// As [`BN_BLINDING_convert_ex`], with no `r`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_convert(
    n: *mut BigNum,
    b: *mut Blinding,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: `BN_BLINDING_convert_ex`'s contract is this function's contract.
    unsafe { BN_BLINDING_convert_ex(n, core::ptr::null_mut(), b, ctx) }
}

/// `int BN_BLINDING_convert_ex(BIGNUM *n, BIGNUM *r, BN_BLINDING *b, BN_CTX *ctx)`
/// — `crypto/bn/bn_blind.c:131-157`.
///
/// The `counter == -1` test here is what spends the fresh/used distinction: a
/// never-used context multiplies by `A` with **no** update, and every later call
/// updates first through [`BN_BLINDING_update`]. A non-null `r` is a copy of the
/// inverse that was current *after* that update, which is what makes
/// `convert_ex`/`invert_ex(n, r, ...)` an identity.
///
/// # Safety
///
/// `n` must be a live, uniquely-owned `BIGNUM`; `r` must be null or a live,
/// uniquely-owned `BIGNUM`; `b` must be null or a live `BN_BLINDING`; `ctx` must be
/// null or a live `BN_CTX`.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_convert_ex(
    n: *mut BigNum,
    r: *mut BigNum,
    b: *mut Blinding,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        if b.is_null() {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_BLIND_138) };
            return 0;
        }
        // SAFETY: `b` is non-null and live per this function's `# Safety` section.
        let bp = b;
        // SAFETY: as above; every read is of a null-or-live member or a plain scalar.
        unsafe {
            if (*bp).a.is_null() || (*bp).ai.is_null() {
                raise_site(&BN_BLIND_138);
                return 0;
            }

            if (*bp).counter == -1 {
                // Fresh blinding, doesn't need updating.
                (*bp).counter = 0;
            } else if BN_BLINDING_update(bp, ctx) == 0 {
                return 0;
            }

            if !r.is_null() && BN_copy(r, (*bp).ai).is_null() {
                return 0;
            }

            if !(*bp).m_ctx.is_null() {
                // Fixed-top: the destination is the secret-derived message, so keep the
                // modulus' public width (see the helper contract); `n` may alias the
                // input.
                bn_mod_mul_montgomery_fixed_top(n, n, (*bp).a, (*bp).m_ctx)
            } else {
                BN_mod_mul(n, n, (*bp).a, (*bp).mod_, ctx)
            }
        }
    })
}

/// The observable half of `int_bn_mod_inverse` (`crypto/bn/bn_gcd.c:197`), the
/// internal `BN_BLINDING_create_param` calls **instead of** the public
/// `BN_mod_inverse`.
///
/// Two differences from [`crate::bn::arith::BN_mod_inverse`] are why the internal is
/// named here rather than the wrapper being used:
///
/// * **it raises nothing.** The wrapper raises `BN_R_NO_INVERSE` when no inverse
///   exists, and `create_param` calls the internal precisely so that a retry is
///   silent. A caller draining the error queue would see the wrapper's raise on
///   every non-coprime draw.
/// * its `int *pnoinv` out-parameter separates "no inverse" (`1`, the retry) from
///   "the computation failed" (`0`).
///
/// Answers `true` for `pnoinv == 1`: the modulus is `0` or `\u00b11`
/// (`BN_abs_is_word(n, 1) || BN_is_zero(n)`, the authority's first test), or the value
/// shares a factor with it. `pnoinv == 0` with a NULL return is the authority's
/// temporary-pool exhaustion, which has no counterpart here — this crate's
/// temporaries are `Vec`s, whose allocation failure aborts rather than answering
/// null — so the retry loop has one reachable reason to continue instead of two.
/// That is a recorded divergence, not a silent one.
///
/// The consttime branch (`bn_mod_inverse_no_branch`, `crypto/bn/bn_gcd.c:215`) is
/// the path taken here whenever the modulus is non-zero and odd and **inside the
/// divstep's verified iteration-bound domain** (PFP-73). The blinding factor `A`
/// is a secret random draw and the modulus is the RSA modulus, so the value of
/// `A` must not choose the work. An even modulus (which RSA never has) keeps the
/// variable-time path, and that dispatch reads only the modulus' parity. An odd
/// modulus outside 46..=4096 bits uses the previous fixed-iteration binary GCD:
/// the divstep's step count is a correctness bound, and admitting a width the
/// published computer-aided analysis never covered could return a wrong
/// coefficient. Both dispatches read only the modulus' public bit length and
/// parity. `BN_FLG_CONSTTIME` is still carried onto the modulus by
/// `BN_BLINDING_new` for observability parity, but this helper no longer depends
/// on it to find the constant-time algorithm.
///
/// # Safety
///
/// `dst` must be a live, uniquely-owned `BIGNUM`; `a` and `n` must each be null or
/// live.
unsafe fn int_bn_mod_inverse(dst: *mut BigNum, a: *const BigNum, n: *const BigNum) -> bool {
    // SAFETY: null-or-live per this function's `# Safety` section.
    let (x, y) = unsafe { (as_ref(a), as_ref(n)) };
    let Some((ad, _)) = parts_fallible(x) else {
        return true;
    };
    let Some((nd, _)) = parts_fallible(y) else {
        return true;
    };
    if nd.is_empty() || (nd.len() == 1 && nd[0] == 1) {
        return true;
    }
    // `A` is secret and the RSA modulus is odd, so the fixed-iteration
    // Bernstein-Yang divstep is used (PFP-58). It refuses an even modulus, which
    // is why the variable-time call remains for that (unreachable for RSA) arm.
    if limbs::is_even(&nd) {
        return match limbs::mod_inverse(&ad, &nd) {
            Some(inv) => {
                // SAFETY: `dst` is live per this function's `# Safety` section.
                unsafe { store(as_mut(dst), inv, false) };
                false
            }
            None => true,
        };
    }
    // PFP-73: the divstep's iteration count is a correctness bound, so admit it
    // only inside the domain where that bound is established. The modulus' bit
    // length is public; the decision reveals nothing about the secret draw.
    let qualified = crate::bn::divstep::modulus_is_in_verified_domain(limbs::bit_len(&nd));
    #[cfg(test)]
    let route = if qualified && pfp58_use_divstep() {
        InverseRoute::Divstep
    } else {
        InverseRoute::Consttime
    };
    #[cfg(test)]
    LAST_INVERSE_ROUTE.with(|v| v.set(Some(route)));
    // PFP-58: the Bernstein-Yang half-delta divstep. It is branch-free at the
    // release artifact (see the PFP-58 receipt), and on this workload it is
    // ~0.38-0.40x the fixed-iteration GCD at 1024/2048 bits. The caller's draw
    // `a` is `0 <= a < mod` (`BN_priv_rand_range_ex`), and the modulus here is
    // odd and greater than one, which are exactly the divstep preconditions.
    #[cfg(test)]
    let inverse = match route {
        InverseRoute::Divstep => crate::bn::divstep::mod_inverse_divstep(&ad, &nd),
        InverseRoute::Consttime => limbs::mod_inverse_consttime(&ad, &nd),
    };
    #[cfg(not(test))]
    let inverse = if qualified {
        crate::bn::divstep::mod_inverse_divstep(&ad, &nd)
    } else {
        limbs::mod_inverse_consttime(&ad, &nd)
    };
    match inverse {
        Some(inv) => {
            // Both inverse routes return the modulus' fixed width `nd.len()`
            // (untrimmed), so the fixed-width store reads public geometry and the
            // blinding factor keeps a width-defined representation for the
            // following Montgomery conversion.
            // SAFETY: `dst` is live per this function's `# Safety` section.
            unsafe { store_consttime_fixed(as_mut(dst), inv, false, nd.len()) };
            false
        }
        None => true,
    }
}

/// `BN_BLINDING *BN_BLINDING_create_param(BN_BLINDING *b, const BIGNUM *e,`
/// `BIGNUM *m, BN_CTX *ctx, int (*bn_mod_exp)(...), BN_MONT_CTX *m_ctx)` —
/// `crypto/bn/bn_blind.c:231-310`.
///
/// The `retry_counter` loop is the authority's: a draw whose value is not coprime
/// with the modulus is retried, up to `33` draws (`retry_counter--` compares before
/// it decrements, so the value `0` is tested on the thirty-third pass), and then
/// `BN_R_TOO_MANY_ITERATIONS` is raised. The draw itself is
/// `BN_priv_rand_range_ex(A, mod, 0, ctx)`, so this is the function that needed the
/// RAND stratum.
///
/// Two things a caller can observe about the object it gets back:
///
/// * When `b` is NULL the context is new, and every failure **frees it and answers
///   NULL** — `m == NULL` fails inside `BN_BLINDING_new`'s `BN_dup`, and a NULL `e`
///   fails the `ret->e == NULL` test. Neither raises anything, so an empty error
///   queue is the observable.
/// * When `b` is non-NULL the context is the caller's and every failure answers
///   **`b` itself**, with nothing freed. That asymmetry is the authority's
///   `err: if (b == NULL) {...}` and is kept.
///
/// ## Failure atomicity (HAZ-16)
///
/// The authority writes the fresh factor into `b->a` before it has computed the
/// inverse, and replaces `b->e` before the exponentiation. A failure or a panic
/// in between leaves `a` and `ai` as a non-inverse pair, or an exponent that does
/// not match the factor, while the function still answers `b` itself — the
/// partially updated object is what the caller goes on to use.
///
/// The conversion therefore computes every fallible step into temporaries and
/// publishes `a`, `ai` and `e` only after all of them have succeeded. A failure
/// leaves `b` exactly as it was, which is a deliberate safety improvement over the
/// authority's partly initialised result; the return value (and therefore the
/// caller-visible success/failure protocol) is unchanged.
///
/// # Safety
///
/// `b` must be null or a live, uniquely-owned `BN_BLINDING`; `e` must be null or
/// live; `m` must be null or live and must outlive the returned context when `b` is
/// null (the context duplicates it, so in practice it must merely be valid for this
/// call); `ctx` must be null or a live `BN_CTX`; `bn_mod_exp`, when non-null, must be
/// a function with the authority's `bn_mod_exp` signature that is safe to call with
/// the arguments below; `m_ctx` must be null or a live Montgomery context that
/// outlives the returned context.
#[no_mangle]
pub unsafe extern "C" fn BN_BLINDING_create_param(
    b: *mut Blinding,
    e: *const BigNum,
    m: *mut BigNum,
    ctx: *mut BnCtx,
    bn_mod_exp: BnModExp,
    m_ctx: *mut MontCtx,
) -> *mut Blinding {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: `BN_BLINDING_new`'s contract is this function's; its `m` argument
        // is null-or-live here too.
        let mut ret: *mut Blinding = if b.is_null() {
            // SAFETY: `m` is live and the two nulls are what this arm passes.
            unsafe { BN_BLINDING_new(core::ptr::null(), core::ptr::null(), m) }
        } else {
            b
        };
        if ret.is_null() {
            return core::ptr::null_mut();
        }

        // SAFETY: `ret` is non-null and live, either from `BN_BLINDING_new` above
        // or from the caller; `create_param_impl` treats every member as
        // null-or-live.
        let ok = unsafe { create_param_impl(ret, e, bn_mod_exp, m_ctx, ctx) };

        if !ok && b.is_null() {
            // SAFETY: `ret` is the object `BN_BLINDING_new` returned and nothing
            // else refers to it; `b` was null, so the authority frees it here.
            unsafe { BN_BLINDING_free(ret) };
            ret = core::ptr::null_mut();
        }
        ret
    })
}

/// The body of `BN_BLINDING_create_param`, with a `bool` outcome so callers that
/// cannot use the exported wrapper's return pointer (see [`BN_BLINDING_update`])
/// can still tell success from failure.
///
/// Every fallible step runs against `TempBn` locals and a fresh `e` duplicate;
/// nothing in `ret` changes until all of them have succeeded.
///
/// # Safety
///
/// `ret` is a live `Blinding`; `e` is null or live; `ctx` is null or a live
/// `BN_CTX`; `bn_mod_exp`, when present, is safe to call with the arguments below;
/// `m_ctx` is null or a live Montgomery context. Ownership of `ret`'s current
/// members remains with `ret`.
unsafe fn create_param_impl(
    ret: *mut Blinding,
    e: *const BigNum,
    bn_mod_exp: BnModExp,
    m_ctx: *mut MontCtx,
    ctx: *mut BnCtx,
) -> bool {
    // SAFETY: every pointer read below is null-or-live per this function's
    // contract, and every write is to a member of `ret` this frame may mutate.
    unsafe {
        let mut a = TempBn::new(temp_bn_new());
        let mut ai = TempBn::new(temp_bn_new());
        if a.get().is_null() || ai.get().is_null() {
            return false;
        }

        // The exponent the calculation uses: a fresh duplicate when the caller
        // supplied one, otherwise the context's existing exponent.
        let mut new_e = TempBn::new(core::ptr::null_mut());
        if !e.is_null() {
            #[cfg(test)]
            if test_hooks::take_bn_alloc_failure() {
                return false;
            }
            new_e = TempBn::new(BN_dup(e));
            if new_e.get().is_null() {
                return false;
            }
        }
        let e_eff = if new_e.get().is_null() {
            (*ret).e
        } else {
            new_e.get()
        };
        // The authority's `ret->e == NULL` test: a NULL exponent fails silently
        // (no site is raised), and it must fail *before* any publication.
        if e_eff.is_null() {
            return false;
        }

        // Effective dispatch: the arguments to this call win when present, and
        // the context's own members are the fallback. Publishing them is deferred
        // to the commit point below.
        let exp_eff = if bn_mod_exp.is_some() {
            bn_mod_exp
        } else {
            (*ret).bn_mod_exp
        };
        let mctx_eff = if m_ctx.is_null() { (*ret).m_ctx } else { m_ctx };
        // Whether the effective exponentiation is the crate's own built-in hook,
        // which is the arm that may switch the factor to width-defined storage.
        let builtin_exp = matches!(
            exp_eff,
            Some(f) if core::ptr::fn_addr_eq(f, BN_mod_exp_mont as BnModExpFn)
        );

        let mut retry_counter: c_int = 32;
        loop {
            if BN_priv_rand_range_ex(a.get(), (*ret).mod_, 0, ctx) == 0 {
                return false;
            }
            #[cfg(test)]
            test_hooks::maybe_panic_after_blinding_draw();
            if !int_bn_mod_inverse(ai.get(), a.get(), (*ret).mod_) {
                break;
            }
            // The authority's `if (!rv) goto err;`: `pnoinv == 0` with a NULL
            // return. See `int_bn_mod_inverse` above — reachable there and not
            // here.
            if retry_counter == 0 {
                raise_site(&BN_BLIND_283);
                return false;
            }
            retry_counter -= 1;
        }

        let used_mont_exp = match exp_eff {
            Some(f) if !mctx_eff.is_null() => {
                // The blinding exponent is the RSA public exponent, so its bit
                // length is public. When the hook is the crate's own
                // `BN_mod_exp_mont`, run the same fixed-pattern ladder at the
                // exponent's limb width instead of the modulus' width — the
                // authority's `bn_mod_exp_mont_fixed_top` uses `p->top *
                // BN_BITS2` (the whole-limb length) for exactly this reason.
                // A method-supplied hook is still honoured verbatim.
                let rc = if builtin_exp {
                    // Fixed-top: the factor is stored width-defined at creation so
                    // the update/convert/invert multiplies read public geometry.
                    // SAFETY: the pointer was installed by the caller, whose
                    // contract says it is safe to call with these arguments, and
                    // `mctx_eff` is live and validated inside.
                    bn_mod_exp_mont_impl(
                        a.get(),
                        a.get(),
                        e_eff,
                        (*ret).mod_,
                        mctx_eff,
                        LadderWidth::PublicExponent,
                        None,
                        true,
                    )
                } else {
                    // SAFETY: the pointer was installed by the caller, whose
                    // contract says it is safe to call with these arguments, and
                    // `mctx_eff` is live.
                    f(a.get(), a.get(), e_eff, (*ret).mod_, ctx, mctx_eff)
                };
                if rc == 0 {
                    return false;
                }
                true
            }
            _ => false,
        };
        if !used_mont_exp && BN_mod_exp(a.get(), a.get(), e_eff, (*ret).mod_, ctx) == 0 {
            return false;
        }

        if !mctx_eff.is_null() {
            // The built-in path's `a` and `ai` are width-defined at creation, so the
            // conversion is done at that width and stored back fixed; a
            // method-supplied hook keeps the authority's trimming conversion.
            let convert_failed = if builtin_exp {
                !to_montgomery_fixed_width_store(ai.get(), ai.get(), mctx_eff)
                    || !to_montgomery_fixed_width_store(a.get(), a.get(), mctx_eff)
            } else {
                BN_to_montgomery(ai.get(), ai.get(), mctx_eff, ctx) == 0
                    || BN_to_montgomery(a.get(), a.get(), mctx_eff, ctx) == 0
            };
            if convert_failed {
                return false;
            }
        }

        // Commit. Every fallible step has succeeded, and each publication below is
        // a total operation, so no observer can see a half-updated context.
        publish_member(core::ptr::addr_of_mut!((*ret).a), a.take());
        publish_member(core::ptr::addr_of_mut!((*ret).ai), ai.take());
        if !new_e.get().is_null() {
            BN_free((*ret).e);
            (*ret).e = new_e.take();
        }
        if bn_mod_exp.is_some() {
            (*ret).bn_mod_exp = bn_mod_exp;
        }
        if !m_ctx.is_null() {
            (*ret).m_ctx = m_ctx;
        }
        true
    }
}

/// Test-only panic injection for the two HAZ-16 failure-atomicity controls.
///
/// The hooks are thread-local and `#[cfg(test)]`-only, so they are absent from
/// release behaviour and cannot make one test's injection visible to another.
/// They model a defect that panics at the point where the authority has already
/// mutated part of the context; they are not part of any production path.
#[cfg(test)]
pub(crate) mod test_hooks {
    use core::cell::Cell;

    std::thread_local! {
        static BETWEEN_SQUARES: Cell<bool> = const { Cell::new(false) };
        static AFTER_DRAW: Cell<bool> = const { Cell::new(false) };
        static BN_ALLOC_FAILURES: Cell<usize> = const { Cell::new(0) };
    }

    /// Disarms the hook when the test leaves scope, including on a panic.
    pub(crate) struct Armed;

    impl Drop for Armed {
        fn drop(&mut self) {
            BETWEEN_SQUARES.with(|f| f.set(false));
            AFTER_DRAW.with(|f| f.set(false));
            BN_ALLOC_FAILURES.with(|f| f.set(0));
        }
    }

    /// Make the next `n` temporary-`BIGNUM` allocations answer `NULL`, so a test can show
    /// that the blinding object is unchanged on each new failure site. The guard clears any
    /// unspent failures when it leaves scope, including on a panic.
    pub(crate) fn fail_next_bn_allocations(n: usize) -> Armed {
        BN_ALLOC_FAILURES.with(|f| f.set(n));
        Armed
    }

    /// Consume one pending temporary-allocation failure, if any.
    pub(crate) fn take_bn_alloc_failure() -> bool {
        BN_ALLOC_FAILURES.with(|f| {
            let pending = f.get();
            if pending == 0 {
                false
            } else {
                f.set(pending - 1);
                true
            }
        })
    }

    /// Panic between the inverse square and the factor square in
    /// `BN_BLINDING_update`, after the first in-place-style mutation would have
    /// happened.
    pub(crate) fn arm_between_squares() -> Armed {
        BETWEEN_SQUARES.with(|f| f.set(true));
        Armed
    }

    /// Panic after the fresh factor draw in `BN_BLINDING_create_param`, before the
    /// inverse is computed.
    pub(crate) fn arm_after_draw() -> Armed {
        AFTER_DRAW.with(|f| f.set(true));
        Armed
    }

    #[allow(clippy::panic)] // the injected defect is the point of the hook
    pub(crate) fn maybe_panic_between_blinding_squares() {
        if BETWEEN_SQUARES.with(|f| f.replace(false)) {
            panic!("injected defect: panic between the blinding squares");
        }
    }

    #[allow(clippy::panic)] // the injected defect is the point of the hook
    pub(crate) fn maybe_panic_after_blinding_draw() {
        if AFTER_DRAW.with(|f| f.replace(false)) {
            panic!("injected defect: panic after the blinding draw");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::arith::{BN_cmp, BN_sub_word};
    use crate::bn::bignum::{BN_bn2binpad, BN_hex2bn, BN_is_one, BN_num_bits};
    use crate::bn::ctx::{BN_CTX_free, BN_CTX_new};
    use crate::bn::mont::{BN_MONT_CTX_free, BN_MONT_CTX_new, BN_MONT_CTX_set};
    use crate::runtime::err::{err_sites, ERR_clear_error, ERR_peek_error};

    /// The packed code `ERR_peek_error` reports for a recorded site.
    fn packed(site: &err_sites::ErrSite) -> c_ulong {
        (((site.lib as c_ulong) & 0xff) << 23) | ((site.reason as c_ulong) & 0x7f_ffff)
    }

    /// The secp256k1 field prime: 256 bits, odd, and **prime**, so a random value in
    /// `[0, m)` is coprime with it and `create_param`'s retry loop never spins. That
    /// makes the arms below cheap and their identities sharp.
    const MODULUS: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";

    /// Build a `BIGNUM` from a hex string.
    fn hex(s: &str) -> *mut BigNum {
        let c = crate::bn::bignum::dup_cstring(s);
        let mut p: *mut BigNum = core::ptr::null_mut();
        // SAFETY: `p` is this frame's slot and `c` is NUL-terminated and live.
        unsafe {
            assert!(BN_hex2bn(&mut p, c) > 0);
            crate::crypto_abi::CRYPTO_free(c.cast(), core::ptr::null(), 0);
        }
        p
    }

    /// A context the caller has to set up is refused with `NOT_INITIALIZED` at
    /// `BN_BLINDING_update`'s own coordinate rather than updated.
    #[test]
    fn update_on_a_context_without_a_factor_is_not_initialized() {
        let m = hex("010001"); // 65537, a plausible RSA modulus *shape*
                               // SAFETY: `m` is live; `BN_BLINDING_new` admits null `A`/`Ai`.
        let b = unsafe { BN_BLINDING_new(core::ptr::null(), core::ptr::null(), m) };
        assert!(!b.is_null());

        ERR_clear_error();
        // SAFETY: `b` is live and `ctx` is null, which the entry point admits.
        assert_eq!(unsafe { BN_BLINDING_update(b, core::ptr::null_mut()) }, 0);
        assert_eq!(ERR_peek_error(), packed(&BN_BLIND_96));

        ERR_clear_error();
        let n = hex("03");
        // SAFETY: `n` and `b` are live.
        assert_eq!(
            // SAFETY: `n` and `b` are live.
            unsafe { BN_BLINDING_convert(n, b, core::ptr::null_mut()) },
            0
        );
        assert_eq!(ERR_peek_error(), packed(&BN_BLIND_138));
        assert_eq!(
            // SAFETY: as above, with a null `r`.
            unsafe { BN_BLINDING_convert_ex(n, core::ptr::null_mut(), b, core::ptr::null_mut()) },
            0
        );
        assert_eq!(ERR_peek_error(), packed(&BN_BLIND_138));

        // SAFETY: both were allocated in this test.
        unsafe {
            BN_free(n);
            BN_BLINDING_free(b);
            BN_free(m);
        }
    }

    /// `create_param` with a null `b` and a null exponent answers NULL **without
    /// raising**: the authority's `ret->e == NULL` test is not an error site.
    #[test]
    fn create_param_without_an_exponent_answers_null_quietly() {
        let m = hex("010001");
        ERR_clear_error();
        // SAFETY: `m` is live; `b` is null on purpose and `e`/`ctx`/`m_ctx` are null.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                core::ptr::null(),
                m,
                core::ptr::null_mut(),
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(b.is_null());
        assert_eq!(ERR_peek_error(), 0, "no site is reached");
        // SAFETY: `m` was allocated in this test.
        unsafe { BN_free(m) };
    }

    /// A null modulus fails inside `BN_BLINDING_new`'s `BN_dup` and answers NULL
    /// with an empty queue.
    #[test]
    fn create_param_without_a_modulus_answers_null_quietly() {
        let e = hex("03");
        ERR_clear_error();
        // SAFETY: `e` is live; the modulus is null on purpose.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(b.is_null());
        assert_eq!(ERR_peek_error(), 0);
        // SAFETY: `e` was allocated in this test.
        unsafe { BN_free(e) };
    }

    /// A modulus of `1` has no inverse for any value, so the retry loop runs to its
    /// end and raises `BN_R_TOO_MANY_ITERATIONS` — the one arm that observes the
    /// thirty-three-draw ceiling without a value.
    #[test]
    fn a_modulus_of_one_exhausts_the_retry_loop() {
        let e = hex("03");
        let one = hex("01");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { crate::bn::ctx::BN_CTX_new() };
        ERR_clear_error();
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                one,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(b.is_null());
        assert_eq!(ERR_peek_error(), packed(&BN_BLIND_283));
        // SAFETY: all three were allocated in this test.
        unsafe {
            crate::bn::ctx::BN_CTX_free(ctx);
            BN_free(one);
            BN_free(e);
        }
    }

    /// `65537^-1 mod (p - 1)`, for the modulus and public exponent above. An RSA
    /// private exponent is congruent to this, and it is what makes the blinding
    /// cancel: `A = a^e` and `Ai = a^-1`, so `A^d * Ai = a^(e*d-1) = a^0 = 1` in the
    /// multiplicative group of the prime `p`. The test asserts `e * d mod (p - 1) == 1`
    /// before it relies on the constant, so a typo here fails rather than passing
    /// silently.
    const PRIVATE_EXPONENT: &str =
        "e8b4174be8b4174be8b4174be8b4174be8b4174be8b4174be8b4174afffffc87";

    /// The blinding's round trip, in the shape a caller uses it: `convert` multiplies
    /// by `A = a^e`, the caller exponentiates by `d`, and `invert` multiplies by
    /// `Ai = a^-1`, so the composition is `n^d * a^(e*d-1) == n^d`.
    ///
    /// Nothing here is a statement about this run's randomness: `A` and `Ai` differ
    /// every run, and the *equality with `n^d`* holds for every draw. The same
    /// identity is then checked after an explicit `BN_BLINDING_update` (which squares
    /// the factor), under `BN_BLINDING_NO_UPDATE`, and through a Montgomery context.
    #[test]
    fn the_blinding_round_trip_cancels_after_the_private_exponentiation() {
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let n = hex("123456789abcdef0fedcba9876543210");
        let keep = hex("123456789abcdef0fedcba9876543210");
        let expect = hex("00");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };

        // The constant is checked before it is relied on: `e * d mod (p - 1) == 1`.
        // SAFETY: `BN_new` takes no pointers.
        let one_less = unsafe { BN_new() };
        // SAFETY: `BN_new` takes no pointers.
        let prod = unsafe { BN_new() };
        // SAFETY: `one_less`, `m` and `prod` are live.
        unsafe {
            assert_eq!(BN_copy(one_less, m), one_less);
            assert_eq!(BN_sub_word(one_less, 1), 1);
            assert_eq!(BN_mod_mul(prod, e, d, one_less, ctx), 1);
            assert_eq!(BN_is_one(prod), 1, "e*d == 1 mod (p-1)");
        }

        // SAFETY: `e`, `m` and `ctx` are live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null(), "the modulus is odd and large enough");

        // `keep^d`, the answer the round trip has to reproduce.
        // SAFETY: all three are live.
        assert_eq!(unsafe { BN_mod_exp(expect, keep, d, m, ctx) }, 1);
        assert_ne!(
            // SAFETY: `expect` is live.
            unsafe { BN_is_one(expect) },
            1,
            "the expectation is not the trivial one"
        );

        // Round 0 takes the `counter == -1` arm; round 1 takes the update arm. `n` is
        // reset to `keep` each round so the expected answer does not compound.
        for round in 0..2 {
            // SAFETY: `BN_new` takes no pointers.
            let r = unsafe { BN_new() };
            // SAFETY: all of `n`, `r`, `b` and `ctx` are live.
            unsafe {
                assert_eq!(BN_copy(n, keep), n);
                assert_eq!(BN_BLINDING_convert_ex(n, r, b, ctx), 1, "round {round}");
                assert_ne!(BN_cmp(n, keep), 0, "the factor moved the value");
                assert_eq!(BN_mod_exp(n, n, d, m, ctx), 1);
                assert_eq!(BN_BLINDING_invert_ex(n, r, b, ctx), 1, "round {round}");
                assert_eq!(
                    BN_cmp(n, expect),
                    0,
                    "round {round}: the blinding cancelled"
                );
                BN_free(r);
            }
        }

        // `BN_BLINDING_update` squares the factor on its own; the identity survives.
        // SAFETY: all four are live.
        unsafe {
            assert_eq!(BN_copy(n, keep), n);
            assert_eq!(BN_BLINDING_update(b, ctx), 1);
            assert_eq!(BN_BLINDING_convert(n, b, ctx), 1);
            assert_ne!(BN_cmp(n, keep), 0);
            assert_eq!(BN_mod_exp(n, n, d, m, ctx), 1);
            assert_eq!(BN_BLINDING_invert(n, b, ctx), 1);
            assert_eq!(BN_cmp(n, expect), 0);
        }

        // `BN_BLINDING_NO_UPDATE` stops the squaring: the inverse read back after the
        // update is the one from before it.
        // SAFETY: all four are live.
        unsafe {
            BN_BLINDING_set_flags(b, BN_BLINDING_NO_UPDATE);
            let before = BN_new();
            let after = BN_new();
            assert_eq!(BN_BLINDING_convert_ex(n, before, b, ctx), 1);
            assert_eq!(BN_BLINDING_update(b, ctx), 1);
            assert_eq!(BN_BLINDING_convert_ex(n, after, b, ctx), 1);
            assert_eq!(BN_cmp(before, after), 0, "NO_UPDATE: the factor is fixed");
            BN_free(before);
            BN_free(after);
            BN_BLINDING_set_flags(b, 0);
        }

        // A Montgomery context takes the other multiplier spelling and is the same
        // identity. `BN_MONT_CTX_set` on the odd modulus succeeds.
        // SAFETY: `BN_MONT_CTX_new` takes no pointers.
        let mont = unsafe { BN_MONT_CTX_new() };
        // SAFETY: `mont` and `m` are live.
        assert_eq!(unsafe { BN_MONT_CTX_set(mont, m, ctx) }, 1);
        // SAFETY: every argument is live; `m` is the modulus the context duplicates.
        let bm = unsafe { BN_BLINDING_create_param(core::ptr::null_mut(), e, m, ctx, None, mont) };
        assert!(!bm.is_null());
        // SAFETY: `n` and `keep` are live, and `n` is reset to `keep` first.
        unsafe {
            assert_eq!(BN_copy(n, keep), n);
            assert_eq!(BN_BLINDING_convert(n, bm, ctx), 1);
            assert_ne!(BN_cmp(n, keep), 0);
            assert_eq!(BN_mod_exp(n, n, d, m, ctx), 1);
            assert_eq!(BN_BLINDING_invert(n, bm, ctx), 1);
            assert_eq!(BN_cmp(n, expect), 0, "the Montgomery path cancels too");
        }

        // SAFETY: everything allocated here, and `mont` belongs to this test.
        unsafe {
            BN_BLINDING_free(bm);
            BN_MONT_CTX_free(mont);
            BN_BLINDING_free(b);
            BN_free(prod);
            BN_free(one_less);
            BN_free(expect);
            BN_free(keep);
            BN_free(n);
            BN_free(d);
            BN_free(e);
            BN_free(m);
            BN_CTX_free(ctx);
        }
    }

    /// PFP-40: the scheduled 32-call re-creation still yields a cancelling pair
    /// after the re-blinding exponentiation moved to the public-exponent-width
    /// ladder. The counter schedule is unchanged: the first `convert_ex` spends
    /// the fresh `-1` state, and the re-creation fires when the counter would
    /// reach `BN_BLINDING_COUNTER` (`32`). Forty rounds cross that boundary at
    /// least once; every round must cancel.
    ///
    /// A Montgomery context is supplied on purpose: without one the refresh uses
    /// `BN_mod_exp`, and only the Montgomery branch reaches the ladder this batch
    /// changed.
    #[test]
    fn the_scheduled_recreation_still_yields_a_cancelling_pair() {
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let keep = hex("123456789abcdef0fedcba9876543210");
        let expect = hex("00");
        // SAFETY: `BN_CTX_new` and `BN_MONT_CTX_new` take no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: `BN_MONT_CTX_new` takes no pointers.
        let mont = unsafe { BN_MONT_CTX_new() };
        // SAFETY: every pointer is live.
        unsafe {
            assert_eq!(BN_MONT_CTX_set(mont, m, ctx), 1);
        }
        // SAFETY: every argument is live; the modulus is odd and large enough.
        let b = unsafe { BN_BLINDING_create_param(core::ptr::null_mut(), e, m, ctx, None, mont) };
        assert!(!b.is_null());
        // SAFETY: all three are live.
        unsafe { assert_eq!(BN_mod_exp(expect, keep, d, m, ctx), 1) };

        // The first convert spends `-1 -> 0`; each later convert calls
        // `BN_BLINDING_update`. The 32nd update after that reaches the counter
        // and re-creates the factor through `create_param_impl`.
        for round in 0..40 {
            assert!(
                // SAFETY: every pointer is live.
                unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) },
                "round {round}: the re-created pair must still cancel"
            );
        }

        // SAFETY: all four were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_MONT_CTX_free(mont);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(expect);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// Repeated private operations on ONE blinded key must stay byte-identical to
    /// the same operation under a fresh blinding each time. Round 0 of the shared
    /// context takes the fresh `convert_ex` arm; every later round drives
    /// `BN_BLINDING_update` (both the factor and its inverse are squared). A change
    /// to the update path that altered a result would surface here as a byte
    /// difference, rather than as a silently changed ciphertext.
    ///
    /// The Montgomery context is supplied on purpose, so the update path's
    /// `BN_mod_mul_montgomery` arm is the one exercised.
    #[test]
    fn repeated_operations_on_one_blinded_key_match_a_fresh_blinding_each_time() {
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let keep = hex("123456789abcdef0fedcba9876543210");
        // SAFETY: `BN_CTX_new` and `BN_MONT_CTX_new` take no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: `BN_MONT_CTX_new` takes no pointers.
        let mont = unsafe { BN_MONT_CTX_new() };
        // SAFETY: every pointer is live.
        unsafe { assert_eq!(BN_MONT_CTX_set(mont, m, ctx), 1) };
        // SAFETY: every argument is live; the modulus is odd and large enough.
        let shared =
            unsafe { BN_BLINDING_create_param(core::ptr::null_mut(), e, m, ctx, None, mont) };
        assert!(!shared.is_null());

        // SAFETY: `m` is live.
        let width = ((unsafe { BN_num_bits(m) } + 7) / 8) as usize;
        let mut got = vec![0u8; width];
        let mut want = vec![0u8; width];

        for round in 0..8 {
            // SAFETY: `BN_new` takes no pointers.
            let n = unsafe { BN_new() };
            // SAFETY: `BN_new` takes no pointers.
            let r = unsafe { BN_new() };
            // SAFETY: every pointer is live.
            let shared_ok = unsafe {
                BN_copy(n, keep) == n
                    && BN_BLINDING_convert_ex(n, r, shared, ctx) == 1
                    && BN_mod_exp(n, n, d, m, ctx) == 1
                    && BN_BLINDING_invert_ex(n, r, shared, ctx) == 1
                    && BN_bn2binpad(n, got.as_mut_ptr(), width as c_int) == width as c_int
            };
            assert!(shared_ok, "round {round}: shared-context operation failed");

            // SAFETY: every argument is live.
            let fresh =
                unsafe { BN_BLINDING_create_param(core::ptr::null_mut(), e, m, ctx, None, mont) };
            assert!(!fresh.is_null(), "round {round}: fresh blinding");
            // SAFETY: `BN_new` takes no pointers.
            let fn_ = unsafe { BN_new() };
            // SAFETY: `BN_new` takes no pointers.
            let fr = unsafe { BN_new() };
            // SAFETY: every pointer is live.
            let fresh_ok = unsafe {
                BN_copy(fn_, keep) == fn_
                    && BN_BLINDING_convert_ex(fn_, fr, fresh, ctx) == 1
                    && BN_mod_exp(fn_, fn_, d, m, ctx) == 1
                    && BN_BLINDING_invert_ex(fn_, fr, fresh, ctx) == 1
                    && BN_bn2binpad(fn_, want.as_mut_ptr(), width as c_int) == width as c_int
            };
            assert!(fresh_ok, "round {round}: fresh-context operation failed");
            assert_eq!(
                got, want,
                "round {round}: shared key diverged from a fresh key"
            );

            // SAFETY: allocated in this iteration.
            unsafe {
                BN_BLINDING_free(fresh);
                BN_free(fr);
                BN_free(fn_);
                BN_free(r);
                BN_free(n);
            }
        }

        // SAFETY: allocated in this test.
        unsafe {
            BN_BLINDING_free(shared);
            BN_MONT_CTX_free(mont);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// With an exponent of **one**, `A` is the drawn value itself, so `A * Ai == 1`
    /// and `convert` followed by `invert` is the identity with no exponentiation in
    /// between. That is the narrowest form of the property, and it is here because it
    /// needs no `d`: it pins the pair, not the design.
    #[test]
    fn an_exponent_of_one_makes_convert_and_invert_a_pair() {
        let m = hex(MODULUS);
        let e = hex("01");
        let n = hex("deadbeefcafebabe");
        let keep = hex("deadbeefcafebabe");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        for round in 0..3 {
            // SAFETY: all four are live.
            unsafe {
                assert_eq!(BN_copy(n, keep), n);
                assert_eq!(BN_BLINDING_convert(n, b, ctx), 1, "round {round}");
                assert_ne!(BN_cmp(n, keep), 0, "round {round}");
                assert_eq!(BN_BLINDING_invert(n, b, ctx), 1, "round {round}");
                assert_eq!(BN_cmp(n, keep), 0, "round {round}: A * Ai == 1");
            }
        }
        // SAFETY: both were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(n);
            BN_free(e);
            BN_free(m);
        }
    }

    /// A fresh context has `counter == -1`, so its **first** `convert` does not
    /// update: the inverse it hands back is `A^-1`, and a second `convert` hands back
    /// a different one. Observed as an inequality between two probabilistic values,
    /// which is a property of the state machine rather than of either draw.
    #[test]
    fn the_first_convert_does_not_update_the_counter() {
        let m = hex(MODULUS);
        let e = hex("010001");
        let n = hex("deadbeef");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { crate::bn::ctx::BN_CTX_new() };
        // SAFETY: every argument is live; `m` is the odd modulus above.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: `b` is live, which is how the counter is read back.
        assert_eq!(unsafe { (*b).counter }, -1, "a fresh context is -1, not 0");

        // SAFETY: all of `n`, `b` and `ctx` are live.
        unsafe {
            let first = BN_new();
            let second = BN_new();
            assert_eq!(BN_BLINDING_convert_ex(n, first, b, ctx), 1);
            assert_eq!((*b).counter, 0, "the first convert spends -1 -> 0");
            assert_eq!(BN_BLINDING_convert_ex(n, second, b, ctx), 1);
            assert_ne!(BN_cmp(first, second), 0, "the second one updated first");
            BN_free(first);
            BN_free(second);
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(n);
            BN_free(e);
            BN_free(m);
        }
    }

    /// An exponent of **zero** pins `A` to one — `a^0 mod m` is `1` — while `Ai` stays
    /// the inverse of the *drawn* value. So `convert` is the identity here and the
    /// value does not move at all. That is the arm that shows `create_param`
    /// exponentiates `A` and leaves `Ai` alone, which is exactly the asymmetry an RSA
    /// caller cancels with its private exponent.
    #[test]
    fn an_exponent_of_zero_pins_the_factor_to_one() {
        let m = hex(MODULUS);
        let e = hex("00");
        let n = hex("abcdef0123456789");
        let keep = hex("abcdef0123456789");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live; `e` is zero on purpose.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: all four are live.
        unsafe {
            assert_eq!(BN_BLINDING_convert(n, b, ctx), 1);
            assert_eq!(BN_cmp(n, keep), 0, "A^0 == 1, so convert is the identity");
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(n);
            BN_free(e);
            BN_free(m);
        }
    }

    /// `BN_BLINDING_is_current_thread` and the flags read back through the two
    /// accessors, on a context this test made.
    #[test]
    fn the_accessors_see_the_context_this_call_built() {
        let m = hex("010001");
        // SAFETY: `m` is live; `A`/`Ai` may be null.
        let b = unsafe { BN_BLINDING_new(core::ptr::null(), core::ptr::null(), m) };
        assert!(!b.is_null());
        // SAFETY: `b` is live.
        unsafe {
            assert_eq!(BN_BLINDING_is_current_thread(b), 1);
            BN_BLINDING_set_flags(b, BN_BLINDING_NO_UPDATE | BN_BLINDING_NO_RECREATE);
            assert_eq!(
                BN_BLINDING_get_flags(b),
                BN_BLINDING_NO_UPDATE | BN_BLINDING_NO_RECREATE
            );
            assert_eq!(BN_BLINDING_lock(b), 1);
            assert_eq!(BN_BLINDING_unlock(b), 1);
            BN_BLINDING_free(b);
            BN_free(m);
        }
    }

    /// A `BN_BLINDING_new` with no modulus is NULL: the duplicate is unconditional.
    #[test]
    fn a_null_modulus_has_no_context() {
        // SAFETY: every argument is null on purpose; the authority's `BN_dup(NULL)`
        // path is the one under test.
        let b =
            unsafe { BN_BLINDING_new(core::ptr::null(), core::ptr::null(), core::ptr::null_mut()) };
        assert!(b.is_null());
        assert_eq!(ERR_peek_error(), 0, "the failure raises nothing");
    }

    /// Run one caller-shaped round trip: `convert_ex`, exponentiate by `d`,
    /// `invert_ex`. Answers true when the blinding cancelled, which is the only
    /// property a caller of a blinding context depends on.
    ///
    /// # Safety
    /// Every pointer is live; `b` is a live blinding context and `ctx` a live
    /// `BN_CTX`.
    unsafe fn round_trip_cancels(
        b: *mut Blinding,
        m: *mut BigNum,
        d: *mut BigNum,
        ctx: *mut BnCtx,
        keep: *mut BigNum,
        expect: *mut BigNum,
    ) -> bool {
        // SAFETY: `BN_new` takes no pointers.
        let n = unsafe { BN_new() };
        // SAFETY: `BN_new` takes no pointers.
        let r = unsafe { BN_new() };
        // SAFETY: every pointer is live per this helper's contract.
        unsafe {
            let ok = BN_copy(n, keep) == n
                && BN_BLINDING_convert_ex(n, r, b, ctx) == 1
                && BN_mod_exp(n, n, d, m, ctx) == 1
                && BN_BLINDING_invert_ex(n, r, b, ctx) == 1
                && BN_cmp(n, expect) == 0;
            BN_free(r);
            BN_free(n);
            ok
        }
    }

    /// A defect that panics between the two blinding squares must leave the factor
    /// and its inverse as they were. Before the HAZ-16 fix the inverse had already
    /// been replaced, so both `BN_BLINDING_update` and the next `convert`/`invert`
    /// pair reported success while producing a value that does not cancel.
    #[test]
    fn a_panic_between_the_blinding_squares_leaves_the_factor_pair_usable() {
        let _guard = crate::test_support::lock_global_state();
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let expect = hex("00");
        let keep = hex("123456789abcdef0fedcba9876543210");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: all four are live.
        unsafe { assert_eq!(BN_mod_exp(expect, keep, d, m, ctx), 1) };
        // The control before the injection: the pair is a working one.
        // SAFETY: every pointer is live.
        assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });

        let before = crate::ffi::panics_caught();
        let hook = test_hooks::arm_between_squares();
        // SAFETY: `b` and `ctx` are live; the hook fires between the two squares.
        let rc = unsafe { BN_BLINDING_update(b, ctx) };
        drop(hook);
        assert_eq!(rc, 0, "the boundary returned the documented failure value");
        assert_eq!(
            crate::ffi::panics_caught(),
            before + 1,
            "the panic was caught at the FFI boundary"
        );

        // The strongest form of the finding would be a context that answered 1
        // here and produced a wrong value. With publication deferred, the pair is
        // unchanged and the round trip still cancels.
        // SAFETY: every pointer is live.
        assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });
        // A retry of the interrupted operation is also legal and succeeds.
        // SAFETY: `b` and `ctx` are live.
        assert_eq!(unsafe { BN_BLINDING_update(b, ctx) }, 1);

        // SAFETY: all four were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(expect);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// Snapshot the three members a failed update or re-creation must leave alone.
    ///
    /// # Safety
    /// `b` is a live `BN_BLINDING` whose `a`, `ai` and `e` are either NULL or live.
    unsafe fn snapshot_members(b: *mut Blinding) -> (*mut BigNum, *mut BigNum, *mut BigNum, c_int) {
        // SAFETY: `b` is live per this helper's contract; `BN_dup` accepts NULL.
        unsafe {
            (
                BN_dup((*b).a),
                BN_dup((*b).ai),
                BN_dup((*b).e),
                (*b).counter,
            )
        }
    }

    /// Compare a snapshot with the live members.
    ///
    /// # Safety
    /// `b` is live and the three snapshots are NULL or live.
    unsafe fn members_equal(
        b: *mut Blinding,
        a: *const BigNum,
        ai: *const BigNum,
        e: *const BigNum,
        counter: c_int,
    ) -> bool {
        // SAFETY: `b` is live and `BN_cmp` accepts NULL on either side.
        unsafe {
            BN_cmp((*b).a, a) == 0
                && BN_cmp((*b).ai, ai) == 0
                && BN_cmp((*b).e, e) == 0
                && (*b).counter == counter
        }
    }

    /// **Allocation failure at each new temporary site leaves the blinding unchanged.**
    ///
    /// The failure-atomic repairs add two temporary `BIGNUM`s to `BN_BLINDING_update`
    /// and make `BN_BLINDING_create_param` allocate its factor, inverse and exponent
    /// duplicate before publishing any of them. Each site is forced to fail in turn;
    /// the call answers its documented failure value, every member (including the
    /// counter) is the value it had before, and a caller-shaped round trip still
    /// cancels.
    #[test]
    fn a_temporary_allocation_failure_leaves_the_blinding_unchanged() {
        let _guard = crate::test_support::lock_global_state();
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let expect = hex("00");
        let keep = hex("123456789abcdef0fedcba9876543210");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: all four are live.
        unsafe { assert_eq!(BN_mod_exp(expect, keep, d, m, ctx), 1) };

        // `BN_BLINDING_update`'s square arm allocates `sq` and then `inv_sq`.
        for fail_at in 1..=2 {
            // SAFETY: `b` is live.
            let (a0, ai0, e0, counter0) = unsafe { snapshot_members(b) };
            let hook = test_hooks::fail_next_bn_allocations(fail_at);
            // SAFETY: `b` and `ctx` are live; the square arm is the one taken because
            // a fresh context's counter is -1 and the factors are present.
            let rc = unsafe { BN_BLINDING_update(b, ctx) };
            drop(hook);
            assert_eq!(rc, 0, "update answers 0 for failure site {fail_at}");
            assert!(
                // SAFETY: `b` is live and the snapshots are NULL or live.
                unsafe { members_equal(b, a0, ai0, e0, counter0) },
                "update failure site {fail_at} left the context unchanged"
            );
            // SAFETY: every pointer is live.
            assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });
            // SAFETY: the three snapshots were allocated above.
            unsafe {
                BN_free(a0);
                BN_free(ai0);
                BN_free(e0);
            }
        }

        // `BN_BLINDING_create_param` allocates `a`, `ai` and the exponent duplicate.
        for fail_at in 1..=3 {
            // SAFETY: `b` is live.
            let (a0, ai0, e0, counter0) = unsafe { snapshot_members(b) };
            let hook = test_hooks::fail_next_bn_allocations(fail_at);
            // SAFETY: `b`, `e` and `ctx` are live; `m` is not read on the `b != NULL` arm.
            let ret = unsafe {
                BN_BLINDING_create_param(
                    b,
                    e,
                    core::ptr::null_mut(),
                    ctx,
                    None,
                    core::ptr::null_mut(),
                )
            };
            drop(hook);
            assert_eq!(ret, b, "create_param answers the caller's context");
            assert!(
                // SAFETY: `b` is live and the snapshots are NULL or live.
                unsafe { members_equal(b, a0, ai0, e0, counter0) },
                "create_param failure site {fail_at} left the context unchanged"
            );
            // SAFETY: every pointer is live.
            assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });
            // SAFETY: the three snapshots were allocated above.
            unsafe {
                BN_free(a0);
                BN_free(ai0);
                BN_free(e0);
            }
        }

        // SAFETY: every pointer was allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(expect);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// A defect that panics after `BN_BLINDING_create_param` has drawn a fresh
    /// factor, but before it has computed the inverse, must not publish that
    /// factor. Before the HAZ-16 fix the caller's context held the new factor with
    /// the *old* inverse and still answered `b` (and the boundary answered NULL),
    /// so every later use produced a value that does not cancel.
    #[test]
    fn a_panic_after_the_blinding_draw_does_not_publish_the_new_factor() {
        let _guard = crate::test_support::lock_global_state();
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let expect = hex("00");
        let keep = hex("123456789abcdef0fedcba9876543210");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: all four are live.
        unsafe { assert_eq!(BN_mod_exp(expect, keep, d, m, ctx), 1) };
        // SAFETY: every pointer is live.
        assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });

        let before = crate::ffi::panics_caught();
        let hook = test_hooks::arm_after_draw();
        // SAFETY: `b`, `e` and `ctx` are live; `m` is not used on this arm.
        let ret = unsafe {
            BN_BLINDING_create_param(
                b,
                e,
                core::ptr::null_mut(),
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        drop(hook);
        assert!(ret.is_null(), "the boundary returned its failure value");
        assert_eq!(
            crate::ffi::panics_caught(),
            before + 1,
            "the panic was caught at the FFI boundary"
        );

        // The caller still owns `b` and may keep using it. The factor it held
        // before the interrupted call is still the one that cancels.
        // SAFETY: every pointer is live.
        assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });

        // SAFETY: all four were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(expect);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// Success path of `BN_BLINDING_create_param` on a caller-supplied context: it
    /// answers the same context and installs a factor pair that cancels.
    #[test]
    fn create_param_on_an_existing_context_still_publishes_a_cancelling_pair() {
        let m = hex(MODULUS);
        let e = hex("010001");
        let d = hex(PRIVATE_EXPONENT);
        let expect = hex("00");
        let keep = hex("123456789abcdef0fedcba9876543210");
        // SAFETY: `BN_CTX_new` takes no pointers.
        let ctx = unsafe { BN_CTX_new() };
        // SAFETY: every argument is live.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert!(!b.is_null());
        // SAFETY: all four are live.
        unsafe { assert_eq!(BN_mod_exp(expect, keep, d, m, ctx), 1) };
        // SAFETY: `b`, `e` and `ctx` are live; `m` is not used on this arm.
        let ret = unsafe {
            BN_BLINDING_create_param(
                b,
                e,
                core::ptr::null_mut(),
                ctx,
                None,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(ret, b, "a non-null context is answered unchanged");
        // SAFETY: every pointer is live.
        assert!(unsafe { round_trip_cancels(b, m, d, ctx, keep, expect) });
        // SAFETY: all four were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_CTX_free(ctx);
            BN_free(keep);
            BN_free(expect);
            BN_free(d);
            BN_free(e);
            BN_free(m);
        }
    }

    /// The consttime flag on the caller's modulus is carried onto the duplicate,
    /// which is the flag `int_bn_mod_inverse`'s authority branch reads.
    #[test]
    fn the_consttime_flag_is_carried_onto_the_duplicate() {
        let m = hex("010001");
        // SAFETY: `m` is live and the flag is a plain value.
        unsafe { BN_set_flags(m, BN_FLG_CONSTTIME) };
        // SAFETY: `m` is live.
        let b = unsafe { BN_BLINDING_new(core::ptr::null(), core::ptr::null(), m) };
        assert!(!b.is_null());
        // SAFETY: `b` is live.
        unsafe {
            assert_ne!((*b).mod_, m, "the duplicate is a different object");
            assert_ne!(BN_get_flags((*b).mod_, BN_FLG_CONSTTIME), 0);
            BN_BLINDING_free(b);
            BN_free(m);
        }
    }

    /// PFP-56: the blinding refresh sizes the fixed-pattern ladder from the public
    /// exponent's own limb count, not the modulus'. `e = 65537` is one limb and
    /// `MODULUS` is four, so the schedule is 64 iterations rather than 256.
    #[test]
    fn create_param_sizes_the_public_exponent_ladder_from_the_exponent() {
        use crate::bn::arith::ladder_probe;

        let m = hex(MODULUS);
        let e = hex("010001");
        // SAFETY: `m` is live and the flag is a plain value. The RSA caller gives
        // its modulus the same flag through `BN_with_flags`.
        unsafe { BN_set_flags(m, BN_FLG_CONSTTIME) };
        // SAFETY: both constructors take no pointers.
        let (ctx, mont) = unsafe { (BN_CTX_new(), BN_MONT_CTX_new()) };
        assert!(!ctx.is_null() && !mont.is_null());
        assert_eq!(
            // SAFETY: `mont` and `m` are live; the context argument is unused here.
            unsafe { BN_MONT_CTX_set(mont, m, core::ptr::null_mut()) },
            1
        );

        ladder_probe::reset();
        // SAFETY: every pointer is live, and the hook is the crate's own
        // `BN_mod_exp_mont`, which is what selects the public-exponent arm.
        let b = unsafe {
            BN_BLINDING_create_param(
                core::ptr::null_mut(),
                e,
                m,
                ctx,
                Some(BN_mod_exp_mont),
                mont,
            )
        };
        assert!(!b.is_null());
        assert_eq!(
            ladder_probe::ladder_bits(),
            vec![64],
            "65537 is one limb; the modulus is four"
        );
        assert_eq!(ladder_probe::vartime_bits(), Vec::<usize>::new());

        // SAFETY: all five were allocated in this test.
        unsafe {
            BN_BLINDING_free(b);
            BN_MONT_CTX_free(mont);
            BN_CTX_free(ctx);
            BN_free(e);
            BN_free(m);
        }
    }

    // -----------------------------------------------------------------------
    // PFP-73: the divstep admission predicate and its fallback
    // -----------------------------------------------------------------------

    /// Store a little-endian limb vector into a fresh owning `BIGNUM`.
    fn bn_from_limbs(d: Vec<limbs::Limb>) -> *mut BigNum {
        // SAFETY: `BN_new` takes no pointers.
        let b = unsafe { BN_new() };
        assert!(!b.is_null());
        // SAFETY: `b` is live and uniquely owned here.
        assert!(unsafe { store(as_mut(b), d, false) });
        b
    }

    /// An odd composite of exactly `limbs_wanted` limbs: the product of two odd
    /// factors with their top bit set.
    fn composite_of_width(limbs_wanted: usize) -> Vec<limbs::Limb> {
        let half = limbs_wanted / 2;
        let mut p = vec![0x9e37_79b9_7f4a_7c15u64; half];
        let mut q = vec![0xd1b5_4a32_d192_ed03u64; half];
        p[0] |= 1;
        q[0] |= 1;
        p[half - 1] |= 1 << 63;
        q[half - 1] |= 1 << 63;
        limbs::mul(&p, &q)
    }

    fn inverse_round_trips(inv: &[limbs::Limb], a: &[limbs::Limb], m: &[limbs::Limb]) -> bool {
        let product = limbs::mul(a, inv);
        let mut rem = limbs::rem(&product, m);
        limbs::normalise(&mut rem);
        rem == vec![1u64]
    }

    /// Drive the real admission path with `a = 2` (coprime to every odd
    /// modulus) and answer the selected route plus the round-trip verdict.
    fn route_for(m_limbs: Vec<limbs::Limb>) -> (Option<InverseRoute>, bool) {
        let m = bn_from_limbs(m_limbs.clone());
        let a_limbs = vec![2u64];
        let a = bn_from_limbs(a_limbs.clone());
        let dst = bn_from_limbs(Vec::new());
        take_inverse_route();
        // SAFETY: all three objects are live and `dst` is uniquely owned.
        let no_inverse = unsafe { int_bn_mod_inverse(dst, a, m) };
        assert!(!no_inverse, "2 is invertible modulo an odd modulus");
        let inv = {
            // SAFETY: `dst` is live per this helper's construction.
            unsafe { parts_fallible(as_ref(dst)) }.map_or_else(Vec::new, |parts| parts.0)
        };
        let ok = inverse_round_trips(&inv, &a_limbs, &m_limbs);
        let route = take_inverse_route();
        // SAFETY: the three objects were allocated in this call and are not aliased.
        unsafe {
            BN_free(dst);
            BN_free(a);
            BN_free(m);
        }
        (route, ok)
    }

    #[test]
    fn pfp73_composite_moduli_inside_the_domain_take_the_divstep() {
        for bits in [1024usize, 2048, 3072] {
            let (route, ok) = route_for(composite_of_width(bits / 64));
            assert_eq!(
                route,
                Some(InverseRoute::Divstep),
                "{bits}-bit composite must take divstep"
            );
            assert!(ok, "{bits}-bit composite inverse must round-trip");
        }
    }

    #[test]
    fn pfp73_a_modulus_above_the_documented_range_takes_the_fallback() {
        // 65 limbs = 4160 bits, odd, top bit set: above the 4096-bit bound.
        let (route, ok) = route_for(vec![0xffff_ffff_ffff_ffffu64; 65]);
        assert_eq!(route, Some(InverseRoute::Consttime));
        assert!(ok);
    }

    #[test]
    fn pfp73_a_modulus_below_the_domain_takes_the_fallback() {
        // 65537 is 17 bits, odd and prime: below the d >= 46 floor.
        let (route, ok) = route_for(vec![65537]);
        assert_eq!(route, Some(InverseRoute::Consttime));
        assert!(ok);
    }
}
