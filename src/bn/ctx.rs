//! Phase 5 — `BN_CTX`, the temporary pool, and the `BN_GENCB` callback object.
//!
//! Both types are opaque to callers of the authority, so the representation is
//! ours. What is reproduced is the *discipline*, because that is what callers
//! depend on:
//!
//! * `BN_CTX_get` hands out a cleared object and reuses pool slots rather than
//!   allocating, which is the whole reason the type exists.
//! * `BN_CTX_start`/`BN_CTX_end` bracket a stack of borrows, and `BN_CTX_end`
//!   returns every temporary taken since the matching `start`. Nesting works, and
//!   an unbalanced `end` restores the innermost mark rather than corrupting the
//!   pool.
//! * `BN_GENCB` carries a callback and its argument, and `BN_GENCB_call` invokes it
//!   with the two operation words the authority passes.
//!
//! ## Ownership classification (this batch)
//!
//! Both types are **deliberately Rust-owned internal representations**, not unconverted allocator-seam
//! sites. Their storage is a Rust `Box` (the pool and marks are `Vec`s), and the objects are opaque
//! to the authority's callers; the standing census classifies this file as fully Rust-owned and it is
//! retained rather than forced into a `CRYPTO_*` owner. The consequence is stated rather than hidden:
//! an installed `CRYPTO_set_mem_functions` hook does not observe these two objects' allocations or
//! releases. That decision and its consequence are recorded here so the boundary is explicit.

use core::ffi::{c_int, c_void};

use crate::bn::bignum::{BN_free, BN_new, BigNum, BN_FLG_CONSTTIME};
use crate::ffi::guard_ffi;

/// The authority's `BN_CTX`.
#[repr(C)]
pub struct BnCtx {
    /// Objects owned by the context and reused across borrow depths.
    pool: Vec<*mut BigNum>,
    /// How many pool slots are currently lent out.
    ///
    /// While a frame is *poisoned* — its `BN_CTX_start` could not grow `marks` —
    /// this field instead carries the number of such frames in its high bits and
    /// the frozen real borrow count in its low bits; see [`BnCtx::poison_shift`].
    /// The two ranges cannot collide, because a real borrow count is always
    /// `<= pool.len() < 2^shift` and a poisoned value carries a non-zero count at
    /// or above `2^shift`. The poison lives here rather than in a new field so
    /// that `BnCtx` keeps its pre-F2 size and `#[repr(C)]` layout.
    used: usize,
    /// `used` at each live `BN_CTX_start`, innermost last.
    marks: Vec<usize>,
    /// A `BIGNUM` reserved for Montgomery state, which the authority keeps in the
    /// context rather than in the pool.
    mont: *mut BigNum,
    /// The library context the authority's `struct bignum_ctx` carries (`bn_ctx.c:77`),
    /// stored by `BN_CTX_new_ex` and read back by
    /// [`ossl_bn_get_libctx`].
    ///
    /// It is *stored and read*, which is the half D-`OBL-BN-CTX-LIBCTX-SELECTION` did
    /// not have: the remaining half of that obligation is using it to select a provider
    /// for the context's operations, which is Phase 6's.
    libctx: *mut c_void,
}

/// Read a `*mut BnCtx` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `BnCtx`.
pub(crate) unsafe fn as_mut_ctx<'a>(p: *mut BnCtx) -> Option<&'a mut BnCtx> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

impl BnCtx {
    /// The bit position separating the frozen real borrow count (low bits) from
    /// the poisoned-frame count (high bits) in [`BnCtx::used`].
    ///
    /// A real `used` is always `<= pool.len()`, and by construction
    /// `pool.len() < 2^shift`; a poisoned value therefore has a non-zero count at
    /// or above `2^shift`. `pool.len()` cannot change during a poisoning episode:
    /// [`BN_CTX_get`] refuses every temporary and nothing else grows the pool. The
    /// split is consequently stable for the whole episode, so each poisoned value
    /// decodes exactly as it was written.
    fn poison_shift(&self) -> u32 {
        // `pool` is a `Vec<*mut BigNum>`, so `len() <= isize::MAX / size_of::<*mut BigNum>()`,
        // which is below `2^(usize::BITS - 3)` on every target. `shift` is thus a
        // defined shift amount for `usize` and is at least 0 (for an empty pool).
        let shift = usize::BITS - self.pool.len().leading_zeros();
        debug_assert!(shift < usize::BITS);
        shift
    }

    /// Whether `used` encodes a frame whose `BN_CTX_start` could not record a
    /// mark, rather than a real borrow count.
    fn is_poisoned(&self) -> bool {
        // A real borrow count is `<= pool.len() < 2^shift`, so its high bits are
        // zero; a poisoned frame count is at least one.
        self.used >> self.poison_shift() != 0
    }

    /// The real borrow count carried in the low bits of a poisoned `used`, or the
    /// real count itself when the frame is clean.
    fn real_used(&self) -> usize {
        match self.poison_shift() {
            0 => 0,
            shift => self.used & ((1usize << shift) - 1),
        }
    }

    /// Record one more frame whose mark could not be pushed, preserving the real
    /// borrow count. A clean `used` has a zero count above the split, so this is
    /// also how the first refused frame enters the poisoned state.
    fn poison_frame(&mut self) {
        let shift = self.poison_shift();
        let real = self.real_used();
        let count = self.used >> shift;
        // Saturate rather than wrap into the real count. A wrapped count would
        // drop `used` back into the legitimate range and could make a later
        // `BN_CTX_get` treat the frame as clean. Saturating needs more than
        // `2^(usize::BITS - shift)` refused frames in one episode; for any pool
        // that can exist in memory that is far above the authority's own
        // `int err_stack` limit, so no reachable accounting is lost.
        let next = count.saturating_add(1);
        self.used = (next << shift) | real;
    }

    /// Absorb one `BN_CTX_end` for a poisoned frame, restoring the frozen real
    /// borrow count when the last poisoned frame unwinds.
    fn unpoison_frame(&mut self) {
        let shift = self.poison_shift();
        let real = self.real_used();
        let count = self.used >> shift;
        if count <= 1 {
            // The last poisoned frame: resume the enclosing frame's real count.
            self.used = real;
        } else {
            self.used = ((count - 1) << shift) | real;
        }
    }
}

/// `BN_CTX_POOL_SIZE` — `crypto/bn/bn_ctx.c:26`: the number of `BIGNUM`s the
/// authority's `BN_CTX_new` puts in the first `BN_POOL_ITEM`. The authority
/// allocates the item, not the slots one at a time, so a context's first pool
/// growth is one allocation; here the pool is a slot *vector* whose per-`get`
/// `push` would otherwise reallocate at 1, 2, 4, 8 slots. Reserving the same
/// number of slots at construction reproduces the authority's one-allocation
/// first growth. The reservation is capacity only: which slots exist, when an
/// object is created, and every value the context hands out are unchanged.
const BN_CTX_POOL_SIZE: usize = 16;

/// A fresh context carrying `libctx`, the way the authority's `BN_CTX_new_ex` does.
fn new_ctx(libctx: *mut c_void) -> *mut BnCtx {
    let mut ctx = BnCtx {
        pool: Vec::new(),
        used: 0,
        marks: Vec::new(),
        mont: core::ptr::null_mut(),
        libctx,
    };
    // Fallible, through the same seam as every other BN allocation: a context
    // that cannot reserve its pool is reported as a failed `BN_CTX_new`, never as
    // an abort. Only the slot vector is reserved: the mark stack's depth is the
    // caller's nesting and there is no authority constant for it, so it keeps its
    // ordinary growth.
    if !crate::bn::alloc::try_reserve(&mut ctx.pool, BN_CTX_POOL_SIZE) {
        return core::ptr::null_mut();
    }
    crate::bn::alloc::try_boxed(ctx).unwrap_or(core::ptr::null_mut())
}

/// `OSSL_LIB_CTX *ossl_bn_get_libctx(BN_CTX *ctx)` — `crypto/bn/bn_ctx.c:243`, declared
/// in `include/crypto/bn.h`.
///
/// A null context answers null, which is the authority's own first line. It is what lets
/// `bnrand` hand the context's library context to `RAND_bytes_ex`.
///
/// # Safety
///
/// `ctx` must be null or a live `BN_CTX` this library allocated.
#[allow(dead_code)] // the landing caller is `bnrand` (`src/bn/rand.rs`)
pub(crate) unsafe fn ossl_bn_get_libctx(ctx: *mut BnCtx) -> *mut c_void {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's contract is that a non-null `ctx` is live.
    unsafe { (*ctx).libctx }
}

/// `BN_CTX *BN_CTX_new(void)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_new() -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(core::ptr::null_mut()))
}

/// `BN_CTX *BN_CTX_new_ex(OSSL_LIB_CTX *libctx)`
///
/// The authority stores `libctx` in the context (`bn_ctx.c:131`) and reads it back with
/// `ossl_bn_get_libctx`, which is what `bnrand` passes to `RAND_bytes_ex`. That is
/// reproduced here. The *selection* half of the obligation -- using the context to pick
/// a provider for the context's operations -- belongs to Phase 6 and is recorded as
/// `OBL-BN-CTX-LIBCTX-SELECTION` rather than claimed as parity.
///
/// The signature is the authority's: **one** parameter. An earlier version of this
/// declaration carried a second `propq` argument the authority does not have, and the
/// prototype court caught it (`forensics/atlas/prototype-court.json`, D65) -- an extra
/// unused parameter is harmless at the call site on this ABI, which is exactly why
/// only a prototype comparison finds it.
///
/// # Safety
///
/// `libctx` must be null or a live `OSSL_LIB_CTX`, and must outlive the returned
/// context the way it does in the authority.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_new_ex(libctx: *mut c_void) -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(libctx))
}

/// `BN_CTX *BN_CTX_secure_new(void)`
///
/// The authority allocates this context's temporaries from the secure heap;
/// `CRYPTO_secure_malloc` exists in Phase 3, but routing each temporary through it
/// is part of the allocator-integration obligation
/// (`OBL-BN-ALLOCATOR`), so this returns a context with the same behaviour and the
/// difference is recorded rather than hidden.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_secure_new() -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(core::ptr::null_mut()))
}

/// `BN_CTX *BN_CTX_secure_new_ex(OSSL_LIB_CTX *libctx)`
///
/// As `BN_CTX_new_ex`, and with the same one-parameter signature the authority
/// declares rather than the two-parameter one an earlier version carried.
///
/// # Safety
///
/// As `BN_CTX_new_ex`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_secure_new_ex(libctx: *mut c_void) -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(libctx))
}

/// `void BN_CTX_free(BN_CTX *c)`
///
/// A null pointer is a no-op.
///
/// # Safety
///
/// `c` must be null or a context this library allocated and has not freed.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_free(c: *mut BnCtx) {
    guard_ffi((), || {
        if c.is_null() {
            return;
        }
        // SAFETY: by this function's `# Safety` section `c` came from
        // `Box::into_raw` here and is not yet freed; the only read of the pointer.
        let ctx = unsafe { Box::from_raw(c) };
        for p in ctx.pool.iter() {
            // SAFETY: every pool entry was produced by `BN_new` and has not been
            // freed, so dropping it here is exactly what is owed.
            unsafe { BN_free(*p) };
        }
        if !ctx.mont.is_null() {
            // SAFETY: as above — the Montgomery slot is a `BN_new` object.
            unsafe { BN_free(ctx.mont) };
        }
    });
}

/// `void BN_CTX_start(BN_CTX *ctx)`
///
/// # Safety
///
/// `ctx` must be null or a live, uniquely-owned context.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_start(ctx: *mut BnCtx) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_ctx(ctx) } {
            let poisoned = c.is_poisoned();
            // Fallible: the authority's `BN_STACK_push` allocates here too. A
            // refusal poisons this frame rather than aborting; the helper has
            // already raised `ERR_R_MALLOC_FAILURE`.
            if !crate::runtime::alloc::try_reserve(&mut c.marks, 1) {
                c.poison_frame();
                return;
            }
            // The recorded mark is always the *real* borrow count, never the
            // poisoned encoding, exactly as the authority pushes its `used` even
            // when `err_stack` is already non-zero.
            let mark = if poisoned { c.real_used() } else { c.used };
            c.marks.push(mark);
        }
    });
}

/// `void BN_CTX_end(BN_CTX *ctx)`
///
/// Gives every temporary taken since the matching `BN_CTX_start` back to the pool.
///
/// # Safety
///
/// As `BN_CTX_start`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_end(ctx: *mut BnCtx) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_ctx(ctx) } {
            if c.is_poisoned() {
                // The matching `BN_CTX_start` could not record a mark; the
                // frame's borrows were refused, so there is nothing to rewind.
                c.unpoison_frame();
            } else if let Some(mark) = c.marks.pop() {
                c.used = mark;
            }
        }
    });
}

/// `BIGNUM *BN_CTX_get(BN_CTX *ctx)`
///
/// Hands out a **cleared** temporary, reusing a pool slot when one is free, which is
/// what the authority does and what callers rely on.
///
/// # Safety
///
/// As `BN_CTX_start`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_get(ctx: *mut BnCtx) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let c = match unsafe { as_mut_ctx(ctx) } {
            Some(c) => c,
            None => return core::ptr::null_mut(),
        };
        // A frame whose `BN_CTX_start` could not record a mark must not borrow a
        // temporary: its matching `BN_CTX_end` has nothing to rewind to. The
        // poisoned state is carried in `used` itself, so a clean context — whose
        // real borrow count is always `<= pool.len() < 2^shift` — can never be
        // mistaken for a poisoned one, and a legitimate frame cannot forge it.
        if c.is_poisoned() {
            return core::ptr::null_mut();
        }
        let p = if c.used < c.pool.len() {
            c.pool[c.used]
        } else {
            // SAFETY: `BN_new` allocates without touching any caller pointer.
            let fresh = unsafe { BN_new() };
            if fresh.is_null() {
                return core::ptr::null_mut();
            }
            // The pool slot and the object are separate allocations: the `Vec`
            // growth must be fallible too, or a pool that cannot grow would abort
            // after the object was already created.
            if !crate::bn::alloc::try_reserve(&mut c.pool, 1) {
                // SAFETY: `fresh` is this call's own object and not yet in the pool.
                unsafe { crate::bn::bignum::BN_free(fresh) };
                return core::ptr::null_mut();
            }
            c.pool.push(fresh);
            fresh
        };
        c.used += 1;
        // SAFETY: `p` is a live object this context owns.
        unsafe {
            crate::bn::bignum::BN_clear(p);
            // `bn_ctx.c:237` also clears the consttime bit a previous frame may have
            // leaked onto a reused pool slot.
            (*p).flags &= !BN_FLG_CONSTTIME;
        }
        p
    })
}

/// The authority's `BN_GENCB`: a callback for the prime-generation loops.
///
/// Opaque in the installed headers, so this layout is ours, but the *discriminator*
/// is the authority's and is observable. `struct bn_gencb_st` carries a `ver` word
/// -- 0 for a freshly allocated object, 1 after `BN_GENCB_set_old`, 2 after
/// `BN_GENCB_set` -- and `BN_GENCB_call` branches on it rather than on which
/// function pointer happens to be set. That distinction is the whole of
/// `gencb.call_without_callback`: a *fresh* object answers `0`, while an object whose
/// old-style registration carried a NULL callback answers `1`, and a candidate that
/// models only "is a callback present" cannot tell those apart.
#[repr(C)]
pub struct BnGencb {
    /// `ver`: 0 unset, 1 old-style, 2 new-style.
    ver: core::ffi::c_uint,
    /// The modern callback, `int (*)(int event, int n, BN_GENCB *cb)` (the union's
    /// `cb_2`, live when `ver == 2`).
    cb: Option<unsafe extern "C" fn(c_int, c_int, *mut BnGencb) -> c_int>,
    /// The deprecated callback, `void (*)(int event, int n, void *arg)` (the
    /// union's `cb_1`, live when `ver == 1`).
    cb_old: Option<unsafe extern "C" fn(c_int, c_int, *mut c_void)>,
    /// The caller's argument.
    arg: *mut c_void,
}

/// Read a `*mut BnGencb` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `BnGencb`.
pub(crate) unsafe fn as_mut_gencb<'a>(p: *mut BnGencb) -> Option<&'a mut BnGencb> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

/// `BN_GENCB *BN_GENCB_new(void)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_new() -> *mut BnGencb {
    guard_ffi(core::ptr::null_mut(), || {
        Box::into_raw(Box::new(BnGencb {
            ver: 0,
            cb: None,
            cb_old: None,
            arg: core::ptr::null_mut(),
        }))
    })
}

/// `void BN_GENCB_free(BN_GENCB *cb)`
///
/// # Safety
///
/// `cb` must be null or an object this library allocated and has not freed.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_free(cb: *mut BnGencb) {
    guard_ffi((), || {
        if cb.is_null() {
            return;
        }
        // SAFETY: by this function's `# Safety` section `cb` came from
        // `Box::into_raw` here and is not yet freed.
        drop(unsafe { Box::from_raw(cb) });
    });
}

/// `void BN_GENCB_set(BN_GENCB *gencb, int (*cb)(int, int, BN_GENCB *), void *arg)`
///
/// # Safety
///
/// `gencb` must be null or a live, uniquely-owned `BnGencb`; `arg` is the caller's
/// and is only ever handed back to `callback`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_set(
    gencb: *mut BnGencb,
    callback: Option<unsafe extern "C" fn(c_int, c_int, *mut BnGencb) -> c_int>,
    arg: *mut c_void,
) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_gencb(gencb) } {
            c.ver = 2;
            c.cb = callback;
            c.cb_old = None;
            c.arg = arg;
        }
    });
}

/// `void BN_GENCB_set_old(BN_GENCB *gencb, void (*cb)(int, int, void *), void *arg)`
///
/// # Safety
///
/// As `BN_GENCB_set`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_set_old(
    gencb: *mut BnGencb,
    callback: Option<unsafe extern "C" fn(c_int, c_int, *mut c_void)>,
    arg: *mut c_void,
) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_gencb(gencb) } {
            c.ver = 1;
            c.cb = None;
            c.cb_old = callback;
            c.arg = arg;
        }
    });
}

/// `int BN_GENCB_call(BN_GENCB *cb, int a, int b)`
///
/// The answer is the authority's own branch on `ver`, not a convenience:
///
/// * NULL `cb` answers `1` -- "no callback means continue".
/// * `ver == 1` (old-style) answers `1`, whether or not a callback is installed;
///   the callback returns void and is invoked for its side effect only.
/// * `ver == 2` (new-style) answers whatever the callback returns.
/// * anything else -- a freshly allocated object, whose `ver` is `0` -- answers
///   `0`. That is what stops a generation loop rather than continuing it.
///
/// # Safety
///
/// `cb` must be null or a live `BnGencb`, and the callback it carries must be safe
/// to call with the arguments this function passes.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_call(cb: *mut BnGencb, a: c_int, b: c_int) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let c = match unsafe { as_ref_gencb(cb) } {
            Some(c) => c,
            None => return 1,
        };
        match c.ver {
            1 => {
                if let Some(f) = c.cb_old {
                    // The deprecated callback returns void; the authority ignores
                    // its result and answers 1.
                    // SAFETY: the caller guarantees the stored callback is safe to
                    // call with these arguments.
                    unsafe { f(a, b, c.arg) };
                }
                1
            }
            2 => match c.cb {
                // SAFETY: as above, with the modern signature.
                Some(f) => unsafe { f(a, b, cb) },
                // The authority calls `cb->cb.cb_2` with no NULL check, so a
                // `BN_GENCB_set(cb, NULL, arg)` makes `BN_GENCB_call` call through
                // a null pointer. Recorded as a safety divergence and not
                // reproduced (docs/SECURITY_DIVERGENCE_POLICY.md); `0` is the
                // answer for "no callback was recognised".
                None => 0,
            },
            // `ver == 0`: freshly allocated, no callback registered at all.
            _ => 0,
        }
    })
}

/// `void *BN_GENCB_get_arg(BN_GENCB *cb)`
///
/// # Safety
///
/// `cb` must be null or a live `BnGencb`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_get_arg(cb: *mut BnGencb) -> *mut c_void {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref_gencb(cb) } {
            Some(c) => c.arg,
            None => core::ptr::null_mut(),
        }
    })
}

/// Read a `*const BnGencb` as a shared reference.
///
/// # Safety
///
/// `p` must be null or point to a live `BnGencb`.
unsafe fn as_ref_gencb<'a>(p: *const BnGencb) -> Option<&'a BnGencb> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live.
        Some(unsafe { &*p })
    }
}

/// `void BN_set_params(int m, int e, int i, int f)` — a deprecated tuning knob the
/// authority ignores entirely. It returns **void**, which the atlas's declaration
/// for it settles; an earlier version of this function returned `int` and would
/// have been wrong at every call site.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_set_params(_m: c_int, _e: c_int, _i: c_int, _f: c_int) {
    guard_ffi((), || {});
}

/// `int BN_get_params(int i)` — as `BN_set_params`; the authority answers `0`.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_get_params(_i: c_int) -> c_int {
    guard_ffi(0, || 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::bignum::{BN_get_flags, BN_set_flags};

    /// `BN_CTX_start`'s mark-stack growth is fallible: a refusal poisons the frame
    /// (so `BN_CTX_get` refuses a temporary) instead of aborting the process.
    /// Mutation: replace `try_reserve(&mut c.marks, 1)` with `c.marks.push(...)`;
    /// the narrow recording below then sees no allocation and its assertion fails.
    #[test]
    fn a_refused_mark_stack_growth_fails_the_frame() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: each context is live for the calls made on it, and every
        // start/end pair below is balanced.
        unsafe {
            // A fresh context's mark stack has zero capacity, so this recording
            // sees exactly the growth `BN_CTX_start` performs and nothing else.
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);
            assert_eq!(
                sites.len(),
                1,
                "BN_CTX_start's mark growth must go through the fallible allocator"
            );

            // Fail that exact allocation: the frame is poisoned and the temporary
            // is refused, and the refusal is already reported by the helper.
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            crate::runtime::err::ERR_clear_error();
            let guard = test_fail::fail_at_site(sites[0]);
            BN_CTX_start(ctx);
            let a = BN_CTX_get(ctx);
            BN_CTX_end(ctx);
            drop(guard);
            assert!(a.is_null(), "an unmarked frame must refuse a temporary");
            assert_eq!(
                crate::runtime::err::ERR_peek_error(),
                (15u64 << 23) | (786688u64 & 0x7f_ffff)
            );
            crate::runtime::err::ERR_clear_error();
            BN_CTX_free(ctx);
        }
    }

    /// `BnCtx` keeps exactly its five pre-F2 fields. The F2 poison is encoded in
    /// the existing `used` counter, not in a new one, so no `#[repr(C)]` body grew.
    /// Mutation: reintroduce an `unmarked_frames: usize` field; the size below
    /// grows by one word and the assertion fails.
    #[test]
    fn bn_ctx_keeps_its_pre_f2_layout() {
        // A `Vec<T>` is three words for every `T`, and a pointer is one, so this is
        // the pre-F2 field set with no padding: pool + used + marks + mont + libctx.
        let expected = 2 * core::mem::size_of::<Vec<usize>>()
            + core::mem::size_of::<usize>()
            + 2 * core::mem::size_of::<*mut c_void>();
        assert_eq!(
            core::mem::size_of::<BnCtx>(),
            expected,
            "BnCtx must keep its pre-F2 size (no poison field)"
        );
    }

    /// The poison a refused `BN_CTX_start` writes lives in the existing `used`
    /// counter, above the real borrow count. Two properties must hold: it is
    /// scoped to the frame that failed (it cannot leak into a later frame), and a
    /// legitimate frame can never forge it (a real count is always `<= pool.len()`,
    /// strictly below the poison range).
    ///
    /// Mutation (leak): make `BN_CTX_end` ignore `is_poisoned()` and always pop a
    /// mark, and make `BN_CTX_get` ignore it. A refused frame then rewinds an
    /// outer mark, so the nested legitimate frame below fails
    /// `!outer.is_null()`/`!inner.is_null()`, and the second `BN_CTX_get` after one
    /// end stops being refused.
    ///
    /// Mutation (forge): choose `poison_shift` one bit too small so the poison
    /// range begins at `pool.len()` rather than above it. A legitimate frame at
    /// `used == pool.len() == 16` is then misread as poisoned and one of the 32
    /// temporaries is wrongly refused.
    #[test]
    fn a_refused_frame_is_scoped_and_cannot_be_forged() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: each context is live for the calls made on it, and every
        // start/end pair below is balanced.
        unsafe {
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);
            let site = sites[0];

            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());

            // Two nested starts both fail the mark growth. The state must count
            // two separate poisoned frames, not one: each end unwinds one, and
            // until both are gone `BN_CTX_get` keeps refusing.
            let guard = test_fail::fail_at_site(site);
            BN_CTX_start(ctx); // refused frame #1
            BN_CTX_start(ctx); // refused frame #2
            assert!(
                BN_CTX_get(ctx).is_null(),
                "a poisoned frame must refuse temporaries"
            );
            BN_CTX_end(ctx); // unwinds #2; #1 is still poisoned
            assert!(
                BN_CTX_get(ctx).is_null(),
                "one end must not clear two poisoned frames"
            );
            BN_CTX_end(ctx); // unwinds #1
            drop(guard);

            // The poison is gone and must not leak: a nested legitimate
            // start/get/end hands out distinct temporaries again.
            BN_CTX_start(ctx);
            let outer = BN_CTX_get(ctx);
            assert!(
                !outer.is_null(),
                "a later legitimate frame must not inherit the poison"
            );
            BN_CTX_start(ctx);
            let inner = BN_CTX_get(ctx);
            assert!(
                !inner.is_null(),
                "a nested legitimate frame must get a slot"
            );
            assert_ne!(inner, outer, "nested frames must not share a temporary");
            BN_CTX_end(ctx);
            BN_CTX_end(ctx);

            // A legitimate frame cannot forge the poison. Take temporaries past
            // power-of-two pool lengths (16, 32): if `used == pool.len()` were ever
            // mistaken for a poisoned value, one of these would be refused.
            BN_CTX_start(ctx);
            for _ in 0..32 {
                assert!(
                    !BN_CTX_get(ctx).is_null(),
                    "a legitimate frame must never look poisoned"
                );
            }
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
        }
    }

    #[test]
    fn ctx_get_clears_a_leaked_consttime_flag() {
        // SAFETY: every pointer is a live object this test owns for the duration of
        // the calls, and every start/end pair is balanced.
        unsafe {
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            BN_CTX_start(ctx);
            let first = BN_CTX_get(ctx);
            assert!(!first.is_null());
            BN_set_flags(first, BN_FLG_CONSTTIME);
            BN_CTX_end(ctx);

            BN_CTX_start(ctx);
            let reused = BN_CTX_get(ctx);
            assert_eq!(reused, first);
            assert_eq!(BN_get_flags(reused, BN_FLG_CONSTTIME), 0);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
        }
    }
}
