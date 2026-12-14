//! `crypto/ec/ec_mult.c` — the wNAF and Montgomery-ladder scalar multiplication, Phase 8.7.
//!
//! Six internals (`ossl_ec_wNAF_mul`, `_precompute_mult`, `_have_precompute_mult`,
//! `ossl_ec_scalar_mul_ladder`, `EC_ec_pre_comp_free`, `_dup`) plus the `ec_pre_comp_new` static
//! and the three `ec_local.h:762-798` `ossl_inline` ladder helpers [`ec_point_ladder_pre`],
//! [`ec_point_ladder_step`] and [`ec_point_ladder_post`]. The plan's §2a names `src/ec/mod.rs`
//! for those three; this module is where the task places them and where their only caller
//! (`ossl_ec_scalar_mul_ladder`) lives.
//!
//! The `ERR_raise` sites are named `err_sites::EC_MULT_<line>`; that stem is not in
//! `gen_err_raise_sites.py`'s `COVERED_FILES` yet.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int};
use core::ptr;
use core::sync::atomic::{fence, AtomicI32, Ordering};

use crate::bn::arith::{add_fixed_width, BN_mul, BN_nnmod};
use crate::bn::bignum::{
    as_mut, as_ref, bn_get_top, bn_wexpand, BN_consttime_swap, BN_copy, BN_is_bit_set,
    BN_is_negative, BN_is_zero, BN_set_flags, BigNum, PublicWidthScalar, StageError,
    BN_FLG_CONSTTIME,
};
use crate::bn::ctx::{BN_CTX_end, BN_CTX_free, BN_CTX_get, BN_CTX_new, BN_CTX_start, BnCtx};
use crate::bn::intern::bn_compute_wNAF;
use crate::crypto_abi::{CRYPTO_free, CRYPTO_malloc, CRYPTO_malloc_array};
use crate::ec::field::ScalarLadderWorkspace;
use crate::ec::lib::{
    ossl_ec_point_blind_coordinates, EC_GROUP_get0_generator, EC_GROUP_get0_order, EC_POINT_add,
    EC_POINT_clear_free, EC_POINT_cmp, EC_POINT_copy, EC_POINT_dbl, EC_POINT_free, EC_POINT_invert,
    EC_POINT_is_at_infinity, EC_POINT_new, EC_POINT_set_to_infinity, EC_pre_comp_free,
};
use crate::ec::mont::ossl_ec_GFp_mont_field_mul;
use crate::ec::p256::{self, FieldDomain, FieldKernel, SelectedFieldKernel};
use crate::ec::smpl::{
    declassify_coordinate, ec_method_field_is_plain, ossl_ec_GFp_mont_ladder_step,
    ossl_ec_GFp_simple_ladder_step, ossl_ec_GFp_simple_ladder_step_workspace,
    stage_coordinate_fixed, stage_point_xz_fixed,
};
use crate::ec::{EcFieldMulFn, EcGroup, EcLadderFn, EcPoint, Pct};
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;

/// The `crypto/ec/ec_mult.c` translation unit, as the allocator reports it. It is a source-tree
/// file, so its `__FILE__` carries the admitted build record's prefix.
const FILE: &core::ffi::CStr = c"../../src/openssl-3.6.4/crypto/ec/ec_mult.c";

/// Test-only control selecting the authority's normalising scalar blinding.
///
/// The ctgrind A/B runs measure both arms from one built test binary: with
/// `CT_EC_LEGACY_SCALAR_BLINDING` set, [`ossl_ec_scalar_mul_ladder`] forms the
/// blinded scalar with `BN_add` + `BN_consttime_swap` (the pre-change path);
/// otherwise it uses the fixed-width entries. `#[cfg(test)]` keeps the switch
/// out of every release artefact.
#[cfg(test)]
pub(crate) mod probe {
    use core::sync::atomic::{AtomicU8, Ordering};

    static LEGACY: AtomicU8 = AtomicU8::new(0);

    pub(crate) fn legacy_scalar_blinding() -> bool {
        match LEGACY.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let on = std::env::var_os("CT_EC_LEGACY_SCALAR_BLINDING").is_some();
                LEGACY.store(if on { 2 } else { 1 }, Ordering::Relaxed);
                on
            }
        }
    }
}

/// `struct ec_pre_comp_st` — `crypto/ec/ec_mult.c:37-48`.
///
/// The generic precomputation [`ossl_ec_wNAF_precompute_mult`] builds and
/// [`ossl_ec_wNAF_mul`] reads. It is `EcPreCompSt` here rather than `EcPreComp` because that
/// name is the anonymous *union* `ec_local.h:276-283` in [`crate::ec`]; the authority's two
/// types are distinct and a collision would rename a landed shape.
#[repr(C)]
pub(crate) struct EcPreCompSt {
    /// `const EC_GROUP *group` — the parent group, borrowed not owned.
    pub(crate) group: *const EcGroup,
    /// `size_t blocksize` — block size for wNAF splitting.
    pub(crate) blocksize: usize,
    /// `size_t numblocks` — maximum number of blocks with precomputation.
    pub(crate) numblocks: usize,
    /// `size_t w` — window size.
    pub(crate) w: usize,
    /// `EC_POINT **points` — precomputed multiples of the generator, terminated by NULL.
    pub(crate) points: *mut *mut EcPoint,
    /// `size_t num` — `numblocks * 2^(w-1)`.
    pub(crate) num: usize,
    /// `CRYPTO_REF_COUNT references` — `_Atomic int` on this profile.
    pub(crate) references: AtomicI32,
}

// SAFETY: (a) `destroy_body` is the authority's `EC_ec_pre_comp_free` member body, releasing
// exactly this precomputation's own points array and the points it holds once (the NULL pivot and
// each release accept the unset state) and never the enclosing block, which `OwnedCtx` releases;
// (b) `EcPreCompSt` is a `#[repr(C)]` record of raw pointers, `usize`s and an `AtomicI32`, so an
// all-zero block is a valid `EcPreCompSt` the body is sound on.
unsafe impl CtxDestroy for EcPreCompSt {
    const FILE: *const c_char = FILE.as_ptr();
    const LINE_ALLOC: c_int = 57;
    const LINE_FREE: c_int = 101;

    /// `EC_ec_pre_comp_free`'s body minus the block release [`OwnedCtx`]'s `Drop` performs: the
    /// points array and the points it holds (`:90-98`). `group` is borrowed and `references` is a
    /// scalar, so neither is released here.
    /// `CtxDestroy::destroy_body` for `EcPreCompSt`: every point in the
    /// NULL-terminated point array, then the array itself.
    ///
    /// # Safety
    /// `ptr` must be a live `EcPreCompSt` this crate allocated and not yet
    /// released; `points` is NULL or this object's own NULL-terminated array of
    /// owned points. Each point and the array are released exactly once, and the
    /// enclosing block is never released here.
    unsafe fn destroy_body(ptr: *mut EcPreCompSt) {
        // SAFETY: `ptr` is a live precomputation per the trait contract; `points` is NULL or this
        // object's own array of owned points, terminated by a NULL pivot.
        unsafe {
            if !(*ptr).points.is_null() {
                let mut pts = (*ptr).points;

                while !(*pts).is_null() {
                    EC_POINT_free(*pts);
                    pts = pts.add(1);
                }
                CRYPTO_free((*ptr).points.cast(), FILE.as_ptr(), 98);
            }
        }
    }
}

/// `static EC_PRE_COMP *ec_pre_comp_new(const EC_GROUP *group)` — `crypto/ec/ec_mult.c:50-70`.
///
/// # Safety
///
/// `group` is null or live; the returned pointer is null or owned by the caller.
unsafe fn ec_pre_comp_new(group: *const EcGroup) -> *mut EcPreCompSt {
    if group.is_null() {
        return ptr::null_mut();
    }

    // A zeroed `EcPreCompSt` (NULL `points`, zero scalars) is the authority's own `OPENSSL_zalloc`
    // state, so `OwnedCtx::zalloc` may validate it.
    let Some(ret) = OwnedCtx::<EcPreCompSt>::zalloc() else {
        return ptr::null_mut();
    };
    let p = ret.as_ptr();
    // SAFETY: `p` is a fresh zeroed block this call owns.
    unsafe {
        (*p).group = group;
        (*p).blocksize = 8; /* default */
        (*p).w = 4; /* default */

        // `if (!CRYPTO_NEW_REF(&ret->references, 1))` — this profile's header arm is the plain
        // store, which cannot fail, so the authority's free-and-answer-NULL limb is unreachable
        // and is not written. `src/dsa/object.rs` records the same reduction.
        (*p).references.store(1, Ordering::Relaxed);
    }
    // `into_raw` hands the caller the C pointer; `EC_ec_pre_comp_free` reclaims it when the last
    // reference goes, so the ownership transfer stays with the authority's refcount discipline.
    ret.into_raw()
}

/// `EC_PRE_COMP *EC_ec_pre_comp_dup(EC_PRE_COMP *pre)` — `crypto/ec/ec_mult.c:72-78`.
///
/// `#[allow(dead_code)]`'s reason: **its readers are `ec_lib.c`'s `EC_GROUP_copy` and the
/// `EC_PRE_COMP` wiring** it owes (`EC_pre_comp_dup`'s two call sites), which land with the
/// keystone rather than with this unit.
///
/// # Safety
///
/// `pre` is null or a live precomputation object; the returned pointer is `pre`.
#[allow(dead_code)] // read by `ec_lib.c`'s `EC_GROUP_copy` and `EC_pre_comp_dup`
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe fn EC_ec_pre_comp_dup(pre: *mut EcPreCompSt) -> *mut EcPreCompSt {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if !pre.is_null() {
            // `CRYPTO_UP_REF` is a relaxed fetch-add. The new count is not readable by this
            // caller, but the authority computes it and so does this.
            let _i = (*pre)
                .references
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
        }
        pre
    }
}

/// `void EC_ec_pre_comp_free(EC_PRE_COMP *pre)` — `crypto/ec/ec_mult.c:80-102`.
///
/// # Safety
///
/// `pre` is null or live, and must not be used again after this call unless a reference remains.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe fn EC_ec_pre_comp_free(pre: *mut EcPreCompSt) {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if pre.is_null() {
            return;
        }

        // `CRYPTO_DOWN_REF(&pre->references, &i)`: release fetch-sub, then the header's
        // conditional acquire fence at zero.
        let i = (*pre)
            .references
            .fetch_sub(1, Ordering::Release)
            .wrapping_sub(1);
        if i == 0 {
            fence(Ordering::Acquire);
        }
        // `REF_PRINT_COUNT` is an `OSSL_TRACE3` omitted with this sentence as its record;
        // `REF_ASSERT_ISNT(i < 0)` is empty under this profile's `NDEBUG`.
        if i > 0 {
            return;
        }

        // `i <= 0` means no reference remains, so this object is owned solely here and its `Drop`
        // runs the authority's own points release (`:98`) followed by the block release at `:101`.
        // SAFETY: `pre` is a live object this module allocated and, having reached zero
        // references, no other owner will release it.
        drop(OwnedCtx::<EcPreCompSt>::from_raw(pre));
    }
}

/// `static ossl_inline int ec_point_ladder_pre(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ec_local.h:762-773`.
///
/// # Safety
///
/// `group` is live; `r`, `s`, `p` are live points; `ctx` is null or live.
pub(crate) unsafe fn ec_point_ladder_pre(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if let Some(ladder_pre) = (*(*group).meth).ladder_pre {
            return ladder_pre(group, r, s, p, ctx);
        }

        if EC_POINT_copy(s, p) == 0 || EC_POINT_dbl(group, r, s, ctx) == 0 {
            return 0;
        }

        1
    }
}

/// `static ossl_inline int ec_point_ladder_step(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ec_local.h:775-786`.
///
/// # Safety
///
/// As [`ec_point_ladder_pre`]'s contract.
pub(crate) unsafe fn ec_point_ladder_step(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if let Some(ladder_step) = (*(*group).meth).ladder_step {
            return ladder_step(group, r, s, p, ctx);
        }

        if EC_POINT_add(group, s, r, s, ctx) == 0 || EC_POINT_dbl(group, r, r, ctx) == 0 {
            return 0;
        }

        1
    }
}

/// `static ossl_inline int ec_point_ladder_post(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ec_local.h:788-798`.
///
/// # Safety
///
/// As [`ec_point_ladder_pre`]'s contract.
pub(crate) unsafe fn ec_point_ladder_post(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if let Some(ladder_post) = (*(*group).meth).ladder_post {
            return ladder_post(group, r, s, p, ctx);
        }

        1
    }
}

/// `EC_POINT_BN_set_flags(P, flags)` — `crypto/ec/ec_mult.c:104-109`.
///
/// `p` is a live point; its three coordinates are borrowed through it.
fn ec_point_bn_set_flags(p: &mut EcPoint, flags: c_int) {
    // SAFETY: a live `EcPoint`'s coordinate slots are NULL or live `BIGNUM`s it
    // owns; `BN_set_flags` accepts a null slot unchanged.
    unsafe {
        BN_set_flags(p.x, flags);
        BN_set_flags(p.y, flags);
        BN_set_flags(p.z, flags);
    }
}

/// `EC_POINT_CSWAP(c, a, b, w, t)` — `crypto/ec/ec_mult.c:279-287`.
///
/// Both points' coordinates are conditionally swapped, and the two `Z_is_one` flags are
/// exchanged exactly when the flags differ and the condition is set; the answer is that
/// difference, which the authority stores in `t` and drops.
///
/// `a` and `b` are live, distinct points; each is borrowed exclusively through this
/// call, so no conflicting reference can reach the same point.
fn ec_point_cswap(c: c_int, a: &mut EcPoint, b: &mut EcPoint, w: c_int) -> c_int {
    // SAFETY: the two points are distinct, so their coordinate slots do not
    // overlap; each slot is NULL or a live `BIGNUM` and `BN_consttime_swap`
    // accepts the unset state.
    unsafe {
        BN_consttime_swap(c as core::ffi::c_ulong, a.x, b.x, w);
        BN_consttime_swap(c as core::ffi::c_ulong, a.y, b.y, w);
        BN_consttime_swap(c as core::ffi::c_ulong, a.z, b.z, w);
        let t = (a.z_is_one ^ b.z_is_one) & c;
        a.z_is_one ^= t;
        b.z_is_one ^= t;
        t
    }
}

/// Exchange two equal-length limb magnitudes under an all-ones/all-zeros mask.
///
/// This is the branch-free primitive behind [`ec_point_cswap_fixed`]: a zero mask
/// leaves both slices untouched, an all-ones mask swaps them, and every limb is
/// visited regardless. The search for a mask error is the negative control in
/// this module's tests.
fn swap_limbs_masked(x: &mut [u64], y: &mut [u64], mask: u64) {
    debug_assert_eq!(x.len(), y.len());
    for (a, b) in x.iter_mut().zip(y.iter_mut()) {
        let t = (*a ^ *b) & mask;
        *a ^= t;
        *b ^= t;
    }
}

/// `EC_POINT_CSWAP` over the ladder's fixed-width X/Z state.
///
/// The public [`BN_consttime_swap`] normalises both magnitudes after every swap,
/// which would reintroduce a secret-derived length on the next step's product.
/// The ladder's coordinates are held at exactly `width = group->field.d.len()`
/// limbs, so this swaps that public count of limbs with a mask and leaves the
/// length at `width`. `Y` is not swapped: the Montgomery step neither reads nor
/// writes it, and `ladder_post` recomputes `r->Y` (the same observational
/// equivalence the P-256 engine documents). The `Z_is_one` flags are exchanged
/// exactly as the authority's macro does.
///
/// Answers 1 when both X/Z magnitudes were at `width` and the swap ran, 0 when a
/// coordinate is not at the ladder's fixed width (a caller bug the driver reports
/// as a ladder failure rather than silently skipping the swap).
///
/// # Safety
///
/// `a` and `b` are live, distinct points; each X/Z coordinate is a live
/// `BIGNUM` whose magnitude is exactly `width` limbs; `width` is the modulus'
/// public limb count.
unsafe fn ec_point_cswap_fixed(c: c_int, a: &mut EcPoint, b: &mut EcPoint, width: usize) -> c_int {
    let mask = (c as u64).wrapping_neg();
    // SAFETY: the two points are distinct, so their coordinate slots do not
    // overlap; every slot is a live `BIGNUM` at `width` limbs per the contract.
    unsafe {
        for (x, y) in [(a.x, b.x), (a.z, b.z)] {
            let (Some(x), Some(y)) = (as_mut(x), as_mut(y)) else {
                return 0;
            };
            if x.d.len() != width || y.d.len() != width {
                return 0;
            }
            swap_limbs_masked(&mut x.d, &mut y.d, mask);
        }
    }
    let t = (a.z_is_one ^ b.z_is_one) & c;
    a.z_is_one ^= t;
    b.z_is_one ^= t;
    1
}

/// Exchange the ladder's two blinded scalars under a mask at the public scalar
/// width, without the normalising trim [`BN_consttime_swap`] performs.
///
/// The authority's public swap is unchanged. The ladder cannot use it here: its
/// `limbs::normalise` turns the selected scalar's limb count back into a
/// function of the secret value, which the next `BN_is_bit_set` consumes. Both
/// operands are held at exactly `width` limbs by [`add_fixed_width`], so this
/// visits that public count and leaves the length there; the value is what the
/// authority's swap selects.
///
/// Answers 1 when both magnitudes were at `width` and the swap ran, 0 otherwise
/// (a caller bug the driver reports as a ladder failure).
///
/// # Safety
///
/// `a` and `b` are live, distinct `BIGNUM`s whose magnitudes are exactly
/// `width` limbs; `width` is the scalar's public width.
fn scalar_cswap_fixed(c: c_int, a: *mut BigNum, b: *mut BigNum, width: usize) -> bool {
    let mask = (c as u64).wrapping_neg();
    // SAFETY: `a` and `b` are live and distinct per this function's contract.
    unsafe {
        let (Some(x), Some(y)) = (as_mut(a), as_mut(b)) else {
            return false;
        };
        if x.d.len() != width || y.d.len() != width {
            return false;
        }
        swap_limbs_masked(&mut x.d, &mut y.d, mask);
        let t = ((x.neg as u64) ^ (y.neg as u64)) & mask;
        x.neg = ((x.neg as u64) ^ t) as c_int;
        y.neg = ((y.neg as u64) ^ t) as c_int;
        true
    }
}

/// `int ossl_ec_scalar_mul_ladder(const EC_GROUP *group, EC_POINT *r, const BIGNUM *scalar,
/// const EC_POINT *point, BN_CTX *ctx)` — `crypto/ec/ec_mult.c:140-380`.
///
/// # Safety
///
/// `group` is live with a non-zero order and cofactor; `r` is live; `scalar` is live; `point` is
/// null or live; `ctx` is a live context.
pub(crate) unsafe extern "C" fn ossl_ec_scalar_mul_ladder(
    group: *const EcGroup,
    r: *mut EcPoint,
    scalar: *const BigNum,
    point: *const EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        /* early exit if the input point is the point at infinity */
        if !point.is_null() && EC_POINT_is_at_infinity(group, point) != 0 {
            return EC_POINT_set_to_infinity(group, r);
        }

        if BN_is_zero((*group).order) != 0 {
            raise_site(&err_sites::EC_MULT_157);
            return 0;
        }
        if BN_is_zero((*group).cofactor) != 0 {
            raise_site(&err_sites::EC_MULT_161);
            return 0;
        }

        BN_CTX_start(ctx);

        let p = EC_POINT_new(group);
        let s = EC_POINT_new(group);
        if p.is_null() || s.is_null() {
            raise_site(&err_sites::EC_MULT_169);
            EC_POINT_free(p);
            EC_POINT_clear_free(s);
            BN_CTX_end(ctx);
            return ret;
        }

        'err: {
            if point.is_null() {
                if EC_POINT_copy(p, (*group).generator) == 0 {
                    raise_site(&err_sites::EC_MULT_175);
                    break 'err;
                }
            } else if EC_POINT_copy(p, point) == 0 {
                raise_site(&err_sites::EC_MULT_180);
                break 'err;
            }

            ec_point_bn_set_flags(&mut *p, BN_FLG_CONSTTIME);
            ec_point_bn_set_flags(&mut *r, BN_FLG_CONSTTIME);
            ec_point_bn_set_flags(&mut *s, BN_FLG_CONSTTIME);

            let cardinality = BN_CTX_get(ctx);
            let lambda = BN_CTX_get(ctx);
            let k = BN_CTX_get(ctx);
            if k.is_null() {
                raise_site(&err_sites::EC_MULT_193);
                break 'err;
            }

            if BN_mul(cardinality, (*group).order, (*group).cofactor, ctx) == 0 {
                raise_site(&err_sites::EC_MULT_198);
                break 'err;
            }

            /*
             * Group cardinalities are often on a word boundary.
             * So when we pad the scalar, some timing diff might
             * pop if it needs to be expanded due to carries.
             * So expand ahead of time.
             */
            let cardinality_bits = crate::bn::bignum::BN_num_bits(cardinality);
            let mut group_top = bn_get_top(cardinality);
            if bn_wexpand(k, group_top + 2).is_null() || bn_wexpand(lambda, group_top + 2).is_null()
            {
                raise_site(&err_sites::EC_MULT_212);
                break 'err;
            }

            // The blinded scalar and its alternative are held at the width the
            // authority reserved with `bn_wexpand(.., group_top + 2)`.
            let scalar_width = usize::try_from(group_top).unwrap_or(0) + 2;

            // CT-EC-PUBLIC-WIDTH-SCALAR: construct the ladder input at the public
            // scalar width in one step, here at admission. The constructor reads
            // the caller's stored length exactly once (the copy count) and then
            // stores the value in storage whose length word is `scalar_width`, so
            // the setup guard below, the blinding and every per-bit read see
            // public geometry rather than a value-derived length. The value and
            // sign are unchanged. A scalar wider than the width takes the
            // authority's variable-time reduction first and is then staged the
            // same way.
            //
            // SAFETY: `scalar` is live per this function's `# Safety` section.
            let Some(src) = as_ref(scalar) else {
                raise_site(&err_sites::EC_MULT_217);
                break 'err;
            };
            let staged = match PublicWidthScalar::from_bn(src, scalar_width) {
                Ok(scalar) => scalar,
                Err(StageError::TooWide) => {
                    /*-
                     * this is an unusual input, and we don't guarantee
                     * constant-timeness
                     */
                    if BN_copy(k, scalar).is_null() {
                        raise_site(&err_sites::EC_MULT_217);
                        break 'err;
                    }
                    if BN_nnmod(k, k, cardinality, ctx) == 0 {
                        raise_site(&err_sites::EC_MULT_229);
                        break 'err;
                    }
                    // SAFETY: `k` is the live slot this frame owns.
                    let Some(reduced) = as_ref(k) else {
                        raise_site(&err_sites::EC_MULT_212);
                        break 'err;
                    };
                    match PublicWidthScalar::from_bn(reduced, scalar_width) {
                        Ok(scalar) => scalar,
                        Err(_) => {
                            raise_site(&err_sites::EC_MULT_212);
                            break 'err;
                        }
                    }
                }
                Err(StageError::Refused) => {
                    raise_site(&err_sites::EC_MULT_212);
                    break 'err;
                }
            };
            // SAFETY: `k` was checked non-null above and is this frame's slot.
            let Some(dst) = as_mut(k) else {
                raise_site(&err_sites::EC_MULT_212);
                break 'err;
            };
            staged.install(dst);
            BN_set_flags(k, BN_FLG_CONSTTIME);

            // CT-EC-NONCE-LENGTH: `BN_num_bits(k)` scans down to the top non-zero limb
            // (`rposition`), re-reading the same value-derived length the admission
            // constructor just normalised away. The constant-time form visits every limb
            // under a mask, so the same 2^-9 top-limb event is not observable here.
            if crate::bn::bignum::bn_num_bits_consttime(k) > cardinality_bits
                || BN_is_negative(k) != 0
            {
                /*-
                 * this is an unusual input, and we don't guarantee
                 * constant-timeness
                 */
                if BN_nnmod(k, k, cardinality, ctx) == 0 {
                    raise_site(&err_sites::EC_MULT_229);
                    break 'err;
                }
                // `BN_nnmod`'s normalising store trimmed the reduced value back
                // to its own limb count; re-stage it at the public width through
                // the same admission constructor. The reduced value is below
                // `cardinality`, so it fits.
                // SAFETY: `k` is the live slot this frame owns.
                let Some(reduced) = as_ref(k) else {
                    raise_site(&err_sites::EC_MULT_212);
                    break 'err;
                };
                let restaged = match PublicWidthScalar::from_bn(reduced, scalar_width) {
                    Ok(scalar) => scalar,
                    Err(_) => {
                        raise_site(&err_sites::EC_MULT_212);
                        break 'err;
                    }
                };
                // SAFETY: as above.
                let Some(dst) = as_mut(k) else {
                    raise_site(&err_sites::EC_MULT_212);
                    break 'err;
                };
                restaged.install(dst);
                BN_set_flags(k, BN_FLG_CONSTTIME);
            }
            #[cfg(test)]
            let legacy_blinding = probe::legacy_scalar_blinding();
            #[cfg(not(test))]
            let legacy_blinding = false;
            /*
             * lambda := scalar + cardinality
             * k := scalar + 2*cardinality
             *
             * The fixed arm forms both at the public scalar width and keeps that
             * width through the selection swap. `BN_add`'s normalising store and
             * `BN_consttime_swap`'s trim each made `k.d.len()` a function of the
             * secret scalar, which the per-bit `BN_is_bit_set` below read; the
             * fixed entries leave the length at the public geometry. The value is
             * unchanged. The test-only legacy arm reproduces the pre-change path
             * in the same binary for the ctgrind A/B.
             */
            if legacy_blinding {
                if crate::bn::arith::BN_add(lambda, k, cardinality) == 0 {
                    raise_site(&err_sites::EC_MULT_235);
                    break 'err;
                }
                BN_set_flags(lambda, BN_FLG_CONSTTIME);
                if crate::bn::arith::BN_add(k, lambda, cardinality) == 0 {
                    raise_site(&err_sites::EC_MULT_240);
                    break 'err;
                }
                let kbit = BN_is_bit_set(lambda, cardinality_bits);
                BN_consttime_swap(kbit as core::ffi::c_ulong, k, lambda, group_top + 2);
            } else {
                if !add_fixed_width(lambda, k, cardinality, scalar_width) {
                    raise_site(&err_sites::EC_MULT_235);
                    break 'err;
                }
                BN_set_flags(lambda, BN_FLG_CONSTTIME);
                if !add_fixed_width(k, lambda, cardinality, scalar_width) {
                    raise_site(&err_sites::EC_MULT_240);
                    break 'err;
                }
                let kbit = BN_is_bit_set(lambda, cardinality_bits);
                if !scalar_cswap_fixed(kbit, k, lambda, scalar_width) {
                    raise_site(&err_sites::EC_MULT_240);
                    break 'err;
                }
            }

            group_top = bn_get_top((*group).field);
            if bn_wexpand((*s).x, group_top).is_null()
                || bn_wexpand((*s).y, group_top).is_null()
                || bn_wexpand((*s).z, group_top).is_null()
                || bn_wexpand((*r).x, group_top).is_null()
                || bn_wexpand((*r).y, group_top).is_null()
                || bn_wexpand((*r).z, group_top).is_null()
                || bn_wexpand((*p).x, group_top).is_null()
                || bn_wexpand((*p).y, group_top).is_null()
                || bn_wexpand((*p).z, group_top).is_null()
            {
                raise_site(&err_sites::EC_MULT_260);
                break 'err;
            }

            /* ensure input point is in affine coords for ladder step efficiency */
            if (*p).z_is_one == 0 {
                match (*(*group).meth).make_affine {
                    Some(make_affine) => {
                        if make_affine(group, p, ctx) == 0 {
                            raise_site(&err_sites::EC_MULT_266);
                            break 'err;
                        }
                    }
                    None => {
                        raise_site(&err_sites::EC_MULT_266);
                        break 'err;
                    }
                }
            }

            // The plain-field ladder methods this file can serve fixed-width: P-256
            // takes the §3.2 engine (PFP-2), every other plain width takes the
            // generic workspace (T29). Both are gated on the same plainness and
            // step-identity predicates as before.
            let meth = (*group).meth;
            let plain_ladder = !meth.is_null()
                && ec_method_field_is_plain(&*meth)
                && (*meth).ladder_step.is_some_and(|step| {
                    core::ptr::fn_addr_eq(step, ossl_ec_GFp_simple_ladder_step as EcLadderFn)
                });
            // The Montgomery method installs the same ladder step but keeps its
            // coordinates encoded. Only the curves whose reduction context and
            // curve identity are admitted (P-384, P-521, SM2) take the fixed-width
            // form; every other Montgomery curve keeps the authority's normalising
            // step.
            let mont_ladder = !meth.is_null()
                && (*meth).field_mul.is_some_and(|f| {
                    core::ptr::fn_addr_eq(f, ossl_ec_GFp_mont_field_mul as EcFieldMulFn)
                })
                && (*meth).ladder_step.is_some_and(|step| {
                    core::ptr::fn_addr_eq(step, ossl_ec_GFp_simple_ladder_step as EcLadderFn)
                })
                && (crate::ec::p384::admits(&*group)
                    || crate::ec::p521::admits(&*group)
                    || crate::ec::sm2::admits(&*group));
            let is_p256 = (*(*group).field).d.as_slice() == p256::FIELD_MODULUS.as_slice();
            // Kernel selection happens once, here, from the public modulus identity
            // and the CPU capability bits. No operation below consults a value.
            let mut p256_kernel = if plain_ladder && is_p256 {
                Some(p256::select_field_kernel())
            } else {
                None
            };
            let mut ladder_ws = if plain_ladder && !is_p256 {
                match ScalarLadderWorkspace::new(
                    &(*(*group).field).d,
                    &(*(*group).a).d,
                    &(*(*group).b).d,
                    &(*(*p).x).d,
                ) {
                    Some(ws) => Some(ws),
                    None => {
                        raise_site(&err_sites::EC_MULT_353);
                        break 'err;
                    }
                }
            } else {
                None
            };

            /* Initialize the Montgomery ladder */
            if ec_point_ladder_pre(group, r, s, p, ctx) == 0 {
                raise_site(&err_sites::EC_MULT_272);
                break 'err;
            }

            // Enter the fixed-width state once, at the ladder's boundary: the
            // four secret-produced coordinates and the loop-invariant input X are
            // zero-extended to the modulus' public limb count. Every step then
            // reads and writes that width; `ladder_post` normalises `r` again.
            let mont_width = usize::try_from(group_top).unwrap_or(0);
            if mont_ladder
                && (!stage_point_xz_fixed(r, mont_width)
                    || !stage_point_xz_fixed(s, mont_width)
                    || !stage_coordinate_fixed((*p).x, mont_width))
            {
                raise_site(&err_sites::EC_MULT_272);
                break 'err;
            }

            /* top bit is a 1, in a fixed pos */

            /*-
             * The ladder step, with branches, is
             *
             * k[i] == 0: S = add(R, S), R = dbl(R)
             * k[i] == 1: R = add(S, R), S = dbl(S)
             *
             * Swapping R, S conditionally on k[i] leaves you with state
             *
             * k[i] == 0: T, U = R, S
             * k[i] == 1: T, U = S, R
             *
             * Then perform the ECC ops.
             *
             * U = add(T, U)
             * T = dbl(T)
             *
             * Which leaves you with state
             *
             * k[i] == 0: U = add(R, S), T = dbl(R)
             * k[i] == 1: U = add(S, R), T = dbl(S)
             *
             * Swapping T, U conditionally on k[i] leaves you with state
             *
             * k[i] == 0: R, S = T, U
             * k[i] == 1: R, S = U, T
             *
             * Which leaves you with state
             *
             * k[i] == 0: S = add(R, S), R = dbl(R)
             * k[i] == 1: R = add(S, R), S = dbl(S)
             *
             * So we get the same logic, but instead of a branch it's a
             * conditional swap, followed by ECC ops, then another conditional swap.
             *
             * Optimization: The end of iteration i and start of i-1 looks like
             *
             * ...
             * CSWAP(k[i], R, S)
             * ECC
             * CSWAP(k[i], R, S)
             * (next iteration)
             * CSWAP(k[i-1], R, S)
             * ECC
             * CSWAP(k[i-1], R, S)
             * ...
             *
             * So instead of two contiguous swaps, you can merge the condition
             * bits and do a single swap.
             *
             * k[i]   k[i-1]    Outcome
             * 0      0         No Swap
             * 0      1         Swap
             * 1      0         Swap
             * 1      1         No Swap
             *
             * This is XOR. pbit tracks the previous bit of k.
             */

            let ladder_ok = match p256_kernel.take() {
                Some(SelectedFieldKernel::Arch(kernel)) => {
                    p256_ladder_run(kernel, group, r, s, p, k, cardinality_bits)
                }
                Some(SelectedFieldKernel::Solinas(kernel)) => {
                    p256_ladder_run(kernel, group, r, s, p, k, cardinality_bits)
                }
                Some(SelectedFieldKernel::Mont(kernel)) => {
                    p256_ladder_run(kernel, group, r, s, p, k, cardinality_bits)
                }
                None => {
                    let mut pbit = 1;
                    let mut i = cardinality_bits - 1;
                    let mut ok = 1;
                    while i >= 0 {
                        let kbit = BN_is_bit_set(k, i) ^ pbit;
                        if mont_ladder {
                            if ec_point_cswap_fixed(kbit, &mut *r, &mut *s, mont_width) == 0 {
                                ok = 0;
                                break;
                            }
                        } else {
                            let _z_is_one = ec_point_cswap(kbit, &mut *r, &mut *s, group_top);
                        }

                        /* Perform a single step of the Montgomery ladder */
                        let stepped = if mont_ladder {
                            ossl_ec_GFp_mont_ladder_step(group, r, s, p, ctx)
                        } else {
                            match ladder_ws.as_mut() {
                                Some(ws) => {
                                    ossl_ec_GFp_simple_ladder_step_workspace(group, r, s, ws)
                                }
                                None => ec_point_ladder_step(group, r, s, p, ctx),
                            }
                        };
                        if stepped == 0 {
                            ok = 0;
                            break;
                        }
                        /*
                         * pbit logic merges this cswap with that of the
                         * next iteration
                         */
                        pbit ^= kbit;
                        i -= 1;
                    }
                    if ok != 0 {
                        /* one final cswap to move the right value into r */
                        if mont_ladder {
                            ok = ec_point_cswap_fixed(pbit, &mut *r, &mut *s, mont_width);
                        } else {
                            let _z_is_one = ec_point_cswap(pbit, &mut *r, &mut *s, group_top);
                        }
                    }
                    ok
                }
            };
            if ladder_ok == 0 {
                raise_site(&err_sites::EC_MULT_353);
                break 'err;
            }

            /* Finalize ladder (and recover full point coordinates) */
            if ec_point_ladder_post(group, r, s, p, ctx) == 0 {
                raise_site(&err_sites::EC_MULT_368);
                break 'err;
            }

            ret = 1;
        }

        EC_POINT_free(p);
        EC_POINT_clear_free(s);
        BN_CTX_end(ctx);
    }
    ret
}

/// Run the whole P-256 ladder inside the fixed-width engine and write the four
/// coordinates back once.
///
/// The loop is the driver's: the same scalar bits, the same merged conditional
/// swap, the same number of iterations. `ladder_pre` has already produced `r`
/// and `s`; from the staging call until the single write-back the workspace is
/// the live state. The authority's `EC_POINT_CSWAP` also exchanges the `Y`
/// coordinates, but the plain step neither reads nor writes them and
/// `ladder_post` recomputes `r->Y`, so the engine moves only the X/Z pairs — an
/// observational equivalence stated here rather than assumed.
///
/// # Safety
///
/// `group` is live with a live `a`, `b` and `field`; `r` and `s` are distinct
/// live points whose X/Z are live `BIGNUM`s; `p` is the affine input with a live
/// `X`; `scalar` is the const-time scalar the caller padded; `cardinality_bits`
/// is the public bit count the caller computed. The modulus is P-256's, which
/// the caller checked before selecting a kernel.
unsafe fn p256_ladder_run<K: FieldKernel<FieldDomain>>(
    kernel: K,
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *const EcPoint,
    scalar: *const BigNum,
    cardinality_bits: c_int,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for
    // every pointer below, and every coordinate read is a live `BIGNUM`.
    unsafe {
        let Some(ca) = p256::limbs_from_slice(&(*(*group).a).d) else {
            return 0;
        };
        let Some(cb) = p256::limbs_from_slice(&(*(*group).b).d) else {
            return 0;
        };
        let Some(px) = p256::limbs_from_slice(&(*(*p).x).d) else {
            return 0;
        };
        let Some(rx) = p256::limbs_from_slice(&(*(*r).x).d) else {
            return 0;
        };
        let Some(rz) = p256::limbs_from_slice(&(*(*r).z).d) else {
            return 0;
        };
        let Some(sx) = p256::limbs_from_slice(&(*(*s).x).d) else {
            return 0;
        };
        let Some(sz) = p256::limbs_from_slice(&(*(*s).z).d) else {
            return 0;
        };

        let mut ladder = p256::P256Ladder::new(kernel, &ca, &cb, &px);
        ladder.load(&rx, &rz, &sx, &sz);

        let mut r_z_is_one = (*r).z_is_one;
        let mut s_z_is_one = (*s).z_is_one;
        let mut pbit = 1;
        let mut i = cardinality_bits - 1;
        while i >= 0 {
            let kbit = BN_is_bit_set(scalar, i) ^ pbit;
            ladder.cswap(kbit as u64);
            let exchanged = (r_z_is_one ^ s_z_is_one) & kbit;
            r_z_is_one ^= exchanged;
            s_z_is_one ^= exchanged;
            ladder.step();
            pbit ^= kbit;
            i -= 1;
        }
        ladder.cswap(pbit as u64);
        let exchanged = (r_z_is_one ^ s_z_is_one) & pbit;
        r_z_is_one ^= exchanged;
        s_z_is_one ^= exchanged;
        (*r).z_is_one = r_z_is_one;
        (*s).z_is_one = s_z_is_one;

        // PFP-20: the engine's fixed-width coordinates leave the secret domain
        // only here, through the typed declassification boundary. The trim that
        // produces the exported `BIGNUM` representation is branchless.
        let rx = ladder.rx_canonical();
        let rz = ladder.rz_canonical();
        let sx = ladder.sx_canonical();
        let sz = ladder.sz_canonical();
        let stored = declassify_coordinate(&mut *(*r).x, &rx)
            && declassify_coordinate(&mut *(*r).z, &rz)
            && declassify_coordinate(&mut *(*s).x, &sx)
            && declassify_coordinate(&mut *(*s).z, &sz);
        c_int::from(stored)
    }
}

/// `EC_window_bits_for_scalar_size(b)` — `crypto/ec/ec_mult.c:389-394`.
///
/// The authority's `#define`, expanded at its two call sites.
fn ec_window_bits_for_scalar_size(b: usize) -> usize {
    if b >= 2000 {
        6
    } else if b >= 800 {
        5
    } else if b >= 300 {
        4
    } else if b >= 70 {
        3
    } else if b >= 20 {
        2
    } else {
        1
    }
}

/// `int ossl_ec_wNAF_mul(const EC_GROUP *group, EC_POINT *r, const BIGNUM *scalar, size_t num,
/// const EC_POINT *points[], const BIGNUM *scalars[], BN_CTX *ctx)` —
/// `crypto/ec/ec_mult.c:403-794`.
///
/// # Safety
///
/// `group` is live; `r` is live; `scalar` is null or live; `points` and `scalars` each hold `num`
/// live entries; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_wNAF_mul(
    group: *const EcGroup,
    r: *mut EcPoint,
    scalar: *const BigNum,
    num: usize,
    points: *mut *const EcPoint,
    scalars: *mut *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut generator: *const EcPoint = ptr::null();
    let mut tmp: *mut EcPoint = ptr::null_mut();
    let mut totalnum: usize;
    let mut blocksize: usize = 0;
    let mut numblocks: usize = 0;
    let mut pre_points_per_block: usize = 0;
    let wsize: *mut usize;
    let wnaf: *mut *mut c_char;
    let wnaf_len: *mut usize;
    let mut max_len: usize = 0;
    let mut num_val: usize;
    let mut val: *mut *mut EcPoint = ptr::null_mut();
    let val_sub: *mut *mut *mut EcPoint;
    let mut pre_comp: *mut EcPreCompSt = ptr::null_mut();
    let mut num_scalar = 0;
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if BN_is_zero((*group).order) == 0 && BN_is_zero((*group).cofactor) == 0 {
            /*-
             * Handle the common cases where the scalar is secret, enforcing a
             * scalar multiplication implementation based on a Montgomery ladder,
             * with various timing attack defenses.
             */
            if scalar != (*group).order && !scalar.is_null() && num == 0 {
                /*-
                 * In this case we want to compute scalar * GeneratorPoint: this
                 * codepath is reached most prominently by (ephemeral) key
                 * generation of EC cryptosystems (i.e. ECDSA keygen and sign setup,
                 * ECDH keygen/first half), where the scalar is always secret. This
                 * is why we ignore if BN_FLG_CONSTTIME is actually set and we
                 * always call the ladder version.
                 *
                 * PFP-3: when — and only when — the group is the standard P-256
                 * group and its generator is the tracked one, the precomputed
                 * fixed-base comb runs instead. Every other generator, curve and
                 * method is refused by `admits` and keeps the ladder below.
                 */
                if let Some(ret) = p256::fixed_base::try_fixed_base_mul(&*group, r, &*scalar) {
                    return ret;
                }
                return ossl_ec_scalar_mul_ladder(group, r, scalar, ptr::null(), ctx);
            }
            if scalar.is_null() && num == 1 && *scalars != (*group).order {
                /*-
                 * In this case we want to compute scalar * VariablePoint: this
                 * codepath is reached most prominently by the second half of ECDH,
                 * where the secret scalar is multiplied by the peer's public point.
                 * To protect the secret scalar, we ignore if BN_FLG_CONSTTIME is
                 * actually set and we always call the ladder version.
                 */
                return ossl_ec_scalar_mul_ladder(group, r, *scalars, *points, ctx);
            }
            /*
             * PFP-3 double-scalar arm: `g_scalar·G + p_scalar·Q`. This branch is
             * selected by *shape* alone, so it cannot establish that the scalars
             * are public — `EC_POINT_mul` is a general entry point and a secret
             * scalar can reach this shape. `try_double_scalar_mul` therefore runs
             * the generic (secret-class) field arm and never the fused kernel.
             * ECDSA verification, whose operands *are* public, deliberately does
             * not come through here: it calls
             * `p256::fixed_base::try_verify_double_scalar_mul` directly. Every
             * other group, a point off the curve, the point at infinity or a
             * non-canonical scalar returns `None` and falls through to the
             * unchanged generic body below.
             */
            if !scalar.is_null() && num == 1 && !points.is_null() && !scalars.is_null() {
                let point = *points;
                let p_scalar = *scalars;
                if !point.is_null() && !p_scalar.is_null() {
                    if let Some(ret) = p256::fixed_base::try_double_scalar_mul(
                        &*group, r, &*scalar, &*point, &*p_scalar, ctx,
                    ) {
                        return ret;
                    }
                }
            }
        }

        if !scalar.is_null() {
            generator = EC_GROUP_get0_generator(group);
            if generator.is_null() {
                raise_site(&err_sites::EC_MULT_464);
                return ret;
            }

            /* look if we can use precomputed multiples of generator */

            let pre = (*group).pre_comp.ec.cast::<EcPreCompSt>();
            if !pre.is_null()
                && (*pre).numblocks != 0
                && EC_POINT_cmp(group, generator, *(*pre).points, ctx) == 0
            {
                pre_comp = pre;
                blocksize = (*pre_comp).blocksize;

                /*
                 * determine maximum number of blocks that wNAF splitting may
                 * yield (NB: maximum wNAF length is bit length plus one)
                 */
                numblocks = (crate::bn::bignum::BN_num_bits(scalar) as usize) / blocksize + 1;

                /*
                 * we cannot use more blocks than we have precomputation for
                 */
                if numblocks > (*pre_comp).numblocks {
                    numblocks = (*pre_comp).numblocks;
                }

                pre_points_per_block = 1usize << ((*pre_comp).w - 1);

                /* check that pre_comp looks sane */
                if (*pre_comp).num != (*pre_comp).numblocks * pre_points_per_block {
                    raise_site(&err_sites::EC_MULT_491);
                    return ret;
                }
            } else {
                /* can't use precomputation */
                pre_comp = ptr::null_mut();
                numblocks = 1;
                num_scalar = 1; /* treat 'scalar' like 'num'-th element of 'scalars' */
            }
        }

        totalnum = num + numblocks;

        wsize = CRYPTO_malloc_array(totalnum, core::mem::size_of::<usize>(), FILE.as_ptr(), 505)
            .cast::<usize>();
        wnaf_len = CRYPTO_malloc_array(totalnum, core::mem::size_of::<usize>(), FILE.as_ptr(), 506)
            .cast::<usize>();
        /* include space for pivot */
        wnaf = CRYPTO_malloc_array(
            totalnum + 1,
            core::mem::size_of::<*mut c_char>(),
            FILE.as_ptr(),
            508,
        )
        .cast::<*mut c_char>();
        val_sub = CRYPTO_malloc_array(
            totalnum,
            core::mem::size_of::<*mut *mut EcPoint>(),
            FILE.as_ptr(),
            509,
        )
        .cast::<*mut *mut EcPoint>();

        /* Ensure wNAF is initialised in case we end up going to err */
        if !wnaf.is_null() {
            *wnaf = ptr::null_mut(); /* preliminary pivot */
        }

        if wsize.is_null() || wnaf_len.is_null() || wnaf.is_null() || val_sub.is_null() {
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }

        /*
         * num_val will be the total number of temporarily precomputed points
         */
        num_val = 0;

        let mut i: usize = 0;
        while i < num + num_scalar as usize {
            let bits = if i < num {
                crate::bn::bignum::BN_num_bits(*scalars.add(i))
            } else {
                crate::bn::bignum::BN_num_bits(scalar)
            };
            *wsize.add(i) = ec_window_bits_for_scalar_size(bits as usize);
            num_val += 1usize << (*wsize.add(i) - 1);
            *wnaf.add(i + 1) = ptr::null_mut(); /* make sure we always have a pivot */
            *wnaf.add(i) = bn_compute_wNAF(
                if i < num { *scalars.add(i) } else { scalar },
                *wsize.add(i) as c_int,
                wnaf_len.add(i),
            );
            if (*wnaf.add(i)).is_null() {
                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
            }
            if *wnaf_len.add(i) > max_len {
                max_len = *wnaf_len.add(i);
            }
            i += 1;
        }

        if numblocks != 0 {
            /* we go here iff scalar != NULL */

            if pre_comp.is_null() {
                if num_scalar != 1 {
                    raise_site(&err_sites::EC_MULT_543);
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }
                /* we have already generated a wNAF for 'scalar' */
            } else {
                let mut tmp_len: usize = 0;

                if num_scalar != 0 {
                    raise_site(&err_sites::EC_MULT_552);
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }

                /*
                 * use the window size for which we have precomputation
                 */
                *wsize.add(num) = (*pre_comp).w;
                let tmp_wnaf = bn_compute_wNAF(scalar, *wsize.add(num) as c_int, &mut tmp_len);
                if tmp_wnaf.is_null() {
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }

                if tmp_len <= max_len {
                    /*
                     * One of the other wNAFs is at least as long as the wNAF
                     * belonging to the generator, so wNAF splitting will not buy
                     * us anything.
                     */

                    /* `numblocks` is not read again on this arm; the authority's own
                     * `numblocks = 1;` store here is dead and is not transcribed. */
                    totalnum = num + 1; /* don't use wNAF splitting */
                    *wnaf.add(num) = tmp_wnaf;
                    *wnaf.add(num + 1) = ptr::null_mut();
                    *wnaf_len.add(num) = tmp_len;
                    /*
                     * pre_comp->points starts with the points that we need here:
                     */
                    *val_sub.add(num) = (*pre_comp).points;
                } else {
                    /*
                     * don't include tmp_wNAF directly into wNAF array - use wNAF
                     * splitting and include the blocks
                     */

                    let mut pp = tmp_wnaf;
                    let mut tmp_points = (*pre_comp).points;

                    if tmp_len < numblocks * blocksize {
                        /*
                         * possibly we can do with fewer blocks than estimated
                         */
                        numblocks = tmp_len.div_ceil(blocksize);
                        if numblocks > (*pre_comp).numblocks {
                            raise_site(&err_sites::EC_MULT_595);
                            CRYPTO_free(tmp_wnaf.cast(), FILE.as_ptr(), 596);
                            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                        }
                        totalnum = num + numblocks;
                    }

                    /* split wNAF in 'numblocks' parts */
                    let mut ii = num;
                    while ii < totalnum {
                        if ii < totalnum - 1 {
                            *wnaf_len.add(ii) = blocksize;
                            if tmp_len < blocksize {
                                raise_site(&err_sites::EC_MULT_610);
                                CRYPTO_free(tmp_wnaf.cast(), FILE.as_ptr(), 611);
                                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                            }
                            tmp_len -= blocksize;
                        } else {
                            /*
                             * last block gets whatever is left (this could be
                             * more or less than 'blocksize'!)
                             */
                            *wnaf_len.add(ii) = tmp_len;
                        }

                        *wnaf.add(ii + 1) = ptr::null_mut();
                        *wnaf.add(ii) =
                            CRYPTO_malloc(*wnaf_len.add(ii), FILE.as_ptr(), 623).cast::<c_char>();
                        if (*wnaf.add(ii)).is_null() {
                            CRYPTO_free(tmp_wnaf.cast(), FILE.as_ptr(), 625);
                            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                        }
                        ptr::copy_nonoverlapping(pp, *wnaf.add(ii), *wnaf_len.add(ii));
                        if *wnaf_len.add(ii) > max_len {
                            max_len = *wnaf_len.add(ii);
                        }

                        if (*tmp_points).is_null() {
                            raise_site(&err_sites::EC_MULT_633);
                            CRYPTO_free(tmp_wnaf.cast(), FILE.as_ptr(), 634);
                            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                        }
                        *val_sub.add(ii) = tmp_points;
                        tmp_points = tmp_points.add(pre_points_per_block);
                        pp = pp.add(blocksize);
                        ii += 1;
                    }
                    CRYPTO_free(tmp_wnaf.cast(), FILE.as_ptr(), 641);
                }
            }
        }

        /*
         * All points we precompute now go into a single array 'val'.
         * 'val_sub[i]' is a pointer to the subarray for the i-th point, or to a
         * subarray of 'pre_comp->points' if we already have precomputation.
         */
        val = CRYPTO_malloc_array(
            num_val + 1,
            core::mem::size_of::<*mut EcPoint>(),
            FILE.as_ptr(),
            651,
        )
        .cast::<*mut EcPoint>();
        if val.is_null() {
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }
        *val.add(num_val) = ptr::null_mut(); /* pivot element */

        /* allocate points for precomputation */
        let mut v = val;
        i = 0;
        while i < num + num_scalar as usize {
            *val_sub.add(i) = v;
            let mut j: usize = 0;
            while j < (1usize << (*wsize.add(i) - 1)) {
                *v = EC_POINT_new(group);
                if (*v).is_null() {
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }
                v = v.add(1);
                j += 1;
            }
            i += 1;
        }
        if v != val.add(num_val) {
            raise_site(&err_sites::EC_MULT_668);
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }

        tmp = EC_POINT_new(group);
        if tmp.is_null() {
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }

        /*-
         * prepare precomputed values:
         *    val_sub[i][0] :=     points[i]
         *    val_sub[i][1] := 3 * points[i]
         *    val_sub[i][2] := 5 * points[i]
         *    ...
         */
        i = 0;
        while i < num + num_scalar as usize {
            if i < num {
                if EC_POINT_copy(*(*val_sub.add(i)), *points.add(i)) == 0 {
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }
            } else if EC_POINT_copy(*(*val_sub.add(i)), generator) == 0 {
                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
            }

            if *wsize.add(i) > 1 {
                if EC_POINT_dbl(group, tmp, *(*val_sub.add(i)), ctx) == 0 {
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }
                let mut j: usize = 1;
                while j < (1usize << (*wsize.add(i) - 1)) {
                    if EC_POINT_add(
                        group,
                        *(*val_sub.add(i)).add(j),
                        *(*val_sub.add(i)).add(j - 1),
                        tmp,
                        ctx,
                    ) == 0
                    {
                        return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                    }
                    j += 1;
                }
            }
            i += 1;
        }

        match (*(*group).meth).points_make_affine {
            Some(points_make_affine) => {
                if points_make_affine(group, num_val, val, ctx) == 0 {
                    return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                }
            }
            None => return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub),
        }

        let mut r_is_at_infinity = 1;
        let mut r_is_inverted = 0;

        if max_len > c_int::MAX as usize {
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }
        let mut k = (max_len - 1) as c_int;
        while k >= 0 {
            if r_is_at_infinity == 0 && EC_POINT_dbl(group, r, r, ctx) == 0 {
                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
            }

            i = 0;
            while i < totalnum {
                if *wnaf_len.add(i) > k as usize {
                    let digit = *(*wnaf.add(i)).add(k as usize) as c_int;

                    if digit != 0 {
                        let is_neg = c_int::from(digit < 0);

                        let mut digit = digit;
                        if is_neg != 0 {
                            digit = -digit;
                        }

                        if is_neg != r_is_inverted {
                            if r_is_at_infinity == 0 && EC_POINT_invert(group, r, ctx) == 0 {
                                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                            }
                            r_is_inverted = c_int::from(r_is_inverted == 0);
                        }

                        /* digit > 0 */

                        if r_is_at_infinity != 0 {
                            if EC_POINT_copy(r, *(*val_sub.add(i)).add((digit >> 1) as usize)) == 0
                            {
                                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                            }

                            /*-
                             * Apply coordinate blinding for EC_POINT.
                             *
                             * The underlying EC_METHOD can optionally implement this function:
                             * ossl_ec_point_blind_coordinates() returns 0 in case of errors or 1 on
                             * success or if coordinate blinding is not implemented for this
                             * group.
                             */
                            if ossl_ec_point_blind_coordinates(group, r, ctx) == 0 {
                                raise_site(&err_sites::EC_MULT_749);
                                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                            }

                            r_is_at_infinity = 0;
                        } else if EC_POINT_add(
                            group,
                            r,
                            r,
                            *(*val_sub.add(i)).add((digit >> 1) as usize),
                            ctx,
                        ) == 0
                        {
                            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
                        }
                    }
                }
                i += 1;
            }
            k -= 1;
        }

        if r_is_at_infinity != 0 {
            if EC_POINT_set_to_infinity(group, r) == 0 {
                return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
            }
        } else if r_is_inverted != 0 && EC_POINT_invert(group, r, ctx) == 0 {
            return wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub);
        }

        ret = 1;

        wnaf_mul_err(ret, tmp, wsize, wnaf_len, wnaf, val, val_sub)
    }
}

/// The authority's `err:` label of [`ossl_ec_wNAF_mul`] — `crypto/ec/ec_mult.c:774-793`.
///
/// It releases every temporary the function allocated and answers `ret`.
///
/// # Safety
///
/// Every pointer is one the caller of [`ossl_ec_wNAF_mul`] allocated and has not yet released.
unsafe fn wnaf_mul_err(
    ret: c_int,
    tmp: *mut EcPoint,
    wsize: *mut usize,
    wnaf_len: *mut usize,
    wnaf: *mut *mut c_char,
    val: *mut *mut EcPoint,
    val_sub: *mut *mut *mut EcPoint,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        EC_POINT_free(tmp);
        CRYPTO_free(wsize.cast(), FILE.as_ptr(), 776);
        CRYPTO_free(wnaf_len.cast(), FILE.as_ptr(), 777);
        if !wnaf.is_null() {
            let mut w = wnaf;

            while !(*w).is_null() {
                CRYPTO_free((*w).cast(), FILE.as_ptr(), 782);
                w = w.add(1);
            }

            CRYPTO_free(wnaf.cast(), FILE.as_ptr(), 784);
        }
        if !val.is_null() {
            let mut v = val;
            while !(*v).is_null() {
                EC_POINT_clear_free(*v);
                v = v.add(1);
            }

            CRYPTO_free(val.cast(), FILE.as_ptr(), 790);
        }
        CRYPTO_free(val_sub.cast(), FILE.as_ptr(), 792);
        ret
    }
}

/// `int ossl_ec_wNAF_precompute_mult(EC_GROUP *group, BN_CTX *ctx)` —
/// `crypto/ec/ec_mult.c:816-973`.
///
/// `#[allow(dead_code)]`'s reason: **its reader is `ec_lib.c`'s `EC_GROUP_precompute_mult`**,
/// which lands with the keystone.
///
/// # Safety
///
/// `group` is live and writable; `ctx` is null or live.
#[allow(dead_code)] // read by `ec_lib.c`'s `EC_GROUP_precompute_mult`
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_wNAF_precompute_mult(
    group: *mut EcGroup,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;
    let mut used_ctx = 0;
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ctx = ctx;
    let mut points: *mut *mut EcPoint = ptr::null_mut();
    let mut var: *mut *mut EcPoint;
    let mut tmp_point: *mut EcPoint = ptr::null_mut();
    let mut base: *mut EcPoint = ptr::null_mut();

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        /* if there is an old EC_PRE_COMP object, throw it away */
        EC_pre_comp_free(group);
        let mut pre_comp = ec_pre_comp_new(group);
        if pre_comp.is_null() {
            return 0;
        }

        'outer: {
            let generator = EC_GROUP_get0_generator(group);
            if generator.is_null() {
                raise_site(&err_sites::EC_MULT_837);
                break 'outer;
            }

            if ctx.is_null() {
                new_ctx = BN_CTX_new();
                ctx = new_ctx;
            }
            if ctx.is_null() {
                break 'outer;
            }

            BN_CTX_start(ctx);
            used_ctx = 1;

            let order = EC_GROUP_get0_order(group);
            if order.is_null() {
                break 'outer;
            }
            if BN_is_zero(order) != 0 {
                raise_site(&err_sites::EC_MULT_855);
                break 'outer;
            }

            let bits = crate::bn::bignum::BN_num_bits(order) as usize;
            /*
             * The following parameters mean we precompute (approximately) one point
             * per bit. TBD: The combination 8, 4 is perfect for 160 bits; for other
             * bit lengths, other parameter combinations might provide better
             * efficiency.
             */
            let blocksize: usize = 8;
            let mut w: usize = 4;
            if ec_window_bits_for_scalar_size(bits) > w {
                /* let's not make the window too small ... */
                w = ec_window_bits_for_scalar_size(bits);
            }

            let numblocks = bits.div_ceil(blocksize);

            let pre_points_per_block = 1usize << (w - 1);
            let num = pre_points_per_block * numblocks;

            points = CRYPTO_malloc_array(
                num + 1,
                core::mem::size_of::<*mut EcPoint>(),
                FILE.as_ptr(),
                881,
            )
            .cast::<*mut EcPoint>();
            if points.is_null() {
                break 'outer;
            }

            var = points;
            *var.add(num) = ptr::null_mut(); /* pivot */
            let mut i: usize = 0;
            while i < num {
                *var.add(i) = EC_POINT_new(group);
                if (*var.add(i)).is_null() {
                    raise_site(&err_sites::EC_MULT_889);
                    break 'outer;
                }
                i += 1;
            }

            tmp_point = EC_POINT_new(group);
            base = EC_POINT_new(group);
            if tmp_point.is_null() || base.is_null() {
                raise_site(&err_sites::EC_MULT_896);
                break 'outer;
            }

            if EC_POINT_copy(base, generator) == 0 {
                break 'outer;
            }

            /* do the precomputation */
            i = 0;
            while i < numblocks {
                if EC_POINT_dbl(group, tmp_point, base, ctx) == 0 {
                    break 'outer;
                }

                if EC_POINT_copy(*var, base) == 0 {
                    break 'outer;
                }
                var = var.add(1);
                let mut j: usize = 1;
                while j < pre_points_per_block {
                    /*
                     * calculate odd multiples of the current base point
                     */
                    if EC_POINT_add(group, *var, tmp_point, *var.sub(1), ctx) == 0 {
                        break 'outer;
                    }
                    var = var.add(1);
                    j += 1;
                }

                if i < numblocks - 1 {
                    /*
                     * get the next base (multiply current one by 2^blocksize)
                     */
                    if blocksize <= 2 {
                        raise_site(&err_sites::EC_MULT_928);
                        break 'outer;
                    }

                    if EC_POINT_dbl(group, base, tmp_point, ctx) == 0 {
                        break 'outer;
                    }
                    let mut kk: usize = 2;
                    while kk < blocksize {
                        if EC_POINT_dbl(group, base, base, ctx) == 0 {
                            break 'outer;
                        }
                        kk += 1;
                    }
                }
                i += 1;
            }

            match (*(*group).meth).points_make_affine {
                Some(points_make_affine) => {
                    if points_make_affine(group, num, points, ctx) == 0 {
                        break 'outer;
                    }
                }
                None => break 'outer,
            }

            (*pre_comp).group = group;
            (*pre_comp).blocksize = blocksize;
            (*pre_comp).numblocks = numblocks;
            (*pre_comp).w = w;
            (*pre_comp).points = points;
            points = ptr::null_mut();
            (*pre_comp).num = num;
            /* SETPRECOMP(group, ec, pre_comp) */
            (*group).pre_comp_type = Pct::Ec;
            (*group).pre_comp.ec = pre_comp.cast();
            pre_comp = ptr::null_mut();
            ret = 1;
        }

        if used_ctx != 0 {
            BN_CTX_end(ctx);
        }
        BN_CTX_free(new_ctx);
        EC_ec_pre_comp_free(pre_comp);
        if !points.is_null() {
            let mut p = points;
            while !(*p).is_null() {
                EC_POINT_free(*p);
                p = p.add(1);
            }
            CRYPTO_free(points.cast(), FILE.as_ptr(), 968);
        }
        EC_POINT_free(tmp_point);
        EC_POINT_free(base);
    }
    ret
}

/// `int ossl_ec_wNAF_have_precompute_mult(const EC_GROUP *group)` —
/// `crypto/ec/ec_mult.c:975-978`.
///
/// The authority's `HAVEPRECOMP(group, ec)`.
///
/// `#[allow(dead_code)]`'s reason: **its reader is `ec_lib.c`'s
/// `EC_GROUP_have_precompute_mult`**, which lands with the keystone.
///
/// # Safety
///
/// `group` is live.
#[allow(dead_code)] // read by `ec_lib.c`'s `EC_GROUP_have_precompute_mult`
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_wNAF_have_precompute_mult(group: *const EcGroup) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe { c_int::from((*group).pre_comp_type == Pct::Ec && !(*group).pre_comp.ec.is_null()) }
}

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(EcPreCompSt => zero_state_sweep_ec_pre_comp_st);

#[cfg(test)]
#[allow(clippy::expect_used)] // test-only failure assertions
mod pfp2_tests {
    use super::*;
    use crate::bn::arith::BN_add;
    use crate::bn::bignum::{BN_num_bits, BN_set_flags, BN_FLG_CONSTTIME};
    use crate::bn::ctx::{BN_CTX_free, BN_CTX_new};
    use crate::ec::curve::EC_GROUP_new_by_curve_name;
    use crate::ec::lib::{EC_GROUP_free, EC_POINT_cmp, EC_POINT_free, EC_POINT_mul, EC_POINT_new};
    use crate::ec::p256::{test_force, Arch, KernelId};
    use crate::runtime::obj::{NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1};

    /// The ladder-local conditional swap selects on the all-ones expansion of
    /// the condition bit, not on the bit itself.
    ///
    /// Negative control: using the raw condition as the mask (`1` instead of
    /// `-1`) leaves each limb pair half-exchanged, and the final `assert_ne!`
    /// fires. The test therefore detects a mask defect instead of passing on the
    /// two correct cases alone.
    #[test]
    fn fixed_cswap_mask_is_the_all_ones_expansion() {
        let a0 = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333];
        let b0 = [0xaaaa_aaaa_aaaa_aaaau64, 0xbbbb_bbbb_bbbb_bbbb, 0xcccc];
        for (c, swap) in [(0u64, false), (1u64, true)] {
            let mut a = a0;
            let mut b = b0;
            swap_limbs_masked(&mut a, &mut b, c.wrapping_neg());
            if swap {
                assert_eq!(a, b0);
                assert_eq!(b, a0);
            } else {
                assert_eq!(a, a0);
                assert_eq!(b, b0);
            }
        }

        let mut a = a0;
        let mut b = b0;
        swap_limbs_masked(&mut a, &mut b, 1);
        assert_ne!(
            a, b0,
            "a raw mask must not be mistaken for a successful swap"
        );
        assert_ne!(b, a0);
    }

    /// The driver that preceded the fixed-width engine, reconstructed verbatim:
    /// the authority's scalar padding, `BN_consttime_swap` over the point objects
    /// and `ossl_ec_GFp_simple_ladder_step` (the `BIGNUM` step) on every
    /// iteration. The difference from the engine path is exactly the boundary
    /// this batch moved: the engine keeps the four coordinates in fixed-width
    /// storage and writes them back once.
    ///
    /// # Safety
    ///
    /// `group` is live with a non-zero order and cofactor; `r` is live; `scalar`
    /// and `point` are live; `ctx` is live.
    unsafe fn previous_ladder_point_mul(
        group: *const EcGroup,
        r: *mut EcPoint,
        scalar: *const BigNum,
        point: *const EcPoint,
        ctx: *mut BnCtx,
    ) -> c_int {
        // SAFETY: the caller supplies the live objects; every temporary here is
        // created and released in this function.
        unsafe {
            BN_CTX_start(ctx);
            let p = EC_POINT_new(group);
            let s = EC_POINT_new(group);
            let cardinality = BN_CTX_get(ctx);
            let lambda = BN_CTX_get(ctx);
            let k = BN_CTX_get(ctx);
            let mut ret = 0;

            'err: {
                if p.is_null() || s.is_null() || k.is_null() {
                    break 'err;
                }
                if point.is_null() {
                    if EC_POINT_copy(p, (*group).generator) == 0 {
                        break 'err;
                    }
                } else if EC_POINT_copy(p, point) == 0 {
                    break 'err;
                }

                if BN_mul(cardinality, (*group).order, (*group).cofactor, ctx) == 0 {
                    break 'err;
                }
                let cardinality_bits = BN_num_bits(cardinality);
                let mut group_top = bn_get_top(cardinality);
                if bn_wexpand(k, group_top + 2).is_null()
                    || bn_wexpand(lambda, group_top + 2).is_null()
                {
                    break 'err;
                }
                if BN_copy(k, scalar).is_null() {
                    break 'err;
                }
                BN_set_flags(k, BN_FLG_CONSTTIME);
                if (BN_num_bits(k) > cardinality_bits || BN_is_negative(k) != 0)
                    && BN_nnmod(k, k, cardinality, ctx) == 0
                {
                    break 'err;
                }
                if BN_add(lambda, k, cardinality) == 0 {
                    break 'err;
                }
                BN_set_flags(lambda, BN_FLG_CONSTTIME);
                if BN_add(k, lambda, cardinality) == 0 {
                    break 'err;
                }
                let high_bit = BN_is_bit_set(lambda, cardinality_bits);
                BN_consttime_swap(high_bit as core::ffi::c_ulong, k, lambda, group_top + 2);

                group_top = bn_get_top((*group).field);
                if (*p).z_is_one == 0 {
                    match (*(*group).meth).make_affine {
                        Some(make_affine) => {
                            if make_affine(group, p, ctx) == 0 {
                                break 'err;
                            }
                        }
                        None => break 'err,
                    }
                }

                if ec_point_ladder_pre(group, r, s, p, ctx) == 0 {
                    break 'err;
                }
                let mut pbit = 1;
                let mut i = cardinality_bits - 1;
                while i >= 0 {
                    let kbit = BN_is_bit_set(k, i) ^ pbit;
                    let _z_is_one = ec_point_cswap(kbit, &mut *r, &mut *s, group_top);
                    if ossl_ec_GFp_simple_ladder_step(group, r, s, p, ctx) == 0 {
                        break 'err;
                    }
                    pbit ^= kbit;
                    i -= 1;
                }
                let _z_is_one = ec_point_cswap(pbit, &mut *r, &mut *s, group_top);
                if ec_point_ladder_post(group, r, s, p, ctx) == 0 {
                    break 'err;
                }
                ret = 1;
            }

            EC_POINT_free(p);
            EC_POINT_clear_free(s);
            BN_CTX_end(ctx);
            ret
        }
    }

    /// Deterministic pseudo-random limbs (xorshift64), so the sweep is
    /// reproducible.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn limbs(&mut self, n: usize) -> Vec<u64> {
            let mut v: Vec<u64> = (0..n).map(|_| self.next()).collect();
            crate::bn::limbs::normalise(&mut v);
            v
        }
    }

    /// The engine ladder against the previous `BIGNUM` ladder, for every kernel
    /// the CPU can run. The scalar population includes zero, one, two, a
    /// full-width all-ones value, a value above the group order and random
    /// values, and the point is both the generator and a non-generator multiple.
    #[test]
    fn the_engine_ladder_matches_the_bignum_ladder_for_every_kernel() {
        const CASES: usize = 48;

        // SAFETY: every object below is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let generator = EC_GROUP_get0_generator(group);
            let r_new = EC_POINT_new(group);
            let r_old = EC_POINT_new(group);
            let pt = EC_POINT_new(group);
            assert!(!r_new.is_null() && !r_old.is_null() && !pt.is_null());

            let order = (*group).order;
            let mut above_order = (*order).d.clone();
            above_order.push(1);

            let mut kernels = vec![KernelId::Mont, KernelId::Solinas];
            if Arch::new().is_some() {
                kernels.push(KernelId::Arch);
            }

            let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
            for case in 0..CASES {
                let scalar_limbs = match case % 8 {
                    0 => Vec::new(),
                    1 => vec![1],
                    2 => vec![2],
                    3 => vec![u64::MAX; 4],
                    4 => above_order.clone(),
                    _ => rng.limbs(4),
                };
                let scalar = BigNum {
                    d: scalar_limbs,
                    neg: 0,
                    flags: 0,
                };

                let point: *const EcPoint = if case % 3 == 0 {
                    generator
                } else {
                    let multiple = BigNum {
                        d: vec![case as u64 + 3],
                        neg: 0,
                        flags: 0,
                    };
                    assert_eq!(
                        EC_POINT_mul(group, pt, &multiple, ptr::null(), ptr::null_mut(), ctx),
                        1,
                        "case {case}: point construction"
                    );
                    pt
                };

                assert_eq!(
                    previous_ladder_point_mul(group, r_old, &scalar, point, ctx),
                    1,
                    "case {case}: previous ladder"
                );

                for id in &kernels {
                    let _guard = test_force::Guard::new(*id);
                    assert_eq!(
                        EC_POINT_mul(group, r_new, ptr::null(), point, &scalar, ctx),
                        1,
                        "case {case}/{id:?}: engine ladder"
                    );
                    assert_eq!(
                        EC_POINT_cmp(group, r_new, r_old, ctx),
                        0,
                        "case {case}/{id:?}: the engine moved the result"
                    );
                }
            }

            EC_POINT_free(r_new);
            EC_POINT_free(r_old);
            EC_POINT_free(pt);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// The engine path is the one P-256's scalar multiplication takes, and its
    /// per-signature allocation count is lower than the previous ladder's: the
    /// four coordinates no longer cross into `BIGNUM` on every bit.
    #[test]
    fn the_engine_removes_the_per_bit_bignum_crossing() {
        use crate::runtime::alloc::test_fail::{tally_start, tally_take};

        fn total(sites: &[(&'static core::panic::Location<'static>, usize)]) -> usize {
            sites.iter().map(|&(_, n)| n).sum()
        }

        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let generator = EC_GROUP_get0_generator(group);
            let r_new = EC_POINT_new(group);
            let r_old = EC_POINT_new(group);
            let scalar = BigNum {
                d: vec![0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00],
                neg: 0,
                flags: 0,
            };

            let guard = tally_start();
            assert_eq!(
                previous_ladder_point_mul(group, r_old, &scalar, generator, ctx),
                1
            );
            let old = total(&tally_take());
            drop(guard);

            let _force = test_force::Guard::new(KernelId::Solinas);
            let guard = tally_start();
            assert_eq!(
                EC_POINT_mul(group, r_new, ptr::null(), generator, &scalar, ctx),
                1
            );
            let new = total(&tally_take());
            drop(guard);
            assert_eq!(EC_POINT_cmp(group, r_new, r_old, ctx), 0);
            assert!(
                new < old,
                "the engine path allocated {new} times against the previous ladder's {old}"
            );

            EC_POINT_free(r_new);
            EC_POINT_free(r_old);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// The fixed-width blinding (`add_fixed_width` + `scalar_cswap_fixed`) forms
    /// the same `k` and `lambda` values as the authority's `BN_add` +
    /// `BN_consttime_swap`, and leaves both at the public scalar width instead of
    /// a secret-derived trimmed length. Covers both admitted Montgomery curves
    /// and the edge shapes the ladder's scalar can take.
    #[test]
    fn the_fixed_width_scalar_blinding_matches_the_authority_on_p384_and_p521() {
        // SAFETY: every object below is created and released here.
        unsafe {
            for nid in [NID_secp384r1, NID_secp521r1] {
                let group = EC_GROUP_new_by_curve_name(nid);
                assert!(!group.is_null(), "curve {nid} must construct");
                let ctx = BN_CTX_new();
                assert!(!ctx.is_null());
                BN_CTX_start(ctx);

                let order = (*group).order;
                let width = bn_get_top(order) as usize + 2;
                let cardinality = BN_CTX_get(ctx);
                assert!(!cardinality.is_null());
                assert_eq!(
                    BN_mul(cardinality, order, (*group).cofactor, ctx),
                    1,
                    "curve {nid}: cardinality"
                );
                let cardinality_bits = BN_num_bits(cardinality);

                // zero, one, order-1, a full group_top-limb all-ones value, and
                // deterministic random values.
                let mut shapes: Vec<Vec<u64>> = vec![
                    Vec::new(),
                    vec![1],
                    vec![u64::MAX; bn_get_top(order) as usize],
                ];
                let mut order_minus_one = (*order).d.clone();
                let mut borrow = 1u64;
                for limb in order_minus_one.iter_mut() {
                    let (v, b) = limb.overflowing_sub(borrow);
                    *limb = v;
                    borrow = b as u64;
                }
                crate::bn::limbs::normalise(&mut order_minus_one);
                shapes.push(order_minus_one);
                let mut rng = XorShift(0x0F1E_2D3C_4B5A_6978);
                for _ in 0..8 {
                    shapes.push(rng.limbs(bn_get_top(order) as usize));
                }

                for (case, d) in shapes.iter().enumerate() {
                    let scalar = BigNum {
                        d: d.clone(),
                        neg: 0,
                        flags: 0,
                    };
                    let k_fixed = BN_CTX_get(ctx);
                    let l_fixed = BN_CTX_get(ctx);
                    let k_auth = BN_CTX_get(ctx);
                    let l_auth = BN_CTX_get(ctx);
                    assert!(
                        !k_fixed.is_null()
                            && !l_fixed.is_null()
                            && !k_auth.is_null()
                            && !l_auth.is_null()
                    );
                    assert!(!BN_copy(k_fixed, &scalar).is_null());
                    assert!(!BN_copy(k_auth, &scalar).is_null());

                    assert!(add_fixed_width(l_fixed, k_fixed, cardinality, width));
                    BN_set_flags(l_fixed, BN_FLG_CONSTTIME);
                    assert!(add_fixed_width(k_fixed, l_fixed, cardinality, width));
                    let kbit_fixed = BN_is_bit_set(l_fixed, cardinality_bits);
                    assert!(scalar_cswap_fixed(kbit_fixed, k_fixed, l_fixed, width));
                    assert_eq!(
                        (*k_fixed).d.len(),
                        width,
                        "curve {nid} case {case}: blinded scalar must stay fixed width"
                    );
                    assert_eq!((*l_fixed).d.len(), width);

                    assert_eq!(BN_add(l_auth, k_auth, cardinality), 1);
                    BN_set_flags(l_auth, BN_FLG_CONSTTIME);
                    assert_eq!(BN_add(k_auth, l_auth, cardinality), 1);
                    let kbit_auth = BN_is_bit_set(l_auth, cardinality_bits);
                    BN_consttime_swap(
                        kbit_auth as core::ffi::c_ulong,
                        k_auth,
                        l_auth,
                        width as c_int,
                    );

                    let mut k_fixed_value = (*k_fixed).d.clone();
                    let mut k_auth_value = (*k_auth).d.clone();
                    let mut l_fixed_value = (*l_fixed).d.clone();
                    let mut l_auth_value = (*l_auth).d.clone();
                    crate::bn::limbs::normalise(&mut k_fixed_value);
                    crate::bn::limbs::normalise(&mut k_auth_value);
                    crate::bn::limbs::normalise(&mut l_fixed_value);
                    crate::bn::limbs::normalise(&mut l_auth_value);
                    assert_eq!(
                        k_fixed_value, k_auth_value,
                        "curve {nid} case {case}: k value"
                    );
                    assert_eq!(
                        l_fixed_value, l_auth_value,
                        "curve {nid} case {case}: lambda value"
                    );
                }

                BN_CTX_end(ctx);
                BN_CTX_free(ctx);
                EC_GROUP_free(group);
            }
        }
    }
}
