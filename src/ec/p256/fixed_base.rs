//! PFP-3 — fixed-base P-256 multiplication from tracked generator data.
//!
//! The authority computes `k·G` through the same Montgomery ladder it uses for
//! a variable point (`ossl_ec_wNAF_mul` sends a lone generator scalar to
//! `ossl_ec_scalar_mul_ladder`). PFP-3 keeps that ladder for every point and
//! every generator it is not *exactly* the standard one, and adds one fast arm
//! that is reachable only when the group **is** P-256 and its generator **is**
//! the tracked `(Gx, Gy)`.
//!
//! ## Where the table comes from
//!
//! The base point is not a literal in this file. It is read from
//! [`crate::ec::curve_data::_EC_X9_62_PRIME_256V1_DATA`], the byte array the
//! generator read back from the admitted authority's own `EC_CURVE_DATA`; the
//! same array supplies `p`, `a`, `b`, `Gx`, `Gy` and `n`, and the admission
//! predicate below compares the live group against it member for member. The
//! multiples are derived at **first use** with the complete formulas in this
//! module and cached in a `OnceLock`; nothing is transcribed as a table.
//!
//! ## The comb
//!
//! With `WINDOW = 4` and `COLUMNS = 64` (`WINDOW * COLUMNS = 256`), split the
//! 256-bit scalar bit `t = i + j·COLUMNS` (`i < COLUMNS`, `j < WINDOW`) and
//! precompute
//!
//! ```text
//!   Q[v] = Σ_j v_j · 2^{j·COLUMNS} · G        v ∈ [0, 2^WINDOW)
//! ```
//!
//! so that `k·G = Σ_i 2^i · Q[column_i]`, evaluated by Horner's rule as
//! `acc ← 2·acc + Q[column_i]` over `i = COLUMNS-1 … 0`: exactly 64 doublings
//! and 64 additions per multiplication, independent of the scalar. The table has
//! only 16 points and is built once.
//!
//! ## Constant-time selection
//!
//! `column_i` is secret-derived, so it is never used as an index. Each column
//! scans all sixteen table entries and folds the match with a full-width mask;
//! the cost is 15 masked selects per column (64·15 = 960 selects), a fixed
//! function of the public parameters and not of the scalar.
//!
//! ## Admission
//!
//! A modified generator, a custom curve and a foreign method each keep their own
//! semantics: [`admits`] refuses them and the caller stays on the ladder. The
//! refusal tests in this module's test section drive each case.
//!
//! The scalar's *value* is not an admission condition. A non-negative scalar of
//! at most four limbs is reduced modulo the group order with a constant-time
//! mask, and the comb consumes that representative — exactly the value the
//! ladder multiplies. An in-range scalar is used unchanged and an out-of-range
//! scalar uses `k - n` (`k < 2n` in this domain), so the result is the ladder's
//! point in both cases without any conditional transfer on the secret.

use core::ffi::{c_int, c_uchar, c_uint};
use std::sync::OnceLock;

use crate::bn::bignum::BigNum;
use crate::bn::ctx::BnCtx;
use crate::ec::lib::{EC_POINT_is_at_infinity, EC_POINT_is_on_curve};
use crate::ec::smpl::{
    declassify_coordinate_fixed_owned, ec_method_field_is_plain, ossl_ec_GFp_simple_ladder_step,
    store_coordinate_owned,
};
use crate::ec::{EcGroup, EcLadderFn, EcPoint};
use crate::runtime::constant_time::{constant_time_lt_s, value_barrier};

use super::*;

/// Bits taken from one scalar column.
pub(crate) const WINDOW: usize = 4;
/// Number of columns: `WINDOW * COLUMNS == 256`.
pub(crate) const COLUMNS: usize = 64;
/// Table entries: one per `WINDOW`-bit value.
pub(crate) const TABLE_LEN: usize = 1 << WINDOW;

/// The tracked `data[]` offset of a 32-byte field: `p = 0`, `a = 1`, `b = 2`,
/// `Gx = 3`, `Gy = 4`, `n = 5`, after the 20-byte seed.
fn tracked_field(index: usize) -> [Limb; LIMBS] {
    const SEED: usize = 20;
    let data = &crate::ec::curve_data::_EC_X9_62_PRIME_256V1_DATA;
    let start = SEED + index * 32;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&data[start..start + 32]);
    limbs_from_be(&bytes)
}

/// `p - 3`, the curve's `a` for P-256.
fn p_minus_3() -> [Limb; LIMBS] {
    let mut a = FIELD_MODULUS;
    a[0] -= 3;
    a
}

fn tracked_b() -> [Limb; LIMBS] {
    tracked_field(2)
}

fn tracked_gx() -> [Limb; LIMBS] {
    tracked_field(3)
}

fn tracked_gy() -> [Limb; LIMBS] {
    tracked_field(4)
}

// ---------------------------------------------------------------------------
// Field helpers (alias-safe: every result is a fresh guarded value)
// ---------------------------------------------------------------------------

fn one<K: FieldKernel<FieldDomain>>(kernel: &K) -> P256Field<K> {
    let mut ordinary = [0u64; LIMBS];
    ordinary[0] = 1;
    P256Field::from_canonical(kernel, &ordinary)
}

fn fadd<K: FieldKernel<FieldDomain>>(k: &K, a: &P256Field<K>, b: &P256Field<K>) -> P256Field<K> {
    let mut out = P256Field::zero();
    out.add_into(k, a, b);
    out
}

fn fsub<K: FieldKernel<FieldDomain>>(k: &K, a: &P256Field<K>, b: &P256Field<K>) -> P256Field<K> {
    let mut out = P256Field::zero();
    out.sub_into(k, a, b);
    out
}

fn fmul<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    a: &P256Field<K>,
    b: &P256Field<K>,
) -> P256Field<K> {
    let mut out = P256Field::zero();
    out.mul_into_class(k, class, a, b);
    out
}

fn fsqr<K: FieldKernel<FieldDomain>>(k: &K, class: OperandClass, a: &P256Field<K>) -> P256Field<K> {
    let mut out = P256Field::zero();
    out.sqr_into_class(k, class, a);
    out
}

/// `out = mask ? a : b`, one full-width field element.
fn fselect<K: FieldKernel<FieldDomain>>(
    k: &K,
    mask: Limb,
    a: &P256Field<K>,
    b: &P256Field<K>,
) -> P256Field<K> {
    let mut out = P256Field::zero();
    k.select(out.limbs_mut(), mask, a.limbs(), b.limbs());
    out
}

// ---------------------------------------------------------------------------
// Point arithmetic
// ---------------------------------------------------------------------------

/// Renes–Costello–Batina complete addition (EUROCRYPT 2016, Algorithm 4).
///
/// The addition law does not depend on `a`, so this is the `a = -3` schedule's
/// addition arm as well. The formula is complete: `P + Q`, `P = Q`, `P = -Q` and
/// either operand at infinity all produce the correct projective result with no
/// data-dependent branch.
fn rcb_add<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    cb: &P256Field<K>,
    p: &P256Projective<K>,
    q: &P256Projective<K>,
) -> P256Projective<K> {
    let mut t0 = fmul(k, class, &p.x, &q.x);
    let mut t1 = fmul(k, class, &p.y, &q.y);
    let mut t2 = fmul(k, class, &p.z, &q.z);
    let mut t3 = fadd(k, &p.x, &p.y);
    let mut t4 = fadd(k, &q.x, &q.y);
    t3 = fmul(k, class, &t3, &t4);
    t4 = fadd(k, &t0, &t1);
    t3 = fsub(k, &t3, &t4);
    t4 = fadd(k, &p.y, &p.z);
    let mut x3 = fadd(k, &q.y, &q.z);
    t4 = fmul(k, class, &t4, &x3);
    x3 = fadd(k, &t1, &t2);
    t4 = fsub(k, &t4, &x3);
    x3 = fadd(k, &p.x, &p.z);
    let mut y3 = fadd(k, &q.x, &q.z);
    x3 = fmul(k, class, &x3, &y3);
    y3 = fadd(k, &t0, &t2);
    y3 = fsub(k, &x3, &y3);
    let mut z3 = fmul(k, class, cb, &t2);
    x3 = fsub(k, &y3, &z3);
    z3 = fadd(k, &x3, &x3);
    x3 = fadd(k, &x3, &z3);
    z3 = fsub(k, &t1, &x3);
    x3 = fadd(k, &t1, &x3);
    y3 = fmul(k, class, cb, &y3);
    t1 = fadd(k, &t2, &t2);
    t2 = fadd(k, &t1, &t2);
    y3 = fsub(k, &y3, &t2);
    y3 = fsub(k, &y3, &t0);
    t1 = fadd(k, &y3, &y3);
    y3 = fadd(k, &t1, &y3);
    t1 = fadd(k, &t0, &t0);
    t0 = fadd(k, &t1, &t0);
    t0 = fsub(k, &t0, &t2);
    t1 = fmul(k, class, &t4, &y3);
    t2 = fmul(k, class, &t0, &y3);
    y3 = fmul(k, class, &x3, &z3);
    y3 = fadd(k, &y3, &t2);
    x3 = fmul(k, class, &t3, &x3);
    x3 = fsub(k, &x3, &t1);
    z3 = fmul(k, class, &t4, &z3);
    t1 = fmul(k, class, &t3, &t0);
    z3 = fadd(k, &z3, &t1);
    P256Projective::new(x3, y3, z3)
}

/// Complete doubling for the admitted path.
///
/// The complete addition applied with `P = Q` is `2P` in the same homogeneous
/// projective coordinates, so this is complete for every input (including
/// infinity) without a dedicated schedule. The dedicated `a = -3` schedule is
/// kept as the measured reference arm below.
fn rcb_double<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    ca: &P256Field<K>,
    cb: &P256Field<K>,
    p: &P256Projective<K>,
) -> P256Projective<K> {
    let _ = ca;
    rcb_add(k, class, cb, p, p)
}

/// The measured reference arm: Jacobian addition and `a = -3` doubling.
///
/// The doubling is `dbl-2001-b` (3M + 5S for `a = -3`). The addition is
/// `add-2007-bl` on Jacobian coordinates; it is **not** complete — it assumes
/// `P ≠ ±Q` and neither operand at infinity — so it is used only as a reference
/// and never on the secret path. The comparison in `FORMULAS.md` reports the raw
/// schedules and the completeness/constant-time admission decision.
pub(crate) mod jacobian {
    use super::*;

    fn mul_small<K: FieldKernel<FieldDomain>>(k: &K, a: &P256Field<K>, n: usize) -> P256Field<K> {
        let mut acc = fadd(k, a, a); // 2a
        let mut reached = 2usize;
        while reached < n {
            acc = fadd(k, &acc, &acc);
            reached *= 2;
        }
        debug_assert_eq!(reached, n, "mul_small only multiplies by powers of two");
        acc
    }

    /// Jacobian doubling with `a = -3`.
    pub(crate) fn double<K: FieldKernel<FieldDomain>>(
        k: &K,
        class: OperandClass,
        p: &P256Projective<K>,
    ) -> P256Projective<K> {
        let delta = fsqr(k, class, &p.z);
        let gamma = fsqr(k, class, &p.y);
        let beta = fmul(k, class, &p.x, &gamma);
        let x_minus = fsub(k, &p.x, &delta);
        let x_plus = fadd(k, &p.x, &delta);
        let alpha = fmul(k, class, &x_minus, &x_plus);
        let alpha3 = fadd(k, &fadd(k, &alpha, &alpha), &alpha);
        let x3 = fsub(k, &fsqr(k, class, &alpha3), &mul_small(k, &beta, 8));
        let zp = fadd(k, &p.y, &p.z);
        let z3 = fsub(k, &fsub(k, &fsqr(k, class, &zp), &gamma), &delta);
        let four_beta = mul_small(k, &beta, 4);
        let y3 = fsub(
            k,
            &fmul(k, class, &alpha3, &fsub(k, &four_beta, &x3)),
            &mul_small(k, &fsqr(k, class, &gamma), 8),
        );
        P256Projective::new(x3, y3, z3)
    }

    /// Jacobian addition (`add-2007-bl`); non-complete.
    pub(crate) fn add<K: FieldKernel<FieldDomain>>(
        k: &K,
        class: OperandClass,
        p: &P256Projective<K>,
        q: &P256Projective<K>,
    ) -> P256Projective<K> {
        let z1z1 = fsqr(k, class, &p.z);
        let z2z2 = fsqr(k, class, &q.z);
        let u1 = fmul(k, class, &p.x, &z2z2);
        let u2 = fmul(k, class, &q.x, &z1z1);
        let s1 = fmul(k, class, &fmul(k, class, &p.y, &q.z), &z2z2);
        let s2 = fmul(k, class, &fmul(k, class, &q.y, &p.z), &z1z1);
        let h = fsub(k, &u2, &u1);
        let i = fsqr(k, class, &fadd(k, &h, &h));
        let j = fmul(k, class, &h, &i);
        let r = fadd(k, &fsub(k, &s2, &s1), &fsub(k, &s2, &s1));
        let v = fmul(k, class, &u1, &i);
        let x3 = fsub(k, &fsub(k, &fsqr(k, class, &r), &j), &fadd(k, &v, &v));
        let s1j = fmul(k, class, &s1, &j);
        let y3 = fsub(
            k,
            &fmul(k, class, &r, &fsub(k, &v, &x3)),
            &fadd(k, &s1j, &s1j),
        );
        let zsum = fsqr(k, class, &fadd(k, &p.z, &q.z));
        let z3 = fmul(k, class, &fsub(k, &fsub(k, &zsum, &z1z1), &z2z2), &h);
        P256Projective::new(x3, y3, z3)
    }
}

// ---------------------------------------------------------------------------
// Table construction and the comb
// ---------------------------------------------------------------------------

/// The precomputed multiplier table for one standard generator.
pub(crate) struct Table<K> {
    q: [P256Projective<K>; TABLE_LEN],
}

/// Build `Q[v] = Σ_j v_j · 2^{j·COLUMNS} · G` from the tracked base point.
fn build_table<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    ca: &P256Field<K>,
    cb: &P256Field<K>,
    gx: &[Limb; LIMBS],
    gy: &[Limb; LIMBS],
) -> Table<K> {
    let g = P256Projective::new(
        P256Field::from_canonical(k, gx),
        P256Field::from_canonical(k, gy),
        one(k),
    );

    // B[j] = 2^{j·COLUMNS} · G, each derived from the previous by COLUMNS doublings.
    fn advance<K: FieldKernel<FieldDomain>>(
        k: &K,
        class: OperandClass,
        ca: &P256Field<K>,
        cb: &P256Field<K>,
        start: &P256Projective<K>,
    ) -> P256Projective<K> {
        let mut current = rcb_double(k, class, ca, cb, start);
        for _ in 1..COLUMNS {
            current = rcb_double(k, class, ca, cb, &current);
        }
        current
    }
    let b0 = g;
    let b1 = advance(k, class, ca, cb, &b0);
    let b2 = advance(k, class, ca, cb, &b1);
    let b3 = advance(k, class, ca, cb, &b2);
    let base = [b0, b1, b2, b3];

    let mut q: [P256Projective<K>; TABLE_LEN] = core::array::from_fn(|_| {
        P256Projective::new(P256Field::zero(), P256Field::zero(), P256Field::zero())
    });
    // Q[0] is the point at infinity, encoded as (0 : 1 : 0).
    q[0] = P256Projective::new(P256Field::zero(), one(k), P256Field::zero());
    for v in 1..TABLE_LEN {
        let low = v.isolate_lowest_one();
        let index = low.trailing_zeros() as usize;
        // `v ^ low < v`, so the low operand is already built. `split_at_mut`
        // keeps the immutable read of `q[v ^ low]` disjoint from the write to
        // `q[v]`; there is no raw pointer here.
        let (built, rest) = q.split_at_mut(v);
        rest[0] = rcb_add(k, class, cb, &built[v ^ low], &base[index]);
    }
    Table { q }
}

/// The fixed-base table, built once from the tracked generator and cached.
static MONT_TABLE: OnceLock<Table<Mont<FieldDomain>>> = OnceLock::new();

fn mont_table() -> &'static Table<Mont<FieldDomain>> {
    let kernel = Mont::<FieldDomain>::default();
    MONT_TABLE.get_or_init(|| {
        let ca = P256Field::from_canonical(&kernel, &p_minus_3());
        let cb = P256Field::from_canonical(&kernel, &tracked_b());
        // The table entries are public generator multiples, but the table can be
        // built lazily during a signing or keygen call. Classify the construction
        // as secret so a first use reached from a key path never executes the
        // fused arm; the cached values are identical for both arms.
        build_table(
            &kernel,
            OperandClass::Secret,
            &ca,
            &cb,
            &tracked_gx(),
            &tracked_gy(),
        )
    })
}

// ---------------------------------------------------------------------------
// Constant-time selection and the comb
// ---------------------------------------------------------------------------

/// All ones when `a == b`, zero otherwise, with no branch.
#[inline(always)]
fn ct_eq_u64(a: Limb, b: Limb) -> Limb {
    let x = a ^ b;
    let y = x | x.wrapping_neg();
    ((y >> 63).wrapping_sub(1)) & Limb::MAX
}

/// The `WINDOW` scalar bits `{i, i + COLUMNS, …, i + (WINDOW-1)·COLUMNS}` packed
/// little-endian into one value. This is arithmetic on secret bits, not an
/// index: the returned value is used only by [`select_point`]'s masked scan.
#[inline(always)]
fn column(scalar: &[Limb; LIMBS], i: usize) -> Limb {
    let mut value = 0u64;
    let mut j = 0;
    while j < WINDOW {
        let index = i + j * COLUMNS;
        let bit = (scalar[index / 64] >> (index % 64)) & 1;
        value |= bit << j;
        j += 1;
    }
    value
}

/// Select `Q[col]` by scanning every table entry and folding the match with a
/// full-width mask. The cost is fixed at `TABLE_LEN - 1` masked selects of a
/// projective point (3 field elements), independent of `col`.
fn select_point<K: FieldKernel<FieldDomain>>(
    k: &K,
    table: &Table<K>,
    col: Limb,
) -> P256Projective<K> {
    let mut x = P256Field::zero();
    x.copy_from(&table.q[0].x);
    let mut y = P256Field::zero();
    y.copy_from(&table.q[0].y);
    let mut z = P256Field::zero();
    z.copy_from(&table.q[0].z);
    let mut v = 1usize;
    while v < TABLE_LEN {
        let mask = ct_eq_u64(v as Limb, col);
        x = fselect(k, mask, &table.q[v].x, &x);
        y = fselect(k, mask, &table.q[v].y, &y);
        z = fselect(k, mask, &table.q[v].z, &z);
        v += 1;
    }
    P256Projective::new(x, y, z)
}

/// `k·G` by Horner over the comb columns: 64 doublings and 64 additions.
fn table_mul<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    ca: &P256Field<K>,
    cb: &P256Field<K>,
    table: &Table<K>,
    scalar: &[Limb; LIMBS],
) -> P256Projective<K> {
    let mut acc = P256Projective::new(P256Field::zero(), one(k), P256Field::zero());
    let mut i = COLUMNS;
    while i > 0 {
        i -= 1;
        acc = rcb_double(k, class, ca, cb, &acc);
        let selected = select_point(k, table, column(scalar, i));
        acc = rcb_add(k, class, cb, &acc, &selected);
    }
    acc
}

// ---------------------------------------------------------------------------
// Inversion and affine export
// ---------------------------------------------------------------------------

/// `p - 2`, the public Fermat exponent. `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P_MINUS_2: [Limb; LIMBS] = [
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// `a^(p-2)` by square-and-multiply over the **public** exponent `p-2`.
///
/// The exponent is a compile-time constant, so the branch on its bits carries no
/// secret; the base is secret and only ever feeds field multiplications. `a = 0`
/// maps to `0`, which is what the infinity export relies on.
pub(crate) fn invert<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    a: &P256Field<K>,
) -> P256Field<K> {
    let mut result = one(k);
    let mut bit = 256;
    while bit > 0 {
        bit -= 1;
        result = fsqr(k, class, &result);
        let word = P_MINUS_2[bit / 64] >> (bit % 64);
        if word & 1 == 1 {
            result = fmul(k, class, &result, a);
        }
    }
    result
}

struct Affine {
    x: Canonical4,
    y: Canonical4,
    /// All ones when the projective input was the point at infinity.
    infinity: Limb,
}

fn to_affine<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    p: &P256Projective<K>,
) -> Affine {
    // RCB's complete formulas are homogeneous projective: (X:Y:Z) denotes
    // the affine point (X/Z, Y/Z).
    let zinv = invert(k, class, &p.z);
    let x = fmul(k, class, &p.x, &zinv);
    let y = fmul(k, class, &p.y, &zinv);
    Affine {
        x: x.to_canonical(k),
        y: y.to_canonical(k),
        infinity: p.z.is_zero_mask(),
    }
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------

/// True only when this group **is** the standard P-256 group: matching prime,
/// `a`, `b`, order, cofactor, generator and plain ladder method.
///
/// A modified generator fails the coordinate comparison; a custom curve fails
/// the curve-member comparison; a foreign method fails
/// [`ec_method_field_is_plain`] or the ladder-step identity. Each then keeps its
/// own semantics on the caller's ladder.
///
/// A safe, null-free view of the same predicate over an already-live group.
///
/// Internal callers that hold a `&EcGroup` use this; the raw-pointer [`admits`]
/// remains the null-tolerant ABI entry that adopts the reference.
fn admits_group(group: &EcGroup) -> bool {
    // SAFETY: an `EcGroup`'s member pointers are NULL or live objects owned by
    // the group. Every dereference below is guarded by a null check, and an
    // admitted group's `meth` is a live, static method table (checked first).
    unsafe {
        if group.field.is_null()
            || group.a.is_null()
            || group.b.is_null()
            || group.order.is_null()
            || group.cofactor.is_null()
            || group.generator.is_null()
        {
            return false;
        }

        // The method must be exactly the plain prime-field ladder this engine
        // mirrors. A custom curve built through `EC_GROUP_new_curve_GFp` uses the
        // Montgomery method and fails here.
        if group.meth.is_null() || !ec_method_field_is_plain(&*group.meth) {
            return false;
        }
        let step_ok = (*group.meth).ladder_step.is_some_and(|step| {
            core::ptr::fn_addr_eq(step, ossl_ec_GFp_simple_ladder_step as EcLadderFn)
        });
        if !step_ok {
            return false;
        }

        if (*group.field).d.as_slice() != FIELD_MODULUS.as_slice()
            || (*group.order).d.as_slice() != ORDER_MODULUS.as_slice()
            || (*group.a).d.as_slice() != p_minus_3().as_slice()
            || (*group.b).d.as_slice() != tracked_b().as_slice()
            || (*group.cofactor).d.as_slice() != [1u64].as_slice()
        {
            return false;
        }

        let generator = &*group.generator;
        if generator.z_is_one == 0 || generator.x.is_null() || generator.y.is_null() {
            return false;
        }
        if (*generator.x).d.as_slice() != tracked_gx().as_slice()
            || (*generator.y).d.as_slice() != tracked_gy().as_slice()
        {
            return false;
        }
        true
    }
}

/// `group` is NULL or a live group; the caller adopts the raw slot into a
/// borrow at its own boundary and this predicate reads only the borrow.
pub(crate) fn admits(group: Option<&EcGroup>) -> bool {
    match group {
        Some(group) => admits_group(group),
        None => false,
    }
}

/// True when the admitted group's method supplies an override that must keep
/// precedence: its own `field_inverse_mod_ord`, and — when `check_mul` — its own
/// point multiplication. `admits_group` has already established that `meth` is a
/// live, static table, so the read is confined to this one boundary.
fn method_takes_precedence(group: &EcGroup, check_mul: bool) -> bool {
    // SAFETY: `group` was admitted, so `group.meth` is a live method table (the
    // same object `ec_method_field_is_plain` just dereferenced).
    unsafe {
        let meth = &*group.meth;
        meth.field_inverse_mod_ord.is_some() || (check_mul && meth.mul.is_some())
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod probe {
    use core::cell::{Cell, RefCell};
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::bn::bignum::BigNum;

    /// Which precondition refused the double-scalar arm. The discriminants are
    /// the indices into [`DOUBLE_REASONS`], so a test can name the exact
    /// precondition that turned the real verify route away instead of guessing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum DoubleDecline {
        Disabled = 0,
        NullResult,
        GroupRejected,
        ScalarU1,
        ScalarU2,
        PointAtInfinity,
        PointNotOnCurve,
        NullCoordinate,
        CoordinateRejected,
        KernelNotMont,
    }

    /// Every decline variant, in discriminant order.
    pub(crate) const DOUBLE_DECLINES: [DoubleDecline; 10] = [
        DoubleDecline::Disabled,
        DoubleDecline::NullResult,
        DoubleDecline::GroupRejected,
        DoubleDecline::ScalarU1,
        DoubleDecline::ScalarU2,
        DoubleDecline::PointAtInfinity,
        DoubleDecline::PointNotOnCurve,
        DoubleDecline::NullCoordinate,
        DoubleDecline::CoordinateRejected,
        DoubleDecline::KernelNotMont,
    ];

    impl DoubleDecline {
        pub(crate) const fn name(self) -> &'static str {
            match self {
                DoubleDecline::Disabled => "disabled by test seam",
                DoubleDecline::NullResult => "null result point",
                DoubleDecline::GroupRejected => "admits_group rejected",
                DoubleDecline::ScalarU1 => "u1 rejected (sign/width/range)",
                DoubleDecline::ScalarU2 => "u2 rejected (sign/width/range)",
                DoubleDecline::PointAtInfinity => "Q is the point at infinity",
                DoubleDecline::PointNotOnCurve => "EC_POINT_is_on_curve != 1",
                DoubleDecline::NullCoordinate => "null coordinate BIGNUM",
                DoubleDecline::CoordinateRejected => "Q coordinate rejected (sign/width)",
                DoubleDecline::KernelNotMont => "field kernel is not Mont",
            }
        }
    }

    /// Process-global, relaxed, and compiled only under `cfg(test)`. The route a
    /// benchmark-style caller exercises is one thread, but the counters are
    /// shared so a test can observe a call made on whichever harness thread ran
    /// it. Production has no counterpart: the whole module is `cfg(test)`.
    static DOUBLE_HITS: AtomicU64 = AtomicU64::new(0);
    static DOUBLE_DECLINE_TOTAL: AtomicU64 = AtomicU64::new(0);
    static DOUBLE_REASONS: [AtomicU64; 10] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];

    /// A snapshot of the double-scalar arm's admission decisions.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct DoubleStats {
        pub hits: u64,
        pub declines: u64,
        /// Indexed by `DoubleDecline as usize`.
        pub reasons: [u64; 10],
    }

    impl DoubleStats {
        /// A human-readable list of the non-zero decline counters, for a
        /// failing assertion to name the precondition that refused the route.
        pub(crate) fn decline_report(&self) -> String {
            let mut report = String::new();
            for reason in DOUBLE_DECLINES {
                let count = self.reasons[reason as usize];
                if count != 0 {
                    report.push_str(&format!("  {} = {count}\n", reason.name()));
                }
            }
            if report.is_empty() {
                report.push_str("  (no declines recorded)\n");
            }
            report
        }
    }

    pub(crate) fn double_stats() -> DoubleStats {
        let mut reasons = [0u64; 10];
        for (slot, counter) in reasons.iter_mut().zip(DOUBLE_REASONS.iter()) {
            *slot = counter.load(Ordering::Relaxed);
        }
        DoubleStats {
            hits: DOUBLE_HITS.load(Ordering::Relaxed),
            declines: DOUBLE_DECLINE_TOTAL.load(Ordering::Relaxed),
            reasons,
        }
    }

    pub(crate) fn reset_double_stats() {
        DOUBLE_HITS.store(0, Ordering::Relaxed);
        DOUBLE_DECLINE_TOTAL.store(0, Ordering::Relaxed);
        for counter in DOUBLE_REASONS.iter() {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub(super) fn record_double_decline(reason: DoubleDecline) {
        DOUBLE_DECLINE_TOTAL.fetch_add(1, Ordering::Relaxed);
        DOUBLE_REASONS[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    thread_local! {
        static TAKEN: Cell<u64> = const { Cell::new(0) };
        static SIGN_TAKEN: Cell<u64> = const { Cell::new(0) };
        static TYPED_KINV: Cell<u64> = const { Cell::new(0) };
        // One adoption of the nonce into the typed pipeline, so a test can count
        // the loop attempts a redraw produced.
        static TYPED_NONCE: Cell<u64> = const { Cell::new(0) };
        // One-shot, test-only redraw seam: the next successful typed write is
        // turned into the authority's `s == 0` retry. Never compiled outside
        // `cfg(test)` and never reachable from production behaviour.
        static FORCE_REDRAW: Cell<bool> = const { Cell::new(false) };
        // One-shot, test-only seam: the next typed `r` is treated as the
        // authority's `r == 0` rejection, so the setup must redraw the nonce.
        static FORCE_R_ZERO: Cell<bool> = const { Cell::new(false) };
        // The public `r` of every sign attempt, so a test can observe that a
        // forced redraw drew a fresh nonce. `r` is published output, not secret.
        static ATTEMPT_R: RefCell<Vec<[u64; 4]>> = const { RefCell::new(Vec::new()) };
        // Whether the typed slot was `None` at the start of each sign attempt.
        // The per-attempt scope is the clearing; a hoisted slot must be caught.
        static SLOT_START: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
        // One typed nonce draw (a KDF or range draw). A redraw must produce a
        // second one; the rejection tests count this.
        static TYPED_DRAW: Cell<u64> = const { Cell::new(0) };
        // One-shot, test-only seam: the next accepted typed nonce is replaced by
        // zero, so the caller's `k == 0` redraw is observable even though a real
        // zero draw is unreachable.
        static FORCE_NONCE_ZERO: Cell<bool> = const { Cell::new(false) };
        // Test-only control that makes the whole typed path unreachable, so a
        // test can compare against the pre-change generic sequence in the same
        // build.
        static TYPED_DISABLED: Cell<bool> = const { Cell::new(false) };
        // One successful write through the double-scalar arm, so a test can tell
        // whether the fast path was reached or the generic path ran.
        static DOUBLE_TAKEN: Cell<u64> = const { Cell::new(0) };
        // Test-only control that makes the double-scalar arm unreachable, so a
        // differential test can run the generic `ossl_ec_wNAF_mul` body in the
        // same build as the fast arm.
        static DOUBLE_DISABLED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn record() {
        TAKEN.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn record_sign() {
        SIGN_TAKEN.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn record_typed_kinv() {
        TYPED_KINV.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn count() -> u64 {
        TAKEN.with(|c| c.get())
    }

    pub(crate) fn sign_count() -> u64 {
        SIGN_TAKEN.with(|c| c.get())
    }

    pub(crate) fn typed_kinv_count() -> u64 {
        TYPED_KINV.with(|c| c.get())
    }

    pub(crate) fn record_typed_nonce() {
        TYPED_NONCE.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn typed_nonce_count() -> u64 {
        TYPED_NONCE.with(|c| c.get())
    }

    /// Arm the one-shot forced `s == 0` redraw.
    pub(crate) fn arm_forced_redraw() {
        FORCE_REDRAW.with(|c| c.set(true));
    }

    /// Consume the one-shot forced redraw; true exactly once after arming.
    pub(crate) fn take_forced_redraw() -> bool {
        FORCE_REDRAW.with(|c| c.replace(false))
    }

    /// Arm the one-shot forced `r == 0` rejection.
    pub(crate) fn arm_forced_r_zero() {
        FORCE_R_ZERO.with(|c| c.set(true));
    }

    /// Consume the one-shot forced `r == 0`; true exactly once after arming.
    pub(crate) fn take_forced_r_zero() -> bool {
        FORCE_R_ZERO.with(|c| c.replace(false))
    }

    pub(crate) fn clear_attempt_rs() {
        ATTEMPT_R.with(|v| v.borrow_mut().clear());
    }

    /// Record one attempt's published `r`. Test-only; `r` is the signature's
    /// public first component, never the nonce or the inverse.
    pub(crate) fn record_attempt_r(r: *const BigNum) {
        let mut limbs = [0u64; 4];
        // SAFETY: test-only; `r` is the live signature component the caller owns.
        if let Some(value) = unsafe { crate::bn::bignum::as_ref(r) } {
            for (slot, limb) in limbs.iter_mut().zip(value.d.iter()) {
                *slot = *limb;
            }
        }
        ATTEMPT_R.with(|v| v.borrow_mut().push(limbs));
    }

    pub(crate) fn attempt_rs() -> Vec<[u64; 4]> {
        ATTEMPT_R.with(|v| v.borrow().clone())
    }

    pub(crate) fn clear_slot_states() {
        SLOT_START.with(|v| v.borrow_mut().clear());
    }

    /// Record whether the typed slot was `None` at the start of an attempt.
    pub(crate) fn record_slot_state(is_none: bool) {
        SLOT_START.with(|v| v.borrow_mut().push(is_none));
    }

    pub(crate) fn slot_states() -> Vec<bool> {
        SLOT_START.with(|v| v.borrow().clone())
    }

    pub(crate) fn record_typed_draw() {
        TYPED_DRAW.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn typed_draw_count() -> u64 {
        TYPED_DRAW.with(|c| c.get())
    }

    /// Arm the one-shot forced zero nonce.
    pub(crate) fn arm_forced_nonce_zero() {
        FORCE_NONCE_ZERO.with(|c| c.set(true));
    }

    /// Consume the one-shot forced zero nonce; true exactly once after arming.
    pub(crate) fn take_forced_nonce_zero() -> bool {
        FORCE_NONCE_ZERO.with(|c| c.replace(false))
    }

    /// Disable (`true`) or restore (`false`) the typed path for this thread.
    pub(crate) fn set_typed_disabled(disabled: bool) {
        TYPED_DISABLED.with(|c| c.set(disabled));
    }

    pub(crate) fn typed_disabled() -> bool {
        TYPED_DISABLED.with(|c| c.get())
    }

    pub(super) fn record_double() {
        DOUBLE_TAKEN.with(|c| c.set(c.get() + 1));
        DOUBLE_HITS.fetch_add(1, Ordering::Relaxed);
    }

    /// The number of successful double-scalar writes on this thread.
    pub(crate) fn double_count() -> u64 {
        DOUBLE_TAKEN.with(|c| c.get())
    }

    /// Disable (`true`) or restore (`false`) the double-scalar arm for this
    /// thread.
    pub(crate) fn set_double_disabled(disabled: bool) {
        DOUBLE_DISABLED.with(|c| c.set(disabled));
    }

    pub(crate) fn double_disabled() -> bool {
        DOUBLE_DISABLED.with(|c| c.get())
    }

    /// Restores the double-scalar arm when dropped, including on panic.
    pub(crate) struct DoubleDisableGuard;

    impl DoubleDisableGuard {
        pub(crate) fn new() -> Self {
            set_double_disabled(true);
            Self
        }
    }

    impl Drop for DoubleDisableGuard {
        fn drop(&mut self) {
            set_double_disabled(false);
        }
    }
}

/// Attempt `k·G` on the fixed-base comb.
///
/// **Operand class: secret.** `k` is the private scalar (key generation), the
/// per-signature nonce (ECDSA signing setup) or an ECDH private scalar. Every
/// field operation below therefore uses [`OperandClass::Secret`] and the generic
/// Montgomery arm, never the fused CIOS kernel.
///
/// `None` means the call is not admitted (a different group, generator, method,
/// a negative or wider-than-four-limb scalar, or a non-Mont kernel) and the
/// caller must stay on the ladder. `Some(1)` is a written result; `Some(0)` is a
/// write-back failure.
///
/// The scalar *value* is admitted branch-free: it is reduced modulo the group
/// order with a constant-time mask and the comb consumes the reduced
/// representative, which is the value the ladder would multiply. An in-range
/// scalar is unchanged and an out-of-range one uses `k - n` (`k < 2n` for a
/// four-limb non-negative scalar), so the returned point is exactly the ladder's
/// point for every input without a secret-dependent conditional transfer.
///
/// # Safety
///
/// `r` is a live, uniquely-owned point compatible with `group`. `group` and
/// `scalar` are live by reference; the caller (the fixed-base arm of
/// `ossl_ec_wNAF_mul`) establishes that the point's coordinates are its own.
pub(crate) unsafe fn try_fixed_base_mul(
    group: &EcGroup,
    r: *mut EcPoint,
    scalar: &BigNum,
) -> Option<c_int> {
    if r.is_null() {
        return None;
    }
    if !admits_group(group) {
        return None;
    }

    // `neg` and the limb count are public scalar metadata; a negative or
    // wider-than-four-limb scalar keeps the generic path's semantics.
    if scalar.neg != 0 || scalar.d.len() > LIMBS {
        return None;
    }
    let mut k = [0u64; LIMBS];
    k[..scalar.d.len()].copy_from_slice(&scalar.d);

    // Branch-free admission of the scalar value. `ct_ge` returns an all-ones
    // mask when `k >= n`, and a non-negative four-limb scalar is below `2n`, so
    // the value the ladder multiplies for an out-of-range scalar is exactly
    // `k - n` (`k mod n`). Folding that mask into the scalar the comb consumes
    // reproduces the ladder's point for every input without a conditional
    // transfer, and the out-of-range value itself is never multiplied: it is
    // replaced by its reduced representative first.
    let out_of_range = ct_ge(&k, &ORDER_MODULUS);
    let mut k_minus_n = [0u64; LIMBS];
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (limb, next) = sub_borrow(k[i], ORDER_MODULUS[i], borrow);
        k_minus_n[i] = limb;
        borrow = next;
    }
    let mut reduced = [0u64; LIMBS];
    select_limbs(&mut reduced, out_of_range, &k_minus_n, &k);

    let SelectedFieldKernel::Mont(kernel) = select_field_kernel() else {
        return None;
    };
    let ca = P256Field::from_canonical(&kernel, &p_minus_3());
    let cb = P256Field::from_canonical(&kernel, &tracked_b());
    let table = mont_table();

    let proj = table_mul(&kernel, OperandClass::Secret, &ca, &cb, table, &reduced);
    let affine = to_affine(&kernel, OperandClass::Secret, &proj);

    // Affine write-back. `z` is 1 for a finite result and 0 for infinity; the
    // masks are already all-ones/all-zero, so the choice is branch-free. The
    // point's three coordinate owners are distinct, so each exclusive borrow
    // below is of a different `BIGNUM`.
    let z_value: Limb = 1 & !affine.infinity;
    // SAFETY: `r` is live and uniquely owned per this function's contract; its
    // `x`, `y` and `z` are the point's own distinct coordinate owners.
    unsafe {
        let point = &mut *r;
        if point.x.is_null() || point.y.is_null() || point.z.is_null() {
            return Some(0);
        }
        if !store_coordinate_owned(&mut *point.x, affine.x.as_limbs())
            || !store_coordinate_owned(&mut *point.y, affine.y.as_limbs())
            || !store_coordinate_owned(&mut *point.z, core::slice::from_ref(&z_value))
        {
            return Some(0);
        }
        point.z_is_one = (!affine.infinity & 1) as c_int;
    }

    #[cfg(test)]
    probe::record();

    Some(1)
}

/// The shared body of the two `u1·G + u2·Q` entry points, parameterised by the
/// caller's declared [`OperandClass`].
///
/// This is where the operand class reaches the field engine: [`OperandClass::Public`]
/// permits the fused CIOS kernel, [`OperandClass::Secret`] keeps the generic
/// Montgomery schedule. Both produce bit-identical points (the kernels agree on
/// every residue), so the class chooses the *implementation*, never the result.
///
/// `None` means *no* precondition below is established, and the caller must run
/// the unchanged generic `ossl_ec_wNAF_mul` body. Never an approximation and
/// never a dropped term: the identity arm is represented explicitly when a
/// scalar is zero.
///
/// Admission (all required):
///
/// - the group is the standard P-256 group [`admits_group`] accepts;
/// - both scalars are non-negative, at most four limbs and **below the group
///   order** (a non-canonical or negative scalar keeps the generic semantics);
/// - `Q` is not the point at infinity and `EC_POINT_is_on_curve` answers exactly
///   `1` — the same predicate the key-import path uses, so an off-curve point is
///   never fed to this arithmetic;
/// - `Q`'s Jacobian coordinates are non-negative and at most four limbs, and its
///   `Z` is non-zero (a stronger statement than non-infinity for `z_is_one == 0`).
///
/// The fixed-base comb supplies `u1·G`; a window-4 variable-base scan supplies
/// `u2·Q`; complete Renes–Costello–Batina addition combines them and a single
/// affine export writes the result. Every selection is a full-table masked
/// scan, so the scalar bits choose a mask, never a branch or an index — the
/// schedule is fixed for either operand class.
///
/// # Safety
///
/// `group` is live and `r` is a live, uniquely owned point compatible with it.
/// `g_scalar` and `p_scalar` are live; `point` is a live compatible point; `ctx`
/// is NULL or live. `r` may alias `point`: every coordinate is copied out before
/// the write-back begins.
unsafe fn double_scalar_mul_with_class(
    class: OperandClass,
    group: &EcGroup,
    r: *mut EcPoint,
    g_scalar: &BigNum,
    point: &EcPoint,
    p_scalar: &BigNum,
    ctx: *mut BnCtx,
) -> Option<c_int> {
    #[cfg(test)]
    if probe::double_disabled() {
        probe::record_double_decline(probe::DoubleDecline::Disabled);
        return None;
    }

    if r.is_null() {
        #[cfg(test)]
        probe::record_double_decline(probe::DoubleDecline::NullResult);
        return None;
    }
    if !admits_group(group) {
        #[cfg(test)]
        probe::record_double_decline(probe::DoubleDecline::GroupRejected);
        return None;
    }

    let u1 = match admit_public_scalar(g_scalar) {
        Some(value) => value,
        None => {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::ScalarU1);
            return None;
        }
    };
    let u2 = match admit_public_scalar(p_scalar) {
        Some(value) => value,
        None => {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::ScalarU2);
            return None;
        }
    };

    // SAFETY: `point` is live and compatible per this function's contract; its
    // three coordinate owners are distinct live `BIGNUM`s. `EC_POINT_is_at_infinity`
    // and `EC_POINT_is_on_curve` only read them.
    unsafe {
        if EC_POINT_is_at_infinity(group, point) != 0 {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::PointAtInfinity);
            return None;
        }
        if EC_POINT_is_on_curve(group, point, ctx) != 1 {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::PointNotOnCurve);
            return None;
        }
        if point.x.is_null() || point.y.is_null() || point.z.is_null() {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::NullCoordinate);
            return None;
        }
        let x = match admit_coordinate(&*point.x) {
            Some(value) => value,
            None => {
                #[cfg(test)]
                probe::record_double_decline(probe::DoubleDecline::CoordinateRejected);
                return None;
            }
        };
        let y = match admit_coordinate(&*point.y) {
            Some(value) => value,
            None => {
                #[cfg(test)]
                probe::record_double_decline(probe::DoubleDecline::CoordinateRejected);
                return None;
            }
        };
        let z = match admit_coordinate(&*point.z) {
            Some(value) => value,
            None => {
                #[cfg(test)]
                probe::record_double_decline(probe::DoubleDecline::CoordinateRejected);
                return None;
            }
        };

        let SelectedFieldKernel::Mont(kernel) = select_field_kernel() else {
            #[cfg(test)]
            probe::record_double_decline(probe::DoubleDecline::KernelNotMont);
            return None;
        };
        let ca = P256Field::from_canonical(&kernel, &p_minus_3());
        let cb = P256Field::from_canonical(&kernel, &tracked_b());

        // The point's Jacobian coordinates denote `(X/Z², Y/Z³)`. Homogeneous
        // coordinates denote `(X/Z, Y/Z)`, so `(Xj·Zj : Yj : Zj³)` is the same
        // point with no inversion. `z_is_one` keeps the authority's affine
        // short-cut, where `X` and `Y` already are the affine coordinates.
        let q = if point.z_is_one != 0 {
            P256Projective::new(
                P256Field::from_canonical(&kernel, &x),
                P256Field::from_canonical(&kernel, &y),
                one(&kernel),
            )
        } else {
            let zj = P256Field::from_canonical(&kernel, &z);
            let z2 = fsqr(&kernel, class, &zj);
            let z3 = fmul(&kernel, class, &z2, &zj);
            let xj = fmul(&kernel, class, &P256Field::from_canonical(&kernel, &x), &zj);
            P256Projective::new(xj, P256Field::from_canonical(&kernel, &y), z3)
        };

        let a = table_mul(&kernel, class, &ca, &cb, mont_table(), &u1);
        let b = variable_base_window_mul(&kernel, class, &ca, &cb, &q, &u2);
        let sum = rcb_add(&kernel, class, &cb, &a, &b);
        let affine = to_affine(&kernel, class, &sum);

        // Affine write-back, the same representation `try_fixed_base_mul`
        // writes: `Z = 1` for a finite result and `0` for infinity. Each
        // coordinate is a distinct owner, so the exclusive borrows below do not
        // conflict. `r`'s old contents are not read after the coordinate copies
        // above, so `r == point` is safe.
        let z_value: Limb = 1 & !affine.infinity;
        let out = &mut *r;
        if out.x.is_null() || out.y.is_null() || out.z.is_null() {
            return Some(0);
        }
        if !store_coordinate_owned(&mut *out.x, affine.x.as_limbs())
            || !store_coordinate_owned(&mut *out.y, affine.y.as_limbs())
            || !store_coordinate_owned(&mut *out.z, core::slice::from_ref(&z_value))
        {
            return Some(0);
        }
        out.z_is_one = (!affine.infinity & 1) as c_int;
    }

    #[cfg(test)]
    probe::record_double();

    Some(1)
}

/// The **verification-specific** `u1·G + u2·Q` entry point: the ECDSA verify
/// equation `u1 = m·s⁻¹`, `u2 = r·s⁻¹`, with `Q` the signer's public key.
///
/// Publicness is a property of the *caller*, not of the shape. This function is
/// the **only** production path that passes [`OperandClass::Public`], and it
/// exists because the sole caller — [`crate::ec::ecdsa_ossl::ossl_ecdsa_simple_verify_sig`]
/// — is the one place where every operand is established public from the
/// signature, digest and public key. The generic `u1·G + u2·Q` shape reached
/// through `EC_POINT_mul` does **not** establish that, so it uses
/// [`try_double_scalar_mul`] instead.
///
/// The group's own `mul` method keeps precedence: when it is present the generic
/// fallback `EC_POINT_mul` would dispatch to it, so this entry declines and the
/// caller stays on that path.
///
/// # Safety
///
/// [`double_scalar_mul_with_class`]'s contract, plus: every operand is public.
/// `group`, `g_scalar`, `point` and `p_scalar` are exactly the verification
/// operands, so declaring [`OperandClass::Public`] is a provenance guarantee the
/// caller must actually hold.
pub(crate) unsafe fn try_verify_double_scalar_mul(
    group: &EcGroup,
    r: *mut EcPoint,
    g_scalar: &BigNum,
    point: &EcPoint,
    p_scalar: &BigNum,
    ctx: *mut BnCtx,
) -> Option<c_int> {
    if !admits_group(group) {
        return None;
    }
    // A method that supplies its own `mul` must keep precedence; the fallback
    // `EC_POINT_mul` dispatches to it, so the fused arm must not bypass it.
    // SAFETY: `admits_group` returned true, so `group.meth` is a live, static table.
    if unsafe { (*group.meth).mul.is_some() } {
        return None;
    }
    // SAFETY: this entry point's contract is the helper's contract, and the
    // caller is the verification equation where every operand is public.
    unsafe {
        double_scalar_mul_with_class(
            OperandClass::Public,
            group,
            r,
            g_scalar,
            point,
            p_scalar,
            ctx,
        )
    }
}

/// The **generic shape-based** `u1·G + u2·Q` entry point used by
/// [`crate::ec::mult::ossl_ec_wNAF_mul`].
///
/// The shape `g·G + p·Q` is a general EC operation, not exclusively ECDSA
/// verification: `EC_POINT_mul` is a public API, so a secret scalar can reach
/// this shape. The shape therefore does **not** establish publicness, and this
/// entry always runs the generic [`OperandClass::Secret`] field arm — never the
/// fused kernel — even for the `u1·G + u2·Q` shape. The result is the same point
/// either way; only the field implementation differs.
///
/// # Safety
///
/// [`double_scalar_mul_with_class`]'s contract.
pub(crate) unsafe fn try_double_scalar_mul(
    group: &EcGroup,
    r: *mut EcPoint,
    g_scalar: &BigNum,
    point: &EcPoint,
    p_scalar: &BigNum,
    ctx: *mut BnCtx,
) -> Option<c_int> {
    // SAFETY: this entry point's contract is the helper's contract. The operand
    // class is fixed to Secret because the shape cannot vouch for provenance.
    unsafe {
        double_scalar_mul_with_class(
            OperandClass::Secret,
            group,
            r,
            g_scalar,
            point,
            p_scalar,
            ctx,
        )
    }
}

/// Admit a scalar for the `u1`/`u2` role: non-negative, at most four limbs and
/// below the group order. `None` keeps the caller on the generic path.
///
/// This is a **representation and range** test, not a secrecy test. Whether the
/// scalar is public is established by the entry point that calls the engine
/// ([`try_verify_double_scalar_mul`] for the verification equation), never by
/// the scalar's shape here.
fn admit_public_scalar(bn: &BigNum) -> Option<[Limb; LIMBS]> {
    if bn.neg != 0 {
        return None;
    }
    let limbs = super::limbs_from_slice(&bn.d)?;
    if ct_ge(&limbs, &ORDER_MODULUS) != 0 {
        return None;
    }
    Some(limbs)
}

/// Admit a point coordinate: non-negative and at most four limbs. A coordinate
/// is reduced modulo `p` by [`P256Field::from_canonical`], exactly as the
/// authority's field operations reduce it.
fn admit_coordinate(bn: &BigNum) -> Option<[Limb; LIMBS]> {
    if bn.neg != 0 {
        return None;
    }
    super::limbs_from_slice(&bn.d)
}

/// `k·Q` by a fixed window-4 schedule, at the caller's operand class.
///
/// 256 doublings and 64 additions, with the 16-entry table built by 15 complete
/// additions and scanned in full for every digit, so no scalar bit selects an
/// index or a branch. The fixed schedule is used for either class; `class` only
/// chooses the field kernel.
fn variable_base_window_mul<K: FieldKernel<FieldDomain>>(
    k: &K,
    class: OperandClass,
    ca: &P256Field<K>,
    cb: &P256Field<K>,
    q: &P256Projective<K>,
    scalar: &[Limb; LIMBS],
) -> P256Projective<K> {
    const VWINDOW: usize = 4;
    const VTABLE: usize = 1 << VWINDOW;

    let mut table: [P256Projective<K>; VTABLE] = core::array::from_fn(|_| {
        P256Projective::new(P256Field::zero(), P256Field::zero(), P256Field::zero())
    });
    table[0] = P256Projective::infinity(k);
    table[1] = projective_copy(q);
    let mut v = 2;
    while v < VTABLE {
        // `split_at_mut` keeps the read of `table[v - 1]` disjoint from the write
        // to `table[v]`; there is no raw pointer here.
        let (built, rest) = table.split_at_mut(v);
        rest[0] = rcb_add(k, class, cb, &built[v - 1], q);
        v += 1;
    }

    let mut acc = P256Projective::infinity(k);
    let mut w = COLUMNS;
    while w > 0 {
        w -= 1;
        acc = rcb_double(k, class, ca, cb, &acc);
        acc = rcb_double(k, class, ca, cb, &acc);
        acc = rcb_double(k, class, ca, cb, &acc);
        acc = rcb_double(k, class, ca, cb, &acc);

        let mut digit: Limb = 0;
        let mut j = 0;
        while j < VWINDOW {
            let index = w * VWINDOW + j;
            let bit = (scalar[index / 64] >> (index % 64)) & 1;
            digit |= bit << j;
            j += 1;
        }
        let selected = select_variable_point(k, &table, digit);
        acc = rcb_add(k, class, cb, &acc, &selected);
    }
    acc
}

/// A copy of a projective point, since the field owners have no `Clone`.
fn projective_copy<K>(p: &P256Projective<K>) -> P256Projective<K> {
    let mut x = P256Field::zero();
    x.copy_from(&p.x);
    let mut y = P256Field::zero();
    y.copy_from(&p.y);
    let mut z = P256Field::zero();
    z.copy_from(&p.z);
    P256Projective::new(x, y, z)
}

/// Select a window table entry by a full masked scan. `col` is derived from the
/// scalar; it never indexes the table, so the same code is correct for a scalar
/// of either operand class.
fn select_variable_point<K: FieldKernel<FieldDomain>>(
    k: &K,
    table: &[P256Projective<K>; 1 << 4],
    col: Limb,
) -> P256Projective<K> {
    let mut x = P256Field::zero();
    x.copy_from(&table[0].x);
    let mut y = P256Field::zero();
    y.copy_from(&table[0].y);
    let mut z = P256Field::zero();
    z.copy_from(&table[0].z);
    let mut v = 1usize;
    while v < table.len() {
        let mask = ct_eq_u64(v as Limb, col);
        x = fselect(k, mask, &table[v].x, &x);
        y = fselect(k, mask, &table[v].y, &y);
        z = fselect(k, mask, &table[v].z, &z);
        v += 1;
    }
    P256Projective::new(x, y, z)
}

/// Attempt `k⁻¹ mod n` on the fixed-width order engine.
///
/// `None` means the call is not admitted — a group, generator, curve or method
/// that [`admits`] refuses, or a negative or wider-than-four-limb operand — and
/// the caller must keep the generic Fermat inverse. `Some(canonical)` is the
/// inverse the caller writes back.
///
/// The operand is reduced modulo the order branch-free, exactly as
/// [`try_fixed_base_mul`] reduces a scalar, so a non-canonical value yields the
/// same residue the generic path's Montgomery base reduction yields. The value
/// `0` maps to `0`, which is what `0^(n-2) mod n` is.
///
/// The inverse is returned in the fixed-width [`Canonical4`] and the caller does
/// the write-back, so a caller whose `(r, x)` operands alias never forms two
/// conflicting borrows: the operand is fully staged before any output write.
pub(crate) fn try_inverse_order(group: &EcGroup, x: &BigNum) -> Option<Canonical4> {
    if !admits_group(group) {
        return None;
    }

    // `neg` and the limb count are the operand representation class; a negative
    // or wider-than-four-limb value keeps the generic path's semantics. The
    // staging is `stage_limbs`, so all four limb loads are performed at a fixed
    // iteration count for every 1–4 limb magnitude: a secret `k`'s normalised
    // length no longer selects the size of a `copy_from_slice`. (`stage_limbs`'
    // own load-address residual is the separately recorded MECH-01 obligation,
    // not a new one.)
    let scalar = import_scalar(x)?;
    Some(scalar.invert().to_canonical())
}

/// True when the typed signing entry may consume this `BIGNUM` as the private
/// scalar: a fixed-width magnitude. **This is a shape test, not a range test, and
/// it does not test the sign.**
///
/// The shape is the storage invariant [`stage_private_scalar`] enforces: the key's
/// scalar was established at fixed width ([`LIMBS`] limbs, high limbs zero) by the
/// import path, so the value is read at fixed offsets and no index depends on the
/// secret. A wider-than-[`LIMBS`] scalar is a public-invalid representation class
/// and keeps the caller on the generic sequence.
///
/// There is deliberately **no `d < n` predicate**. The typed entry reduces `d`
/// modulo the order, and the authority's Montgomery product does the same: on
/// OpenSSL 3.6.4, `ECDSA_do_sign_ex` with a fixed nonce and
/// `d ∈ {n-1, n, n+1, n+2, 2^256-1}` returns exactly
/// `k⁻¹(m + r·(d mod n)) mod n` (see `evidence/frc3/LEAKAGE-MODEL.md` §3.7). A
/// four-limb `d >= n` is therefore value-equivalent on both paths, so the old
/// secret-dependent range check was removed. A five-limb `d` is outside the fixed
/// width and stays on the generic `BIGNUM` sequence, where the sign function
/// reproduces the authority's own word-count refusal
/// (`ecdsa_ossl.c:362`, `ERR_R_BN_LIB`); see §3.11.
///
/// There is also deliberately **no `neg == 0` predicate**. The authority accepts a
/// negative private scalar and its signing sequence uses the magnitude; measured on
/// OpenSSL 3.6.4 (`evidence/frc3/negd/`), import answers `1`, the stored value keeps
/// the sign, and `ECDSA_do_sign_ex` returns the same `s` as the positive magnitude.
/// The crate stores a negative scalar at the same fixed width with its sign
/// preserved and signs its magnitude, so the sign never reaches the typed-vs-generic
/// selection — the previously reachable `neg` arm is unreachable by construction.
///
/// The only remaining observation is the width, which is a
/// public-invalid-representation class and not a function of the scalar's
/// magnitude.
///
/// A `BIGNUM` that is the private scalar of an `EC_KEY` has the fixed-width
/// storage invariant established by the import path; the caller passes it by
/// reference, so no raw adoption happens here.
pub(crate) fn adopts_scalar(bn: &BigNum) -> bool {
    stage_private_scalar(bn).is_some()
}

/// Stage a live `BIGNUM`'s magnitude at the fixed four-limb width **without
/// reducing it**. This is the fixed-width reader for the private scalar; the sign
/// is not read, because the authority signs the magnitude of a negative private
/// scalar and the sign has already been preserved on the stored object.
///
/// Every one of the [`LIMBS`] destination slots is written, and every one of the
/// [`LIMBS`] source loads is performed, regardless of the operand's normalised
/// limb count. The loop bound and the allocation shape are the public curve
/// width, never the operand's length; presence is a constant-time mask
/// (`constant_time_lt_s(i, n)`), not a select of the limb's value.
///
/// **The ingress is length-independent in instruction count.** For a present limb
/// the load reads `d[i]`; for an absent limb it reads `d[0]` and the presence mask
/// discards it. Two things are required for that to survive optimisation, and both
/// are present below: the *index* is selected with the presence mask rather than
/// letting `slice::get(i)` take a different path when `i >= len`, and the 0/1
/// presence bit passes through [`value_barrier`] so LLVM cannot reconstruct
/// `i < n` and predicate the load on it. Every load is in bounds for a non-empty
/// magnitude (`index` is `i < n` when present and `0 < n` when absent) and reads
/// an already initialised limb of the operand, so no uninitialised spare capacity
/// and no out-of-bounds byte is ever touched.
///
/// **Residual, stated rather than hidden.** The selected *address* still depends
/// on the presence mask, hence on the operand's length: an absent limb reads
/// `d[0]` instead of a fixed offset. The reads all lie inside the operand's own
/// at-most-[`LIMBS`]-limb allocation (at most 32 bytes), and the method is no
/// longer distinguishable by the *number* of loads, branches or executed
/// instructions; it remains distinguishable in principle by the address pattern.
/// This is recorded as a retained memory-access obligation, not claimed as a
/// fully address-independent ingress. A literal four-limb read of the operand's
/// spare capacity would remove even that, but is unsound for an externally
/// produced `BIGNUM` unless every producer zero-initialises the spare limbs; it
/// is therefore not used (AGENTS.md §2: reading uninitialised storage is UB, not
/// a timing trade). A zero magnitude (empty slice) takes the same all-zero
/// staging path for all four limbs; zero is public-invalid as a private scalar
/// and is not a normalised-length class of the secret population.
///
/// `None` means the operand is negative or wider than [`LIMBS`]; both are
/// public-invalid for a P-256 order element and keep the caller on the generic
/// path.
///
fn stage_limbs(bn: &BigNum) -> Option<SecretLimbs4> {
    if bn.neg != 0 {
        return None;
    }
    stage_magnitude(bn)
}

/// Stage a live `BIGNUM`'s magnitude at the fixed four-limb width, ignoring its
/// sign. The caller decides whether the sign is admissible.
///
/// This is the body of [`stage_limbs`] without the sign refusal, and the private-
/// scalar ingress uses it so that a negative caller scalar is stored at the same
/// fixed width as its positive magnitude (the authority preserves the sign and
/// signs the magnitude; `evidence/frc3/negd/`).
///
fn stage_magnitude(bn: &BigNum) -> Option<SecretLimbs4> {
    let src = bn.d.as_slice();
    if src.len() > LIMBS {
        return None;
    }
    let n = src.len();
    // Secret-bearing staging: `SecretLimbs4`'s `Drop` wipes every path.
    let mut ordinary = SecretLimbs4::zero();
    for (i, dst) in ordinary.limbs_mut().iter_mut().enumerate() {
        // The helper returns a `usize` mask; take its low bit and widen it to a
        // full `Limb` mask. Widening the all-ones `usize` directly would zero the
        // high half of every limb on a 32-bit target.
        //
        // The barrier is load-bearing and is applied to the 0/1 presence bit, not
        // to the widened limb, so it is portable. Without it LLVM reconstructs
        // `i < n` from the masked index and predicates the source load on it, so a
        // shorter operand still executes fewer loads (that is the `limb2` channel
        // this function exists to close). With the bit opaque the compiler must
        // keep a general in-bounds load on every iteration; the guard
        // (`index < n`) is always satisfied for a non-empty magnitude, so the same
        // instructions run for 1, 2, 3 and 4 significant limbs.
        let present_bit: Limb = value_barrier(constant_time_lt_s(i, n) & 1) as Limb;
        let present = Limb::MIN.wrapping_sub(present_bit);
        // Read a source limb on every iteration. `index` is `i` when limb `i` is
        // present and `0` when it is absent: `0 < n` for every non-empty
        // magnitude, so the load is unconditionally in bounds and performs the
        // same work for 1, 2, 3 and 4 significant limbs. The absent case reads
        // `d[0]`, an initialised limb of this same operand, and `present` zeroes
        // it below. For an empty magnitude all four iterations take the same
        // `get(0)`-on-empty path and stage zero.
        let index = i & (present as usize);
        let limb = src.get(index).copied().unwrap_or(0);
        *dst = limb & present;
    }
    Some(ordinary)
}

/// Read a **fixed-width private scalar** at four fixed offsets.
///
/// This is the signing ingress for the EC key's `d` after it has been established
/// in fixed-width storage ([`establish_private_scalar_storage`] or
/// [`new_fixed_width_private`]). The stored value has `d.len() == LIMBS` and every
/// limb in `0..LIMBS` initialised (zero in the high positions when the magnitude is
/// shorter), so all four loads are at constant offsets from the allocation base and
/// no index register is derived from the secret's value or length.
///
/// The reader refuses any operand whose representation is *not* the fixed width:
/// `d.len() != LIMBS` (a non-canonical width, or a scalar that never passed the
/// fixed-width ingress). That keeps the caller on the generic `BIGNUM` sequence,
/// whose sign function refuses a scalar wider than the order at the authority's own
/// coordinate (`ecdsa_ossl.c:362`; see `evidence/frc3/LEAKAGE-MODEL.md` §3.11). It
/// does **not** reduce modulo the order; canonicality is the caller's
/// [`adopts_scalar`] decision. The `neg` flag is **not** read: the authority's
/// signing sequence uses the magnitude of a negative private scalar, and the fixed-
/// width ingress preserves the sign on the stored object without letting it select a
/// path (`evidence/frc3/negd/`).
///
fn stage_private_scalar(bn: &BigNum) -> Option<SecretLimbs4> {
    if bn.d.len() != LIMBS {
        return None;
    }
    // `d.len() == LIMBS` establishes that limbs `0..LIMBS` are initialised and lie
    // within the allocation, so each indexed read is in bounds and reads only
    // initialised storage. The loop bound is the public curve width.
    let mut ordinary = SecretLimbs4::zero();
    for (i, dst) in ordinary.limbs_mut().iter_mut().enumerate() {
        *dst = bn.d[i];
    }
    Some(ordinary)
}

/// Read a fixed-width private scalar and reduce it to a [`P256Scalar`].
///
/// Same storage contract as [`stage_private_scalar`].
///
fn import_private_scalar(bn: &BigNum) -> Option<P256Scalar> {
    let ordinary = stage_private_scalar(bn)?;
    Some(P256Scalar::from_canonical_reduced(ordinary.limbs()))
}

/// Build the fixed-width storage for a private scalar from a caller `BIGNUM`.
///
/// `Some` is a fresh object with `d.len() == LIMBS` whose limbs are the
/// zero-extension of the operand's magnitude. It stages the operand **once**, with
/// the constant-instruction [`stage_magnitude`] masked read, then copies exactly
/// [`LIMBS`] limbs into a fixed-width object; it never runs `normalise`, so the
/// key-import trim `while v.last() == Some(&0)` no longer executes on the secret.
///
/// **This is the only read of a caller-supplied private-scalar `BIGNUM`.** The
/// returned object is distinct from `bn` and is what the key stores; every later
/// per-signature read goes through [`stage_private_scalar`] at the four fixed
/// offsets. The masked index below therefore has import-only scope: it can observe
/// the operand's normalised length once, on a value the caller supplied and still
/// owns, and never during a signature. That scope, and the reason the one-time
/// observation is admissible, are stated in `evidence/frc3/LEAKAGE-MODEL.md` §3.8.
/// Removing even this read is not possible for an arbitrary caller `BIGNUM`
/// without either mutating the caller's `const` object or reading uninitialised
/// spare capacity (AGENTS.md §2), which is why the residual is scoped rather than
/// claimed as removed.
///
/// The sign is **preserved**, not rejected: `neg` is copied to the new object as
/// data. The authority accepts a negative private scalar and keeps its sign
/// (`EC_KEY_get0_private_key` answers `-d`), so refusing it here would narrow the
/// domain; signing uses the magnitude in both implementations (`evidence/frc3/negd/`).
///
/// `None` means the magnitude is wider than [`LIMBS`] (public-invalid for a P-256
/// order element) or the allocation was refused; the caller keeps the authority's
/// `BN_dup` shape in that case.
///
pub(crate) fn new_fixed_width_private(bn: &BigNum) -> Option<*mut BigNum> {
    let neg = bn.neg;
    let staged = stage_magnitude(bn)?;
    let mut d = Vec::new();
    d.try_reserve_exact(LIMBS).ok()?;
    d.extend_from_slice(staged.limbs());
    crate::bn::bignum::try_new_owned_fixed_top(d, neg, LIMBS)
}

/// Establish the fixed-width private-scalar storage on an existing object, in
/// place.
///
/// The keygen, octet-import, object-copy and DHKEM ingress points already hold a
/// normalised private-scalar `BIGNUM`; this rewrites its limbs at the fixed width
/// and sets `d.len() == LIMBS`, so the signing ingress reads fixed offsets. The
/// The value is staged with the same constant-instruction [`stage_magnitude`] read
/// and the writer performs exactly [`LIMBS`] stores, whatever the operand's
/// normalised length. The operand's sign is left untouched: a negative scalar keeps
/// its sign and is signed by magnitude, as the authority does.
///
/// Unlike [`new_fixed_width_private`], the operand here is **crate-owned**: it was
/// just produced by keygen, `BN_bin2bn`, `BN_copy` or the DHKEM draw, so the
/// masked index observes a value that never crosses a caller boundary in variable
/// form. It runs once per key setup, never per signature; the per-signature readers
/// are [`stage_private_scalar`] and [`private_scalar_kdf_input`].
///
/// `false` means the magnitude is wider than [`LIMBS`], or capacity could not be
/// reserved; the object is then left exactly as it was (the caller keeps the
/// generic `BIGNUM` path), so a `false` answer never leaves a half-written value.
///
pub(crate) fn establish_private_scalar_storage(bn: &mut BigNum) -> bool {
    let Some(staged) = stage_magnitude(bn) else {
        return false;
    };
    if bn.d.len() == LIMBS {
        // Already at the fixed width: exactly `LIMBS` in-place stores.
        bn.d.copy_from_slice(staged.limbs());
        return true;
    }
    // Build the fixed-width magnitude in its own allocation first, so an
    // allocation failure leaves `bn` untouched. Exactly `LIMBS` stores initialise
    // the new block whatever the operand's normalised length, preserving the
    // import-time constant-instruction property; the old (secret) block is
    // cleansed before it is released.
    let mut fresh = Vec::new();
    if fresh.try_reserve_exact(LIMBS).is_err() {
        return false;
    }
    fresh.extend_from_slice(staged.limbs());
    crate::bn::limbs::cleanse_storage(&mut bn.d);
    bn.d = fresh;
    true
}
///
/// This is the one adoption boundary Design B step 1 introduces. The nonce `k`
/// produced by `ecdsa_sign_setup` is read here exactly once — its `neg` flag, its
/// normalised length and the masked limb staging inside [`import_scalar`] — and
/// thereafter exists only as a [`P256Scalar`], which has no length field. The
/// inverse never becomes a `BIGNUM`, so neither `store_coordinate`'s
/// value-derived `set_len` nor a later `import_scalar(kinv)` can observe it.
///
/// `None` means the typed hand-off is **not** admissible and the caller must use
/// the generic `BIGNUM` inverse unchanged. That is exactly the condition under
/// which `ossl_ec_group_do_inverse_ord` would not reach [`try_inverse_order`]:
/// a group [`admits`] refuses, a method that supplies its own
/// `field_inverse_mod_ord` (which must keep precedence), a missing `mont_data`
/// (the generic inverse refuses without it), or an operand that is negative or
/// wider than four limbs.
///
pub(crate) fn typed_order_inverse(group: &EcGroup, x: &BigNum) -> Option<P256Scalar> {
    if !admits_group(group) {
        return None;
    }
    // `ossl_ec_group_do_inverse_ord` dispatches a method-provided inverse first
    // and `ec_field_inverse_mod_ord` refuses without `mont_data`; both must keep
    // that behaviour rather than be bypassed here.
    if method_takes_precedence(group, false) || group.mont_data.is_null() {
        return None;
    }
    Some(import_scalar(x)?.invert())
}

/// A nonce drawn directly into the typed signing pipeline (Design B step 3).
///
/// Both `k` and `r` are produced in the typed domain by [`draw_typed_nonce`] and
/// [`typed_base_mul_x`]; no `BIGNUM` nonce exists on this path, so no
/// variable-length read of `k` occurs. `k` is a [`P256Scalar`], which has no
/// length field and wipes on `Drop`. `r` is `x(k·G) mod n` computed by
/// [`typed_base_mul_x`].
pub(crate) struct TypedNonce {
    k: P256Scalar,
    r: Option<P256Scalar>,
}

impl TypedNonce {
    /// A nonce whose `k` and `r` were both produced in the typed domain, with no
    /// intervening `BIGNUM` (Design B step 3).
    pub(crate) fn new(k: P256Scalar, r: P256Scalar) -> Self {
        Self { k, r: Some(r) }
    }

    /// `r = x(k·G) mod n`, the published first signature component, when the
    /// typed comb was admitted for this nonce.
    pub(crate) fn r(&self) -> Option<&P256Scalar> {
        self.r.as_ref()
    }

    /// True when the accepted `r` is the order's zero residue. The check is a
    /// branchless mask over the typed limbs; the accept/redraw branch it selects
    /// is the authority's own `r == 0` predicate, and `r` is published output.
    pub(crate) fn r_is_zero(&self) -> bool {
        self.r.as_ref().is_some_and(|r| r.is_zero_mask() != 0)
    }

    /// Finish the hand-off: the typed inverse of the same accepted nonce, joined
    /// with the typed `r` (when one was computed) and, on the fully typed path,
    /// the typed private scalar the nonce KDF consumed (Design B step 3).
    pub(crate) fn into_setup(self, typed_d: Option<P256Scalar>) -> TypedSetup {
        TypedSetup {
            r: self.r,
            kinv: self.k.invert(),
            typed_d,
        }
    }
}

/// The completed typed hand-off from `ecdsa_sign_setup` to
/// `ossl_ecdsa_simple_sign_sig`.
///
/// Every member is a [`P256Scalar`] and wipes on `Drop`. `r` is the published
/// component; `kinv` is secret and never becomes a `BIGNUM` on this path;
/// `typed_d` is present only when the nonce was drawn on the fully typed path,
/// where it is the same per-signature private scalar the KDF consumed, so the
/// signing arm reuses that one adoption instead of reading `d` again.
pub(crate) struct TypedSetup {
    r: Option<P256Scalar>,
    kinv: P256Scalar,
    typed_d: Option<P256Scalar>,
}

impl TypedSetup {
    pub(crate) fn r(&self) -> Option<&P256Scalar> {
        self.r.as_ref()
    }

    pub(crate) fn kinv(&self) -> &P256Scalar {
        &self.kinv
    }

    /// The private scalar adopted for the nonce KDF, when the fully typed nonce
    /// path ran. It is valid for this one signature only; it is not a cache in
    /// `EcKey` and cannot go stale.
    pub(crate) fn typed_d(&self) -> Option<&P256Scalar> {
        self.typed_d.as_ref()
    }
}

/// `x(k·G) mod n` on the fixed-base comb, entirely in the typed domain.
///
/// **Operand class: secret.** The scalar is the ECDSA nonce `k`, so the comb and
/// the affine export run with [`OperandClass::Secret`].
///
/// The nonce's canonical residue in `[0, n)` is the comb's scalar input, and the
/// affine `x` coordinate (a canonical field element in `[0, p)`) is reduced
/// modulo the group **order** — never the field prime — and returned as a
/// [`P256Scalar`]. This is the value the published `r` must equal:
/// `r = x(k·G) mod n`.
///
/// `None` when the build's field kernel is not the Montgomery one (the same
/// condition `try_fixed_base_mul` refuses on) or the result is the point at
/// infinity. `k ≡ 0 (mod n)` is excluded by the caller's non-zero nonce, so the
/// infinity case is unreachable; returning `None` keeps the generic sequence's
/// own answer rather than inventing a coordinate.
pub(crate) fn typed_base_mul_x(scalar: &P256Scalar) -> Option<P256Scalar> {
    let SelectedFieldKernel::Mont(kernel) = select_field_kernel() else {
        return None;
    };
    let ca = P256Field::from_canonical(&kernel, &p_minus_3());
    let cb = P256Field::from_canonical(&kernel, &tracked_b());
    // The comb consumes the ordinary bit representation. `Canonical4` scrubs the
    // residue on drop, so the plaintext copy is a short-lived owner.
    let canonical = scalar.to_canonical();
    let proj = table_mul(
        &kernel,
        OperandClass::Secret,
        &ca,
        &cb,
        mont_table(),
        canonical.as_array(),
    );
    let affine = to_affine(&kernel, OperandClass::Secret, &proj);
    if affine.infinity != 0 {
        return None;
    }
    Some(typed_r_from_x(affine.x.as_array()))
}

/// Reduce an affine `x` coordinate modulo the group order: `r = x mod n`.
///
/// This is the typed replacement for `BN_nnmod(r, x, order)`. `from_limbs`
/// reduces an arbitrary value below `2^256` (a P-256 field element is below `p`,
/// and `p < 2^256 < 2n` in this domain), so both `x < n` and `x >= n` land on
/// the ordinary canonical residue the generic reduction produces. The
/// `BIGNUM`'s normalised length is reproduced at the declassification boundary
/// (`declassify_coordinate` → `store_coordinate`), not here.
pub(crate) fn typed_r_from_x(x: &[Limb; LIMBS]) -> P256Scalar {
    P256Scalar::from_canonical_reduced(x)
}

/// Stage a live `BIGNUM`'s magnitude at the fixed four-limb width and reduce it
/// modulo the group order.
///
/// `None` means the operand is negative or wider than [`LIMBS`]; see
/// [`stage_limbs`] for the staging bound and its stated residual. A value below
/// `2^256` is reduced modulo the order by
/// [`P256Scalar::from_canonical_reduced`], which is where the generic path's own
/// Montgomery base reduction would leave it.
///
fn import_scalar(bn: &BigNum) -> Option<P256Scalar> {
    let ordinary = stage_limbs(bn)?;
    Some(P256Scalar::from_canonical_reduced(ordinary.limbs()))
}

/// Attempt the final ECDSA scalar arithmetic `s = k⁻¹·(m + r·d) mod n` on the
/// fixed-width P-256 order kernel.
///
/// This is the authority's own sequence — `to_mont(r)·d`, the fixed-pattern add
/// of `m`, then `to_mont(·)·kinv` — carried out entirely over [`P256Scalar`].
/// Every operand is encoded as `x·R` by [`P256Scalar::from_canonical_reduced`],
/// so the two Montgomery products cancel their `R⁻¹` factors and, after
/// [`P256Scalar::to_canonical`], the ordinary value is exactly the one the
/// generic path leaves in `s`:
///
/// ```text
///   t = (rR)·(dR)·R⁻¹ = R·(r·d)
///   u = t + (mR)      = R·(r·d + m)      (mod n)
///   s = u·(kinvR)·R⁻¹ = R·(r·d + m)·kinv ;  to_canonical(s) = (r·d + m)·kinv
/// ```
///
/// All modulus arithmetic is against the **order** (`OrderDomain`), never the
/// field prime; the two domains share no conversion. The final write is the only
/// declassification, through [`declassify_coordinate`], and it is the only
/// allocation on the path.
///
/// `None` means the call is not admitted — a group, generator, curve or method
/// [`admits`] refuses, a missing Montgomery context the generic sequence would
/// itself require, or a negative `r`/`m` or a wider-than-four-limb operand — and
/// the caller must keep the generic sequence unchanged. `Some(1)` is a written
/// result; `Some(0)` is a write-back failure with `s_out` left unchanged.
///
/// # Safety
///
/// `group` is a live group; `s_out` is a live, uniquely-owned `BIGNUM`; `r`, `d`,
/// `kinv` and `m` are live `BIGNUM`s. `s_out` may alias none of the operands.
/// True when the fully typed nonce path is admissible for `group`.
///
/// This is [`admits`] plus the conditions under which the typed comb, the typed
/// inverse and the typed signing arm are all taken: no method-provided `mul`
/// (which `EC_POINT_mul` would use instead of the comb), no method-provided
/// `field_inverse_mod_ord` (which must keep precedence), a Montgomery context,
/// and the Montgomery field kernel. If any condition fails, the caller keeps the
/// pre-change `BIGNUM` nonce draw and its generic sequence unchanged.
///
pub(crate) fn typed_nonce_admits(group: &EcGroup) -> bool {
    if !admits_group(group) {
        return false;
    }
    if method_takes_precedence(group, true) || group.mont_data.is_null() {
        return false;
    }
    matches!(select_field_kernel(), SelectedFieldKernel::Mont(_))
}

/// Adopt the private scalar as a typed order element for the signing arm.
///
/// **Precondition:** the caller has established [`adopts_scalar`] — the scalar is
/// in the fixed-width storage established at import. The reduction
/// [`P256Scalar::from_canonical_reduced`] performs is `d mod n`; for a canonical
/// key it is the identity, and for a non-canonical four-limb key it is exactly the
/// reduction the authority's Montgomery product performs (OpenSSL 3.6.4 measured;
/// `LEAKAGE-MODEL.md` §3.7). On the fully typed nonce path this one adoption is
/// also handed to the signing arm (through [`TypedSetup::typed_d`]), which is why
/// it must not be repeated there.
///
/// The nonce KDF must **not** use this reduced value: the authority feeds
/// `BN_bn2binpad(d, 96)`, the raw magnitude. [`private_scalar_kdf_input`] supplies
/// that unreduced encoding.
///
/// The value is read at the four fixed offsets of [`stage_private_scalar`]; the
/// returned [`P256Scalar`] has a volatile wipe and no length field.
///
pub(crate) fn admit_private_scalar(bn: &BigNum) -> Option<P256Scalar> {
    import_private_scalar(bn)
}

/// The nonce KDF's fixed-width private-key input: the **raw** four-limb magnitude,
/// zero-extended, big-endian.
///
/// The authority feeds `BN_bn2binpad(d, 96)` to the DSA-style nonce KDF, so a
/// non-canonical four-limb `d` contributes its unreduced 32-byte encoding. This
/// helper reproduces that input without reducing modulo the order, which is what
/// keeps the typed nonce draw value-identical to the authority for `d >= n`.
///
/// The returned [`Canonical32`] wipes its bytes on drop (AGENTS.md §5).
///
pub(crate) fn private_scalar_kdf_input(bn: &BigNum) -> Option<Canonical32> {
    let ordinary = stage_private_scalar(bn)?;
    Some(Canonical32::new(limbs_to_be(ordinary.limbs())))
}

/// Draw the signing nonce directly into a [`P256Scalar`] on the admitted P-256
/// path, with no `BIGNUM` `k` at any point.
///
/// The candidate bytes come from the typed counterparts of the authority's two
/// draws:
///
/// * `message != NULL`, `nonce_type == 0` — the DSA-style nonce KDF
///   (`SHA512(i ‖ d_padded ‖ message ‖ random)` with the `value < order`
///   rejection), fed the private scalar's **raw** fixed 32-byte encoding instead of
///   a length-dependent `BN_bn2binpad` (so a non-canonical `d` matches the
///   authority's transcript);
/// * `message == NULL` — the range draw, with the authority's `100`-draw bound;
/// * `message != NULL`, `nonce_type == 1` — D333's recorded reduction, which
///   answers 0 (reported by the caller at `ECDSA_OSSL_214`).
///
/// The rejection is performed on the typed value with the same `value < order`
/// predicate; a zero candidate is returned as a zero scalar, exactly as the
/// authority's draws accept it, and the caller's own `k == 0` test redraws.
/// `None` is the authority's generation failure.
///
/// # Safety
///
/// `message` is NULL or readable for `message_len` bytes; `ctx` is NULL or a
/// live `BN_CTX`.
pub(crate) unsafe fn draw_typed_nonce(
    d_kdf: &Canonical32,
    message: *const c_uchar,
    message_len: usize,
    nonce_type: c_uint,
    ctx: *mut BnCtx,
) -> Option<P256Scalar> {
    use crate::bn::rand::{
        ossl_bn_gen_dsa_nonce_fixed_top_be32, ossl_bn_priv_rand_range_fixed_top_be32,
    };

    #[cfg(test)]
    probe::record_typed_draw();

    // The KDF input is the caller's raw fixed-width private scalar (the
    // authority's `BN_bn2binpad(d, 96)` bytes), **not** a reduction modulo the
    // order. Its owner wipes the bytes on drop.
    let range = crate::ec::p256::order_be_bytes();
    let mut candidate = crate::bn::rand::CleanseOnDrop::<32>::new();
    // SAFETY: `message` is NULL or readable for `message_len` bytes per the
    // caller's contract; `ctx` is NULL or live. `candidate` is this frame's own.
    let ok = unsafe {
        if message.is_null() {
            ossl_bn_priv_rand_range_fixed_top_be32(&range, 0, ctx, candidate.as_mut_array())
        } else if nonce_type == 1 {
            0
        } else {
            ossl_bn_gen_dsa_nonce_fixed_top_be32(
                d_kdf.as_bytes(),
                &range,
                message,
                message_len,
                ctx,
                candidate.as_mut_array(),
            )
        }
    };
    let result = if ok == 1 {
        // The draw rejected every candidate `>= range`, so the value is below the
        // order; re-checking it here would branch on the same secret-derived
        // candidate a second time.
        Some(P256Scalar::from_be_bytes_admitted(candidate.as_array()))
    } else {
        None
    };
    #[cfg(test)]
    if result.is_some() {
        // One nonce entered the typed pipeline; a redraw records a second.
        probe::record_typed_nonce();
    }

    #[cfg(test)]
    if result.is_some() && probe::take_forced_nonce_zero() {
        // The real draw happened, so the RNG draw count is the authority's; the
        // accepted value is replaced by zero so the caller's redraw is observed.
        return Some(P256Scalar::zero());
    }
    result
}

pub(crate) fn try_sign_scalar(
    group: &EcGroup,
    s_out: &mut BigNum,
    r: &BigNum,
    d: &BigNum,
    kinv: &BigNum,
    m: &BigNum,
) -> Option<c_int> {
    if !admits_group(group) {
        return None;
    }
    // The generic sequence needs `mont_data`; refusing admission when it is
    // absent preserves that failure answer instead of silently succeeding.
    if group.mont_data.is_null() {
        return None;
    }

    // Every fixed-width intermediate below is a `P256Scalar`, whose
    // `SecretLimbs4` wipes on `Drop` — success, early return or unwind. `d` is
    // the key's private scalar, established at fixed width by the import path, so
    // it is read at fixed offsets; `r`, `kinv` and `m` are caller/published
    // operands and keep the external-operand staging.
    let r_s = import_scalar(r)?;
    let d_s = import_private_scalar(d)?;
    let kinv_s = import_scalar(kinv)?;
    let m_s = import_scalar(m)?;

    sign_adopted(s_out, &r_s, &d_s, &kinv_s, &m_s)
}

/// As [`try_sign_scalar`], but the nonce inverse is already the fixed-width typed
/// value produced by `ecdsa_sign_setup`'s typed hand-off.
///
/// The `BIGNUM` `k⁻¹` is never constructed on this path: no `store_coordinate`
/// write-back installs a value-derived length, and no `import_scalar(kinv)`
/// stages it back from the variable-length representation. `r`, `d` and `m` keep
/// the same adoption boundary and the same refusals as [`try_sign_scalar`], so a
/// non-admissible operand still answers `None` and the caller keeps the generic
/// sequence unchanged.
///
/// `None` means the call is not admitted — a group, generator, curve or method
/// [`admits`] refuses, a missing Montgomery context the generic sequence would
/// itself require, or a negative / wider-than-four-limb `r`, `d` or `m` — and
/// the caller must keep the generic sequence unchanged. `Some(1)` is a written
/// result; `Some(0)` is a write-back failure with `s_out` left unchanged.
///
pub(crate) fn try_sign_scalar_with_typed_inverse(
    group: &EcGroup,
    s_out: &mut BigNum,
    r: &BigNum,
    d: &BigNum,
    kinv: &P256Scalar,
    m: &BigNum,
) -> Option<c_int> {
    if !admits_group(group) {
        return None;
    }
    // The generic sequence needs `mont_data`; refusing admission when it is
    // absent preserves that failure answer instead of silently succeeding.
    if group.mont_data.is_null() {
        return None;
    }

    // `SecretLimbs4` wipes on `Drop`; `kinv` is owned by the caller, whose own
    // `Drop` wipes it on every exit. `d` is the fixed-width private scalar; `r`
    // and `m` keep the external-operand staging.
    let r_s = import_scalar(r)?;
    let d_s = import_private_scalar(d)?;
    let m_s = import_scalar(m)?;

    sign_adopted(s_out, &r_s, &d_s, kinv, &m_s)
}

/// The fully typed signing entry: `r` and `k⁻¹` are already [`P256Scalar`]s.
///
/// Design B steps 2–3. `r` was computed as `x(k·G) mod n` by the typed comb and
/// published by the setup, so it is not staged back from a `BIGNUM`. When the
/// nonce was drawn on the fully typed path, `typed_d` is the same per-signature
/// private scalar the KDF consumed, so `d` is not read again; otherwise (the
/// mixed step-1/2 arm) `d` keeps its `import_scalar` boundary. `m` always does.
/// The sequence and the single declassification of `s` are [`sign_adopted`]'s,
/// unchanged.
///
/// `None` means the call is not admitted — a group, generator, curve or method
/// [`admits`] refuses, a missing Montgomery context, or a non-adoptable `d`/`m` —
/// and the caller must keep the generic sequence unchanged. `Some(1)` is a
/// written result; `Some(0)` is a write-back failure with `s_out` unchanged.
///
pub(crate) fn try_sign_scalar_typed(
    group: &EcGroup,
    s_out: &mut BigNum,
    r: &P256Scalar,
    d: &BigNum,
    kinv: &P256Scalar,
    m: &BigNum,
    typed_d: Option<&P256Scalar>,
) -> Option<c_int> {
    if !admits_group(group) {
        return None;
    }
    if group.mont_data.is_null() {
        return None;
    }

    match typed_d {
        Some(d_s) => {
            let m_s = import_scalar(m)?;
            sign_adopted(s_out, r, d_s, kinv, &m_s)
        }
        None => {
            let d_s = import_private_scalar(d)?;
            let m_s = import_scalar(m)?;
            sign_adopted(s_out, r, &d_s, kinv, &m_s)
        }
    }
}

/// The shared typed sequence `s = k⁻¹·(m + r·d) mod n` over adopted operands.
///
/// Both entries above reach it with every operand in the fixed-width domain, so
/// the arithmetic is the same whether `k⁻¹` arrived as a `BIGNUM` or directly as
/// a [`P256Scalar`]. The final write is the only declassification, and it is
/// published at the engine's public four-limb width: no value-derived length is
/// installed while `s` is still a pending output (MECH-01, `s` context).
///
fn sign_adopted(
    s_out: &mut BigNum,
    r_s: &P256Scalar,
    d_s: &P256Scalar,
    kinv_s: &P256Scalar,
    m_s: &P256Scalar,
) -> Option<c_int> {
    let mut t = P256Scalar::zero();
    r_s.mul(d_s, &mut t);
    let mut u = P256Scalar::zero();
    t.add(m_s, &mut u);
    let mut out = P256Scalar::zero();
    u.mul(kinv_s, &mut out);
    let canonical = out.to_canonical();

    if !declassify_coordinate_fixed_owned(s_out, &canonical) {
        return Some(0);
    }
    #[cfg(test)]
    probe::record_sign();
    Some(1)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(clippy::expect_used)]
mod tests {
    use core::ptr;

    use super::*;
    use crate::bn::ctx::{BN_CTX_free, BN_CTX_new, BnCtx};
    use crate::bn::limbs;
    use crate::ec::curve::EC_GROUP_new_by_curve_name;
    use crate::ec::cvt::EC_GROUP_new_curve_GFp;
    use crate::ec::lib::{
        EC_GROUP_free, EC_GROUP_get0_generator, EC_GROUP_set_generator, EC_POINT_cmp,
        EC_POINT_copy, EC_POINT_free, EC_POINT_is_at_infinity, EC_POINT_mul, EC_POINT_new,
        EC_POINT_set_affine_coordinates,
    };
    use crate::runtime::obj::NID_X9_62_prime256v1;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn bn(limbs: Vec<Limb>) -> BigNum {
        let mut d = limbs;
        limbs::normalise(&mut d);
        BigNum {
            d,
            neg: 0,
            flags: 0,
        }
    }

    fn reduce_mod_order(v: &[Limb]) -> BigNum {
        let m = ORDER_MODULUS.to_vec();
        let r = limbs::rem_fallible(v, &m).expect("reference reduction mod order");
        bn(r)
    }

    struct Ctx {
        group: *mut EcGroup,
        ctx: *mut BnCtx,
        fast: *mut EcPoint,
        ladder: *mut EcPoint,
    }

    impl Ctx {
        unsafe fn new() -> Self {
            // SAFETY: every object is created here and released in `Drop`.
            unsafe {
                let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
                assert!(!group.is_null());
                let ctx = BN_CTX_new();
                assert!(!ctx.is_null());
                let fast = EC_POINT_new(group);
                let ladder = EC_POINT_new(group);
                assert!(!fast.is_null() && !ladder.is_null());
                Self {
                    group,
                    ctx,
                    fast,
                    ladder,
                }
            }
        }
    }

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: the pointers were created in `new` and are released once.
            unsafe {
                EC_POINT_free(self.fast);
                EC_POINT_free(self.ladder);
                BN_CTX_free(self.ctx);
                EC_GROUP_free(self.group);
            }
        }
    }

    /// `k·G` through the fast arm and through the variable-base ladder must be
    /// the same point for every admitted scalar. The population includes the
    /// exceptional scalars and several thousand pseudorandom values reduced mod
    /// `n`.
    #[test]
    fn fixed_and_variable_base_agree_over_thousands() {
        const CASES: usize = 4096;
        // SAFETY: all objects live for the test and are released by `Ctx`.
        unsafe {
            let c = Ctx::new();
            let generator = EC_GROUP_get0_generator(c.group);
            assert!(!generator.is_null());
            assert!(
                admits(c.group.as_ref()),
                "the standard group must be admitted"
            );

            let mut rng = Rng(0x5046_5033_5046_5033);
            let before = probe::count();
            for case in 0..CASES {
                let scalar = match case {
                    0 => bn(Vec::new()),
                    1 => bn(vec![1]),
                    2 => bn(vec![2]),
                    3 => bn(vec![3]),
                    4 => {
                        let mut n_minus_1 = ORDER_MODULUS.to_vec();
                        n_minus_1[0] -= 1;
                        bn(n_minus_1)
                    }
                    5 => {
                        let mut n_minus_2 = ORDER_MODULUS.to_vec();
                        n_minus_2[0] -= 2;
                        bn(n_minus_2)
                    }
                    6 => bn(vec![0, 1]),
                    7 => bn(vec![0, 0, 1]),
                    8 => bn(vec![0, 0, 0, 1]),
                    9 => bn(vec![u64::MAX, u64::MAX, u64::MAX, 0]),
                    _ => {
                        let raw = [rng.next(), rng.next(), rng.next(), rng.next()];
                        reduce_mod_order(&raw)
                    }
                };

                assert_eq!(
                    EC_POINT_mul(
                        c.group,
                        c.fast,
                        &scalar,
                        ptr::null(),
                        ptr::null_mut(),
                        c.ctx
                    ),
                    1,
                    "case {case}: fixed-base arm"
                );
                assert_eq!(
                    EC_POINT_mul(c.group, c.ladder, ptr::null(), generator, &scalar, c.ctx),
                    1,
                    "case {case}: ladder arm"
                );
                assert_eq!(
                    EC_POINT_cmp(c.group, c.fast, c.ladder, c.ctx),
                    0,
                    "case {case}: the fixed-base arm moved the point, scalar {:x?}",
                    scalar.d
                );
                match case {
                    0 => assert_eq!(EC_POINT_is_at_infinity(c.group, c.fast), 1),
                    1 => assert_eq!(EC_POINT_cmp(c.group, c.fast, generator, c.ctx), 0),
                    _ => {}
                }
            }
            // The fast arm must actually have run, not fallen back 4,096 times.
            assert_eq!(probe::count() - before, CASES as u64);
        }
    }

    /// The admitted arm is the one `EC_POINT_mul` takes for `k·G` on the standard
    /// group, and it yields the generator for `k = 1`.
    #[test]
    fn the_fast_arm_is_reachable() {
        // SAFETY: all objects live for the test and are released by `Ctx`.
        unsafe {
            let c = Ctx::new();
            let before = probe::count();
            let one = bn(vec![1]);
            assert_eq!(
                EC_POINT_mul(c.group, c.fast, &one, ptr::null(), ptr::null_mut(), c.ctx),
                1
            );
            assert_eq!(probe::count(), before + 1);
            let generator = EC_GROUP_get0_generator(c.group);
            assert_eq!(EC_POINT_cmp(c.group, c.fast, generator, c.ctx), 0);
        }
    }

    /// An out-of-range scalar is reduced branch-free and the comb returns the
    /// ladder's point for it. The fast arm is entered (probe advances) for every
    /// case, so this also guards that admission did not become a secret-derived
    /// early exit.
    #[test]
    fn out_of_range_scalars_match_the_generator_ladder() {
        // SAFETY: all objects live for the test and are released by `Ctx`.
        unsafe {
            let c = Ctx::new();
            let generator = EC_GROUP_get0_generator(c.group);
            assert!(!generator.is_null());

            let n = ORDER_MODULUS.to_vec();
            let mut n_plus_1 = n.clone();
            n_plus_1[0] += 1;
            let mut n_plus_2 = n.clone();
            n_plus_2[0] += 2;
            let cases = [
                bn(n),
                bn(n_plus_1),
                bn(n_plus_2),
                bn(vec![u64::MAX, u64::MAX, u64::MAX, u64::MAX]),
            ];

            for (case, scalar) in cases.iter().enumerate() {
                let before = probe::count();
                assert_eq!(
                    EC_POINT_mul(c.group, c.fast, scalar, ptr::null(), ptr::null_mut(), c.ctx),
                    1,
                    "case {case}: fixed-base arm"
                );
                assert_eq!(
                    probe::count(),
                    before + 1,
                    "case {case}: the branch-free admission must enter the comb"
                );
                assert_eq!(
                    EC_POINT_mul(c.group, c.ladder, ptr::null(), generator, scalar, c.ctx),
                    1,
                    "case {case}: ladder arm"
                );
                assert_eq!(
                    EC_POINT_cmp(c.group, c.fast, c.ladder, c.ctx),
                    0,
                    "case {case}: an out-of-range scalar must keep the ladder's point"
                );
            }
        }
    }

    /// Drive `k·point` on a group that must be refused and confirm (a) admission
    /// fails, (b) the fast arm is not entered, and (c) the result still matches
    /// the variable-base ladder on that same group.
    unsafe fn refusal_case(group: *mut EcGroup) {
        // SAFETY: the caller supplies a live group; points and a context are made
        // and released here.
        unsafe {
            assert!(
                !admits(group.as_ref()),
                "the non-standard group must be refused"
            );
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let fast = EC_POINT_new(group);
            let ladder = EC_POINT_new(group);
            assert!(!fast.is_null() && !ladder.is_null());
            let generator = EC_GROUP_get0_generator(group);
            assert!(!generator.is_null());

            // The order inverse uses the same predicate: a refused group keeps the
            // generic Fermat path.
            let operand = bn(vec![0x1234_5678_9abc_def0]);
            assert!(
                try_inverse_order(&*group, &operand).is_none(),
                "the inverse arm must be refused on the same predicate"
            );
            let mut signed = bn(Vec::new());
            assert_eq!(
                try_sign_scalar(&*group, &mut signed, &operand, &operand, &operand, &operand),
                None,
                "the scalar-sign arm must be refused on the same predicate"
            );

            let scalar = bn(vec![0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321]);
            let before = probe::count();
            assert_eq!(
                EC_POINT_mul(group, fast, &scalar, ptr::null(), ptr::null_mut(), ctx),
                1
            );
            assert_eq!(probe::count(), before, "the fast arm must not run");
            assert_eq!(
                EC_POINT_mul(group, ladder, ptr::null(), generator, &scalar, ctx),
                1
            );
            assert_eq!(EC_POINT_cmp(group, fast, ladder, ctx), 0);

            EC_POINT_free(fast);
            EC_POINT_free(ladder);
            BN_CTX_free(ctx);
        }
    }

    /// A modified generator keeps its own semantics.
    #[test]
    fn a_modified_generator_is_refused() {
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let two = bn(vec![2]);
            let two_g = EC_POINT_new(group);
            assert!(!two_g.is_null());
            assert_eq!(
                EC_POINT_mul(group, two_g, &two, ptr::null(), ptr::null_mut(), ctx),
                1
            );
            assert_eq!(
                EC_GROUP_set_generator(group, two_g, (*group).order, (*group).cofactor),
                1
            );
            refusal_case(group);

            EC_POINT_free(two_g);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// A group whose generator is standard but whose order is not keeps its own
    /// semantics.
    #[test]
    fn a_modified_order_is_refused() {
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let generator_copy = EC_POINT_new(group);
            assert!(!generator_copy.is_null());
            assert_eq!(
                EC_POINT_copy(generator_copy, EC_GROUP_get0_generator(group)),
                1
            );
            let mut n_minus_1 = ORDER_MODULUS.to_vec();
            n_minus_1[0] -= 1;
            let n_minus_1 = bn(n_minus_1);
            assert_eq!(
                EC_GROUP_set_generator(group, generator_copy, &n_minus_1, (*group).cofactor),
                1
            );
            refusal_case(group);

            EC_POINT_free(generator_copy);
            EC_GROUP_free(group);
        }
    }

    /// A foreign method (`EC_GFp_mont_method`, the method
    /// `EC_GROUP_new_curve_GFp` installs) with the standard prime, curve and
    /// generator is refused on the method predicate alone.
    #[test]
    fn a_foreign_method_is_refused() {
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let p = bn(FIELD_MODULUS.to_vec());
            let a = bn(p_minus_3().to_vec());
            let b = bn(tracked_b().to_vec());
            let group = EC_GROUP_new_curve_GFp(&p, &a, &b, ctx);
            assert!(!group.is_null());
            let g = EC_POINT_new(group);
            assert!(!g.is_null());
            let gx = bn(tracked_gx().to_vec());
            let gy = bn(tracked_gy().to_vec());
            assert_eq!(EC_POINT_set_affine_coordinates(group, g, &gx, &gy, ctx), 1);
            let order = bn(ORDER_MODULUS.to_vec());
            let cofactor = bn(vec![1]);
            assert_eq!(EC_GROUP_set_generator(group, g, &order, &cofactor), 1);
            refusal_case(group);

            EC_POINT_free(g);
            EC_GROUP_free(group);
            BN_CTX_free(ctx);
        }
    }

    /// A custom curve — a different named curve with its own valid generator —
    /// keeps its own semantics.
    #[test]
    fn a_different_curve_is_refused() {
        use crate::runtime::obj::NID_secp256k1;
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_secp256k1);
            assert!(!group.is_null());
            refusal_case(group);
            EC_GROUP_free(group);
        }
    }

    /// MECH-03 D1: on an **admitted** group, a scalar operand that is negative or
    /// wider than [`LIMBS`] must be refused before anything is staged or written.
    ///
    /// The pre-existing refusal tests only exercise non-admitted groups, where
    /// `admits` short-circuits before the operand checks. This case holds the
    /// group admitted and varies one operand position at a time, so the `neg` and
    /// `len` refusals in [`import_scalar`] (for `r`, `kinv`, `m`) and in
    /// [`stage_private_scalar`] (for `d`) are the reason for each `None`.
    /// It also confirms the refusal is side-effect-free: the probe does not
    /// advance and `s_out` keeps its previous magnitude.
    #[test]
    fn an_admitted_group_refuses_negative_and_wide_scalar_operands() {
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let c = Ctx::new();
            assert!(
                admits(c.group.as_ref()),
                "the standard group must be admitted"
            );

            // Four limbs, so the fixed-width private-scalar ingress admits the
            // `d` position and a bad operand in another position is what refuses
            // the call. A shorter `valid` value would make the `d` staging refuse
            // independently and weaken the test.
            let valid = bn(vec![
                0x1234_5678_9abc_def0,
                0x0fed_cba9_8765_4321,
                0x0000_0000_0000_1111,
                0x0000_0000_0000_2222,
            ]);
            let mut negative = bn(vec![0x1234_5678_9abc_def0]);
            negative.neg = 1;
            let wide = bn(vec![1, 2, 3, 4, 5]);
            assert_eq!(negative.neg, 1, "the operand must be negative");
            assert_eq!(
                wide.d.len(),
                LIMBS + 1,
                "the operand must be wider than LIMBS"
            );

            // One operand position (`r`, `d`, `kinv`, `m`) at a time.
            for position in 0..4 {
                for (label, bad) in [("negative", &negative), ("wide", &wide)] {
                    let mut operands: [&BigNum; 4] = [&valid, &valid, &valid, &valid];
                    operands[position] = bad;
                    let mut out = bn(vec![0xdead_beef]);
                    let before = probe::sign_count();
                    assert_eq!(
                        try_sign_scalar(
                            &*c.group,
                            &mut out,
                            operands[0],
                            operands[1],
                            operands[2],
                            operands[3],
                        ),
                        None,
                        "position {position}: a {label} operand must be refused on an admitted group"
                    );
                    assert_eq!(
                        probe::sign_count(),
                        before,
                        "position {position}: the typed arm must not run for a {label} operand"
                    );
                    assert_eq!(
                        out.d,
                        vec![0xdead_beef],
                        "position {position}: a refused operand must leave s_out unchanged"
                    );
                }
            }
        }
    }

    /// Convert a Jacobian point to affine `(x, y)`: `(X/Z², Y/Z³)`.
    fn jacobian_affine(
        kernel: &Mont<FieldDomain>,
        p: &P256Projective<Mont<FieldDomain>>,
    ) -> (Canonical4, Canonical4) {
        let zinv = invert(kernel, OperandClass::Secret, &p.z);
        let zinv2 = fsqr(kernel, OperandClass::Secret, &zinv);
        let zinv3 = fmul(kernel, OperandClass::Secret, &zinv2, &zinv);
        let x = fmul(kernel, OperandClass::Secret, &p.x, &zinv2);
        let y = fmul(kernel, OperandClass::Secret, &p.y, &zinv3);
        (x.to_canonical(kernel), y.to_canonical(kernel))
    }

    /// The Jacobian reference schedule is correct on the non-exceptional inputs it
    /// admits (`dbl-2001-b` a=-3 doubling, `add-2007-bl` addition), checked against
    /// the variable-base ladder.
    #[test]
    fn the_jacobian_reference_matches_the_ladder() {
        // SAFETY: all objects live for the test and are released here.
        unsafe {
            let c = Ctx::new();
            let kernel = Mont::<FieldDomain>::default();
            let g = P256Projective::new(
                P256Field::from_canonical(&kernel, &tracked_gx()),
                P256Field::from_canonical(&kernel, &tracked_gy()),
                one(&kernel),
            );

            let two = jacobian::double(&kernel, OperandClass::Secret, &g);
            let three = jacobian::add(&kernel, OperandClass::Secret, &g, &two);

            let point = EC_POINT_new(c.group);
            let expected = EC_POINT_new(c.group);
            assert!(!point.is_null() && !expected.is_null());
            let generator = EC_GROUP_get0_generator(c.group);

            for (actual, scalar) in [(two, 2u64), (three, 3u64)] {
                let (x, y) = jacobian_affine(&kernel, &actual);
                let xb = bn(x.as_limbs().to_vec());
                let yb = bn(y.as_limbs().to_vec());
                assert_eq!(
                    EC_POINT_set_affine_coordinates(c.group, point, &xb, &yb, c.ctx),
                    1
                );
                let k = bn(vec![scalar]);
                assert_eq!(
                    EC_POINT_mul(c.group, expected, ptr::null(), generator, &k, c.ctx),
                    1
                );
                assert_eq!(
                    EC_POINT_cmp(c.group, point, expected, c.ctx),
                    0,
                    "Jacobian reference disagrees with the ladder for {scalar}G"
                );
            }

            EC_POINT_free(point);
            EC_POINT_free(expected);
        }
    }

    /// Homogeneous projective equality: `(X1:Y1:Z1) ~ (X2:Y2:Z2)` when
    /// `X1·Z2 = X2·Z1` and `Y1·Z2 = Y2·Z1` (both at infinity when `Z1 = Z2 = 0`).
    fn projectively_equal(
        kernel: &Mont<FieldDomain>,
        a: &P256Projective<Mont<FieldDomain>>,
        b: &P256Projective<Mont<FieldDomain>>,
    ) -> bool {
        let zero = P256Field::<Mont<FieldDomain>>::zero();
        let xz = fsub(
            kernel,
            &fmul(kernel, OperandClass::Secret, &a.x, &b.z),
            &fmul(kernel, OperandClass::Secret, &b.x, &a.z),
        );
        let yz = fsub(
            kernel,
            &fmul(kernel, OperandClass::Secret, &a.y, &b.z),
            &fmul(kernel, OperandClass::Secret, &b.y, &a.z),
        );
        let _ = zero;
        xz.is_zero_mask() != 0 && yz.is_zero_mask() != 0
    }

    /// The complete formula pins the exceptional cases PFP-22 names: infinity,
    /// doubling, `P + (-P)`, and the generator as a non-special point.
    #[test]
    fn the_complete_formula_pins_the_exceptional_cases() {
        let kernel = Mont::<FieldDomain>::default();
        let ca = P256Field::from_canonical(&kernel, &p_minus_3());
        let cb = P256Field::from_canonical(&kernel, &tracked_b());
        let g = P256Projective::new(
            P256Field::from_canonical(&kernel, &tracked_gx()),
            P256Field::from_canonical(&kernel, &tracked_gy()),
            one(&kernel),
        );
        let infinity = P256Projective::new(P256Field::zero(), one(&kernel), P256Field::zero());

        // infinity + G = G and G + infinity = G
        assert!(projectively_equal(
            &kernel,
            &rcb_add(&kernel, OperandClass::Secret, &cb, &infinity, &g),
            &g
        ));
        assert!(projectively_equal(
            &kernel,
            &rcb_add(&kernel, OperandClass::Secret, &cb, &g, &infinity),
            &g
        ));

        // G + G = 2G, the doubling case.
        let two = rcb_add(&kernel, OperandClass::Secret, &cb, &g, &g);
        assert!(projectively_equal(
            &kernel,
            &two,
            &rcb_double(&kernel, OperandClass::Secret, &ca, &cb, &g)
        ));

        // G + (-G) = infinity.
        let mut neg_x = P256Field::zero();
        neg_x.copy_from(&g.x);
        let mut neg_z = P256Field::zero();
        neg_z.copy_from(&g.z);
        let neg_y = fsub(&kernel, &P256Field::zero(), &g.y);
        let neg_g = P256Projective::new(neg_x, neg_y, neg_z);
        let sum = rcb_add(&kernel, OperandClass::Secret, &cb, &g, &neg_g);
        assert_ne!(sum.z.is_zero_mask(), 0, "G + (-G) must be infinity");

        // 2·infinity = infinity.
        let doubled_infinity = rcb_double(&kernel, OperandClass::Secret, &ca, &cb, &infinity);
        assert_ne!(doubled_infinity.z.is_zero_mask(), 0);
    }

    /// A field kernel that counts multiplications and squarings, so the formula
    /// comparison is measured rather than asserted.
    struct Counting {
        inner: Mont<FieldDomain>,
        m: core::cell::Cell<usize>,
        s: core::cell::Cell<usize>,
    }

    impl Counting {
        fn new() -> Self {
            Self {
                inner: Mont::<FieldDomain>::default(),
                m: core::cell::Cell::new(0),
                s: core::cell::Cell::new(0),
            }
        }

        fn reset(&self) {
            self.m.set(0);
            self.s.set(0);
        }

        fn counts(&self) -> (usize, usize, f64) {
            let m = self.m.get();
            let s = self.s.get();
            // Conventional weights: one multiplication 1.0, one squaring 0.8.
            (m, s, m as f64 + 0.8 * s as f64)
        }
    }

    impl FieldKernel<FieldDomain> for Counting {
        const ID: KernelId = KernelId::Mont;

        fn from_limbs(&self, out: &mut [Limb; LIMBS], ordinary: &[Limb; LIMBS]) {
            self.inner.from_limbs(out, ordinary)
        }
        fn to_limbs(&self, out: &mut [Limb; LIMBS], repr: &[Limb; LIMBS]) {
            self.inner.to_limbs(out, repr)
        }
        fn mul(&self, out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS]) {
            self.m.set(self.m.get() + 1);
            self.inner.mul(out, a, b)
        }
        fn sqr(&self, out: &mut [Limb; LIMBS], a: &[Limb; LIMBS]) {
            self.s.set(self.s.get() + 1);
            self.inner.sqr(out, a)
        }
        fn add(&self, out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS]) {
            self.inner.add(out, a, b)
        }
        fn sub(&self, out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS]) {
            self.inner.sub(out, a, b)
        }
        fn reduce(&self, out: &mut [Limb; LIMBS], wide: &[Limb; 8]) {
            self.inner.reduce(out, wide)
        }
        fn select(
            &self,
            out: &mut [Limb; LIMBS],
            mask: Limb,
            a: &[Limb; LIMBS],
            b: &[Limb; LIMBS],
        ) {
            self.inner.select(out, mask, a, b)
        }
        fn cswap(&self, mask: Limb, a: &mut [Limb; LIMBS], b: &mut [Limb; LIMBS]) {
            self.inner.cswap(mask, a, b)
        }
    }

    /// Measure both schedules' multiplication/squaring counts and the weighted cost
    /// of the comb's actual mix (64 additions + 64 doublings).
    #[test]
    fn formula_weighted_cost_is_measured() {
        let k = Counting::new();
        let ca = P256Field::from_canonical(&k, &p_minus_3());
        let cb = P256Field::from_canonical(&k, &tracked_b());
        let g = P256Projective::new(
            P256Field::from_canonical(&k, &tracked_gx()),
            P256Field::from_canonical(&k, &tracked_gy()),
            one(&k),
        );
        let two = jacobian::double(&k, OperandClass::Secret, &g);

        k.reset();
        let _ = rcb_add(&k, OperandClass::Secret, &cb, &g, &g);
        let rcb_add_cost = k.counts();

        k.reset();
        let _ = rcb_double(&k, OperandClass::Secret, &ca, &cb, &g);
        let rcb_dbl_cost = k.counts();

        k.reset();
        let _ = jacobian::double(&k, OperandClass::Secret, &g);
        let jac_dbl_cost = k.counts();

        k.reset();
        let _ = jacobian::add(&k, OperandClass::Secret, &g, &two);
        let jac_add_cost = k.counts();

        // Structure of the schedules (M, S).
        assert_eq!((rcb_add_cost.0, rcb_add_cost.1), (14, 0));
        assert_eq!((rcb_dbl_cost.0, rcb_dbl_cost.1), (14, 0));
        assert_eq!((jac_dbl_cost.0, jac_dbl_cost.1), (3, 5));
        assert_eq!((jac_add_cost.0, jac_add_cost.1), (11, 5));

        let rcb_mix = 64.0 * (rcb_add_cost.2 + rcb_dbl_cost.2);
        let jac_mix = 64.0 * (jac_add_cost.2 + jac_dbl_cost.2);
        println!(
            "RCB add {:.1} dbl {:.1} mix {:.1}; Jacobian add {:.1} dbl {:.1} mix {:.1}",
            rcb_add_cost.2, rcb_dbl_cost.2, rcb_mix, jac_add_cost.2, jac_dbl_cost.2, jac_mix
        );
        // The raw Jacobian mix is cheaper; the admitted arm is RCB because the
        // Jacobian addition is not complete. Record the measured relationship.
        assert!(jac_mix < rcb_mix);
    }

    /// PFP-4: on the admitted group the specialised order inverse must equal the
    /// generic Fermat body (`ec_field_inverse_mod_ord`'s
    /// `bn_mod_exp_mont_fixed_top`) limb for limb, including non-canonical
    /// operands, the nonce-shaped distribution and the aliased `r == x` call the
    /// signing path makes.
    #[test]
    fn the_order_inverse_matches_the_generic_fermat_path() {
        use crate::bn::exp::bn_mod_exp_mont_fixed_top;
        use crate::ec::lib::ossl_ec_group_do_inverse_ord;

        const CASES: usize = 4096;
        // SAFETY: every object lives here; `Ctx` releases the group and context.
        unsafe {
            let c = Ctx::new();
            assert!(
                admits(c.group.as_ref()),
                "the standard group must be admitted"
            );
            let order = (*c.group).order;
            let mont = (*c.group).mont_data;
            let mut e_limbs = ORDER_MODULUS.to_vec();
            e_limbs[0] -= 2;
            let e = bn(e_limbs);

            let mut rng = Rng(0x5046_5034_4f52_4445);
            for case in 0..CASES {
                let x = match case {
                    0 => bn(Vec::new()),
                    1 => bn(vec![1]),
                    2 => bn(vec![2]),
                    3 => {
                        let mut v = ORDER_MODULUS.to_vec();
                        v[0] -= 1;
                        bn(v)
                    }
                    4 => {
                        let mut v = ORDER_MODULUS.to_vec();
                        v[0] -= 2;
                        bn(v)
                    }
                    // One non-zero limb in each of the four positions.
                    5..=8 => {
                        let mut v = vec![0u64; LIMBS];
                        v[case - 5] = 0x0123_4567_89ab_cdef;
                        bn(v)
                    }
                    // Top limb clear (a value below 2^192).
                    9 => bn(vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210, 7, 0]),
                    // Non-canonical: at or above the order, still four limbs.
                    10 => bn(vec![Limb::MAX; LIMBS]),
                    11 => bn(vec![u64::MAX, u64::MAX, u64::MAX, 0]),
                    _ => {
                        let v: Vec<Limb> = (0..LIMBS).map(|_| rng.next()).collect();
                        if case % 2 == 0 {
                            bn(v)
                        } else {
                            reduce_mod_order(&v)
                        }
                    }
                };

                let mut generic = bn(Vec::new());
                assert_eq!(
                    bn_mod_exp_mont_fixed_top(&mut generic, &x, &e, order, ptr::null_mut(), mont),
                    1,
                    "case {case}: the generic Fermat inverse must succeed"
                );

                let mut fast = bn(Vec::new());
                let inverse =
                    try_inverse_order(&*c.group, &x).expect("the admitted arm must answer");
                assert!(crate::ec::smpl::store_coordinate(
                    &mut fast,
                    inverse.as_limbs()
                ));
                assert_eq!(
                    fast.d, generic.d,
                    "case {case}: specialised inverse differs from the generic Fermat path"
                );
                assert_eq!(fast.neg, 0);

                // The signing path passes the same object as `r` and `x`.
                let mut aliased = bn(x.d.clone());
                let alias: *mut BigNum = &raw mut aliased;
                assert_eq!(
                    ossl_ec_group_do_inverse_ord(c.group, alias, alias, c.ctx),
                    1,
                    "case {case}: the aliased call must succeed"
                );
                assert_eq!(
                    aliased.d, generic.d,
                    "case {case}: aliased result differs from the generic path"
                );
            }

            println!("PFP-4 order inverse differential: {CASES} cases, 0 mismatches");
        }
    }

    /// The ingress must stage a value identically whatever its normalised limb
    /// count is: the staged four-limb value is the zero-extension of the operand.
    /// A negative operand is staged by magnitude for the private-scalar ingress,
    /// which is the authority's signing behaviour.
    /// The companion structural property — that every one of the [`LIMBS`] source
    /// loads is performed for every non-empty magnitude — is enforced by the
    /// masked index plus the value barrier in `stage_magnitude` and is measured on
    /// the deployment DSO with callgrind (identical `import_scalar`/`adopts_scalar`
    /// instruction counts for the 4-limb and 2-limb key classes), not by this
    /// value test. This is the regression control for the keyclass `limb2` value.
    #[test]
    fn staging_is_a_fixed_four_limb_read_for_every_normalised_length() {
        let values: [Vec<Limb>; 5] = [
            Vec::new(),
            vec![0x0123_4567_89ab_cdef],
            vec![0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
            vec![1, 2, 3],
            vec![1, 2, 3, 4],
        ];
        for value in values {
            let b = bn(value.clone());
            // SAFETY: `b` is a live, unmutated `BIGNUM` for this call.
            let staged = stage_limbs(&b).expect("shape admitted");
            let mut expected = [0u64; LIMBS];
            expected[..value.len()].copy_from_slice(&value);
            assert_eq!(staged.limbs(), &expected, "value {value:?}");
        }
    }

    /// The private-scalar magnitude staging ignores the sign: `-d` and `d` stage
    /// the same four limbs, which is what lets the fixed-width ingress preserve a
    /// caller's sign without letting it select a signing path.
    #[test]
    fn magnitude_staging_ignores_the_sign() {
        let mut negative = bn(vec![1, 2, 3, 4]);
        negative.neg = 1;
        // SAFETY: live, unmutated operand.
        let staged = stage_magnitude(&negative).expect("width admitted");
        assert_eq!(staged.limbs(), &[1, 2, 3, 4]);
    }

    /// Shape refusals are public-invalid classes and stay unchanged: a negative
    /// operand is not admitted to the external-operand staging (`r`, `kinv`, `m`),
    /// and one wider than [`LIMBS`] is not admitted anywhere.
    #[test]
    fn staging_refuses_negative_and_wider_than_four_limbs() {
        let mut negative = bn(vec![1]);
        negative.neg = 1;
        // SAFETY: live, unmutated operand.
        assert!(stage_limbs(&negative).is_none());
        let mut wide = bn(vec![1, 2, 3, 4, 5]);
        assert!(stage_limbs(&wide).is_none());
        wide.neg = 0;
        assert!(stage_limbs(&wide).is_none());
    }

    /// The fixed-width private-scalar storage keeps `d.len() == LIMBS` and the
    /// high limbs zero, preserves the sign as stored data, and the signing ingress
    /// reads the magnitude at fixed offsets. The public observables are unchanged:
    /// `BN_num_bits` and `BN_cmp` see the same value as the normalised source.
    #[test]
    fn fixed_width_private_storage_preserves_the_value() {
        let values: [(Vec<Limb>, bool); 7] = [
            (Vec::new(), false),
            (vec![0x0123_4567_89ab_cdef], false),
            (vec![0x1111_2222_3333_4444, 0x5555_6666_7777_8888], false),
            (vec![1, 2, 3], false),
            (vec![1, 2, 3, 4], false),
            (vec![1], true),
            (vec![1, 2, 3, 4], true),
        ];
        for (value, negative) in values {
            let mut b = bn(value.clone());
            if negative {
                b.neg = 1;
            }
            // SAFETY: live objects, created and released here.
            unsafe {
                let bits_before = crate::bn::bignum::BN_num_bits(&raw const b);
                let p = new_fixed_width_private(&b).expect("shape admitted");
                assert_eq!((*p).d.len(), LIMBS, "the stored width is fixed");
                assert_eq!(
                    (*p).neg,
                    b.neg,
                    "the sign must be preserved for value {value:?}"
                );
                let staged = stage_private_scalar(&*p).expect("fixed reader admits it");
                let mut expected = [0u64; LIMBS];
                expected[..value.len()].copy_from_slice(&value);
                assert_eq!(staged.limbs(), &expected, "value {value:?}");
                assert_eq!(
                    crate::bn::bignum::BN_num_bits(p),
                    bits_before,
                    "BN_num_bits must not change for value {value:?}"
                );
                assert_eq!(
                    crate::bn::arith::BN_cmp(p, &raw const b),
                    0,
                    "comparison must not change for value {value:?}"
                );
                crate::bn::bignum::BN_free(p);
            }
        }
    }

    /// The in-place establishment used by keygen, octet import, copy and DHKEM
    /// widens a normalised scalar to the fixed width without changing its value,
    /// and the fixed reader then loads all four limbs at constant offsets.
    #[test]
    fn establish_private_storage_widens_in_place() {
        let values: [(Vec<Limb>, bool); 7] = [
            (Vec::new(), false),
            (vec![0x0123_4567_89ab_cdef], false),
            (vec![0x1111_2222_3333_4444, 0x5555_6666_7777_8888], false),
            (vec![1, 2, 3], false),
            (vec![1, 2, 3, 4], false),
            (vec![1], true),
            (vec![1, 2, 3, 4], true),
        ];
        for (value, negative) in values {
            let mut b = bn(value.clone());
            if negative {
                b.neg = 1;
            }
            // SAFETY: live, uniquely-owned object for this call.
            unsafe {
                let bits_before = crate::bn::bignum::BN_num_bits(&raw const b);
                assert!(establish_private_scalar_storage(&mut b));
                assert_eq!(b.d.len(), LIMBS, "the stored width is fixed");
                assert_eq!(
                    b.neg,
                    if negative { 1 } else { 0 },
                    "the sign must be preserved for value {value:?}"
                );
                let staged = stage_private_scalar(&b).expect("fixed reader admits it");
                let mut expected = [0u64; LIMBS];
                expected[..value.len()].copy_from_slice(&value);
                assert_eq!(staged.limbs(), &expected, "value {value:?}");
                assert_eq!(
                    crate::bn::bignum::BN_num_bits(&raw const b),
                    bits_before,
                    "BN_num_bits must not change for value {value:?}"
                );
            }
        }
    }
}
