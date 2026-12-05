//! SM2 (`NID_sm2` / `sm2p256v1`) exact-group admission predicate for the
//! fixed-width Montgomery ladder arm.
//!
//! The step and post this admits (`ossl_ec_GFp_mont_ladder_step`/`_post`) are
//! modulus-agnostic: they call the shared `fixed_mont_mul`, the `*_fixed`
//! modular add/sub/shift helpers, and take the width and the reduction context
//! from the group itself (`field.d.len()` and `field_data1`), so they impose no
//! Solinas/Mersenne or hardcoded-limb assumption. SM2 is a 256-bit generic
//! (non-Solinas) odd prime with cofactor 1, so this module carries constants
//! and identity checks only: it adds **no** curve-specific reduction kernel.

use crate::bn::limbs::Limb;
use crate::bn::mont::to_montgomery_fixed_width;
use crate::ec::curve_data::_EC_sm2p256v1_DATA;
use crate::ec::mont::{mont_field_data, ossl_ec_GFp_mont_field_mul};
use crate::ec::{EcFieldMulFn, EcGroup};

/// The `data[]` prefix: no seed, then six 32-byte parameter fields.
const SEED_LEN: usize = 0;
const PARAM_LEN: usize = 32;
const SM2_LIMBS: usize = 4;

/// Offsets of the six fields in `data[]`, in order.
const FIELD_P: usize = 0;
const FIELD_A: usize = 1;
const FIELD_B: usize = 2;
const FIELD_GX: usize = 3;
const FIELD_GY: usize = 4;
const FIELD_ORDER: usize = 5;

/// The raw 32-byte field at `index` as little-endian limbs. The constants are
/// read from the tree's own transcribed `data[]`, never re-typed.
fn tracked(index: usize) -> [Limb; SM2_LIMBS] {
    let start = SEED_LEN + index * PARAM_LEN;
    let bytes = &_EC_sm2p256v1_DATA[start..start + PARAM_LEN];
    let mut out = [0u64; SM2_LIMBS];
    for (k, &b) in bytes.iter().rev().enumerate() {
        out[k / 8] |= (b as u64) << (8 * (k % 8));
    }
    out
}

/// Compares a stored magnitude with an expected fixed-width value, ignoring
/// trailing zero limbs on either side: a normalised `BigNum` may be stored
/// shorter than the modulus' limb count.
fn magnitude_eq(actual: &[Limb], expected: &[Limb]) -> bool {
    fn trimmed(x: &[Limb]) -> &[Limb] {
        let n = x.iter().rposition(|&l| l != 0).map_or(0, |i| i + 1);
        &x[..n]
    }
    trimmed(actual) == trimmed(expected)
}

/// True only when this group **is** the standard SM2 group and its field path
/// is the Montgomery method the fixed-width ladder arm specializes.
///
/// `group` is a live group; every field and member read below belongs to it.
pub(crate) fn admits(group: &EcGroup) -> bool {
    // SAFETY: a live `EcGroup`'s member pointers are NULL or live `BIGNUM`/
    // `EC_POINT` objects it owns, so the non-NULL members read below are live.
    unsafe {
        // The fixed arm is reached through the Montgomery `field_mul`; a foreign
        // method is refused even if every parameter happens to match.
        if group.meth.is_null() {
            return false;
        }
        let mont_mul = (*group.meth)
            .field_mul
            .is_some_and(|f| core::ptr::fn_addr_eq(f, ossl_ec_GFp_mont_field_mul as EcFieldMulFn));
        if !mont_mul {
            return false;
        }

        if group.field.is_null()
            || group.a.is_null()
            || group.b.is_null()
            || group.order.is_null()
            || group.cofactor.is_null()
            || group.generator.is_null()
        {
            return false;
        }

        // The prime and the order are stored raw; comparing them directly also
        // pins the group's field limb count to `SM2_LIMBS`, because a wider
        // zero-padded magnitude has a longer slice. `a`, `b` and the generator
        // coordinates are stored in the Montgomery domain and are compared in
        // that domain.
        if (*group.field).d.as_slice() != tracked(FIELD_P).as_slice()
            || (*group.order).d.as_slice() != tracked(FIELD_ORDER).as_slice()
            || (*group.cofactor).d.as_slice() != [1u64].as_slice()
        {
            return false;
        }

        // Encode the canonical constants through the group's own `MontCtx` --
        // the same context the fixed ladder step uses -- so this module adds no
        // curve-specific reduction kernel.
        let Some(mont) = mont_field_data(group) else {
            return false;
        };
        let mont = mont.cast_const();
        let Some(expected_a) = to_montgomery_fixed_width(mont, &tracked(FIELD_A)) else {
            return false;
        };
        let Some(expected_b) = to_montgomery_fixed_width(mont, &tracked(FIELD_B)) else {
            return false;
        };
        if !magnitude_eq((*group.a).d.as_slice(), &expected_a)
            || !magnitude_eq((*group.b).d.as_slice(), &expected_b)
        {
            return false;
        }

        // The generator must be the tracked affine base point. A Jacobian or
        // multiplied point (`z_is_one == 0`) is refused here, so a caller that
        // replaces the generator with `2G` cannot inherit admission.
        let generator = &*group.generator;
        if generator.z_is_one == 0 || generator.x.is_null() || generator.y.is_null() {
            return false;
        }
        let Some(expected_gx) = to_montgomery_fixed_width(mont, &tracked(FIELD_GX)) else {
            return false;
        };
        let Some(expected_gy) = to_montgomery_fixed_width(mont, &tracked(FIELD_GY)) else {
            return false;
        };
        magnitude_eq((*generator.x).d.as_slice(), &expected_gx)
            && magnitude_eq((*generator.y).d.as_slice(), &expected_gy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::curve::EC_GROUP_new_by_curve_name;
    use crate::ec::lib::EC_GROUP_free;
    use crate::runtime::obj::NID_sm2;

    #[test]
    fn the_standard_sm2_group_is_admitted() {
        // SAFETY: `EC_GROUP_new_by_curve_name` returns an owned group this test frees,
        // and a live group's listed members are non-NULL.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_sm2);
            assert!(!group.is_null());
            let g = &*group;
            // Raw (non-Montgomery) modulus and order; direct comparison pins the width.
            assert_eq!(
                (*g.field).d.as_slice(),
                tracked(FIELD_P).as_slice(),
                "field modulus"
            );
            assert_eq!(
                (*g.order).d.as_slice(),
                tracked(FIELD_ORDER).as_slice(),
                "order"
            );
            assert_eq!((*g.cofactor).d.as_slice(), [1u64].as_slice(), "cofactor");
            assert!(admits(g), "the standard SM2 group must be admitted");
            // `admits` succeeding means the context and encodings below are present.
            let Some(mont) = mont_field_data(g) else {
                return;
            };
            let Some(a) = to_montgomery_fixed_width(mont.cast_const(), &tracked(FIELD_A)) else {
                return;
            };
            let Some(b) = to_montgomery_fixed_width(mont.cast_const(), &tracked(FIELD_B)) else {
                return;
            };
            let Some(gx) = to_montgomery_fixed_width(mont.cast_const(), &tracked(FIELD_GX)) else {
                return;
            };
            let Some(gy) = to_montgomery_fixed_width(mont.cast_const(), &tracked(FIELD_GY)) else {
                return;
            };
            assert_eq!((*g.a).d.as_slice(), a.as_slice(), "a");
            assert_eq!((*g.b).d.as_slice(), b.as_slice(), "b");
            let gen_ref = &*g.generator;
            assert!(gen_ref.z_is_one != 0, "generator z_is_one");
            assert_eq!((*gen_ref.x).d.as_slice(), gx.as_slice(), "gx");
            assert_eq!((*gen_ref.y).d.as_slice(), gy.as_slice(), "gy");
            EC_GROUP_free(group);
        }
    }
}
