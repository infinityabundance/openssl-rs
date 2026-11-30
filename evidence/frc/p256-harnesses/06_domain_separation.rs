// FRC-P256 invariant 6 — field/scalar domain separation (structural).
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`:
//   FIELD_MODULUS  L128-133   ORDER_MODULUS  L136-141
//   ORDER_MINUS_2  L158-163   FIELD_N0       L167        ORDER_N0 L170
//   FIELD_R2       L173-178   ORDER_R2       L181-186
//   `FieldDomain`/`OrderDomain` L407-426, `P256Scalar::KERNEL: Mont<OrderDomain>`
//   L1365-1367, `P256Field`'s kernels are `FieldKernel<FieldDomain>`.
//
// The constants below are copied byte-identically. This harness is a *structural*
// check: that the two domains carry different moduli, that each N0 negates its
// own modulus' low limb (so REDC can divide exactly), that the Fermat exponent
// carried by the scalar type is `n - 2`, and that both moduli are odd and above
// 2^255 (the bounds the Solinas and REDC arguments consume).
//
// It does NOT establish `R2 == 2^512 mod m`; that needs a 512-bit modular
// reduction, is not a Kani-shaped query, and is checked by BigInteger arithmetic
// in `forensics/tools/p256_spec_check.py` (recorded in the receipt).

type Limb = u64;
const LIMBS: usize = 4;

const FIELD_MODULUS: [Limb; LIMBS] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

const ORDER_MODULUS: [Limb; LIMBS] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

const ORDER_MINUS_2: [Limb; LIMBS] = [
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

const FIELD_N0: Limb = 1;
const ORDER_N0: Limb = 0xCCD1_C8AA_EE00_BC4F;

const FIELD_R2: [Limb; LIMBS] = [
    0x0000_0000_0000_0003,
    0xFFFF_FFFB_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFE,
    0x0000_0004_FFFF_FFFD,
];

const ORDER_R2: [Limb; LIMBS] = [
    0x8324_4C95_BE79_EEA2,
    0x4699_799C_49BD_6FA6,
    0x2845_B239_2B6B_EC59,
    0x66E1_2D94_F3D9_5620,
];

/// The domain split, as the types carry it: the scalar kernel is
/// `Mont<OrderDomain>` and the field kernel is `FieldKernel<FieldDomain>`.
trait Domain {
    const MODULUS: [Limb; LIMBS];
    const N0: Limb;
    const R2: [Limb; LIMBS];
}

struct FieldDomain;
struct OrderDomain;

impl Domain for FieldDomain {
    const MODULUS: [Limb; LIMBS] = FIELD_MODULUS;
    const N0: Limb = FIELD_N0;
    const R2: [Limb; LIMBS] = FIELD_R2;
}

impl Domain for OrderDomain {
    const MODULUS: [Limb; LIMBS] = ORDER_MODULUS;
    const N0: Limb = ORDER_N0;
    const R2: [Limb; LIMBS] = ORDER_R2;
}

// The two moduli are different in every limb that defines them; in particular
// the scalar kernel and the field kernel reduce modulo different numbers.
#[kani::proof]
fn field_and_order_moduli_are_distinct() {
    kani::assert(
        FieldDomain::MODULUS != OrderDomain::MODULUS,
        "inv6: field and order moduli are equal",
    );
}

// Each N0 is `-m^-1 mod 2^64`: `m[0] * N0 == -1 == u64::MAX`.
#[kani::proof]
fn each_n0_negates_its_own_low_limb() {
    kani::assert(
        FieldDomain::MODULUS[0].wrapping_mul(FieldDomain::N0) == u64::MAX,
        "inv6: FIELD_N0 is not -p0^-1 mod 2^64",
    );
    kani::assert(
        OrderDomain::MODULUS[0].wrapping_mul(OrderDomain::N0) == u64::MAX,
        "inv6: ORDER_N0 is not -n0^-1 mod 2^64",
    );
}

// Both moduli are odd (so a 64-bit inverse exists) and above 2^255 (the bound
// the Solinas `2^257 < 3p` and REDC `2^256 + m < 3m` arguments consume).
#[kani::proof]
fn moduli_are_odd_and_above_half_the_ring() {
    kani::assert(FieldDomain::MODULUS[0] & 1 == 1, "inv6: p is even");
    kani::assert(OrderDomain::MODULUS[0] & 1 == 1, "inv6: n is even");
    kani::assert(FieldDomain::MODULUS[3] >> 63 == 1, "inv6: p <= 2^255");
    kani::assert(OrderDomain::MODULUS[3] >> 63 == 1, "inv6: n <= 2^255");
}

// The scalar Fermat exponent carried by `P256Scalar::invert` is `n - 2`, and the
// two R^2 constants differ (so neither domain is silently using the other's).
#[kani::proof]
fn scalar_exponent_is_order_minus_two() {
    let mut borrow = 0u64;
    let mut expected = [0u64; LIMBS];
    for i in 0..LIMBS {
        let lhs = OrderDomain::MODULUS[i] as u128;
        let sub = if i == 0 { 2u128 } else { 0u128 };
        let t = lhs.wrapping_sub(sub).wrapping_sub(borrow as u128);
        expected[i] = t as u64;
        borrow = ((t >> 64) as u64) & 1;
    }
    kani::assert(borrow == 0, "inv6: n < 2, impossible");
    kani::assert(expected == ORDER_MINUS_2, "inv6: ORDER_MINUS_2 != n - 2");
    kani::assert(
        FieldDomain::R2 != OrderDomain::R2,
        "inv6: field and order R^2 constants are equal",
    );
}
