//! Gated alias for the QUIC variable-length integer codec.
//!
//! The codec is pure (constants and arithmetic, no state), so it lives in the
//! shared leaf [`crate::quic_vlint_leaf`] that `packet_leaf` compiles into both
//! artifacts. This module keeps the crypto-side path `crate::quic_vlint::*`
//! stable and remains in the crypto-only gate set.

pub(crate) use crate::quic_vlint_leaf::*;
