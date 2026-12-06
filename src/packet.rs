//! Gated alias for the write-side packet builder.
//!
//! The builder has no runtime state; its only non-shared dependencies (the QUIC
//! varint helpers and `BUF_MEM_grow`) were moved to `crate::quic_vlint_leaf` and
//! the `crypto_abi` declaration boundary, so the implementation lives in the
//! shared leaf [`crate::packet_leaf`]. This module keeps the crypto-side path
//! `crate::packet::*` stable and remains in the crypto-only gate set.

pub(crate) use crate::packet_leaf::*;
