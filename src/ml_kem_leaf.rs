//! Shared scalar leaf for the ML-KEM output sizes.
//!
//! `ML_KEM_SHARED_SECRET_BYTES` is a pure `usize` constant with no state, so the
//! SSL tree can name it without the gated `ml_kem` module. `crate::ml_kem`
//! re-exports it for the crypto-tree paths.
//!
//! SPDX-License-Identifier: Apache-2.0

/// `ML_KEM_SHARED_SECRET_BYTES` — `crypto/ml_kem.h:51`.
pub(crate) const ML_KEM_SHARED_SECRET_BYTES: usize = 32;
