//! `OSSL_DISPATCH` — a re-export of the leaf module `dispatch_leaf`.
//!
//! The type, terminator and accessors are pure (no state), so they live in
//! `src/dispatch_leaf.rs`, which both artifacts compile. This module keeps the
//! existing `crate::context::dispatch::*` paths resolving in the default build;
//! a consumer that must not name the gated `context` tree uses
//! `crate::dispatch_leaf::*` directly. The module documentation is on the leaf.

pub use crate::dispatch_leaf::*;
