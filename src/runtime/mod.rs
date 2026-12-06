//! Phase 3 core runtime.
//!
//! The substrate every later subsystem stands on: allocation, the error queue,
//! and the collection type the public API is built from. These are the first
//! modules whose symbols are **implemented rather than scaffolded**, and they
//! are ordered first deliberately — `docs/RELEASE_GATES.md` §1 puts the runtime
//! before BIO, the object database, and everything cryptographic, because a
//! correct upper layer cannot be built on an incorrect substrate.
//!
//! ## What "implemented" means here
//!
//! A symbol moves out of the ABI shell's scaffold set only when it has:
//!
//! * a real body, not a diagnosed abort;
//! * a differential court against the authority (`RT-MEM`, `RT-ERR`, `RT-STACK`);
//! * the applicable parity dimensions recorded — ABI, semantic, ownership,
//!   error — with unproved dimensions left honestly unproved.
//!
//! The shell generator derives its scaffold set from *this* module tree, so the
//! implementation decides what is implemented; nothing is listed twice.

//! See `docs/RELEASE_GATES.md` §1 for why the runtime is built before everything
//! else, and `docs/PARITY_MODEL.md` for what a symbol must prove before it stops
//! being `SCAFFOLDED`.

// Fallible `Vec` reservation with an explicit `None` on refusal, shared by the
// secret-bearing BN paths and `runtime::secret`'s heap owner.
pub(crate) mod alloc;
pub mod bio;
pub mod bsearch;
pub mod buffer;
pub mod conf;
pub mod confmod;
#[forbid(unsafe_code)]
pub mod constant_time;
pub mod ctype;
#[forbid(unsafe_code)]
pub mod ctype_table;
// The one capability model: parses `OPENSSL_ia32cap` once and answers every dispatcher's
// feature predicate. See the module docs for the authority grammar and the deliberate
// restriction that an override may only disable, never fabricate, a CPU feature.
pub(crate) mod cpu;
pub mod defaults;
pub mod dir;
pub mod dso_shared;
pub mod err;
// SPLIT-SINGLE-OWNER-ARCHIVE, increment 0. `err_state` is the
// `crypto/err/err_save.c` unit: it implements only the `OSSL_ERR_STATE_*` entry
// points and no other module references it (`ErrState` itself lives in `err`).
// It therefore belongs to the crypto artifact, so the SSL-artifact build
// excludes it; the monolithic default build and the crypto-artifact build
// (`ossl_rs_artifact_crypto`) compile it. This is a structural partition only —
// no second DSO is built here. See
// `forensics/rt-split/SPLIT-OWNER-INCREMENT-0.md`.
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod err_state;
pub mod ex_data;
// Ownership of a foreign `*_new` object the caller's own `*_free` releases now
// lives in the shared `foreign_leaf`; the two `ssl/statem` modules import it
// directly, so the crypto-side `runtime::foreign` path no longer has a user.
pub mod getenv;
pub mod init;
pub mod lhash;
pub mod mem;
// The static-lifetime allocator coordinate a safe owner constructor accepts.
// Keeping the pointer in this one type makes a temporary C-string pointer
// inexpressible through the safe constructors. The type lives in the shared
// leaf `crate::mem_coords` (no state, compiled into both artifacts); this
// re-export preserves `crate::runtime::mem_coords` for the crypto tree.
pub(crate) use crate::mem_coords;
// The shared validated handle over an object-owned C-string member buffer. It
// lives in the shared leaf `crate::member_slot` (no state, both artifacts); this
// re-export preserves `crate::runtime::member_slot` for the crypto tree.
pub(crate) use crate::member_slot;
// Test-only exhaustive lifecycle model for the member-buffer slots (OB-4).
#[cfg(test)]
pub(crate) mod member_slot_model;
// Phase 18's Miri-admitted TCB suite. Test-only and Miri-only: `cargo test` does not
// compile it, `cargo +nightly miri test --lib miri_tcb` does. It installs a
// Rust-backed allocator shim so the `CRYPTO_*` ownership and container paths run
// under Miri's strict-provenance model without touching libc. See the module docs.
#[cfg(all(test, miri))]
pub(crate) mod miri_tcb;
// Test-only observation of the release arm and coordinates each owned-block family
// selects, so a silent D1-style drift becomes a failing regression.
pub mod obj;
#[cfg(test)]
pub(crate) mod release_probe;
// The shared owner for the `B-R1a` `{ptr, release}` byte-buffer group. Internal:
// the callers are module-local transcription paths, not the exported ABI.
pub(crate) mod owned_buf;
// The shared owner for the `S-P` `{ptr, file, line}` C-string group. Internal:
// the callers are module-local transcription paths, not the exported ABI.
pub(crate) mod owned_str;
pub mod rcu;
pub mod rdtsc;
// The shared `CRYPTO_REF_COUNT` gate protocol. The destroying sentinel and its
// compare-and-swap live in the object's existing atomic count; see the module docs.
pub(crate) mod refcount;
pub(crate) mod secret;
pub mod secure;
pub mod sparse_array;
// Phase 25.8's differential harness over the sparse array. Test-only tooling: it is a no-op
// unless `SPARSE_ARRAY_PROBE=1` is set, so the ordinary suite never has its process-global
// allocator seam replaced. `forensics/tools/ms_sparse_array_court.py` runs it against the C
// probe's transcript of the authority. See the module docs.
#[cfg(test)]
pub(crate) mod sparse_array_probe;
pub mod stack;
pub mod str;
pub mod thread;
pub mod thread_arch;
pub mod thread_events;
pub mod threads_common;
pub mod time;
pub mod trace;
pub mod uid;

// Regression guard for the `err_state` artifact partition. The gate on the
// declaration cannot be expressed as a Rust type, so it is pinned in the source
// text exactly as `ssl::legacy_error_partition_tests` pins the SSL-side gate.
// The module has no in-crate dependents, so excluding it from the SSL artifact
// changes no other module's compilation.
#[cfg(all(test, not(ossl_rs_artifact_ssl)))]
mod err_state_partition_tests {
    /// The crypto-artifact and monolithic builds compile the module and expose
    /// the authority's `ERR_STATE *OSSL_ERR_STATE_new(void)`.
    #[test]
    fn err_state_module_is_compiled_outside_the_ssl_artifact() {
        let _ = crate::runtime::err_state::OSSL_ERR_STATE_new
            as extern "C" fn() -> *mut crate::runtime::err::ErrState;
    }

    /// The declaration carries the crypto-artifact ownership gate.
    #[test]
    fn err_state_declaration_is_gated_to_the_non_ssl_artifacts() {
        let runtime_mod = include_str!("mod.rs");
        assert!(
            runtime_mod.contains("#[cfg(not(ossl_rs_artifact_ssl))]\npub mod err_state;"),
            "err_state must be owned by the crypto artifact"
        );
    }
}
