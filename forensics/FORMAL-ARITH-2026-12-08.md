# FORMAL-ARITH — receipt (2026-12-08)

Batch: docs-only. `staging` HEAD `bc3d9d2ce`. No commit, no build, test, proof or court. Ledger status stays **OPEN**; only `FORMAL-ARITH` evidence/next changed.

## Lemmas stated (none proved)

- **L1** `asn1::owned::OwnedBlock<T>::malloc`/`zalloc` (`src/asn1/owned.rs:63,84`): `count.checked_mul(size_of::<T>())`; overflow or `align_of::<T>() > SEAM_MALLOC_ALIGN` refuses before allocation; on success extent is exactly `count*sz(T)`, alignment `>= al(T)`, `zalloc` zeroes it, `Drop` frees once; zero extent admits no byte access.
- **L2** `CRYPTO_aligned_alloc` (`mem.rs:791`): `num.checked_add(align)`; overflow clears `*freeptr` and refuses with no allocation; the excess is the external aligned-allocator contract.
- **L3** `CRYPTO_calloc`/`malloc_array`/`aligned_alloc_array`/`realloc_array`/`clear_realloc_array` (`mem.rs:714,746,843,930,969,978`): checked product; overflow raises `CRYPTO_R_INTEGER_OVERFLOW` and never releases `addr`; success forwards exactly `num*size`; the clear-realloc form checks both old and new.
- **L4** allocation-extent `checked_add`: `ssl_rsa.rs:1218`, `passphrase.rs:553,725`, `string.rs:811,820,830`, `d2i.rs:1214,1347`, `tasn_prn.rs:680`, `ct_oct.rs:409,418-420,428`, `conf/def.rs:563,707,1391-1392,1885`, `params/mod.rs:2249`; `Some(u)` implies `u = a+c`, `u >= a`, and the writes lie in `[0,u)`. The `conf/def.rs:707` chain also uses `checked_sub` (underflow guard), which is not an instance of L4.
- **L5** capacity guards: `params/mod.rs:3063`, `bss_mem.rs:391`; `Some(next) <= cap` bounds the following copy.
- **L6** signed adds: `text.rs:521,526,711,716` (`c_int`; casts exact only under non-negativity) and `d2i.rs:616,483,1662` (`c_long`; widening exact).

## Proof plan (NOT_RUN)

1. Admit a pinned hax→Lean 4 (F* fallback) toolchain with positive and negative controls; record rustc 1.98.1 compatibility, TCB and lockfile.
2. Translate L1/L3 with `Alloc`/`AllocZ`/`Free` as explicit opaque axioms; the pure-helper fallback needs a source change, so it is queued.
3. Prove pure arithmetic first (`L1(1)`, `L4`, `L5`, `L6`), then refusal ordering, then ownership/uniqueness.
4. Validate the model: per-`T` `size_of`/`align_of`, boundary differentials, existing alignment tests; Miri/ASan/Kani and binary refinement remain `NOT_RUN`.
5. Move `OPEN → CONTRACTED` only after an independent reviewer reads the proof output; this item alone cannot reach `SAFETY_DISCHARGED`.

## Non-claims

No lemma is proved; no Lean/F*/hax file or toolchain exists. No binary, LLVM, constant-time or cleansing claim. `AS-ALLOC-ALIGN`, `AS-ZST`, `AS-USIZE`, `AS-SIZE`, `AS-CORE`, `AS-ALLOC`, `AS-REALLOC`, `AS-ALIGNED`, `AS-CAST`, `AS-SIGNED`, `AS-UI`, `AS-SEAM-IDENTITY` are UNVALIDATED assumptions. The safe `OwnedBlock` alignment postcondition is conditional on the installed allocator being malloc-compatible: a retained external obligation, not discharged. Correction: `forensics/reference/*` are PQ algorithm models, not models of this allocation arithmetic; the old evidence text overstated them.

## Validation

- `python3 -m json.tool docs/TODO-LEDGER.json` → OK.
- `docs_consistency.ledger_findings(json, md)` → **0 failures**; 1 pre-existing note (curated alias rows `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).
- `FORMAL-ARITH` status still `OPEN`; diff bounded to `docs/TODO-LEDGER.json`, `docs/TODO-LEDGER.md`, new `docs/FORMAL-ARITH-LEMMAS-2026-12-08.md` and this receipt.
