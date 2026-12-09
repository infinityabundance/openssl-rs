# BRIDGE-OWNERSHIP-TRANSITIONS — allocator routing across DSO state changes

Batch: `integrate/safe-c33` soundness adjudication, working tree on `staging`
`28170f76d` (uncommitted change shown by the orchestrator).
Subject: `src/runtime/dso_shared.rs` — the cross-DSO allocator bridge
(`CRYPTO_malloc`/`CRYPTO_realloc`/`CRYPTO_free`) and its interaction with the
runtime layout witness in `src/context/mod.rs` (`COMP_METHODS_OFFSET`, poison).

This is a **safety** adjudication (can a safe or C caller cause an invalid free by
driving the bridge across a state transition), not a compatibility or
cryptographic result. Compatibility evidence is separate.

## 1. The reviewer's objection, restated

The bridge routes allocations through the sibling `libcrypto.so.3` when a
provenance check passes, and falls back to this DSO's local table when it does
not. The layout witness sets a permanent poison on mismatch. If allocator routing
can change *after* a block is allocated — or resolve only *part* of the triple —
then an application that installed hooks via `CRYPTO_set_mem_functions` can have
a block allocated by the hook table and released by a table that never saw the
hook. That is the exact allocator mismatch (`df7c6387e`) the bridge exists to
remove.

## 2. Routing state machine (as-found, pre-fix)

Per allocator symbol (`CRYPTO_MALLOC_SYM`, `CRYPTO_REALLOC_SYM`, `CRYPTO_FREE_SYM`),
independently:

```
              CAS                         dlsym + provenance
UNRESOLVED ──────────► RESOLVING ──────────────────────────► PRESENT  (sibling's own def)
    ▲                      │                                   ABSENT   (absent / interposed / local)
    └── (reentrant caller sees RESOLVING → resolve() returns null → LOCAL for that call)
```

and, consulted on *every* call by `foreign_symbol` before the symbol is used:

```
LAYOUT: UNCHECKED ─► CHECKING ─► TRUSTED
                         └──────► POISONED   (permanent; foreign_symbol → null thereafter)
```

Two independent decisions — three per-symbol provenance verdicts, and a
layout-trust verdict — combined on the hot path. The defect surface is any place
those can disagree about a live block.

## 3. Transition table

`ALLOC` = the per-symbol allocation decision; `LAYOUT` = the layout witness.
"Earlier/later" means the state when a block is allocated vs released.

| # | transition | can it occur? | pre-fix verdict | evidence |
|---|-----------|---------------|-----------------|----------|
| 1 | ALLOC `UNRESOLVED → PRESENT` (all three) | yes | **OCCURS_AND_IS_SAFE** | both alloc and free route to the same sibling; probe "full triple" 2333 allocs / 309 frees / 0 cross-table, exit 0 (both builds) |
| 2 | ALLOC `UNRESOLVED → ABSENT` (all three) | yes (static link / no sibling) | **OCCURS_AND_IS_SAFE** | one copy, one table; `the_bridge_is_inert_without_a_sibling_libcrypto` |
| 3 | LAYOUT `UNCHECKED/TRUSTED → TRUSTED` | yes | **OCCURS_AND_IS_SAFE** | layout is not an allocator input; no block affected |
| 4 | LAYOUT `UNCHECKED/TRUSTED → POISONED` | yes in deployment (a mismatched-layout sibling) | **OCCURS_AND_IS_A_DEFECT** | `foreign_symbol` re-checks `bridge_poisoned()` on every call, so after poison `dealloc` takes the local branch: a block allocated while trusted (hook table) is freed locally. Code path: pre-fix `foreign_symbol` / `dealloc`. Runtime reproduction **NOT_RUN** — see §4. |
| 5 | ALLOC partial: one of the three `PRESENT`, another `ABSENT` | yes (an interposer that captures one symbol) | **OCCURS_AND_IS_A_DEFECT** | **reproduced**: free-only interposer → pre-fix `free(): invalid pointer`, exit 134. Post-fix collapses the whole triple to none (2333→48 allocs), exit 0. |
| 6 | ALLOC `UNRESOLVED → RESOLVING` observed by a *second* thread | yes | **OCCURS_AND_IS_A_DEFECT** | pre-fix `LazySymbol::resolve` returns null on `RESOLVING`, so that call runs locally while a later resolve is `PRESENT`; the two blocks then free through different tables. Race reproduction **NOT_RUN** (non-deterministic window); the code path is identified. Post-fix: unit test `concurrent_first_use_resolves_once`. |
| 7 | same-thread reentrant allocation during RESOLVING | yes (IFUNC / allocator callback) | **OCCURS_AND_IS_A_DEFECT** | pre-fix nested call gets null → local; a later `PRESENT` frees foreign. Post-fix: nested call forces the monotone LOCAL decision for the whole triple. |
| 8 | ALLOC final → any other final | no (monotone) | **CANNOT_OCCUR** | pre-fix per-symbol `state` is monotone (`PRESENT`/`ABSENT` never change); the hazard is *disagreement between* symbols or with LAYOUT, not a per-symbol flip. Post-fix triples are monotone by construction. |

**Post-fix verdicts.** Transitions 4, 5, 6, 7 become **CANNOT_OCCUR** for the
allocator: the triple is one decision, taken once, all-or-nothing, and
independent of `BRIDGE_LAYOUT`. Transition 8 remains `CANNOT_OCCUR`. Transitions
1–3 remain `OCCURS_AND_IS_SAFE`.

## 4. The three shapes the reviewer named, and partial resolution

**Concurrent first-use resolution.** Pre-fix: a second allocation racing the
first resolve sees `RESOLVING` and runs locally (`LazySymbol::resolve`'s
`_ => return null`), while the winner may publish `PRESENT`; a later free of the
loser's block then takes the foreign table. Adjudged `OCCURS_AND_IS_A_DEFECT` by
the code path; a deterministic reproducer is `NOT_RUN` because the window is a
timing race. Post-fix: the single `AllocatorRouting::get` CAS admits exactly one
resolver; other threads **wait for the outcome** (never a different table), and a
same-thread reentrant call forces `LOCAL`. Unit test
`concurrent_first_use_resolves_once` drives 8 contending threads and asserts one
resolution and one shared decision.

**Delayed layout rejection / allocation before and after poisoning.** Pre-fix:
`foreign_symbol` consults the poison on every call, so an allocation made while
`TRUSTED` and a release made after `POISONED` name different tables — the defect
in transition 4. This shape cannot be *forced in-process with the matching
artifact*: `verify_foreign_layout` obtains the layout-witness accessor from the
**sibling's own handle** (`dlsym(handle, …)`), and the provenance gate admits only
the artifact named `libcrypto.so.3`; a sibling built from the same source has the
same layout, so it verifies `TRUSTED`. Poison therefore requires a genuinely
mismatched-layout sibling — a deployment fault, not a controllable probe input.
Reproduction `NOT_RUN`; the coupling that made it a defect is **removed**
(`allocator_seam_does_not_read_layout_state` structurally forbids the allocator
seam from reading `BRIDGE_LAYOUT` / `bridge_poisoned` / `verify_foreign_layout`,
and `the_decision_is_taken_once_and_is_monotone` shows the decision never
re-resolves).

**Partial resolution.** Reproduced end to end. With a shim interposing only
`CRYPTO_free`:
- pre-fix: `malloc` resolved to the sibling (private arena), `free` fell back to
  libc, `free(): invalid pointer`, **exit 134**;
- post-fix: the whole triple resolved to none, libssl allocated and freed with one
  table, **exit 0** (arena allocations 2333→48 — the decision is all-or-nothing).
The negative control (an arena block freed by libc) aborts at 134 in both builds,
so the instrument fires.

## 5. Root-cause fix and the invariant it enforces

A single `AllocatorRouting` replaces the three independent `LazySymbol` caches:
`UNRESOLVED → RESOLVING → {SHARED, LOCAL}`, one decision for
`malloc`/`realloc`/`free`, monotone for the process lifetime.

- **All-or-nothing.** `Allocator::from_parts` returns `LOCAL` unless *all three*
  names resolved to the sibling's own definition and none is this DSO's copy. A
  partially resolvable triple resolves to none.
- **Monotone.** The `UNRESOLVED → RESOLVING` CAS admits one resolver; the final
  state is never rewritten (`publish`'s CAS from `RESOLVING`; a reentrant call's
  `LOCAL` store wins and is honoured). `ResolveGuard` forces `LOCAL` if resolution
  unwinds, so no caller waits on a resolution that cannot finish.
- **Consistent under concurrency.** A caller that arrives during resolution waits
  for the single outcome instead of falling back per-call; a same-thread reentrant
  allocation forces `LOCAL` for the whole triple.
- **Independent of the layout witness.** The allocator seam reads no foreign
  object; `CRYPTO_malloc`/`realloc`/`free` have a fixed C signature. A *layout*
  witness failure has no business changing allocator routing. The layout-gated
  bridges (library context and slots, `conf_ssl_*`) keep `foreign_symbol`'s poison
  check unchanged.
- **Error-ring coupling.** `err_state_ptr` now shares the ring across DSOs only
  when the allocator triple is `SHARED`, because an `ERR_STATE` slot buffer can be
  allocated by one DSO and released by the other. If the allocator is local, the
  ring is local; sharing memory without a shared allocator is the unsound case. In
  the ordinary sibling pair the triple is `SHARED`, so the ring is shared exactly
  as before; in libcrypto (one copy) the local branch is the same accessor the
  foreign branch would call. Recorded as a deliberate safety deviation (§17) that
  occurs only when sharing would itself be unsound.

No exported signature, `#[repr(C)]` layout, or SONAME changes. The change is
confined to private functions and statics in `src/runtime/dso_shared.rs`.

## 6. Obligations

- **Eliminated (made inexpressible):** the allocator table can no longer depend
  on the layout witness, and a partial triple can no longer route a subset. The
  per-symbol allocator caches were deleted, so a future edit cannot reintroduce
  per-symbol divergence without reintroducing the type.
- **Relocated (into one auditable boundary):** "which table allocates and frees"
  is one decision with one `SAFETY`-bearing forwarding site; the raw
  `transmute`s remain at the resolved-function call, as before, each with its own
  `SAFETY:` contract.
- **Newly introduced:** none. `AllocatorRouting` adds atomics and a `thread_local`
  but no new unsafe operation (the only `unsafe` is the existing
  `dlsym`/`transmute`/call, each documented). `hidden = 0`.
- **Retained, enumerated (not hidden):** poison is still permanent and still
  gates the layout-object bridges; the pre-fix defect at transitions 4–7 is real
  and is *fixed* for the allocator, but the exact pre-fix poison and race
  reproducers are `NOT_RUN` (a mismatched-layout sibling is not available, and the
  race window is non-deterministic). These are arguments from the code path plus
  the structural+behavioural unit tests, not a runtime race capture.

## 7. Gate (this working tree)

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --all-targets -- -D warnings` — pass.
- `cargo test --lib -- --test-threads=4` — **2682 passed, 0 failed, 56 ignored**
  (floor 2678/0/56; +4 tests, none newly ignored).
- Probe — reproduced pre-fix defect (exit 134) and post-fix clean run (exit 0);
  negative control fires (134). See `tools/bridge-ownership-probe-output.txt`.
- All heavy commands inside `docker/openssl-rs-court.sh`, `CARGO_BUILD_JOBS=4`,
  `--test-threads=4`, `CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`; available
  ~10 GiB, court cap 4 GiB (reused under §24.4: measured release/test peaks < half
  of available), `oom=0 oom_kill=0` throughout.

## 8. Residual and follow-up

The correctness of "SHARED" still rests on the SONAME/provenance trust the bridge
already assumes (a hostile DSO named `libcrypto.so.3` is outside this scope, as it
was before). The error-ring local fallback under a partial triple is a deliberate
functional deviation only in the interposed/differing-triple configuration; it is
the safe direction and is recorded here rather than silently shared.
