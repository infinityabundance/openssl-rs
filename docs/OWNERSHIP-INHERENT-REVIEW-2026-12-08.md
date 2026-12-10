# Ownership "INHERENT" classification — independent review (2026-12-08)

Reviewer is **not** the author of the claim (AGENTS §15). Read-only: no build, no test,
no heavy run. Evidence re-derived with `nm`/`readelf`/`objdump` on tracked artifacts
only; documents read under `wc`-bounded limits. Branch `staging`, HEAD `3e36c5082`.
Subject: `SPLIT-EVIDENCE-REBIND-OWNERSHIP` (`docs/TODO-LEDGER.json:953`;
`docs/REMAINING-TODOS-2026-12-08.md:146`), classified in `forensics/rt-split/SPLIT-OWNERSHIP.md:189-294`.

## A. The claim under review

Literal item: *no LOCAL-offset ownership assertion has executed against the split
libssl.* Classification: that is **inherent, not a gap**, because
(1) of 73 `witness_check` sites, 22 `BEH†` + 3 `OD(s)` are gated on libssl LOCAL
symbols and are `N/A by construction` (`:217-226`); (2) ownership for all seven state
classes is carried by 17 `SI` + 24 `BEH` + 7 applicable `OD(c)` plus the printed,
uncounted `OW` observation (`:235-269`); (3) the item can therefore be closed, with a
split-only counted readelf assertion as optional hardening (`:271-285`). Cited
evidence: archive gate 0 definitions of `SHA256`/`OBJ_create`/`ERR_new` in split
libssl (`:253-257`; `SPLIT-MILESTONE.md:197`), the N/A symbol list (`:160-173`), and
the executed halves of the re-run (`:144-153`).

**What closure would exempt:** the executed LOCAL-offset ownership assertion on the
split libssl, and the ownership half of the split evidence rebind. Safety,
constant-time, L7 and other-pair results are expressly excluded (`:72-80`,
`:287-294`) and are not taken here.

## B. Test against AGENTS §0–§10 and §12

| test | finding |
|---|---|
| Safe caller UB (§7, §9) | No new safe interface, so no UB is created. But this is a **runtime/ABI structural** claim, not Rust soundness. Recording it as `SAFETY_DISCHARGED` would violate §7/§8; the document says so (`:72-75`, `:287-294`) and the ledger keeps it under `RUNTIME`. |
| Eliminated, relocated, hidden? (§0) | **Relocated, not eliminated.** "State is not duplicated" moves from executed offset probes to symbol-table absence plus identity at dynamic entry points. Sound only if the new carrier is at least as strong; the *cited* carrier (3 names, 7 classes) is weaker than the conclusion at `:68-70`. §D supplies the stronger carrier; the document does not. |
| Built pair = candidate? (§22) | **No.** `CANONICAL-SPLIT-LINK` is OPEN; this is the phase-2 hand-linked pair. Witness libcrypto `147b7b72…` is absent (recorded absent in the CT receipt), monolithic libssl `0b1f22b8…` is absent (`find artifacts`), and the tracked gate uses libcrypto `0ba5490f…` (`SPLIT-GATE-TRACKED-PARTNER`). The libssl-side claim binds to the present `3dbc6e45…`; the behavioural verdicts are not re-executable. |
| Allocator seam (§6) | Preserved; nothing here retargets or weakens `CRYPTO_*`. The document introduces no new hidden obligation itself. |
| Callback / reentrancy (§21.3) | The allocator install is a process-global latching hook (`allocator-witness.c:298-305`), so its result is order-dependent. `RUNTIME-WITNESS.md:109-125` shows single-owner routing branching on `allocator().is_shared()` inside `dso_shared::err_state_ptr`; the split libssl has **0** `dso_shared` symbols (verified), so its property is *import-only* — a different mechanism from the monolithic one. The "monolithic (recorded)" column is not the split mechanism. |
| §5 / §12 secrets | The RNG class is DRBG state; the classification says nothing about cleansing or constant time (`RNG-WITNESS.md` makes no such claim). Per-thread secondary topology **differs between configurations** (`RNG-WITNESS.md:196-216` vs `SPLIT-OWNERSHIP.md:33`) and is not classified as a §17 divergence. |

## C. The seven witness documents

**(i) Missing witnesses.** Seven classes are a sample, not a closure. Not probed: the
`ex_data` index table, namemap/property store and default-libctx pointer as distinct
from the provider store, ASN.1/string tables, and the `dso_shared` bridge table in the
*monolithic* configuration. The §D object check bounds mutable-static risk here, but
it is not in the record, so the general claim is under-witnessed as written.

**(ii) Proving something narrower than claimed.** `:244` admits it: without `OD`,
"registered once" weakens to "one site, and it initialises" — that narrowing must be
carried into the ledger. The allocator row (`:240`) cites 2326 recorder hits as proof
that "libssl's allocations do reach the installed allocator"; a count is not a
totality statement, and it covers **ABI-facing `CRYPTO_*` allocations only**. Verified:
`__rust_alloc` is a 5-byte LOCAL thunk to `__rdl_alloc` in **both** DSOs (`objdump`),
and no `#[global_allocator]` is installed (`src/runtime/secret.rs:59` is a comment), so
Rust-side `Vec`/`Box` allocations use libc in both DSOs, not `CRYPTO_set_mem_functions`.
Consistent (same allocator) but outside the witness; a Rust-allocated buffer freed by
`OPENSSL_free` remains an unwitnessed path — a retained obligation.

**(iii) Environmental assumptions.** glibc `dlopen`/`dlsym` with an interposer
preload; a latching, order-sensitive allocator install; a workload-specific count
(2326); and an absent monolithic artifact, so the contrast is an old observation,
not a reproducible control.

**(iv) Dependency closure not discharged.** (a) The runtime half depends on absent
libcrypto `147b7b72…` while the gate uses `0ba5490f…`. (b) `SPLIT-EVIDENCE-REBIND-CT`
*infers* split-pair applicability from this item and inherits C3. (c)
`RT-BRIDGE-RETIREMENT` proposes deleting the 28 bridged symbols that
`RUNTIME-WITNESS.md` uses to explain sharedness. (d) The RNG topology difference is
unclassified (§17).

## D. Independent verification (read-only, no build)

- Counts recomputed from source: 73 total, per file 10/14/7/12/9/12/9 — exactly
  `:217-226`. The classification is arithmetically faithful.
- Probed LOCAL names in split libssl's **full** `.symtab`: `ERR_new` is `UND`; the
  others absent. "No symbol to address" is true for `3dbc6e45…`.
- `openssl_rs_init_crypto@OPENSSL_RS_INTERNAL_1.0` (and `_default`) imported;
  `CRYPTO_THREAD_lock_new` imported; `dso_shared` definitions 0 — the init-thread row
  is accurate.
- **Object-state check not cited by the document:** 165 `OBJECT` symbols are defined in
  both DSOs; **0** are in a writable section (`.got*` excluded as relocation slots;
  `.data.rel.ro` counted writable, still 0). No *mutable* static is duplicated between
  split libssl and libcrypto — the evidence that actually supports "the state exists
  once", stronger than the three-name gate cited.

## E. Verdict

**ACCEPT-WITH-CONDITIONS.** The narrow classification is verified: the 25 libssl-local
assertions are inapplicable by construction on this exact pair, reported honestly
rather than converted into a pass. The *conclusion* drawn from it ("single owner; no
second copy") is true here but rests on instruments the document does not marshal;
until recorded, the claim is narrower than its wording. Status stays `OPEN`.

Conditions before closure:

- **C1 — cite the real carrier.** Cite `no-crypto-implementation` 0/645 and
  `no-duplicate-definitions` 0 from the **full** `.symtab` (`split_artifact_check.py:27-33`,
  `SPLIT-MILESTONE.md:197`), and record the 165-shared/0-writable observation (§D), **or**
  land the split-only counted readelf assertion (`:271-285`).
- **C2 — narrow the wording.** Record "no dynamically visible second definition, plus a
  single owner at the dynamic entry points for the seven probed classes; no writable
  duplicated static in either DSO's symbol table". Do not record "no second copy"
  without that scope, and carry the `:244` thread-event narrowing.
- **C3 — identity.** The libssl-side finding binds to `3dbc6e45…` (present); the
  behavioural verdicts used `147b7b72…` and `0b1f22b8…` (both absent); the tracked gate
  uses `0ba5490f…`. Reconcile the four source identifiers (`c9eac5264`, `7749baa8d`,
  `f31217f33`, `2f3fd3f05`) to the artifact digests; the digest is the binding.
- **C4 — record residuals.** RNG secondary topology change vs monolithic (§17
  divergence elimination, not "no difference"); allocator hook storage split
  monolithic / absent split; `dso_shared` absent in split libssl and its dependency on
  `RT-BRIDGE-RETIREMENT`.
- **C5 — close by the right name.** Close as "INHERENT — no executed LOCAL-offset
  assertion, surviving set named", never as "an executed assertion now exists": the
  item asks for an executed assertion, and the substitution is legitimate only if the
  ledger records it. **C6 — non-claims.** Carry `:72-80` and `:287-294` into the
  ledger: not a safety, constant-time or other-pair result.

## F. What this review does not establish

No witness was re-executed (the artifacts are absent); no safety or cryptographic
property is established; the canonical split build is not validated. It confirms the
arithmetic and premise and names the conditions that stop INHERENT inflating status.

---

**Superseded 2026-12-10: split is now the default.** One premise of §B is now
historical: the row "Built pair = candidate?" said **No** because
`CANONICAL-SPLIT-LINK` was OPEN, so the reviewed pair was described as the
phase-2 hand-linked pair. `CANONICAL-SPLIT-LINK` is now **DONE**: the canonical
build (`forensics/tools/build_phase2.sh`, `forensics/tools/frc_canonical_build.sh`)
emits the split pair by default (split-build push run `48460778102`; dispatch
`48461605160`). The rest of the row is **not** withdrawn: the specific witness
artifacts it names (`147b7b72…`, `0b1f22b8…`) are still absent and no witness was
re-executed, so the behavioural verdicts remain non-re-executable and this review
still establishes no safety or cryptographic property. See
`forensics/SPLIT-DEFAULT-FLIP-2026-12-10.md`.
