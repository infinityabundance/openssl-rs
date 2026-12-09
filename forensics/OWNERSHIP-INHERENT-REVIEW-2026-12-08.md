# Receipt — independent review of the ownership INHERENT classification

Date 2026-12-08. Reviewer is not the author (AGENTS §15). Branch `staging`, HEAD
`3e36c5082`. Read-only: no build, no test, no court; `nm`/`readelf`/`objdump` on
tracked artifacts only. Subject: `SPLIT-EVIDENCE-REBIND-OWNERSHIP`
(`docs/TODO-LEDGER.json:953`; `docs/REMAINING-TODOS-2026-12-08.md:146`), classified
in `forensics/rt-split/SPLIT-OWNERSHIP.md:189-294`.

## Verdict

**ACCEPT-WITH-CONDITIONS.** The narrow classification is true and honestly reported:
on the split pair the 22 `BEH†` + 3 `OD(s)` assertions have no libssl symbol to
address. The conclusion drawn from it ("single owner; no second copy") is also true
for this pair, but is carried by instruments the document does not cite. Ledger status
stays `OPEN`.
## Findings

- **F1** Counts verified exactly: 73 sites, per file 10/14/7/12/9/12/9 (`SPLIT-OWNERSHIP.md:217-226`).
- **F2** Premise verified on `libssl 3dbc6e45…`: probed LOCAL names are `UND`/absent in
  the **full** `.symtab`; 0 `dso_shared`; `openssl_rs_init_crypto` and
  `CRYPTO_THREAD_lock_new` imported.
- **F3** The cited carrier (3 names + 7 classes) is narrower than the conclusion; the
  full-symtab checks exist (`split_artifact_check.py:27-33`, `SPLIT-MILESTONE.md:197`)
  but are uncited. **F4** Independent object check: 165 `OBJECT` symbols defined in
  both DSOs, **0** in a writable section (`.got*` excluded) — no duplicated mutable
  static, which is what actually establishes "state exists once" for this pair.
- **F5** Identity partly unproven: witness libcrypto `147b7b72…` and monolithic libssl
  `0b1f22b8…` are absent; the tracked gate uses `0ba5490f…`. Four source identifiers
  appear (`c9eac5264`, `7749baa8d`, `f31217f33`, `2f3fd3f05`).
- **F6** The single-owner mechanism in `RUNTIME-WITNESS.md:109-125` (`dso_shared`,
  `allocator().is_shared()`) is the monolithic build's; split libssl has no
  `dso_shared`, so its property is import-only.
- **F7** Retained: RNG per-thread secondary topology differs between configurations
  (`RNG-WITNESS.md:196-216`); allocator evidence covers `CRYPTO_*` only (`__rust_alloc`
  is a 5-byte thunk to `__rdl_alloc` in both DSOs; no global allocator); thread-event
  registration is "one site", not "registered once" (`:244`).

## Conditions
C1 cite the full-symtab carrier or land the split-only counted readelf assertion; C2
narrow the recorded wording and carry the `:244` narrowing; C3 reconcile identity to
the artifact digests; C4 record the RNG/allocator/`dso_shared` residuals; C5 close as
"INHERENT, no executed assertion", never as executed; C6 carry the non-claims (no
safety, constant-time, `SAFE_COMPATIBLE` or other-pair result).
## Validation
`wc -l`; `grep -c witness_check`; `readelf -sW`/`nm -D`/`-SW` on
`artifacts/split/libssl.so.3` and `artifacts/phase2/install/lib/libcrypto.so.3`;
`objdump -d` on the `__rust_alloc` thunk; `find artifacts` for the absent pairs;
`python3` over `readelf` output for the writable-section check. No compilation, no
witness execution (its libcrypto is absent). Full reasoning:
`docs/OWNERSHIP-INHERENT-REVIEW-2026-12-08.md`.
