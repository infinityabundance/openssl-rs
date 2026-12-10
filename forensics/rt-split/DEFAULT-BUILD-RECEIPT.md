# DEFAULT-BUILD-RECEIPT — split pair as default

Status: ASSESSMENT ONLY, 2026-12-08; source `staging` @ `3f1fa387c`. No Rust build; default not flipped.

## 1. What "split pair" means
One crate emits the two DSOs (`Cargo.toml:1-16`, `docs/CUSTODIAN_CONTRACT.md:29-40`). Split pair = `libcrypto.so.3` + a `libssl.so.3` compiled with `--cfg ossl_rs_artifact_ssl`:
- `src/lib.rs:63-93` defines mutually exclusive `ossl_rs_artifact_{crypto,ssl}`; neither set is the monolithic default (`:73-75`).
- The SSL build gates out 71 crypto-only module trees (`SPLIT-MILESTONE.md:68-78`) and six C adapters (`build.rs:408-431`), so libssl imports the variadic ABI from libcrypto.
- Result: 6,999,760 B vs 17,071,224 B monolithic (58.98% smaller); 603/603 exports, 0 crypto bodies, 0 duplicates, 0 unresolved (`SPLIT-ABI.md:18-58`).
- Not a second crate/workspace/member: `Cargo.toml:1-9` forbids a workspace; no split Cargo feature (`Cargo.toml:210-214`).

## 2. Current default and CI selection
- Cargo default is monolithic: no `default` feature (probe); `build.rs:423` reads `CARGO_CFG_OSSL_RS_ARTIFACT_SSL`; `split_build.sh:124` is the only RUSTFLAGS split recipe.
- Canonical build is monolithic: `frc_canonical_build.sh:151` builds one archive; `:216-221` links libcrypto and `:233-239` links libssl from it with `--allow-multiple-definition`; `:248` passes `monolithic`.
- `build_phase2.sh:60,87-115,125` does the same for the ABI courts; `build_phase2_asan.sh:62-66,85-88,117` mirrors it.
- CI: `qualification.yml:200-213` builds/tests monolithic; `:410` -> `run_courts.py` -> `build_phase2.sh`; `:309-310` and `ci.yml:393-394` run `docs_consistency.py`, which enforces the tracked split bytes (`docs_consistency.py:185-208`).
- No workflow sets `--cfg ossl_rs_artifact_ssl` (probe: 0 refs in all four workflows). CI verifies split bytes; it does not build them.

## 3. Minimal change set (NOT implemented; needs a build venue)
1. `frc_canonical_build.sh`: add a second `cargo build` with `RUSTFLAGS="--cfg ossl_rs_artifact_ssl ..."` into a separate `CARGO_TARGET_DIR` (after `:151`); capture both archives (`:187-191`); link libssl from the ssl archive (`:233-239`); drop `--allow-multiple-definition`; pass `split` at `:248`.
2. `phase2_shell.py:97-118`: emit the libssl shell in std mode (`STANDALONE["libssl"]=False`, no `#![no_std]`/`#[panic_handler]`); then drop `-C panic=abort` at `frc_canonical_build.sh:229` and `build_phase2.sh:88`.
3. `build_phase2.sh`: build the ssl-gated archive (`:60`), use it for the libssl DSO (`:87-96`) and `libssl.a` (`:134-140`), scope `split` (`:125`).
4. `build_phase2_asan.sh`: build the ssl-gated ASan archive (`:62-66`), use it for libssl (`:85-88`), scope `split` (`:117`).
5. `frc_candidate_receipt.py:74-83,254-270,380-388`: record the second archive and the split pair; update the pair rule.
6. `split_build.sh`: absorb/retire; it consumes a pre-existing libcrypto (`:51`), builds only libssl (`:121-124`), and keeps the no_std shell and flag (`:139,156`).
7. CI: add a product split-build step; retarget `ct-gate.yml:147` and the phase-2 runner, or add a dedicated job. Keep `cargo test --lib` monolithic.
8. Tracked bytes: `artifacts/split/libssl.so.3` and `artifacts/phase2/install/lib/*` change; regenerate `artifacts/split/IDENTITY.json`; `docs_consistency.py:185-208` pins the digest.
9. Docs/ledger: `CANONICAL-SPLIT-LINK` (`TODO-LEDGER.md:115`) and `SPLIT-LINK-NO-MULTIPLE-DEFINITION` (`:112`) move from OPEN; update `CANONICAL-SPLIT-PLAN.md:18-24`, `STATUS-2026-12-06.md:172-214`, `CI.md:294-296`.

## 4. Why not implemented
Not declaration-level. A single `cargo build` compiles exactly one cfg, so no Cargo feature, build.rs default, or workspace member can emit both artifacts.
The pair needs two crate builds, a link, a std-mode shell, and re-run L4 ABI and L7 consumer evidence. A metadata test could assert script text but could not validate the product.
Per the brief the default is unchanged and L4/L7 are `NOT_RUN`.

## 5. Compatibility risk
- Exports/layout: split libssl is 603/603 with 0 crypto bodies/duplicates (re-verified); libcrypto unchanged. No `#[repr(C)]` source change, but the SSL build skips definition-side coercions (`SSL-ABI-SIGNATURE-PARITY` OPEN) and the surface fingerprint must be re-recorded.
- Pair contract: split libssl imports 9 `OPENSSL_RS_INTERNAL_1.0` symbols; a mismatched libcrypto fails at load, not build (`SPLIT-L7.md:39-48`).
- Downstream: `libssl.a` is no longer self-contained; static consumers must link libcrypto. curl/OpenSSH rebind is queued; `SPLIT-FUNCTIONAL-COHORT` OPEN (`TODO-LEDGER.md:113`). Runtime ownership differs by construction in OBJ/RNG/thread events (`SPLIT-OWNERSHIP.md:28-36`): a behaviour change, not only packaging.
- Evidence: CT matrix is bound to the monolithic libssl; the split-pair bind is `NOT_RUN` (`SPLIT-EVIDENCE-REBIND-CT`). Rebuild changes all digests.

## 6. Non-compiling checks run here
- `python3 -m unittest forensics.tools.tests.test_split_artifact_check -v`: 9 tests OK (synthetic; no ELF read).
- `split_artifact_check.py --libssl artifacts/split/libssl.so.3 --libcrypto artifacts/phase2/install/lib/libcrypto.so.3 --scope split --identity ...`: 5/5 PASS, exit 0 (603/603; 0/645 crypto bodies; 0 duplicates; 0 unresolved).
- `pair_contract_check.py` on the tracked pair: PASS, 334 required imports, 9 internal, 0 missing.
- `abi_surface_fingerprint.py --check`: PASS (38 files). `abi_signature_manifest.py --check`: agree=372, disagree=0, unresolved=0.
- Metadata probe: no `default` feature; 0 artifact-cfg refs in workflows.

## 7. NOT_RUN
Rust build/check/test/clippy/fmt; either cfg build; the split link; Phase-2 ABI courts; split-pair runtime witnesses; CT-matrix rebind; curl/OpenSSH L7; artifact identity regeneration; any validation of a default flip.
Reason: no authorised build venue in this session; the change requires one.

## 8. Build-venue commands (after implementing §3)
1. Court with the AGENTS §6.1/§24.4 cap; `free -g` first.
2. `cargo fmt --all -- --check`; `cargo clippy --all-targets -- -D warnings`.
3. `cargo build --release --lib` and `RUSTFLAGS="--cfg ossl_rs_artifact_ssl" CARGO_TARGET_DIR=<ssl-target> cargo build --release --lib`.
4. Modified canonical build: assert `DT_NEEDED libcrypto.so.3`, 0 unresolved, 0/645 crypto bodies, 0 duplicates, 603/603.
5. `pair_contract_check.py`; `abi_surface_fingerprint.py --record`.
6. `phase2_courts.py` (11 ABI courts); `docs_consistency.py`.
7. `run-witnesses.sh` (both pairs); split-pair CT run; curl hybrid; OpenSSH; regenerate `artifacts/split/IDENTITY.json`.

---

**Superseded 2026-12-10: split is now the default.** This assessment's premise
(§2: "Canonical build is monolithic"; §4: "the default is unchanged") is
historical. `forensics/tools/build_phase2.sh` and
`forensics/tools/frc_canonical_build.sh` now default to
`ARTIFACT_CONFIG=split` (full archive for libcrypto, ssl-gated archive for
libssl), link libssl with `DT_NEEDED libcrypto.so.3` and
`-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN`, and keep the monolithic recipe as
the byte-identical `OPENSSL_RS_MONOLITHIC=1` rollback. Verified by split-build
push run `48460778102` (0 duplicate definitions, pair contract, 11/11 phase-2 ABI
courts incl. `ABI-LOAD`) and dispatch run `48461605160` (curl+OpenSSH L4/L7).
The proposed §3 change set was implemented in the scripts rather than verbatim.
Note `SPLIT-LINK-NO-MULTIPLE-DEFINITION` remains OPEN: the flag was not dropped.
See `forensics/SPLIT-DEFAULT-FLIP-2026-12-10.md`.
