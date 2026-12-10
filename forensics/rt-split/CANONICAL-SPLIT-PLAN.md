# CANONICAL-SPLIT-PLAN — make the split pair the shipped configuration

Status: PLAN ONLY, 2026-12-06; no Rust build was run. Basis: `BRIDGE-INVENTORY.md`, `SPLIT-MILESTONE.md`, `SPLIT-L7.md`, `evidence/release-0.0.65/CT-MATRIX.md`, and the ledger items cited below.

## 1. Goal

Ship the split pair — a `libssl.so.3` that compiles no libcrypto implementation and links `libcrypto.so.3` — as the canonical build output, then retire machinery that exists only for the monolithic pair. Today the split is an alternative recipe: the tracked canonical build links one monolithic archive into both DSOs, and the split needs a separate `cargo build` plus a hand link (`SPLIT-MILESTONE.md` lines 77-88; `SPLIT-LINK-ATTEMPT.md` lines 16-27). The bridges live in `src/runtime/dso_shared.rs`, which `runtime` compiles and `src/lib.rs:451-452` gates on `not(ossl_rs_artifact_ssl)`; the split libssl never compiles them (`BRIDGE-INVENTORY.md` lines 19-23). Two configurations make every evidence run name which configuration it measured; this plan removes that ambiguity.

## 2. Ordered change list

Later steps assume the earlier pair exists.

### Step 1 — std-mode libssl shell, drop `--allow-multiple-definition`

**Files.** `forensics/tools/frc_canonical_build.sh` (lines 229-239), `forensics/tools/build_phase2.sh` (lines 87-97), `forensics/tools/build_phase2_asan.sh` (lines 75-93), and `forensics/tools/phase2_shell.py`. Generate the libssl shell in std mode like libcrypto: no `-C panic=abort`, no no_std prelude.
**Verification.** Relink; confirm no multiple-definition diagnostic, no `rust_begin_unwind` collision, and `DT_NEEDED libcrypto.so.3` present (keep `--no-as-needed -lcrypto`); re-run the Phase-2 ABI courts. This is the "next" of `SPLIT-LINK-NO-MULTIPLE-DEFINITION`.

### Step 2 — split link inside the canonical build

**Files.** `forensics/tools/frc_canonical_build.sh` and `forensics/tools/frc_candidate_receipt.py`; `forensics/tools/build_phase2.sh` stays the ABI-court build. Build the ssl-gated archive for libssl and the full archive for libcrypto in the same invocation, not as a separate recipe.
**Verification.** Clean-archive reproduction (the property `SPLIT-REPRODUCIBLE-FROM-SOURCE` already shows); both digests in the canonical receipt; `DT_NEEDED libcrypto.so.3`; 0 unresolved; 0 of the 11 formerly duplicated symbols; Phase-2 ABI courts. Cites `SPLIT-ARTIFACT-LINKED`, `SPLIT-REPRODUCIBLE-FROM-SOURCE`, and the new `CANONICAL-SPLIT-LINK`.

### Step 3 — embed the ABI-surface fingerprint in the internal node

**Files.** `forensics/tools/abi_surface_fingerprint.py`, `forensics/tools/internal_exports.py` (`INTERNAL_EXPORT_NODE = OPENSSL_RS_INTERNAL_1.0`), `forensics/tools/phase2_shell.py`, `forensics/tools/pair_contract_check.py`, `evidence/abi-surface/fingerprint.json`. Embed the fingerprint in the version-node name, e.g. `OPENSSL_RS_INTERNAL_1.0+surface.<12 hex>`.
**Verification.** A matching pair loads; a mismatched pair fails at load, not in a probe; `pair_contract_check.py` reads the value from both artifacts; `docs_consistency.py` keeps `split-abi-surface-fingerprint` at exit 0; ABI-VERSION accepts exactly the declared node. Cites `SPLIT-ABI-SURFACE-FINGERPRINT`, `SPLIT-PAIR-CONTRACT`, `RT-INTERNAL-EXPORT-NODE`.

### Step 4 — re-earn the constant-time matrix at the split digests

**Correction 2026-12-06 — see §5.** "At the split digests" overstates this. The matrix measures `libcrypto` only; the required work is one re-run at libcrypto `147b7b72…`, which both the split and monolithic configurations share. The original text below is kept as history.

**Files/inputs.** `forensics/tools/ct_release_gate.py`, `forensics/tools/ct_witness_record.py`, a retained run under `forensics/ct-release-gate/runs/`, and a new matrix modelled on `evidence/release-0.0.65/CT-MATRIX.md`. That receipt is the process to repeat, including witness re-recording: the gate keys each context on `(dso_sha256, profile, top frame, load-image-relative range, caller frames)`, and the 0.0.65 matrix was re-earned because no witness named the new digest (`CT-MATRIX.md` lines 24-38). `ct_witness_record.py` derives witnesses from the retained run; it accepts nothing by itself.
**Verification.** Gate exit 0 with every context classified and controls behaving (`cmpcmp` silent, `cmpnaive` FIRED, `length-taint` PASS, `recomb` silent, `canary-B` FIRED). Cites `SPLIT-EVIDENCE-REBIND` and `evidence/release-0.0.65/CT-MATRIX.md`.

### Step 5 — re-run the runtime witnesses at the split digests

**Files.** `forensics/rt-split/run-witnesses.sh`, `witness-sym.h`, and the witness sources. The harness already resolves symbols from `.symtab`/`.dynsym` and prints N/A rather than dereferencing stale offsets (`SPLIT-WITNESS-DIGEST-INDEPENDENCE`); the re-run is still required because artifact identity and load offsets change.
**Verification.** 0 signal deaths, 0 N/A, a recorded verdict for each of the seven witness classes (error queue/runtime, allocator funnel, OBJ/NID, RNG/DRBG, provider store, init-thread, allocator interposition), as in `SPLIT-RUNTIME-OWNERSHIP`. Cites `RT-RUNTIME-STATE-WITNESSES`, `SPLIT-WITNESS-DIGEST-INDEPENDENCE`, `SPLIT-EVIDENCE-REBIND`.

### Step 6 — rebind curl and OpenSSH to the split pair

**Files.** `forensics/downstream/curl-hybrid/hybrid_probe.sh`, `forensics/downstream/curl-hybrid/live_tls_probe.sh`, the OpenSSH court `probe.sh`, and `court/curl-hybrid/install`. OpenSSH links libcrypto, not libssl, for TLS (`COMPUTE-ROUTING-PLAN.md` line 109), so its rebind is to the split libcrypto and the split-pair prefix.
**Verification.** curl hybrid PASS 4/4 with `SUMMARY failures=0`, the refusal control, and the live probe with its unrelated-CA control; OpenSSH's recorded probe and concurrent counts, with `ldd` resolving the new prefix and both digests recorded. Cites `SPLIT-FUNCTIONAL-CURL`, `SPLIT-FUNCTIONAL-COHORT`, `DS-CURL-HYBRID`, `DS-SAFECOMPAT-CURL`, `DS-SAFECOMPAT-OPENSSH`. No `SAFE_COMPATIBLE` claim.

### Step 7 — consider retiring `dso_shared` monolithic-only bridges

**Files.** `src/runtime/dso_shared.rs`, the `src/lib.rs` artifact gate, and callers in `src/runtime/{obj,init,thread_events,threads_common}.rs` and `src/runtime/mem.rs`. Do this only after step 2 ships and the monolithic configuration is retired or still built and verified. `BRIDGE-INVENTORY.md` ranks the candidates and states that none is demonstrably unnecessary for both configurations (lines 99-132); OBJ and thread-event bridges are already absent from the split by construction, while the monolithic build still defines the OBJ writers locally (lines 90-97). The five `openssl_rs_*` ABI accessors are required by the split pair (line 88).
**Verification.** Rebuild both configurations, re-run the runtime witnesses, keep the OBJ structural guard named by `RT-BRIDGE-RETIREMENT`, and re-check the 28-symbol inventory. Cites `RT-BRIDGE-RETIREMENT` and `BRIDGE-INVENTORY.md`; deletion is not the first move.

## 3. Evidence invalidation

An edit to a shared owner invalidates its dependent evidence, and a build-relevant edit creates a new frozen candidate `S'`. Evidence bound to an earlier digest remains historically valid for that candidate but does not describe `S'`.

| step | build-relevant edit | invalidated for the new candidate | still valid |
|---|---|---|---|
| 1 | link scripts + shell mode | artifact-bound evidence for the rebuilt pair: canonical digests, CT matrix, witness offsets, old-prefix consumers, Phase-2 courts until re-run | source contracts not depending on shell mode |
| 2 | canonical recipe + receipt emitter | the canonical digests and every consumer binding; `SPLIT-L7.md`'s binding until re-run | structural split properties as procedure claims |
| 3 | version-node generation + pair checker | ABI-VERSION court, pair-contract evidence, loader tests; old fingerprint record | the fingerprint's meaning, recomputed for new source |
| 4 | witness table / matrix receipt | nothing in `src/`; the new matrix supersedes the old for the shipped candidate | old matrix for the old digests |
| 5 | witness harness or run inputs | harness-derived evidence for the old pair if the harness changes | source contracts the witnesses exercised |
| 6 | install/rebind (measurement) | the old downstream rebind for the shipped configuration | consumer source identity and probe definitions |
| 7 | `dso_shared.rs` / gate edits | `RT-RUNTIME-STATE-WITNESSES`, `RT-OBJ-NID-SPLIT`, `RT-INTERPOSITION-SPLIT`, `RT-RNG-DRBG-SPLIT`, `RT-INIT-STATE-SPLIT`, `RT-THREAD-EVENT-SPLIT`, `SPLIT-RUNTIME-OWNERSHIP`, the ABI-surface fingerprint, and rebuilt artifact/downstream evidence | BRIDGE-INVENTORY counts for the old source only |

If non-impact cannot be proven for a dependent record, treat it as invalidated.

## 4. Non-goals

- No claim of a verified release; these steps produce a candidate and its evidence.
- No `SAFE_COMPATIBLE` claim for any consumer family, including curl and OpenSSH.
- No whole-library constant-time claim; the matrix is a bounded, digest-keyed adjudication with named residues (`evidence/release-0.0.65/CT-MATRIX.md`).
- No claim that removing a bridge improves safety: `BRIDGE-INVENTORY.md` is static, and removal requires both configurations rebuilt and re-verified (`RT-BRIDGE-RETIREMENT`, `NOT_RUN`). No claim that the split removes runtime state duplication; the witnesses measure that.

## 5. Correction — 2026-12-06: the matrix is a libcrypto measurement

Basis: read-only analysis of `evidence/release-0.0.65/CT-MATRIX.md`, `forensics/tools/ct_release_gate.py`, the four ct drivers (`courts/phase18/timing/{ct_bn,ct_rsa,ecdsa_ct}.c`, `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c`), and the split receipts (`SPLIT-L7.md`, `SPLIT-OWNERSHIP.md`, `SPLIT-ABI.md`). No build and no gate run.

**What the matrix measures.** All 13 mandatory entries call libcrypto primitives: `BN_mod_exp_mont_consttime`; RSA private CRT/non-CRT (`rsa_ossl_private_{encrypt,decrypt}`, including blinding); `ECDSA_do_sign`; and ML-KEM decapsulation through EVP. No driver includes an SSL header or references an `SSL_*` symbol, and `check_link` asserts each binary resolves `libcrypto.so.3`. The gate's witness acceptance key is `(dso_sha256, …)`, where `dso_sha256` is the libcrypto digest (Report docstring: acceptance "requires the run's libcrypto digest to equal `dso_sha256`"). A context arising in any other DSO would carry that DSO's image and be `UNCLASSIFIED` — exactly what the first 0.0.65 run showed for a digest mismatch. The accepted run recorded **0 unclassified**, so every classified context is in libcrypto. `libssl` is staged only to complete the pair; its digest is recorded as identity, is absent from the witness key, and executes no measured code.

**Digests.** Split pair: libssl `3dbc6e45…`, libcrypto `147b7b72…` (`SPLIT-L7.md`, `SPLIT-OWNERSHIP.md`, `SPLIT-ABI.md`). Monolithic pair at the same source: libssl `0b1f22b8…`, **same libcrypto `147b7b72…`** (`SPLIT-OWNERSHIP.md`, `SPLIT-ABI.md`). The matrix on record is bound to the 0.0.65 candidate's libcrypto `012ffd77…` / libssl `4b0ce8f7…` (`evidence/release-0.0.65/BUILD.md`), not to either current pair.

**Reduced obligation.** Because both configurations pair the identical libcrypto `147b7b72…`, and the split libssl executes none of the measured code, **one** matrix run at libcrypto `147b7b72…` describes both configurations. The re-run is required because the digest to bind is `147b7b72…` (and the witness table/offsets must be re-recorded for it), **not** because the configuration changed. There is no second, libssl-specific constant-time matrix for these 13 entries. If a receipt must literally name a pair, stage the split pair (the new configuration); the monolithic libssl is not on any measured path.

**Conditions that keep it true.**

1. The split libssl continues to define no cryptographic implementation. `SPLIT-ABI.md`: 603/603 authority symbols, **0 crypto-implementation extras**, no `SHA256*`/`HMAC*`/`EVP_Encrypt*`/`CRYPTO_*` export, and 9 undefined `OPENSSL_RS_INTERNAL_1.0` imports resolved from libcrypto. `SPLIT-OWNERSHIP.md` archive gate: `SHA256`/`OBJ_create`/`ERR_new` definitions **0**, `SSL_new` **1**, `ldd -r` 0 undefined. `SPLIT-L7.md`: no `SHA256`/`HMAC`/`HKDF` body.
2. No future change moves crypto execution back into libssl. Re-run the export/definition check (`internal_export_check.py`, the archive gate) after any edit to the `src/lib.rs` cfg gates or `dso_shared.rs`; step 7 must preserve this property.

**This is not a measurement.** The argument concerns which artifact a measurement describes. The matrix must still be re-run at libcrypto `147b7b72…` to bind it; until then the split pair has no constant-time evidence of its own and `SPLIT-EVIDENCE-REBIND` remains open.

## 6. Step-1/step-2 commands are now scripted (2026-12-06)

The manual split build has been performed several times by hand, with the exact commands recorded across `SPLIT-MILESTONE.md`, `SPLIT-LINK-ATTEMPT.md` and the receipts. Those step-1/step-2 commands are now transcribed into `forensics/tools/split_build.sh`, so a later authorised build is one reviewed command rather than a re-derivation.

- **What is scripted.** `RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo build --release` and the `cc -shared` link line from `SPLIT-MILESTONE.md` lines 94-101, with flags exactly as recorded (no added optimisation, no change to `--allow-multiple-definition`, no extra options). The output path is the only parameterised part.
- **Modes.** An output directory argument (refused when it exists and is non-empty), plus `--check-inputs`, which exits 2 only when a prerequisite the script does not build — the version script or the pinned libcrypto — is absent, so a partial environment is refused rather than half-built. The archive and shell object are produced by the script and are no longer required as pre-existing inputs.
- **The shell object is now built, not consumed.** Neither split receipt records producing `court/phase2/libssl.shell.o`, and both assumed it existed. The script now builds it itself (step 2) from the recorded invocation, transcribed verbatim from the libssl branch of `forensics/tools/build_phase2.sh`: same source (`artifacts/phase2/shell/libssl.shell.rs`) and flags, including `-C panic=abort`. That mode is transcribed as recorded, not a decision; step 1 above proposes a std-mode shell without it. The shell source is itself generated and gitignored (`phase2_shell.py`), so the script requires it and fails loudly if it is absent.
- **Verification.** The script prints the resulting artifact's sha256, size, `DT_NEEDED` and unresolved count, and runs `split_artifact_check.py`. That is a link-property check, not functional, safety or cryptographic evidence.
- **UNVERIFIED END-TO-END.** The script has been checked only with `sh -n`; it has not been run. Running it requires the AGENTS.md §6.1/§24 memory admission floor and the court container.
- **Identity.** Running the script is the point at which `artifacts/split/IDENTITY.json` must be regenerated. A rebuild changes the artifact digest, so the sha256, size and source identity must be updated deliberately; the split-artifact gate must never be retargeted silently.

---

**Superseded 2026-12-10: split is now the default.** The canonical build
(`forensics/tools/build_phase2.sh`, `forensics/tools/frc_canonical_build.sh`)
now emits the split pair by default (full archive for libcrypto, ssl-gated
archive for libssl) and links libssl with `DT_NEEDED libcrypto.so.3` and
`-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN`; `OPENSSL_RS_MONOLITHIC=1` restores
the previous monolithic recipe byte-identically. Verified by split-build push run
`48460778102` (both configs, 0 duplicate definitions, pair contract, 11/11
phase-2 ABI courts incl. `ABI-LOAD`) and dispatch run `48461605160`
(curl+OpenSSH L4/L7). The §1 statement that the tracked canonical build links
one monolithic archive into both DSOs, and any step that assumed the flip was
pending, are historical for this document's date and do not describe the current
tree. The plan's other points (e.g. std-mode shell / dropping
`--allow-multiple-definition`) remain open. See
`forensics/SPLIT-DEFAULT-FLIP-2026-12-10.md`.
