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
**Verification.** Clean-archive reproduction (the property `SPLIT-REPRODUCIBLE-FROM-SOURCE` already shows); both digests in the canonical receipt; `DT_NEEDED libcrypto.so.3`; 0 unresolved; 0 of the 14 formerly duplicated symbols; Phase-2 ABI courts. Cites `SPLIT-ARTIFACT-LINKED`, `SPLIT-REPRODUCIBLE-FROM-SOURCE`, and the new `CANONICAL-SPLIT-LINK`.

### Step 3 — embed the ABI-surface fingerprint in the internal node

**Files.** `forensics/tools/abi_surface_fingerprint.py`, `forensics/tools/internal_exports.py` (`INTERNAL_EXPORT_NODE = OPENSSL_RS_INTERNAL_1.0`), `forensics/tools/phase2_shell.py`, `forensics/tools/pair_contract_check.py`, `evidence/abi-surface/fingerprint.json`. Embed the fingerprint in the version-node name, e.g. `OPENSSL_RS_INTERNAL_1.0+surface.<12 hex>`.
**Verification.** A matching pair loads; a mismatched pair fails at load, not in a probe; `pair_contract_check.py` reads the value from both artifacts; `docs_consistency.py` keeps `split-abi-surface-fingerprint` at exit 0; ABI-VERSION accepts exactly the declared node. Cites `SPLIT-ABI-SURFACE-FINGERPRINT`, `SPLIT-PAIR-CONTRACT`, `RT-INTERNAL-EXPORT-NODE`.

### Step 4 — re-earn the constant-time matrix at the split digests

**Files/inputs.** `forensics/tools/ct_release_gate.py`, `forensics/tools/ct_witness_record.py`, a retained run under `forensics/ct-release-gate/runs/`, and a new matrix modelled on `evidence/release-0.0.65/CT-MATRIX.md`. That receipt is the process to repeat, including witness re-recording: the gate keys each context on `(dso_sha256, profile, top frame, load-image-relative range, caller frames)`, and the 0.0.65 matrix was re-earned because no witness named the new digest (`CT-MATRIX.md` lines 24-38). `ct_witness_record.py` derives witnesses from the retained run; it accepts nothing by itself.
**Verification.** Gate exit 0 with every context classified and controls behaving (`cmpcmp` silent, `cmpnaive` FIRED, `length-taint` PASS, `recomb` silent, `canary-B` FIRED). Cites `SPLIT-EVIDENCE-REBIND` and `evidence/release-0.0.65/CT-MATRIX.md`.

### Step 5 — re-run the runtime witnesses at the split digests

**Files.** `forensics/rt-split/run-witnesses.sh`, `witness-sym.h`, and the witness sources. The harness already resolves symbols from `.symtab`/`.dynsym` and prints N/A rather than dereferencing stale offsets (`SPLIT-WITNESS-DIGEST-INDEPENDENCE`); the re-run is still required because artifact identity and load offsets change.
**Verification.** 0 signal deaths, 0 N/A, a recorded verdict for each of the seven classes (error queue, allocator funnel, OBJ/NID, provider store, init/STOPPED, thread events, RNG/DRBG), as in `SPLIT-RUNTIME-OWNERSHIP`. Cites `RT-RUNTIME-STATE-WITNESSES`, `SPLIT-WITNESS-DIGEST-INDEPENDENCE`, `SPLIT-EVIDENCE-REBIND`.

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
