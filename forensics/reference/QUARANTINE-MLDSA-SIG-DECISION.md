# Decision receipt — `QUARANTINE-MLDSA-SIG`

- **Source identity:** repository `HEAD = 510a79712b223ba93175a2aec53414c8deabced0`
  (checked 2026-12-03; not a frozen candidate — the build gate below is the
  local FAST/BATCH gate, not a SEAL).
- **Decision:** `DONE` — the model is **admitted**, after repairing one genuine
  execution defect in it and validating the repair against external vectors.
- **Quarantined artefacts:** `forensics/reference/mldsa_sig_ref.py`,
  `forensics/reference/vectors/mldsa_acvp_subset.json` (both untracked before
  this batch).

## 1. What the model computes

`mldsa_sig_ref.py` implements the FIPS 204 **end-to-end** algorithms for all
three parameter sets (`ML-DSA-44/65/87`):

- `keygen` = `ML-DSA.KeyGen_internal(ξ)` (ξ is the 32-byte ACVP seed);
- `sign` = `ML-DSA.Sign(sk, M, ctx)` and `sign_internal(sk, M', rnd)`;
- `verify` = `ML-DSA.Verify(pk, M, ctx, σ)` and `verify_internal(pk, M', σ)`,

including `ExpandA/S/Mask`, `SampleInBall`, the packing codecs and the hint
codec. It is **not** only arithmetic: it produces and checks complete keys and
signatures.

The vector file is `keyGen` ×3 (tcId 1, 26, 51: one per parameter set) and
`sigGen` ×5 (tcId 1, 31, 61 external determinant, tcId 181 external randomised,
tcId 91 internal). Provenance is recorded as the NIST ACVP-Server generated
sample files; it is a retrieved sample, **not** a validation certificate.

## 2. Independence verdict — independent

The model imports only `forensics.reference.keccak_ref` (SHAKE) and
`forensics.reference.mldsa_ref` (field/NTT/rounding/hints). Both are pure-Python
reimplementations with their own passing tests (`test_keccak_ref` 15 OK,
`test_mldsa_ref` 11 OK). It does **not** call the Rust crate, a system library,
`hashlib`, `ctypes`, or a subprocess. Nothing was adjusted to agree with the
implementation; the oracle used for the repair is the external ACVP vector set.

## 3. Execution as delivered — it was broken

The module had never been run against its own vectors. Running it produced:

| case | result |
|---|---|
| keyGen tcId 1 / 26 / 51 | `pk_match=False`, `sk_match=False` |
| sigGen tcId 1 / 31 / 61 / 181 | `sig_match=False`, `verify_acvp_sig=False` |
| sigGen tcId 91 (internal) | not runnable (needs a `mu` entry point) |

**Defect.** `_Xof.read` (the byte-at-a-time SHAKE reader) reset `self._pos = 0`
when it regrew its buffer, so every stream longer than the initial 512 bytes
re-emitted bytes from offset 0 instead of continuing. First mismatch at byte
**512** (for `seed = bytes(range(32))`: expected `639544058c4cd7fb`, got
`69f07c8840ce8002`). `RejNTTPoly` reads ~771 bytes per polynomial, so `ExpandA`
was corrupt in every parameter set — enough to break keygen, signing and
verification.

## 4. Repair (spec-faithful, not implementation-matched)

The fix removes the position reset; on regrowth the longer squeeze is a prefix,
so reading resumes at the same absolute offset. This follows the SHAKE prefix
property and FIPS 204's incremental squeeze, and is **validated by the external
ACVP expected values**, not by comparing to Rust. A regression test pins the
stream against a one-shot squeeze at the 512-byte boundary.

## 5. Post-repair validation

### Python model (`forensics/reference/test_mldsa_sig_ref.py`)

```
Ran 6 tests in 3.126s
OK (skipped=1)
```

- keyGen 3/3 exact (`pk` and `sk` byte-for-byte).
- External sigGen 4/4 exact; valid verifies; message-mutated and
  signature-mutated are rejected.
- Internal tcId 91 is **reported as skipped**: the model's `sign_internal`
  takes `M'`, and `M'` cannot be reconstructed from the ACVP-supplied `mu`.
  It is not claimed as covered by the model.

### Rust↔external differential (`src/ml_dsa/tests_acvp.rs`)

Five tests, all pass. The fixture `src/ml_dsa/testdata/mldsa-acvp.json` is a
flattened re-encoding of the ACVP subset; every hex value is ACVP-generated.

| check | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| KeyGen: crate `pk`/`sk` == ACVP | pass | pass | pass |
| Sign external: crate sig == ACVP | pass (det + randomised) | pass | pass |
| Verify: ACVP sig accepted | pass | pass | pass |
| Verify: message bit flip rejected | pass | pass | pass |
| Verify: signature bit flip rejected | pass | pass | pass |
| Sign/verify internal (`mu`) | pass | n/a (no internal vector) | n/a |

## 6. Packaging

`cargo package --list --allow-dirty` includes both
`src/ml_dsa/testdata/mldsa-acvp.json` and `src/ml_dsa/tests_acvp.rs`. The
fixture lives under `src/` deliberately: `Cargo.toml` excludes `evidence/**`,
which is the ML-KEM packaging trap. No `include_str!` reaches an excluded path.

## 7. Local gate (court `openssl-rs-court`, 8 GiB cgroup / 8 GiB `RLIMIT_DATA`)

- `cargo fmt --all -- --check`: pass.
- `cargo clippy --all-targets -- -D warnings`: pass.
- `cargo test --lib -- --test-threads=4`: **2725 passed, 0 failed, 56 ignored**
  (floor was 2720 passed / 0 failed / 56 ignored; +5 new tests).
- Memory: host `available` 26–32 GiB before runs; cgroup cap 8 GiB; observed
  cgroup `memory.peak` 4,595,392,512 B (4.28 GiB); `oom=0`, `oom_kill=0`.
  One heavy command at a time; `CARGO_BUILD_JOBS=4`.
- `campaign-verify.py` gains a `reference-mldsa-sig` stage; the module was
  exercised directly through `guard.py` (which is what that stage invokes).

## 8. Coverage limits / residuals

- The Python model does not cover the ACVP **internal** case; only the Rust
  `msg_is_mu` path does. Recorded, not implied.
- The vectors are a retrieved ACVP sample, not full ACVP coverage and not a
  validation certificate.
- No constant-time, side-channel, fault or EUF-CMA claim. The model's rejection
  loops are data-dependent; it is not constant-time.
- `docs/CAMPAIGN-B/REFINEMENT-CHAIN.{md,json}` still describe the module as
  `QUARANTINED`; that snapshot should be refreshed at the next batch
  checkpoint. It is not evidence for this decision.

## 9. Files changed

- `forensics/reference/mldsa_sig_ref.py` — `_Xof.read` fix + docstring updated.
- `forensics/reference/test_mldsa_sig_ref.py` — new (6 tests).
- `forensics/reference/vectors/mldsa_acvp_subset.json` — admitted (untracked).
- `src/ml_dsa/tests_acvp.rs` — new Rust differential.
- `src/ml_dsa/testdata/mldsa-acvp.json` — new crate-internal fixture.
- `src/ml_dsa/mod.rs` — registers `#[cfg(test)] mod tests_acvp;`.
- `forensics/campaign-verify.py` — new `reference-mldsa-sig` stage.
- `docs/TODO-LEDGER.{md,json}` — item moved to `DONE`.

## 10. Reproduce

```
python3 forensics/reference/guard.py forensics.reference.test_mldsa_sig_ref -v
OPENSSL_RS_COURT_DATA=8388608 sh docker/openssl-rs-court.sh exec \
  sh -c 'PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
         CARGO_BUILD_JOBS=4 cargo test --lib ml_dsa::tests_acvp -- --test-threads=4'
```
