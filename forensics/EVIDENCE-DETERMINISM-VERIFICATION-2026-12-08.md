# Evidence-determinism verification — 2026-12-08

Verification subagent receipt. Source identity: branch `staging`, HEAD
`a89622aa6` (`forensics: advance instrument-controls baseline for re-emitted
records`). Nothing was committed or pushed. `docker/` untouched.

## 1. Job definition and commands

The step is in the `static` job of `.github/workflows/ci.yml`:

| item | citation |
|---|---|
| job `static` (`static gates (build, tests, determinism, no-regression)`) | `.github/workflows/ci.yml:127-438` |
| job timeout 90 min | `.github/workflows/ci.yml:136` |
| build precondition `cargo build --release` | `.github/workflows/ci.yml:153-154` |
| authority acquired for the test targets | `.github/workflows/ci.yml:167-168` |
| authority stood back down before the frozen-evidence steps | `.github/workflows/ci.yml:180-181` |
| step `Evidence determinism` | `.github/workflows/ci.yml:269-274` |
| **command** | `run: python3 forensics/tools/evidence_determinism.py` (L274) |
| seal-mode condition | `if: github.ref == 'refs/heads/main' || github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch'` (L270-273) |

* Environment variables: **none set by the step**; it inherits the runner
  environment. The tool reads no environment variable.
* Working directory: the repository root (the Actions default `$GITHUB_WORKSPACE`).
* Arguments: **none**. The tool's only flag is `--keep`; the CI command does not
  pass it.
* `--require-inputs`: **not used by this job** and not a flag of this tool. It is
  a `docs_consistency.py` flag (`forensics/tools/docs_consistency.py:51,59,1366`),
  and the determinism tool invokes `docs_consistency.py` without it
  (`evidence_determinism.py:844-846`). `docs/RELEASE_GATES.md:268-269` says release
  qualification must pass `--require-inputs`, but neither `ci.yml:394` nor
  `qualification.yml:310` does (adjacent observation; out of this task's scope).

What the command executes (`forensics/tools/evidence_determinism.py`):

* 84 generators in registry order — `GENERATORS_BEFORE_LEDGERS` (L76), 23
  discovered `phase<N>_obligations.py` ledgers (`phase_ledgers`, L767-792), and
  `GENERATORS_AFTER_LEDGERS` (L587) — run via `run_generators` (L1296-1304).
  A nonzero generator exit aborts the whole step (L1301-1304).
* 1 prose check, `docs_consistency.py` (L844-846).
* A fixed-point assertion: the same registry is run a second time and must not
  move any compared artefact (L1333-1345).
* 116 compared artefacts (`COMPARED`, L851-1153), compared after normalising the
  declared build-product fields (L1183-1219).

Precondition: `implemented_surface.py` requires the Rust static archive
`target/release/libopenssl_rs.a` (`implemented_surface.py:77,83,105-116`); the
`static` job's `Build` step produces it.

## 2. Development vs strict/release invocation

* **Development (ordinary push to `staging`)** — the step is **skipped**: the
  `if` at `ci.yml:270-273` is false. `.github/workflows/ci.yml:39-53` states this
  explicitly: a conversion branch's frozen evidence is expected to be stale until
  an integration seal regenerates it.
* **Seal (`main`, pull request, or `workflow_dispatch`)** — the step runs
  unconditionally as the bare command above (`ci.yml:274`).
* **Release qualification** — `.github/workflows/qualification.yml:270-271` runs
  the same bare command; every qualification run is seal mode.

## 3. Reproduction

`free -g` immediately before the heavy run: `available=46 GB`. The brief directed
the recorded 12 GiB working cap (≥10 GiB); the observed peak was 3.5 GiB, so the
cap was never approached. One heavy command at a time; `docker ps` empty;
`/proc/pressure/io` idle.

| command | cap | peak | exit |
|---|---|---|---|
| exact CI command `python3 forensics/tools/evidence_determinism.py` | 4 GiB | n/a (aborts on the second generator) | **1** |
| reproduction harness: all 83 non-archive generators, `docs_consistency.py`, second pass, compare | 12 GiB | cgroup `memory.peak` **3,760,156,672 B (3.50 GiB)**; children max RSS **3,297.1 MiB**; elapsed **824 s** | **1** |
| `docs_consistency.py` alone (the `CHECKS` entry) | 8 GiB | small | **0** |
| 24.11 candidate-freeze checker over the committed plane | 2 GiB | small | 1 baseline finding (diagnostic only) |

Exact-command output at HEAD in this environment:

```
[evidence-determinism] forensics/tools/implemented_surface.py failed with 1:

implemented_surface: target/release/libopenssl_rs.a does not exist.
  Build the crate first:  cargo build --release
```

`implemented_surface.py` is therefore **NOT_RUN** here: this environment has no
Rust build product and the brief forbids Rust builds. In CI it runs after
`cargo build --release`. The harness reproduces the remaining 83 generators
faithfully and skips only that one.

## 4. Results of the reproduction

**Generator outcomes:** 81 of 83 pass; 2 fail:

* `forensics/tools/prerequisite_gate.py` — exit 1. Printed
  `845 finding(s): undefined_prerequisite, unwired_function_in_the_current_stratum`.
  The undefined name is `has`, `referenced_by: ["src/runtime/constant_time.rs"]`.
* `forensics/tools/phase24_frf.py` — exit 1. Printed
  `1 Phase-24 plane checker(s) did not detect their own defect class: 24.11`;
  `the sensitivity control is not honest: {..., 'baseline_findings': 1,
  'honest': False}`.

**Fixed point:** **20 artefacts moved on a second identical pass** (no fixed
point), including `forensics/atlas/court-coverage.json`,
`forensics/atlas/ownership-audit.json`, `forensics/phase7..13-obligations.json`,
`forensics/phase25-obligations.json`, `forensics/divergence-obligations.json`,
`forensics/multitrack/security-lineage.json`,
`forensics/multitrack/compatibility-matrix.json`,
`artifacts/phase25/{historical-cves,mechanisms,red-team,summary}.json`, and
`forensics/atlas/phase25/frf-closure.json`.

**Staleness:** **24 of 116** compared artefacts differ from their generators:

```
forensics/atlas/unsafe-footprint.json            forensics/atlas/prerequisite-gate.json
forensics/phase25-obligations.json               forensics/phase-state.json
docs/SEAL-CENSUS.md                              forensics/STATUS.md
forensics/multitrack/compatibility-views.json    forensics/multitrack/compatibility-edges.json
forensics/multitrack/security-lineage.json       forensics/multitrack/historical-population.json
forensics/multitrack/support-status.json         forensics/multitrack/compatibility-matrix.json
forensics/downstream/reconciliation.json         forensics/atlas/phase24/frf-closure.json
artifacts/phase25/safety-obligations.json        artifacts/phase25/ownership-planes.json
artifacts/phase25/exposure.json                  artifacts/phase25/unsafe-reduction.json
artifacts/phase25/phase18-fuzz-crosswalk.json    artifacts/phase25/phase24-safety-coverage.json
artifacts/phase25/red-team.json                  forensics/atlas/phase25/frf-closure.json
artifacts/phase25/summary.json                   docs/PHASE-25-MEMORY-SAFETY-SEAL.md
```

Representative differences: `unsafe-footprint` scans 941 files vs the committed
900 and has 116 modules vs 76 (new `asn1_flags`, `asn1_leaf`, …);
`compatibility-views` gains the `OPENSSL_RS_INTERNAL_1.0` version node and
5896→5910 emitted libcrypto symbols; `artifacts/phase25/summary.json` moves
`courts_pass` 20→18 / `courts_fail` 1→3, with `MS-NON-RUST-TCB` flipping to
`fail` and its controls to `false`.

## 5. Cause analysis

### 5.1 The A-chain re-emission did not cause this

The re-emission window (`git diff --name-only HEAD~12..HEAD`) contains **no**
`src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`, or `artifacts/phase2/` change;
it touches `evidence/a{11,16,19,20,21}`, `evidence/b8`, `forensics/tools/
freeze_all.py`, `forensics/tools/pin_manifest.json`, tests, and
`forensics/instrument-controls-baseline.json`.

A scan of all 84 generator sources for `evidence/a11`, `evidence/a16`,
`evidence/a19`, `evidence/a20`, `evidence/a21`, `pin_manifest`, and
`instrument-controls-baseline` returns **zero hits**. The only consumer of those
records in the step is the `CHECKS` entry `docs_consistency.py`, which exits 0.
The re-emission is therefore clean with respect to this gate; the baseline
advance at `a89622aa6` does exactly what it needed to do.

### 5.2 Genuine cause: the derived corpus is stale relative to the converted source

The frozen corpus was last regenerated at `c8e772948` (2026-12-03 05:55). Since
then HEAD has **139 `src/` commits** plus the 0.0.56 snapshot `8db300573`
(2026-12-04), which changed `Cargo.toml`/`build.rs` and the source tree.
`unsafe-footprint.json`, `prerequisite-gate.json`, and
`artifacts/phase25/summary.json` all still carry that `c8e772948` generation.
This is precisely the condition `ci.yml:39-53` and `docs/CI.md:123-140` describe:
frozen-evidence gates are stale on a conversion branch by design and are meant
to run at the integration seal.

The two generator failures are consequences of the same drift, not of the
re-emission:

* `prerequisite_gate.py` returns 1 whenever it has **any** finding
  (`prerequisite_gate.py:742-745`). The committed artefact already records 846
  `unwired_function_in_the_current_stratum` findings for in-progress strata; the
  regenerated one has 844 plus the `undefined_prerequisite` `has`. The `has`
  entry is a lexical false positive: `src/runtime/constant_time.rs:841` declares
  the local closure `let has = |needle: &str, mont: bool|`, introduced by
  `a9cbd6141` (2026-12-03 17:32), **after** the last `prerequisite-gate.json`
  regeneration. It does not change the pass/fail outcome on this branch (the
  844 in-progress findings already force exit 1), but it is a latent defect that
  must be adjudicated before a seal (rename the local, or teach the scanner that
  a Rust binding is not an authority prerequisite — do not add a divergence row,
  which would weaken the gate).
* `phase24_frf.py`'s 24.11 control fails because the unmutated
  `forensics/downstream/candidate-freeze.json` now yields one baseline finding:
  `the frozen candidate identity does not reproduce from the committed install:
  recorded identity_hash e7ca50c4… vs derived 456a570e…`. The install advanced
  at `725737143` (2026-12-06) after `candidate-freeze.json` was written
  (`688133407`, 2026-12-03). Again source/artefact drift, not the re-emission.

### 5.3 Environment-only difference

`docs_consistency.py` exits 0 and reports `UNAVAILABLE` for the four
authority-derived generated sources (`obj_dat.h`, `apps/progs.c`,
`crypto/ml_dsa/ml_dsa_ntt.c`, `crypto/ml_kem/ml_kem.c`) because the authority
source/build tree is absent. That is the intended state of the `static` job
(`ci.yml:180-181`) and is explicitly *reported, not passed*
(`docs_consistency.py:1708`); strict mode is `--require-inputs`, which neither
workflow passes.

## 6. Repairs

**None.** No determinism input is produced by the re-emission, so there is no
re-emission consequence to repair. The remaining failure is the unsealed
conversion-branch condition plus two latent instrument issues; repairing them
means either an integration seal (regenerating 24+ artefacts from the current
`src`) or source/scanner decisions that are outside this task and must not be
made by weakening a gate. In particular, no check was deleted, no ignore was
broadened, and no `UNAVAILABLE` was recorded as a pass.

The only file added by this task is this receipt. The temporary reproduction
harness was deleted; `git status` at close is clean apart from this receipt.

## 7. Residual environment gaps

* `implemented_surface.py` — **NOT_RUN**: needs `target/release/libopenssl_rs.a`.
  The brief forbids Rust builds; CI supplies it via `cargo build --release`
  (`ci.yml:153-154`). Its contribution to the stale set is therefore unverified
  here, but it is a build-product-normalised field and cannot be a re-emission
  consequence either (the re-emission changed no source or build input).
* Authority-derived `UNAVAILABLE` inputs of `docs_consistency.py` — expected in
  the static job, as above.

## 8. Implication for CI

* On an ordinary push to `staging`, the `Evidence determinism` step does not run
  (`ci.yml:270-273`), so the branch's normal CI is unaffected.
* On a pull request or `workflow_dispatch` (seal mode), the step **fails on this
  tree and is expected to keep failing**: 2 generators exit 1, 24 artefacts are
  stale, and a second pass moves 20 artefacts. It will not clear without an
  integration seal that regenerates the corpus from the current source, plus
  adjudication of the `has` false positive and the 24.11 candidate-freeze
  identity. That is the designed conversion-vs-seal behaviour, not a regression
  from the re-emission.
* Recommended next step: treat the re-emission as verified (its only gate
  consumer, `docs_consistency.py`, is exit 0), validate conversion-branch work
  with the conversion-mode gates, and schedule the corpus regeneration as a
  deliberate seal — not as an ad-hoc `--keep` run inside a verification task.
