# Evidence-determinism diagnosis — 2026-12-08

Verification subagent receipt. Source identity: branch `staging`, HEAD `e409453ce`
(`forensics: scope the split-default change`). Nothing committed or pushed;
`docker/` untouched. Diagnosis only: the committed corpus and the regression
baseline were not rewritten, `--update` was not run, and the exact CI command
`python3 forensics/tools/evidence_determinism.py` was **NOT_RUN to completion**
(exit 1 on its documented precondition: `target/release/libopenssl_rs.a` absent;
no Rust builds permitted).

## 1. Method and commands

Scratch driver under `target/diagnosis-scratch/` (ignored): imports
`evidence_determinism`, runs the 83 non-archive generators in registry order,
snapshots all 116 `COMPARED` artefacts after each pass, and restores the tree from
git afterwards. `implemented_surface.py` skipped (no build product).

| command | cap | peak | exit |
|---|---|---|---|
| 3-pass harness (381 generator runs) | **none enforced** (see §5) | not measured | 0 |
| `--one-pass 4` (same, unscoped) | none enforced | not measured | 0 |
| `--one-pass 5` under `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0` | **12 GiB** | cgroup `memory.peak` **3,526,488,064 B (3.28 GiB)**; parent `VmHWM` 120,988 kB | 0 |
| `python3 -m unittest forensics.tools.tests.test_evidence_determinism` | 6 GiB (default) | small | 0 (12 tests) |
| exact CI command `python3 forensics/tools/evidence_determinism.py` | n/a | n/a | 1 (missing archive, as above) |

`free -g` before the scoped run: `available=40 GiB`; one heavy command at a time; `/proc/pressure/io` idle. Pass wall
times 388–392 s. Generator outcomes reproduce the established split: 81/83 exit 0; `prerequisite_gate.py`
exits 1 with **844** `unwired_function_in_the_current_stratum` findings, `phase24_frf.py` exits 1 on 24.11.

## 2. Measured movement (actual counts)

* Staleness, tool's own comparison policy, at `e409453ce`: **23 of 116** artefacts
  differ from their generators (the established figure was 24 at `a89622aa6`;
  `forensics/phase25-obligations.json` is no longer in that set at this HEAD).
* Pass 1 → pass 2: **20 raw moves** — the pre-fix fixed-point assertion failed with
  exactly 20. Under the comparison policy: **15 move only in declared
  non-evidence fields**, **5 move in evidence fields**.
* Pass 2 → pass 3: **0 moves** (raw, evidence and masked).
* Pass 5 vs pass 1 — two independent first passes from the *identical committed*
  corpus, 65 minutes apart: **0 moves**.

The last two exclude (i) timestamps, (iii) unstable iteration order, (iv) semantic
drift and (v) environment-dependent values for every compared artefact: identical
inputs give identical bytes and movement stops after one extra pass. All 20 are (ii).

## 3. The 20 moving artefacts, with cause and evidence

| # | artefact | cause |
|---|---|---|
| 15 | `forensics/atlas/court-coverage.json`, `…/ownership-audit.json`, `forensics/phase{7,8,9,10,11,12,13}-obligations.json`, `forensics/divergence-obligations.json`, `artifacts/phase25/historical-cves.json`, `…/mechanisms.json`, `…/red-team.json`, `forensics/atlas/phase25/frf-closure.json`, `artifacts/phase25/summary.json` | (ii) recorded `inputs[].sha256` of **compared** artefacts. Pass 1 hashed committed bytes; pass 2 hashed the pass-1 rewrites. Evidence: `normalise` blanks exactly these entries (`evidence_determinism.py:1199-1208`); per-artefact `masked_fields_fired` names every path, and masked-normalised equality holds byte-for-byte. |
| 1 | `forensics/phase25-obligations.json` | (ii) declared feedback edge `ms_seal.py ↔ phase25_obligations.py`: `findings[0]` embeds `artifacts/phase25/summary.json` counts, which move 20 pass/1 fail → 18 pass/3 fail; `phase25_obligations.py:357`, `FEEDBACK_EDGES` entry 2. |
| 2 | `docs/SEAL-CENSUS.md`, `forensics/STATUS.md` | (ii) prose rendered from the ledger row above; the unified diff shows the identical sentence with `20 pass, 1 fail (MS-SOURCE-CENSUS)` → `18 pass, 3 fail (MS-MIRI, MS-NON-RUST-TCB, MS-SOURCE-CENSUS)` (+26 bytes). |
| 1 | `forensics/multitrack/security-lineage.json` | (ii) `sha256_file(divergence-obligations.json)` embedded in `body.observations[14..22].evidence[3].sha256` and folded into `body.content_hash` over `HASH_KEYS` (`security_lineage.py:361,641`). The divergence artefact moved only in its *masked* input hashes; the file-byte hash carries the ripple across the mask boundary. |
| 1 | `forensics/multitrack/compatibility-matrix.json` | (ii) `body.planes[3].sha256` mirrors the same `security-lineage.json` file digest (third-order ripple); it sits in `body`, not `inputs`, so `normalise` cannot blank it. |

None is classified (i), (iii), (iv) or (v); none is undiagnosed.

## 4. Fix (one instrument defect, bounded)

`evidence_determinism.py`: the staleness check blanks declared non-evidence fields,
but the fixed-point check compared **raw bytes** — so a recorded hash of a compared
artefact was simultaneously "not evidence" and decisive. New
`moved_between_passes(before, after)` compares under the same `normalise` policy and
reports `(moved, masked_only)`; the tool prints `NORMALISED-MOVE` for the latter and
still fails only on evidence movement. Byte identity is still required for key
order, whitespace and non-JSON text (those remain failures), and an artefact whose
own path appears in its `inputs` is never masked (the "compared directly" argument
would otherwise be false for a self-hash). Nothing about what the evidence *means*
changed: generation output is byte-identical to the pre-fix run, and the 5 evidence
moves are still failures.

**Before/after (actual):** fixed-point failures 20 → 5, with 15 reported as
normalised; raw generation unchanged (20 moves pass 1→2, 0 pass 2→3, 0 between two
independent first passes). Tests: 12 pass in
`forensics/tools/tests/test_evidence_determinism.py` (masked-input, build-product,
uncompared path, self-hash, content, key order, whitespace, unparseable JSON,
non-JSON text, and the staleness/convergence symmetry regression).

## 5. Residual defects and seal-level work

* The 5 evidence moves are one-pass lag through the declared feedback edge and file-byte hash bindings;
  they clear only when the corpus is regenerated from current `src` (139 commits since `c8e772948`).
  Verifying that is **NOT_RUN** here. 23 stale artefacts remain; do not regenerate ad hoc.
* `prerequisite_gate.py`: 844 findings, including the lexical false positive `has`
  at `src/runtime/constant_time.rs:841`; adjudicate at seal (do not add a
  divergence row).
* `phase24_frf.py` 24.11: `candidate-freeze.json` identity `e7ca50c4…` vs derived
  `456a570e…`; adjudicate at seal. `implemented_surface.py`: **NOT_RUN** (no archive).
* **Environment gap:** `~/.cargo/bin/{python3,python}` memguard wrappers are **not
  installed** on this host, so the first two heavy runs executed uncapped inside the
  editor's cgroup (host `available` ≥ 40 GiB throughout; no OOM, no incident). The
  reported peak comes from the explicitly scoped 12 GiB run. Installing memguard is
  a standing infrastructure task, not conversion scope.
* Deliberately not changed: normalising `body.planes[].sha256`, `body.observations[].evidence[].sha256`
  or `body.content_hash` — hash bindings whose shape `normalise` does not cover; blanking them would
  weaken the comparison and needs separate adjudication.

Files changed: `forensics/tools/evidence_determinism.py` (instrument),
`forensics/tools/tests/test_evidence_determinism.py` (new), this receipt. Scratch
material lives only under ignored `target/`.
