# Campaign F — acceptance adjudication receipt

Template basis: `AGENTS.md` §14 (conversion receipt shape) and §22 (candidate /
evidence identity), adapted because this batch is **documentary adjudication
only**: no code, no build, no run beyond deterministic, code-free Python checks.

---

## 1. Source identity

| field | value |
|---|---|
| Source candidate `S` | `abe2078d84d44e4f6d713a2446b0e3994ec01d8c` (`git rev-parse HEAD`, 2026-12-01 19:20:29 −05:00) |
| Evidence commit `E` | this `docs/CAMPAIGN-F/` set, uncommitted at adjudication; adds no build-relevant input, so committing it does not move `S` |
| Adjudicated artefacts | `docs/CAMPAIGN-A/`, `docs/CAMPAIGN-B/`, `docs/CAMPAIGN-C/`, `docs/CAMPAIGN-D/`, `docs/CAMPAIGN-E/`, `docs/CAMPAIGN-INDEX.md`, `docs/CHECKPOINT.json` |
| Assumption graph | `docs/CAMPAIGN-B/assumptions.json`, sha256 `5d31c56a1cbf740a5b65610375fa49d3f5e898701e786d44d5616fd44a369a21` |
| Rehearsal inputs | `docs/CAMPAIGN-E/incidents.json`, sha256 `d7d1de65e527d2e0afce5a9cfc5227190b86e2a594b284508a283a28281ff7c2` |
| Reproduction entry point | `forensics/campaign-verify.py`, sha256 `ee38ed909c392c9f4fdd731d01dffbd83521bc5cea9d02083fdfe0a337ce0569` — **absent from `HEAD`** (finding F-2) |
| Evidence axes produced | **none of Compatibility / Safety / Cryptography.** This is a status/adjudication record; it asserts no implementation, safety or cryptographic result. |

`docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.{md,json}` and
`docs/CAMPAIGN-F/NON-CLAIMS-AUDIT.md` are the substantive records; this file is
their receipt.

---

## 2. Method and resource discipline

- Reads: `AGENTS.md` (the standing contract), `docs/EARNED-TRUST.md`, the five
  campaign directories, `docs/CAMPAIGN-INDEX.md`, `docs/CHECKPOINT.json`,
  `docs/NON_CLAIMS.md`, `docs/HANDOFF-2026-12-01-CAMPAIGN-ABCDE.md`, and the
  campaign tools' command surfaces.
- **No build, no `cargo`, no `rustc`, no test, no benchmark, no TLS/SSH run.**
- **No file under `src/` was modified.** `git status --porcelain -- src/` is
  empty. Nothing was committed or pushed.
- Host memory observed once before starting: `free -g` reported
  `Mem: total 45, used 38, free 5, shared 0, buff/cache 2, available 6;
  Swap: total 45, used 45, free 0`.
  §24.4 gives `cap = min(4g, available − 8g)`; `6 − 8 < 2`, so the floor is not
  met. **No heavy command was admissible and none was run.** The only executions
  are the deterministic, code-free checks in §3.
- Bounded unit: four documents produced, five source directories read; no file
  was dumped into context.

### 2.1 Commands actually executed

```
free -g
python3 forensics/campaign-verify.py --json
python3 forensics/tools/docs_consistency.py
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
python3 docs/CAMPAIGN-E/rehearse.py --all
python3 -m json.tool docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.json
sha256sum <cited artefacts>
```

Captures: `docs/CAMPAIGN-F/campaign-verify.log`, `docs/CAMPAIGN-F/docs-consistency.log`.

---

## 3. Observed results

| check | observed | exit |
|---|---|---|
| `campaign-verify.py --json` | `result: PASS`; 6 RUN PASS (`research-source-identity`, `assumption-dependency-validation`, `assumption-graph-source-binding`, `cbom-export-check`, `incident-rehearsal`, `docs-consistency`); 3 `NOT_RUN` (`candidate-build-identity`, `standard-test-vectors`, `downstream-execution`) | **0** |
| `docs_consistency.py` | `ok: 20 hand-written claim(s) …; the earned-trust constitution, the kernel register, the release-state checker, the campaign-b-assumption-graph check, the campaign-b-cbom check and the campaign-b-source-bind check are wired` | **0** |
| `validate.py` (re-run at HEAD) | `VIOLATIONS: 0`; `RESULT: PASS` | **0** |
| `rehearse.py --all` (re-run at HEAD) | byte-identical to `docs/CAMPAIGN-E/rehearsal.log` (`cmp` silent) | **0** |
| `json.tool` on the matrix | parses | **0** |

The three `NOT_RUN` campaign-verify stages are reported **`NOT_RUN`**, never
`PASS`. The exit code is 0 only because every *run* stage passed; it is not a
statement about the stages that did not run.

---

## 4. What this batch changes

- Ownership before/after: **not applicable** (no code change).
- Unsafe eliminated: 0. Relocated: 0. Introduced: 0. Hidden: 0 (none exists to
  classify).
- Boundary size: unchanged.
- Obligations discharged: 0. Retained: all 13 Campaign-B obligations. Newly
  introduced: 0.
- Mechanisms graduated: 0.
- Compatibility delta: none (documentation only).
- Cryptographic result: none.

`.frf/`, `.gemel/`, `forensics/receipts/` and `forensics/atlas/*.json` were not
touched.

---

## 5. What is DEMONSTRATED, and what is not

### 5.1 DEMONSTRATED (3 of the 10 §51 minimum)

- **51-1** versioned, independently inspectable assumption inventory: validated,
  source-bound, CBOM-projected, non-author re-adjudicated.
- **51-5** explicit FrodoKEM/HQC admission path: named spec identity, required
  evidence, blockers and non-claims; both `NOT_ADMITTED`.
- **51-10** simulated cryptanalytic incident response: 12 synthetic events, canary
  and mutation controls, `EVIDENCE_CROSSCHECK: MATCH`, deterministic and
  reproduced byte-identically at HEAD.

### 5.2 PARTIAL (3 §51 + 2 §52)

- **51-2** research assessment: defensible as a secondary-source report; not an
  independent evaluation (paper text blocked, Lean not run, no review).
- **51-3** mapping: per-set table exists but is hedged and not exact (single
  `MODULE_LWE` node; three scopes route to one set).
- **51-9** entry point: reproducible and honest, but only the structural axis runs.
- **52-a** claim impact: deterministic and scoped to mechanisms/obligations/
  consumers, not to earned-trust claims, and conservative rather than exact.
- **52-c** surviving guarantees: `AT_LEAST_ONE` mechanics with a mutation control;
  the combiner proof is not retrieved and the guarantee is not about a negotiable
  key.
- **51-tail** preservation/invalidation modelled; downstream mission not executed.

### 5.3 NOT_DEMONSTRATED (3 §52)

- **52-b** consumer migration preserving evidence (no migration executed).
- **52-e** cryptanalytic shock benchmark (the rehearsal is not a benchmark).
- **52-f** DSFB/FRF improvement (no experiment run).

### 5.4 NOT_RUN (4 §51 + 1 §52) — build-gated

- **51-4** PQ implementation evidence; **51-6** hybrid interoperability;
  **51-7** policy enforcement without downgrade; **51-8** candidate-bound PQ in
  real consumers; **52-d** spec → machine code → consumer chain.

None of these was attempted; none is recorded as `PASS`. No obligation state
moved, and no mechanism graduated.

---

## 6. NOT_RUN is not PASS

Repeated because it is the failure mode this receipt exists to prevent:

- A `NOT_RUN` stage is **not** a green result. `campaign-verify.py` exits 0 while
  three stages did not run; that exit code is not evidence for those three.
- A `PARTIAL` structure is **not** a demonstrated criterion. The inventory and the
  rehearsal demonstrate mechanism; they do not demonstrate implementation,
  interoperability or cryptographic assurance.
- A `DEMONSTRATED` structural check is **not** a safety, compatibility or
  cryptographic result (`AGENTS.md` §8; `docs/EARNED-TRUST.md` Articles 1, 3, 4).
- All thirteen §50 non-claims are `NOT_VIOLATED`; that is a statement about the
  audited prose, not a proof that a claim was never made in words the scan did
  not match.

---

## 7. The single hard blocker

**`AGENTS.md` §24.4 memory floor.** Measured `available` 6 GiB with swap free 0:

```
available − 8g = 6 − 8 = −2g
cap = min(4g, −2g)  <  2g floor
→ no court, no heavy command, no build, no test discovery, no benchmark
```

Everything that needs a compiler, a vector replay, a timing instrument or a
consumer runtime is therefore `NOT_RUN` or `PARTIAL`, never `PASS`. The same
blocker governs `docs/CAMPAIGN-INDEX.md`; lifting it unblocks 51-4, 51-6, 51-7,
51-8, 52-d and the strengthening of 51-2, 51-9 and 51-tail.

When it is lifted, the first admissible unit is the Campaign-B build window
brief in `docs/HANDOFF-2026-12-01-CAMPAIGN-ABCDE.md`; the acceptance gaps above
name the specific tests that would close the acceptance criteria.

---

## 8. Findings recorded, not repaired

| id | finding | proposed correction (not applied) |
|---|---|---|
| F-1 | `docs/CAMPAIGN-B/CBOM.md` §4 and `cbom-export.log` record graph `9103f0a3…` / BOM `3bbaeefb…`; the committed graph/BOM are `5d31c56a…` / `1449e602…`. The BOM is current and `cbom_check` passes, but the recorded log no longer reproduces it. | re-run `forensics/tools/cbom_export.py`; update `CBOM.md` §4's three lines. |
| F-2 | `forensics/campaign-verify.py` is on disk but not in `HEAD` while its logs are committed. | add the tool to the commit. |
| F-3 | `docs/CAMPAIGN-E/RECEIPT.md` binds to graph `9103f0a3…`; HEAD's graph is `5d31c56a…`. Re-run at HEAD is byte-identical, so the evidence survives. | add a supersede line naming `5d31c56a…` and the identical re-run. |
| F-4 | `docs/CHECKPOINT.json` `source_commit` is `28170f76d`, not HEAD `abe2078d8`. | recorded; the Campaign-F checkpoint update is additive and does not rewrite the key. |

---

## 9. Reproduce

```
python3 forensics/campaign-verify.py --json
python3 forensics/tools/docs_consistency.py
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
python3 docs/CAMPAIGN-E/rehearse.py --all
python3 -m json.tool docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.json
```

Each is standard-library-only, deterministic and code-free. None compiles,
links, tests, benchmarks or executes an algorithm.
