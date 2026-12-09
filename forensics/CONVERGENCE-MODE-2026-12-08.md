# Bounded convergence mode — receipt (2026-12-08)

Verification subagent. Branch `staging`, HEAD `1f25c8497`. Nothing committed or
pushed; the committed corpus and baseline were not rewritten (`--update` not run).
Only the tool, its tests and this receipt changed; scratch lives under ignored
`target/convergence-scratch/`.

## Mode semantics (`--max-passes N`, default 3, min 2)

`converge` separates three outcomes:
* **Determinism probe** — `generate` runs twice from the *same* input snapshot
  (identical input bytes on two passes), compared with `moved_between_passes`.
  Any evidence move is genuine nondeterminism: refused immediately, before a
  single iteration, naming the artefacts. Masked-only probe moves are allowed.
* **Converged** — later passes use the same `normalise` policy; zero evidence
  moves ends the search. Masked-field-only moves never count as content drift.
* **Bound exceeded** — a deterministic system that did not settle within `N`
  passes exits 1 with the moves per pass and the declared `FEEDBACK_EDGES`.

Nondeterminism is never re-tried at a larger bound. Staleness stays a separate
one-pass question (committed vs pass 1). `--keep` writes the converged state; any
failure (or exception) restores the committed bytes, so an unconverged tree is
never mistaken for regenerated evidence.

## Tests (actual: 18 run, 18 OK — 12 pre-existing + 6 new)

`python3 -m unittest forensics.tools.tests.test_evidence_determinism` under a
2 GiB scope, exit 0. New `ConvergeTest`:

| case | result |
|---|---|
| (i) converges in 2 passes | `passes_used=2`; 3 generate calls (probe×2 + pass2) |
| (ii) converges in 3 passes | `passes_used=3`, moves {2:1, 3:0} |
| (iii) no fixed point → refusal | `bound_exceeded=True`, moves [2,3] each 1 |
| (iv) different bytes, identical inputs | refused at probe: `passes_used=1`, `nondeterministic=[artefact]`, `moves=[]` |
| (v) masked-field-only moves | converged in 2; probe masked only, evidence moves 0 |
| `max_passes < 2` | `ValueError` |

## Real run — faithful subset, measured cap

The exact CLI cannot run here: `implemented_surface.py` needs the absent
`target/release/libopenssl_rs.a` (no Rust builds), and `prerequisite_gate.py` /
`phase24_frf.py` exit 1 on known findings. The driver ran the **83 non-archive
generators** through the real `converge`/`moved_between_passes` (the diagnosis's
method), tolerating those two exits (they still write their artefacts);
`docs_consistency` CHECKS not run.

| quantity | value |
|---|---|
| `available` before | 39 GiB |
| cap (`MemoryMax`) | **12 GiB**, `MemorySwapMax=0`; reserve 27 GiB |
| observed/cgroup peak | **3.7 G** (journal: "3.7G memory peak") |
| wall / CPU | 26m 6.9s / 26m 3.7s; passes at 390.3/390.5/390.4/390.9 s |
| probe (two passes, same input) | **0** evidence, **0** masked |
| pass 2 vs 1 | **5** evidence, **15** masked-only |
| pass 3 vs 2 | **0** evidence, **0** masked |
| outcome | `converged=True passes=3 bound_exceeded=False nondeterministic=[]` |
| driver exit | **0** (`Result=success`) |

The 5 pass-2 moves are exactly the declared feedback edge:
`phase25-obligations.json`, `docs/SEAL-CENSUS.md`, `forensics/STATUS.md`,
`forensics/multitrack/security-lineage.json`, `compatibility-matrix.json`; they
settle at pass 3. Staleness (committed vs pass 1) reports **185 difference
lines** in this subset run — seal-level and not comparable to the established
23-artefact figure (source is 139 commits ahead; archive generator skipped).

## Residual seal work (unchanged)

* **23 stale artefacts** (established); regeneration is seal-level, not done here.
* `phase24_frf.py` 24.11: candidate-freeze `e7ca50c4…` vs derived `456a570e…`
  (this run's chain head `checkpoint.4b913a19…`); adjudicate at seal.
* `prerequisite_gate.py`: **844** `unwired_function_in_the_current_stratum`
  findings; adjudicate at seal, do not add a divergence row.

## NOT_RUN

Exact CI command (missing archive), `implemented_surface.py`, full 84-generator
registry, `docs_consistency` CHECKS, corpus regeneration/baseline update.

Files changed: `forensics/tools/evidence_determinism.py`, `forensics/tools/tests/test_evidence_determinism.py`, this receipt.
