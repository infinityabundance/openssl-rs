SOURCE: https://github.com/anthropics/formal-math/tree/main/lattices
RETRIEVED: 2026-12-01 (UTC; see sources.json for exact timestamp)
STATUS: FETCHED
CATEGORY: PRIMARY_ARTIFACT (repository README + file listing of the formalization)
NORMALIZATION: GitHub rendered README -> plain text; whitespace collapsed; tables linearized; code block preserved verbatim; excerpts elided with [...].

DIRECTORY LISTING (as rendered): Challenge, ConsistencyDefs, CryptoDefs, PaperDefs, PaperDetails, Solution, docs, papers, proof, scripts; files ConsistencyDefs.lean, CryptoDefs.lean, LICENSE, NOTICE, PaperDefs.lean, PaperDetails.lean, README.md, comparator-machine.json, comparator-paper1.json, comparator-papers2to4.json, lake-manifest.json, lakefile.toml, lean-toolchain.

README (verbatim excerpts):

# Four papers on lattices: a Lean 4 formalization

This folder holds four papers on lattice problems and lattice-based cryptography, and a Lean 4 formalization of their results.

The results were discovered by an internal research Claude model. The formalization was written by AI models.

Research artifact. Not maintained and not accepting contributions.

## The papers

| Paper | Title | Start at | Main statements | Further statements |
| 1 | Galactic quasi-polynomial quantum algorithms for integral and module lattices | `P01.lean` | 81 | 104 |
| 2 | Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE and GapSVP | `P02.lean` | 24 | 35 |
| 3 | A converse of the dual attack, and a quantum equivalence of SIVP and LWE at small noise rates | `P03.lean` | 19 | 35 |
| 4 | Public-key encryption from GapSVP within Otil(n), classically: an adaptive reduction to decision LWE in dimension kn with exponential modulus | `P04.lean` | 8 | 16 |

## What is formalized

The main theorems are stated in `PaperDefs/`, under their printed numbers. They assume no conjecture and no published theorem: the cited results that the proofs use are formalized as well, with their proofs. Algorithms are programs of a quantum word RAM, defined in about 1,000 lines in `CryptoDefs/`, and time is the number of its steps.

[table: 132 main statements in PaperDefs/ checked by Comparator; 190 intermediate/remark/detail statements in PaperDetails/ checked by Comparator; machine/simulations/oracles 63 theorems in Challenge/Machine.lean checked by Comparator; papers' lemmas and that explicit programs execute the printed algorithms, in proof/QLStatement/, proof/QL/, checked by `lake build`.]

A good place to start is `PaperDefs/P01/Cases.lean`, which states eight results on paper 1 in a few lines each. For example, one quantum program solves search Module-LWE in quasi-polynomial time, for every fixed rank, all large degrees, moduli above a polynomial bound and almost all square matrices:

```
def ModuleLWETheorem : Prop :=
  exists program : QuantumProgram, exists c : Nat, forall rank >= (1 : Nat),
    forall n : Nat in largePowersOfTwo, forall noise >= 1, forall q in Set.Icc (11 * rank * noise ^ 2 * n) (2 ^ n),
      ForAllButFraction (2 ^ (-(n : Real) / (240 * rank))) fun A : Fin rank -> Fin rank -> Fin n -> Fin q =>
        program.SolvesEveryInstance (moduleLWE A noise) (told := [n, rank, rank])
          (time := 2 ^ (c * rank ^ 8 * n.log2 ^ 2))
```
(TRANSCRIPTION NOTE: the rendered block uses Lean/Unicode glyphs; in this excerpt `exists`, `forall`, `>=`, `->`, `Real`, `Nat` are ASCII substitutions for the rendered `∃`, `∀`, `≥`, `→`, `ℝ`, `ℕ`; `n.log2` is the rendered `n.log₂`-style token. Consult the URL for exact glyphs. Semantics unchanged.)

The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA.

## Not formalized, or formalized weaker than printed

Running times count steps of the machine, so some bounds differ from the printed ones by logarithmic factors. That a program executes a printed algorithm means that it records the printed values and makes the printed calls and random choices, in order. Where a paper cites a subroutine without giving it, the programs use one of ours. Two remarks, one heuristic and one with open questions, are not formalized, and Remark 7.17 of paper 4 is conditional on an open question, as in the paper. `docs/departures.md` lists the differences between the Lean statements and the text.

## How to check it

With elan installed, in this folder:
```
lake exe cache get
lake build
lake env lean scripts/PrintAxioms.lean
```

The build takes a little over an hour on 12 cores, with 12 GB of memory and 21 GB of disk. Only `Challenge/` contains `sorry`. The last command prints the axioms behind each compared theorem: `propext`, `Classical.choice` and `Quot.sound`.

The fuller check is Comparator ( `bash ../.github/scripts/comparator-check.sh`, on Linux). It verifies that `Solution/` proves exactly the statements of `Challenge/`, from these three axioms, and replays the proofs in Lean's kernel and in the independent kernel `nanoda`. Its three configurations take about 60, 40 and 5 minutes and up to 14 GB of memory.

**What a reader has to trust:** the statements and the definitions that they use ( `CryptoDefs/`, `PaperDefs/`, `PaperDetails/`, `ConsistencyDefs/`, Mathlib), `Challenge/`, the configuration files, and the checkers; for the last row of the table above, also the statements in `proof/`. That the statements say what the papers say is for the reader to judge; AI readers have compared them with the text.

[...]

## License

Apache 2.0; see LICENSE and NOTICE.
