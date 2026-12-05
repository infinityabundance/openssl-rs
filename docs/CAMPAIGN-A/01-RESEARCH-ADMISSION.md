# Campaign A — Research Admission Record: “Quasipolynomial quantum algorithms for structured lattices”

**Status:** admission record only. This document records what was retrieved, what was
verified, and what was *not* established. It does not endorse, reproduce, or adjudicate
the truth of the reported result.

**Author of this record:** bounded research-admission subagent.
**Date (UTC):** 2026-12-01.
**Repository:** `/home/user/openssl-rs` (documentation-only task; no build, no
`cargo`/`rustc`/test/benchmark was run).

**Host memory reading (`free -g`, taken once before writing):**

```
total 45   used 35   free 5   shared 0   buff/cache 6   available 10
Swap: 45 total, 45 used, 0 free
```

`available` = **10 GiB**. This task compiles nothing, so §6/§6.1/§24/§25 memory caps do
not apply to a build; no heavy command was executed. The reading is recorded because the
brief requires it.

---

## 0. Reading discipline applied

Per `AGENTS.md`:

- **“a claim may never exceed its evidence”** (§0, §23 art. 1). Every row below is
  tagged with the exact artifact that supports it.
- **“deferred is never pass”** (§23 art. 3). Anything I did not do is `NOT_RUN`, never
  `PASS`.
- **“a specification is never a restatement of the implementation”** (§23 art. 6). The
  analogue here is load-bearing: **a Lean statement is not the paper**, and **a README’s
  claim of verification is not the verification**. Both distinctions are enforced below.

---

## 1. Source retrieval table

Digests are SHA-256 of the *normalized excerpt file* in `docs/CAMPAIGN-A/raw/`, not of the
remote document. Normalization: HTML→plain text, whitespace collapsed, typographic
quotes/dashes ASCII-folded, excerpts elided with `[...]`. Each source was attempted
**once**.

| # | URL | Status | Category | Digest (excerpt) |
|---|-----|--------|----------|------------------|
| 1 | `scottaaronson.blog/?p=10405` | **FETCHED** | BLOG_POST (non-authority) | `6b477904…a552e4` |
| 2 | `scottaaronson.blog/?p=10379` | **FETCHED** | BLOG_POST (non-authority; predates paper) | `2074625e…52e4` |
| 3 | `…/lattices/papers/01-…pdf` | **BLOCKED:no-extractable-text** | PRIMARY_PAPER_PDF | — |
| 4 | `…/formal-math/tree/main/lattices` | **FETCHED** | PRIMARY_ARTIFACT_README | `0b0e94fd…ed868` |
| 5 | `cirg.org/statements/1/` | **FETCHED** | STATEMENT (industry/expert group) | `e4968a61…aff11` |
| 6 | `x.com/ChrisPeikert/status/…` | **FETCHED** | SOCIAL_MEDIA (non-authority) | `c99d524c…9184a` |

**Blocker detail for #3.** The PDF URL returned only GitHub’s blob-viewer shell
(“LoadingViewer requires iframe”, 2.65 MB binary object). **No PDF text — abstract, printed
theorem, or the paper’s own limitations section — was extracted.** Those contents are
`UNVERIFIED` and were *not* reconstructed from memory, from the user’s summary, or from
secondary write-ups.

**Authority weighting.** None of the retrieved artifacts is a peer-reviewed publication.
#1/#2 are personal blog posts; #5 is a self-published group statement; #6 is social media;
#4 is a repository README describing a formalization. #4 is the closest to a primary
technical artifact, and even it is a *description* of the formalization, not the
formalization itself.

---

## 2. What was actually retrieved (verbatim, with provenance labels)

### 2.1 The exact formal statement (Lean 4), from the repository README (#4)

> `def ModuleLWETheorem : Prop := ∃ program : QuantumProgram, ∃ c : ℕ, ∀ rank ≥ (1 : ℕ),
>   ∀ᶠ n : ℕ in largePowersOfTwo, ∀ noise ≥ 1, ∀ q ∈ Set.Icc (11 * rank * noise ^ 2 * n) (2 ^ n),
>     ForAllButFraction (2 ^ (-(n : ℝ) / (240 * rank))) fun A : Fin rank → Fin rank → Fin n → Fin q =>
>       program.SolvesEveryInstance (moduleLWE A noise) (told := [n, rank, rank])
>         (time := 2 ^ (c * rank ^ 8 * n.log2 ^ 2))`

(Transcribed from the rendered README; ASCII substitutions made for Unicode Lean glyphs.
The full-fidelity excerpt is in `raw/formal-math-lattices-README.txt`.)

**This is the Lean formalization’s statement.** Per the same README:

> “That the statements say what the papers say is for the reader to judge; AI readers have
> compared them with the text.”

and

> “`docs/departures.md` lists the differences between the Lean statements and the text.”

So the printed theorem of paper 1 is **`UNVERIFIED`**; only this formal statement is
retrieved. The formal statement is *evidence that a definite claim exists and is written
down*, not evidence that the paper states the same thing.

### 2.2 The asymptotic form, from CIRG (#5), footnote 1

> “Specifically (and ignoring polynomial factors in the input length), the asymptotic
> running time is n^poly(k) log(n) for module lattices of rank k over power-of-two
> cyclotomic rings of degree n; this is n^O(log n) for fixed rank k.”

Corroborated by Peikert (#6): “it’s ‘quasi-polynomial’ in the structure degree n … But
also: much worse than exponential in the module *rank* k.”

### 2.3 The concrete-cost claim, from CIRG (#5) footnote 2 and Peikert (#6)

> CIRG: “even (say) 2^1000 quantum operations would be far below its cost for the smallest
> parameter sets (ML-KEM-512 and ML-DSA-44), even under assumptions favorable to the
> attacker.”
>
> Peikert: “it’s ‘(ultra-)galactic’ — far more than 2^1000 quantum ops, even with very
> attacker-favorable assumptions and counting only one main subroutine.”

### 2.4 Scope claims, from CIRG (#5) and Peikert (#6)

> CIRG: “Anthropic said it found no improvement in *classical* (non-quantum) attacks on any
> mainstream lattice cryptosystems of either flavor, or in quantum attacks on the
> *unstructured* ones.”
>
> CIRG: “At present, when applied to NIST’s structured-lattice standards (currently ML-KEM
> and ML-DSA), Anthropic’s attack algorithm requires vastly more computation than the best
> previously known attacks.”

### 2.5 The rumour’s origin and its correction (#2, #1)

`p=10379` (2026-11-25, *before* the paper) contains only the pre-publication rumour:

> “yes, I’m virtually certain, from multiple reliable sources, that the AI labs are now
> sitting on one or more bombshells in that area. **However,** until I either see details or
> hear directly from someone at a lab, I feel much, much less confident about the specific
> *nature* of those bombshells.”

Per later reader comments on `p=10405`, that sentence was **struck through and annotated**
by its author because it was being cited out of context. It is evidence of a rumour and of
its retraction — **not** evidence about the paper.

---

## 3. Epistemic categories (a)–(i)

Legend: **ESTABLISHED_BY_ME** = I personally retrieved and checked the artifact that
supports the claim *as stated*; **REPORTED** = a retrieved source asserts it but I did not
independently check it; **NOT_RUN** = not attempted; **UNVERIFIED** = could not be checked;
**CONTRADICTED** = retrieved sources explicitly deny it.

| # | Category | Status | Basis / caveat |
|---|----------|--------|----------------|
| (a) | published mathematical theorem | **PARTLY ESTABLISHED** | Existence of four papers (titles, PDF object, `papers/` dir) is verified via #4. The **printed theorem text is UNVERIFIED** (PDF not extractable). Existence ≠ content. |
| (b) | independently reviewed theorem | **NOT_RUN** | No peer-review record retrieved. CIRG (#5) and Peikert (#6) are commentary, not review. |
| (c) | mechanically verified theorem (Lean kernel + nanoda replay) | **REPORTED, NOT RUN BY ME** | README (#4) states Comparator “replays the proofs in Lean’s kernel and in the independent kernel `nanoda`” from axioms `propext`, `Classical.choice`, `Quot.sound`. I did not execute it (README estimates ~1 h build, 12 GB; this task is docs-only). A README claim of mechanical verification is not a mechanical verification. |
| (d) | conditional theorem | **REPORTED** | README: main theorems “assume no conjecture and no published theorem.” Separately: two remarks “are not formalized,” and “Remark 7.17 of paper 4 is conditional on an open question.” So the headline is presented as unconditional; an explicitly conditional remark exists elsewhere. |
| (e) | formalization of a restricted subproblem | **ESTABLISHED (with documented gaps)** | The formalization exists and is described; but it is **not** identical to the paper: log-factor differences in bounds, substitution of the authors’ own subroutines where the paper “cites a subroutine without giving it,” and two unformalized remarks. `docs/departures.md` is named but was not itself retrieved. |
| (f) | asymptotic algorithmic improvement | **REPORTED (multi-source), NOT REPRODUCED** | Consistent across #4 (time exponent `2^(c·rank^8·log₂²n)`), #5 (n^poly(k)·log n), #6 (quasipoly in n, worse-than-exponential in k). I did not compute or re-derive the bound. |
| (g) | concrete attack resource estimate | **REPORTED, NOT REPRODUCED** | “> 2^1000 quantum ops” (#5 fn2, #6). No cost model was retrieved or checked. |
| (h) | experimentally demonstrated cryptanalysis | **NOT_RUN / NO EVIDENCE** | No source claims an experimental break; none is asserted here. |
| (i) | practical compromise of deployed parameters | **CONTRADICTED by all retrieved sources** | README: “not practical for the parameter sets of ML-KEM and ML-DSA.” CIRG: “falls far short.” Peikert: “does not break anything” at these settings. |

**Net:** the strongest category I can personally stand behind is **(a) existence +
(e) existence of a formalization**, with **(c)/(f)/(g) as consistent multi-source
reports**, and **(i) explicitly denied**. **(b) and (h) are absent.**

---

## 4. Limitations and parameter ranges — as visible in what was retrieved

These are read directly off the retrieved formal statement and named statements; **they
are not the paper’s own limitations section, which was not retrieved.**

From the Lean `ModuleLWETheorem` (exact, §2.1):

- **Degree restriction:** `∀ᶠ n in largePowersOfTwo` — holds only for *sufficiently large
  powers of two*, not all degrees.
- **Modulus window:** `q ∈ [11·rank·noise²·n, 2^n]` — both a polynomial lower bound and an
  exponential upper bound; the claim is scoped to that window.
- **Noise:** `noise ≥ 1`.
- **Success probability:** `ForAllButFraction 2^(−n/(240·rank))` — holds for *almost all*
  square matrices `A`, not all. This is a non-negligible-fraction statement, not a
  worst-case one, for the search problem as encoded.
- **Rank dependence:** exponent contains `rank^8` — i.e. **exponential in poly(rank)**,
  stated as `2^(c·rank^8·log₂²n)`. For fixed rank this is quasipolynomial in `n`; in `rank`
  it blows up.

From CIRG (#5):

- fn1: “ignoring polynomial factors in the input length”; `n^poly(k) log n`; `n^O(log n)`
  **for fixed rank k**.
- fn3: “the asymptotic speedup applies as the degree n … grows. By contrast, ML-KEM and
  ML-DSA reach higher security levels by increasing … the rank k while keeping n=256
  fixed.”
- Main text: “The significance of the new attack is *asymptotic*”; “It is reasonable to
  expect that the attack will be improved in the near future”; “A key question is whether
  such improvements will actually reduce the cost of breaking the NIST standards.”

From Peikert (#6):

- “much worse than exponential in the module *rank* k”; “Can the dependence on k be
  improved? So far our attempts … haven’t succeeded.”
- The attack “blows up the public-key lattice to galactic dimensions, by taking high
  ‘wedge’ and ‘tensor’ products.”

From README (#4):

- “Running times count steps of the machine, so some bounds differ from the printed ones by
  logarithmic factors.”
- “Where a paper cites a subroutine without giving it, the programs use one of ours.”

**Hidden polynomial factors:** not quantified in anything retrieved; the sources repeatedly
say “ignoring polynomial/log factors.” No source gives explicit constants.

---

## 5. Repository assumption surface (Step 3)

Method: `git ls-files` for inventory; `grep -o … | wc -l` for **match counts**
(case-insensitive unless noted). Large files were not read; only line-anchored constants
and identifier tokens were inspected. **No bit-security number is inferred from code.**

### 5.1 Inventory

| Module | Files | Lines (`wc -l`) |
|--------|------:|----------------:|
| `src/ml_kem` | 5 | 3,990 |
| `src/ml_dsa` | 11 | 6,856 |
| `src/slh_dsa` | 12 | 5,504 |

### 5.2 Parameter sets (identifier tokens)

| Module | Evidence | Counts |
|--------|----------|--------|
| `ml_kem` | `ML_KEM_512/768/1024` in `mod.rs` | 35 / 35 / 35 mentions; bare `512/768/1024` = 78 / 67 / 65 |
| `ml_dsa` | `ML_DSA_44/65/87` in `mod.rs` | 15 / 15 / 18 mentions; bare `44/65/87` (word-bounded) = 9 / 5 / 6 |
| `slh_dsa` | `params.rs` identifiers | 12 sets: `NID_SLH_DSA_{SHA2,SHAKE}_{128,192,256}{s,f}`, with algorithm strings `"SLH-DSA-SHA2-128s"` … `"SLH-DSA-SHAKE-256f"` |

### 5.3 Hash / PRF primitives (names only)

| Module | Primitives referenced |
|--------|-----------------------|
| `ml_kem` | `SHAKE128`×2, `SHAKE256`×1, `SHA3-256`×2, `SHA3-512`×2; `SHA2`/`SHA256`/`SHA512` = 0 (case-sensitive) |
| `ml_dsa` | `SHAKE`×77 (ci), `sha3_`×3 (ci) |
| `slh_dsa` | `SHAKE`×87 (ci), `sha2`×24, `SHA2`×96 (ci), `SHA256`×7; dispatch fns `slh_{hmsg,prf,prf_msg,f,h,t}_shake`, `do_hash`, `ossl_slh_get_hash_fn(is_shake)` |

### 5.4 NTT / modulus constants referenced

| Module | Constants / tables |
|--------|--------------------|
| `ml_kem` | `ML_KEM_PRIME: u32 = 3329` (`tables.rs:17`); `3329` literal ×3; `NTT` ×41 (ci); `barrett` ×14 (ci) |
| `ml_dsa` | `ML_DSA_Q: u32 = 8380417` (`mod.rs:112`); `8380417` ×2; `NTT` ×183 (ci); `montgomery` ×38; `zetas`/`ZETAS` ×10 |
| `slh_dsa` | no NTT/modulus (hash-based) |

### 5.5 Randomisation / implicit rejection (names only)

| Module | Evidence |
|--------|----------|
| `ml_kem` | phrase `"implicit rejection"` ×2: `key.rs:499` (“Save \|z\| portion of seed for ‘implicit rejection’ on failure.”), `tests.rs:557` |
| `ml_dsa` | `rnd` ×14 in `sign.rs` — `ossl_ml_dsa_sign` takes a 32-byte `rnd` passed to `ml_dsa_sign_internal`, used in `rho_prime = H(K ‖ rnd ‖ μ)`; `deterministic` ×1; `randomized`/`hedged` = 0 |
| `slh_dsa` | `random` ×9 (ci); no `implicit` token |

### 5.6 What the code visibly depends on (assumption surface, no security figures)

- `ml_kem` and `ml_dsa` are **module-lattice** schemes: they depend on NTT arithmetic over
  `Z_q` with `q = 3329` (`n = 256`) and `q = 8380417` (`n = 256`) respectively, and on
  SHA-3/SHAKE for hashing. This is exactly the “structured module lattice” surface that
  sources #5/#6 scope the reported result to.
- `slh_dsa` is **hash-based** (SHA-2/SHAKE), with no lattice arithmetic in its files. The
  retrieved sources scope the result to module lattices; **no retrieved source asserted any
  effect on SLH-DSA**, and nothing here should be read as such.

**Not done here:** no attempt to map code to security levels, no inference of bit-security,
no comparison of parameter sizes to attack costs.

---

## 6. Parameter-impact analysis (Step 4) — hedged, and limited by what was retrievable

**Confidence label: LOW–MEDIUM.** I could not read the paper. The mapping below is built
only from CIRG (#5), Peikert (#6), and the README (#4), and every per-set statement is
attributed to them, not verified against the paper.

**Shared structure.** ML-KEM-512/768/1024 and ML-DSA-44/65/87 all fix the ring degree
`n = 256` and increase the **rank k** to raise the security level (CIRG fn3; Peikert;
Dukhovni and Debris-Alazard in #1). The reported asymptotic speedup is stated **as the
degree n grows at fixed rank** (CIRG fn1/fn3), and the attack cost is stated **exponential
in poly(rank)** (Lean exponent `rank^8`; Peikert “much worse than exponential in k”).

**Per set — what the result does and does not establish:**

| Set | Does the retrieved result *establish* a break? | What it *does* claim |
|-----|-----------------------------------------------|----------------------|
| ML-KEM-512 (k=2) | **No.** | Concrete cost “far more than 2^1000 quantum ops” (CIRG fn2, Peikert). Lowest rank ⇒ *least* protected by the rank exponent, which is why commentators single it out as the most exposed *in principle*; but all sources still call it impractical. |
| ML-KEM-768 (k=3) | **No.** | Not separately quantified in retrieved sources; covered by “not practical for the parameter sets” (README) and “falls far short” (CIRG). |
| ML-KEM-1024 (k=4) | **No.** | Same; higher k means a larger `rank^8` term in the stated exponent, i.e. *more* cost by the stated form. |
| ML-DSA-44 (k=2) | **No.** | Explicitly named with ML-KEM-512 in the >2^1000 floor (CIRG fn2). |
| ML-DSA-65 (k=3) | **No.** | Covered by the general statements; not separately quantified. |
| ML-DSA-87 (k=4) | **No.** | Same; larger k ⇒ larger stated exponent. |

**Two hedges that must travel with the table (both directions):**

1. **Asymptotic weakening ≠ practical break.** Every retrieved source says the concrete
   cost is astronomically above the best known attacks and far above any plausible machine.
   Nothing retrieved supports “ML-KEM/ML-DSA are broken.”
2. **Larger parameters are not automatically safe.** The result is described as *asymptotic*
   and CIRG predicts the attack “will be improved”; Peikert calls the asymptotic/concrete
   gap “uncomfortable, largely new territory.” So one cannot conclude from “galactic today”
   that ML-KEM-1024 or ML-DSA-87 is safe *forever*. The retrieved sources recommend
   choosing the highest supportable security level and hybridisation — a *risk-management*
   recommendation, not a proof of safety.

**Hard limit on this section:** whether any of the above holds *mathematically* depends on
the unretrieved paper and on the unexecuted Lean check. This section is a faithful summary
of what the retrieved secondary sources assert; it is **not** an independent evaluation.

---

## 7. Standards verification (Step 5)

Titles verified by HTTP fetch (not assumed from the brief).

| Standard | Status | Verified fact |
|----------|--------|---------------|
| FIPS 203 | **VERIFIED** | HTTP 200 — “FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard”. |
| FIPS 204 | **VERIFIED** | HTTP 200 — “FIPS 204, Module-Lattice-Based Digital Signature Standard”. |
| FIPS 205 | **VERIFIED** | HTTP 200 — “FIPS 205, Stateless Hash-Based Digital Signature Standard”. |
| NIST SP 800-227 | **VERIFIED** | HTTP 200 — “SP 800-227, Recommendations for Key-Encapsulation Mechanisms”. |
| NIST CSWP 39-upd1 | **PARTIAL** | CSWP 39 exists — “Considerations for Achieving Crypto Agility”, public-comment release (search hit dated 2025-03-05). The **`-upd1`** revision is **UNVERIFIED**: `/pubs/cswp/39/{final,ipd}`, `/pubs/cswp/39/upd1{/final,/ipd}` all returned **404**. |
| RFC 9954 | **VERIFIED** | HTTP 200 — “Hybrid Key Exchange in TLS 1.3”. |
| RFC 10024 | **VERIFIED** | HTTP 200 — “Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3”. |
| RFC 10073 | **VERIFIED** | HTTP 200 — “Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 PKI”. |
| RFC 9909 | **VERIFIED** | HTTP 200 — “Internet X.509 PKI — Algorithm Identifiers for the Stateless Hash-Based Digital Signature Algorithm (SLH-DSA)”. |
| ISO/IEC 18033-2:2006/Amd 2:2026 | **UNVERIFIED** | `iso.org` returned **HTTP 403** (“Just a moment…”, Cloudflare challenge). No stable non-JS URL was derivable. Existence and amendment status are **not** asserted here. |

Note: verifying a document’s *existence and title* says nothing about whether its technical
content supports any claim about the lattice result. No such inference is drawn.

---

## 8. NON-CLAIMS (every claim this record does **not** establish)

1. **I did not verify the paper’s mathematical correctness.** No proof was read (the PDF
   was not extractable), and no Lean proof was executed.
2. **I did not run the Lean/nanoda verification.** The README *claims* it; I did not
   reproduce it. Category (c) is `REPORTED`, not `ESTABLISHED_BY_ME`.
3. **I did not establish that the Lean statements match the printed paper.** The README
   itself says this is “for the reader to judge” and that departures exist.
4. **I did not establish peer review.** Category (b) is `NOT_RUN`.
5. **I did not verify any resource estimate.** “>2^1000 quantum ops” is reported, not
   reproduced; no cost model was audited.
6. **I did not establish any practical compromise of ML-KEM/ML-DSA** — the retrieved
   sources explicitly say the opposite at these parameters.
7. **I did not establish the converse safety claim** (“ML-KEM/ML-DSA are therefore safe”).
   No retrieved source supports that either; CIRG recommends continued assessment.
8. **I did not study SLH-DSA’s exposure to this result**, because no retrieved source
   applies the result to hash-based signatures. §5 records only that its code is
   hash-based.
9. **I did not read `docs/departures.md`, the four papers, or `proof/`.** Only the README
   and file listing were retrievable.
10. **I did not verify the `-upd1` CSWP 39 revision, nor ISO/IEC 18033-2 Amd 2.**
11. **I did not reconstruct any unretrieved content from memory, the brief, or summaries.**
    Where a fact was unavailable, it is marked `UNVERIFIED`/`BLOCKED`.
12. **I did not adjudicate whether the blog/statement/thread are truthful.** They are
    recorded as claims with provenance, not as facts about the world.
13. **No bit-security number for any parameter set is asserted by this document.**

---

## 9. Blockers that must be settled before Campaign A can be called complete

| Blocker | Why it matters | What would settle it |
|---------|----------------|----------------------|
| **Paper text unretrieved** (PDF viewer-only) | The printed theorem, abstract, and the paper’s own limitations are the primary evidence for categories (a),(d),(f). | Obtain the raw PDF (e.g. raw download) and extract the abstract, Theorem 1.x, and limitations section; hash the extracted text. |
| **Lean/nanoda replay not run** | Category (c) is the difference between “a repo says it is verified” and “it is verified.” | On the court host with the §6/§24 caps: `lake exe cache get && lake build` and `bash ../.github/scripts/comparator-check.sh`; record `PrintAxioms` output. ~1 h / 12 GB — a **measured** memory profile would be required first. |
| **`docs/departures.md` not read** | Determines how far the formalization diverges from print (category (e)). | Fetch the file; hash it; summarise each departure. |
| **No independent review** | Category (b) is `NOT_RUN`. | Peer-review or expert-referee record; CIRG/Peikert do not count as review. |
| **CSWP 39-upd1 revision** | Brief cites a revision not found at standard paths. | Correct canonical URL from NIST, or the brief should cite CSWP 39 (public-comment). |
| **ISO/IEC 18033-2 Amd 2** | Cloudflare-blocked; existence unconfirmed. | Fetch via a non-challenged path or the ISO OBP with a working session. |
| **Per-set quantitative mapping** | §6 is low-confidence because no per-set cost table was retrieved. | Extract the paper’s concrete-cost table (if any) and re-derive under a stated cost model. |

Until these are resolved, **Campaign A cannot be declared complete**, and no graduation
state (e.g. `SAFE_COMPATIBLE`) may be advanced on the strength of this record.

---

## 10. Provenance of this record

- Raw excerpts and their SHA-256 digests: `docs/CAMPAIGN-A/raw/`.
- Machine-readable source list: `docs/CAMPAIGN-A/sources.json`.
- Retrieval attempts: each Step-1 source **once**; standards checked by title only.
- All fetched text was kept bounded; no paper was pasted in full.
- **No source content was fabricated or reconstructed from memory.** The only
  non-source text in the raw files is explicitly marked “TRANSCRIPTION NOTE” or
  “INTERPRETATION CAVEAT,” and the only inference made anywhere in this record is the
  scoping observation in §5.6 (that SLH-DSA is hash-based), which is drawn from the
  retrieved file contents and tokens and is labelled as such.
