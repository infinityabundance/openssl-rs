# PFP-53 — first mechanically verified arithmetic kernel (status: PARTIAL)

```yaml
task:            PFP-53
subject:         4-limb CIOS Montgomery multiply (mont_mul_cios_fixed::<4, 6>)
instrument:      Kani — ABSENT on this venue (see §1)
substitute:      Python model + independent oracle (forensics/tools/pfp53_cios_model.py)
verdict:         PARTIAL — harness committed but unrun; substitute is a finite sample
source_identity: HEAD c4a7d112 (branch staging), worktree uncommitted
date:            2026-11-28
```

## 1. Instrument status (literal output)

Kani is not installed, and no Kani toolchain or cache directory is present. The
five probes, run in order, returned:

```
$ command -v kani
(exit 1, no output)

$ kani --version
sh: kani: command not found
(exit 127)

$ cargo kani --version
error: no such command: `kani`

help: a command with a similar name exists: `yank`

help: view all installed commands with `cargo --list`
help: find a package to install `kani` with `cargo search cargo-kani`
(exit 101)

$ rustup toolchain list | grep -i kani
(exit 1, no output)

$ ls ~/.kani /opt/kani 2>/dev/null
(exit 2, no output)
```

`cargo` and `rustup` are present; `cargo kani` has no `kani` subcommand and
`rustup` has no `kani` toolchain. Nothing was installed. Because the instrument
is absent, **branch (A) of the task could not be run** and branch (B) applies.

## 2. What the Kani harness states (committed, unrun)

`src/bn/arith.rs` gains a `#[cfg(kani)] mod kani_proofs` module (compiled only
under `--cfg kani`; a normal build never sees it, so the `kani` crate is not an
ordinary build dependency). It holds one proof:

* **`cios4_equiv_full_width`** — for arbitrary 4-limb `a`, `b` and an odd
  modulus `m` with a non-zero top limb (`2^192 <= m < 2^256`) and `a, b < m`,
  the result of `mont_mul_cios_fixed::<4, 6>` equals `(a * b * 2^-256) mod m`.
  The postcondition is checked **inverse-free** and is computed only from limb
  vectors (schoolbook `mul4`, a fixed 256-iteration binary long division
  `reduce_512`, an independent `n0_of`): it asserts `0 <= r < m` and
  `r * 2^256 ≡ a * b (mod m)`. No crate helper is called for the oracle.

The harness is the bounded model check the acceptance text asks for, but it is
**committed and not run**: the instrument is absent (§1) and no compile is
permitted on this venue without the memory gate. It is not recorded as PASS.

## 3. What the substitute covers

`forensics/tools/pfp53_cios_model.py` reimplements
`mont_mul_cios_fixed::<4, 6>` limb-by-limb in Python with the same 64-bit
wrapping semantics, and compares it against an independent reference
`(a * b * R^-1) mod m` using Python big integers and `pow(R, -1, m)`.

Final result line (run on this venue):

```
PFP-53 CIOS 4x64 model: seed=20261128 edge_cases=134108 random_cases=100000 total=234108 mismatches=0 range_violations=0 RESULT=OK
```

Coverage:

* **Edge cases (134,108):** every admissible `(a, b)` below each small odd
  modulus `m ∈ {3,5,7,9,11,13,15,17,31,33,255,257}`; `m = 2^255 + 1` (just
  above `2^255`); `m = 2^256 - 1` (top limb all-ones, maximal modulus),
  including `a = b = m-1` so `a*b` is near `m*R - 1`; and `a*b < m` cases under
  a full-width modulus.
* **Random (100,000):** deterministic pseudo-random admissible cases from seed
  `20261128`, each an odd modulus with a non-zero top limb and `a, b` chosen
  uniformly in `[0, m)`.
* **Range invariant:** every case additionally checks `r < m`.

The substitute is a **model of the transcribed algorithm**, not a run of the
compiled Rust binary. It validates the algorithm *as transcribed* on a finite
sample.

## 4. What it does NOT cover

* It is **not a proof** and not a Kani result — the harness is unrun.
* It is a **finite sample**; it cannot establish the property for all inputs.
* It **models the transcribed algorithm**, so a transcription error — a mistake
  in copying the Rust source into Python that happens to still satisfy the
  oracle — is exactly the risk it cannot rule out.
* It does not check the compiled binary; code generation, inlining, and the
  const-generic unrolling of `mont_mul_cios_fixed::<4, 6>` are not exercised.
* The register entry (`forensics/performance/KERNELS.json`) is not moved off
  `NO_PROOF` by this receipt.

The words "proved" and "verified" are deliberately **not** used for the
substitute.

## 5. Reproduction commands

```
# Substitute (pure Python; no compile, no memory gate):
python3 forensics/tools/pfp53_cios_model.py
python3 -m unittest forensics.tools.tests.test_pfp53_cios_model -v

# Kani harness (only where Kani exists; not run here):
cargo kani --harness cios4_equiv_full_width
```

## 6. Files

* `src/bn/arith.rs` — appended `#[cfg(kani)] mod kani_proofs` (the harness).
* `forensics/tools/pfp53_cios_model.py` — the Python model + oracle.
* `forensics/tools/tests/test_pfp53_cios_model.py` — unittest (3 tests, OK).
* `docs/PERFORMANCE-FRONTIER-TODO.md` — PFP-53 row annotated `PARTIAL`.


## Instrument provisioning (2026-11-28, later session)

* Downloaded the prebuilt `kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz` (134 MB) to a scratch directory. `bin/cbmc --version` = `6.11.0 (cbmc-6.11.0)`; `bin/kani-driver --version` = `Kani Rust Verifier 0.68.0 (standalone)`.
* `bin/kani-compiler --version` fails: `librustc_driver-59857489213b2a36.so: cannot open shared object file`. The bundle's `rust-toolchain-version` is `nightly-2026-08-21-x86_64-unknown-linux-gnu`, which is not installed on this venue.
* **No proof was attempted.** The harness remains unrun; the register remains `NO_PROOF`.
* Next: install the pinned nightly and decompose the harness into the six lemmas. The current oracle performs a fixed 256-iteration binary long division over symbolic limbs, which is expected to be intractable as a single CBMC query -- a negative expectation that is recorded here as a hypothesis, not a result.

## Instrument now runs (2026-11-28, later)

* Installed the pinned toolchain the bundle needs: `rustup toolchain install nightly-2026-08-21 --profile minimal` -> `rustc 1.100.0-nightly (8925ea358 2026-08-20)`.
* Its `lib/librustc_driver-59857489213b2a36.so` has the exact hash the bundle expects, so `kani-compiler` loads with `LD_LIBRARY_PATH` extended by that toolchain's `lib`.
* `cargo kani --version` -> `Kani Rust Verifier 0.68.0 (cargo plugin)`, `CBMC 6.11.0`.

## Lemma 1 committed, not executed

`src/bn/arith.rs` gains `cfg(kani) mod kani_proofs_lemma1` with
`mont_n0_negates_the_inverse`: for every odd `m0`, `m0.wrapping_mul(mont_n0(m0)) == u64::MAX`,
i.e. `n0 = -m0^-1 (mod 2^64)`. It states a wrapping congruence, so there is no division
and no limb loop; it is the tractable shape the monolith is not.

**Execution refused by the memory gate, not by the tool.** At the moment of the attempt
`free -g` reported `available 21 GiB`, `Swap free 22 GiB`; the hard rule requires
`available >= 24 GiB`. No compile was started, so this is `NOT_RUN`, not a failure.

To run it when the gate is met:

```
export KANI_HOME=/tmp/kani-dl/kani-0.68.0
export LD_LIBRARY_PATH=$KANI_HOME/lib:$KANI_HOME/lib/rustlib/x86_64-unknown-linux-gnu/lib:$HOME/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/lib
export PATH=$KANI_HOME/bin:$PATH
cargo kani --lib --harness mont_n0_negates_the_inverse
```

A pass covers the source compiled by Kani's rustc, not the shipped DSO digest.
