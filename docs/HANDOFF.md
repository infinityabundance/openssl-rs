# Handoff — next session

> **Historical (superseded).** This handoff predates the 2026-12-08/09 candidate
> set (`staging` HEAD `c51ea3d4`, published `0.0.53`). Its figures — including
> `0.0.54`, `142 / 143` and the `4d93c937` install tree — are historical. The
> current handoff is [`docs/HANDOFF-2026-12-08.md`](HANDOFF-2026-12-08.md); the
> current status is [`docs/STATUS-2026-12-08.md`](STATUS-2026-12-08.md).

Start here. The project rules (`AGENTS.md`) are loaded by the environment; do **not** edit that
file. Read this file, then the queued rows in `docs/PERFORMANCE-FRONTIER-TODO.md`. Keep the orchestrator to `git commit` and
`git push`; do the work in one subagent at a time, and give the subagent
**paths**, never file contents — pasting the atlas or a receipt into a prompt is
what exhausted the session context and made dispatch fail.

## Identity

| | |
|---|---|
| `staging` HEAD | `c51ea3d4` (this commit) |
| `main` | promoted to the same tree at release points only |
| published crate | `0.0.53`, tag `v0.0.53` -> `f8e74954` (the packaged commit) |
| candidate install tree | built at `4d93c937`, `libcrypto.so.3` `6188dbdc…` |
| corpus measurement ran at | `123417ee` |

These are four different objects. They are recorded separately in
`evidence/performance-frontier/campaigns/PFP-78/identity.json`; do not collapse
them into one "current identity".

## The finding that matters

The fresh corpus run (`forensics/downstream/runtime-functional-atlas.json`) put
the candidate at **142 / 143** of what the authority passes on this venue,
`candidate_identity_match=true`, zero rows carried forward. The authority fell
from 209 to 143 in the same run, and 58 of 67 shared load failures have
byte-identical reasons across both subjects. **Nothing in openssl-rs regressed;
the earlier 207 was not reproducible here, for OpenSSL either.** The honest
number to show a maintainer is the relative one: `142 / 143` families, with one
authority-only asymmetry (`xilinx-bootgen`).

Until `PFP-101` is fixed, every absolute corpus count will drift with the
machine. Treat a corpus number without a stated environment as unmeasured.

## Open STOPs / obligations

| id | state | what blocks it |
|---|---|---|
| PFP-101 | PARTIAL | 28 harness-compile families need `-dev` packages in the court image (`docker/` is infrastructure scope, not edited); 35 rows record "rebuilt tree holds no program" at the load stage, so a build outcome is being reported as a load failure |
| PFP-96 | PARTIAL | the callback gate fails on GitHub but exits 0 locally with the same closure; compare the runner's closure bytes, source head and manifest against the local ones |
| PFP-102 | TODO | `RS_BUILD_INPUT_MISMATCH` compares receipt to manifest; a consistent edit to both passes and the root is not recomputed. Needs recomputation plus a configuration root |
| PFP-99 | PARTIAL | the manifest block is optional; the candidate DSO digest is not verified against the build receipt |
| PFP-98 | PARTIAL | Kani runs (`0.68.0`, CBMC 6.11); Lemma 1 committed, `NOT_RUN` because `available` was 21 GiB against a 24 GiB floor. Five lemmas remain |
| PFP-97 | PARTIAL | 19,445 census sites have no 25.7 exposure classification; reconcile against the census delta before classifying any |
| PFP-80/81 | TODO | 0/33 `SAFE_COMPATIBLE`; S57 data-race freedom not established |
| PFP-88 | TODO | promotion still needs branch protection lifted |
| PFP-94/95/92 | TODO | prose figures, binary retention, detached attestations |

## Order I would work in

1. **PFP-88** — make `staging → main` a checked fast-forward with nothing lifted.
   You have a fast-forward today, so the blocking rule is almost certainly the
   pull-request requirement, not the status checks. A ruleset with a bypass for
   the release identity, or dropping the PR requirement for `main`, is the fix.
   This removes the only step that still needs an administrator.
2. **PFP-101** — image packages and the build/load classification, then
   re-measure with `--output`. This decides whether any corpus number means
   anything.
3. **PFP-96** — the remote-only callback failure. Fetch the runner log and diff
   its inputs against a local run at the same SHA.
4. **PFP-98** — run Lemma 1 when `available >= 24 GiB`, then Lemma 2 onward.
5. **PFP-97** — reconcile the 19,445; then **PFP-80/81**.

## Running things

Memory budgets are per job class, not one blanket floor. The floor exists to prevent a
host OOM, so each class gets the smallest cap that keeps headroom:

| job class | cap | precondition |
|---|---|---|
| build / test / corpus | `min(4g, available - 8g)`, floor 2g | `available >= cap + 12 GiB` and `Swap free >= 8 GiB` |
| Kani (a small harness) | 4g | `available >= 12 GiB`; CBMC on a 64-bit nonlinear query can still be intractable |
| Python instruments | none | trivial |

One heavy command at a time. A run that OOMs is evidence, not noise. A verdict read
beside a failing unwinding assertion is not a verdict: CBMC reports `SUCCESS`
vacuously when a truncated loop makes the assertion unreachable, which is how
Lemma 1 first appeared to pass.

Kani venue, as it actually stands. The bundle is at `/tmp/kani-dl/kani-0.68.0` with
`nightly-2026-08-21` installed; its `kani-compiler` RUNPATH is
`/tmp/kanienv/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/lib`,
which is a symlink to the real nightly's `lib`. **Standalone mode works**
(`kani-driver file.rs`). **Cargo mode does not**: the driver embeds
`/home/runner/.rustup/.../bin/cargo`, absent here, and spawns it with a cleared
environment. Do not chase that with `--allow-*`; either patch the embedded path to
an equal-length existing path, or extract the function mechanically and prove the
extracted text (labelled as such).

```
export KANI_HOME=/tmp/kani-dl/kani-0.68.0
export LD_LIBRARY_PATH=$KANI_HOME/lib:$KANI_HOME/lib/rustlib/x86_64-unknown-linux-gnu/lib:$HOME/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/lib
export PATH=$KANI_HOME/bin:$PATH
cargo kani --lib --harness mont_n0_negates_the_inverse
```

Corpus, without touching the committed atlas:

```
python3 forensics/tools/downstream_runtime.py --measure --only fam1,fam2 --output /tmp/atlas.json
```

## Local gate

`python3 forensics/tools/render_docs.py --check`, `release_state.py`,
`docs_consistency.py`, `verify_release_payloads.py --check`, and the named
modules under `forensics/tools/tests/` (do not run full discovery). Library:
`cargo test --lib -- --test-threads=4` in the court.

## Do not

- Do not read or modify `AGENTS.md`.
- Do not publish `0.0.54` as another development checkpoint. The reviewer's
  position is that the next release should earn promotion through the completed
  qualification lane (`PFP-91`), not merely increment the version.
- Do not rewrite `main`'s history to save space (`PFP-95` records the 493
  committed builds; migrate future artefacts, keep the past).

## FRC state (2026-11-28, later)

`docs/FRC-TODO.md` is the queue. Instruments: Kani 0.68.0/CBMC 6.11.0 admitted
(source-level only); Miri and valgrind present; ctgrind and dudect absent;
thirteen machine-code provers absent. Evidence is content-addressed in
`evidence/frc/PACKAGE.json` (`frc_package.py --check`).

Closed here: none. Advanced: FRC-0 (1 prover admitted), FRC-1 (Montgomery
inverse by decomposition), FRC-2 (38 Miri tests), FRC-3 (in-house timing harness
with controls), FRC-4 (inlined primitives have no object-code extent; rebuild
blocked by the memory gate), FRC-5 (87 call sites, 0 discharged), FRC-6 (OpenSSH
reaches kernels only via indirect EVP dispatch), FRC-9 (8 of 12 classes), FRC-10
(nine-link chain, 2 UNKNOWN), FRC-11 (first theorem + mutation).

The single unblocking action is the FRC-4 release-debug rebuild when
`available >= 24 GiB`: `CARGO_PROFILE_RELEASE_DEBUG=1 bash
forensics/tools/build_phase2.sh`, then `.text`/build-id correspondence, then
`evidence/frc4/resolve_extent.py`.

### Floor calibration (2026-11-28)

The build floor was 24 GiB with no measurement behind it. The court's cgroup
`memory.peak` for the last release-debug build was **4.0 GiB at a 4 GiB cap** —
the build used its whole cap, so the cap is the binding number, not the host
total. With one heavy command at a time, a 4 GiB cap and 12 GiB of host headroom
(`available >= cap + 12 GiB` = 16 GiB) leaves the editor and the rest of the
session intact; the earlier incident was caused by concurrent builds with zero
swap free, not by a 4 GiB build.

This supersedes the earlier blanket `available >= 24 GiB` for builds. It is a
*lower* floor with a stated derivation, and it is raised again automatically
because the cap formula itself depends on `available`.

### A resource lesson

The build floor was 24 GiB for four blocks while the build's measured peak was
4.0 GiB at a 4 GiB cap — six times too high, and it blocked FRC-4, FRC-5 and
FRC-6 work. **Measure a resource before gating on it.** A floor with no
measurement behind it is a guess that costs whatever it blocks.
