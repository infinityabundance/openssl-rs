# Handoff — FRC-3/4 remaining items (from `cfcc7b35`)

This thread reached the model's context limit, so subagent dispatch from it now
fails with a 400 regardless of brief size. Start a fresh thread and paste §2 as
the first brief. Everything below is state, not a plan to be rediscovered.

## 1. State

`staging` = `cfcc7b35`. Working tree clean. CI green through `d0a1c551`.

Closed in this campaign (do not reopen without cause):

| item | state |
|---|---|
| `d < n` selection branch | eliminated; authority measured to reduce `d mod n` |
| caller-supplied BIGNUM import | adoption-boundary proof, §3.8 |
| `adopt_typed_nonce` latent `k` | eliminated with a reachability proof |
| KEYCLASS `limb2` outlier | artefact, pre-stated decision rule |
| representation invariance | court added; 8 defects found and fixed |
| division with leading-zero divisor | value-based; was a public-API defect |
| five-limb `d` | refused at the authority's own site with its own error record |
| allocation differential | 4 defects fixed; 0 aborts at every index |
| `BnCtx` `#[repr(C)]` deviation | resolved; poison encoded in `used`, size back to 72 |
| P-256 invariants | 9 proved; REDC value congruence infeasible (named wall) |
| machine-code relational timing | 20/20 secret pairs instruction-identical |
| consumer closures | re-evaluated; 0/86 discharged; nothing graduates |

Open, with the reason each is still open:

| item | state | why |
|---|---|---|
| 6c `f582f9f7f2f5ba68` | BLOCKED | attribution lost; readable as `r==0` or `k==0` |
| 6d `limbs::cmp` | BLOCKED | empty caller frame |
| 7.9 address magnitude | BLOCKED | no cache/address-trace run |
| 7.7 unchecked `i2d_ECDSA_SIG` | BLOCKED | authority-faithful; needs an owner decision |
| FRC-5 | 0/86 discharged, 50 blocked | call-site closure |
| P2-8 independent host | BLOCKED | no second machine in this environment |
| promotion to `main` | not done | deliberate; `main` is `57b1d008` |

Both 6c and 6d became resolvable when we noticed the cause: recent ctgrind runs
used `CARGO_PROFILE_TEST_DEBUG=0` to stay inside the memory cap, which removes
the line tables. `debug = 1` emits line tables without the full inline DIEs.

## 2. Next brief (paste verbatim)

> You are working in `/home/user/openssl-rs` at `staging` = `cfcc7b35`. Read
> `AGENTS.md` (§6.1, §12), `evidence/frc3/RESIDUALS-FINAL.md` items 6c and 6d.
> `export OPENSSL_RS_SUBAGENT=1` on every command
> (`tools/agent-interlock/guard.py` returns 99 otherwise). Do not commit or
> push. Builds in `docker/openssl-rs-court.sh`; `free -g` first, cap
> `min(4g, available-8g)` floor 2g, one heavy command at a time,
> `CARGO_BUILD_JOBS=4`.
>
> Two contexts are BLOCKED because their attribution was lost: `f582f9f7f2f5ba68`
> (readable as either the `r == 0` or the `k == 0` rejection) and a `limbs::cmp`
> context with an empty caller frame. The line information was lost because
> recent ctgrind runs used `CARGO_PROFILE_TEST_DEBUG=0` to stay inside the
> memory cap. `debug = 1` emits line tables and is much smaller than full debug.
>
> Build the ctgrind test binary with `CARGO_PROFILE_TEST_DEBUG=1` and
> `CARGO_INCREMENTAL=0`; record its digest, size and peak. If it cannot be
> built inside the cap, report the measured peak and stop — do not retry at the
> same size. Run both harnesses with valgrind `--error-limit=no
> --track-origins=yes --num-callers=40 --xml=yes`, classify as before, and
> resolve the two contexts to file:line with the source expression at each.
> For `f582f9f7f2f5ba68`, determine which rejection it is; if the line tables
> still cannot separate them, say so and what would. For the `limbs::cmp`
> context, recover the caller chain and say whether the operand is secret,
> public or a length. Adjudicate both against the model — permitted with the
> argument, prohibited with the repair, or undetermined with the reason.
> Confirm the control still fires, and explain any population change as
> profile-induced rather than presenting it as a before/after. Update
> `RESIDUALS-FINAL.md` items 6c and 6d, append to the adjudication, and
> regenerate `evidence/frc/PACKAGE.json` (`--write`, `--check` 0).

## 3. Review of 2026-11-30 (evening) — supersedes the ordering below

The reviewer raised three challenges that must be answered before anything is
sealed, and re-ordered the queue. These take precedence over §3.1–§3.5 as
written; keep those as context, execute in this order.

### P0 — the three challenges, answered with evidence

**A. The nonce-inverse leakage risk is understated.** The residual document
argues the caller-supplied `kinv` address observation reveals about two bits of
length class. That describes the observation alphabet, not the cryptographic
risk. Repeated partial observations of nonce-derived quantities combine with
public signatures, and the 2^-64 argument rests on a uniformity assumption that
has not been established. Action: keep the obligation BLOCKED and produce a
rigorous bound — state the uniformity assumption as a premise, bound what a
sequence of observations plus `(r, s)` yields under HNP-style analysis, and say
what experiment or argument would establish the premise. Do not clear it on
cardinality alone.

**B. The `BN_CTX` poison encoding needs its own correctness argument.**
Restoring the 72-byte layout is right; encoding state into `used` is a new
invariant and must earn its proof. Action: bounded state-machine verification
(Kani or an exhaustive model over a small pool) of the encode/decode pair,
nested failure transitions, saturation, pool growth during a poisoning episode,
and recovery. The existing tests cover the boundaries; this asks for the
transition system, not more examples.

**C. The leakage model must distinguish selection from observation.** If the
model prohibits any select whose operand is secret, it is too broad and would
prohibit legitimate constant-time masking. Action: amend the model to define
the property in terms of what an observer can distinguish under the defined
leakage model, not in terms of the presence of a conditional move. State
explicitly which machine-level selection forms are permitted and on what
condition. Do this before formal relational verification, because a spec that
forbids correct constant-time code cannot be used to verify it.

### P0 — defects to close

1. **Unchecked `i2d_ECDSA_SIG` return** (item 7.7). Decide it: match the
authority and record why, or report the failure and record the divergence.
Measured against the authority, not read.
2. **The two unattributed contexts** (6c, 6d). Build with
`CARGO_PROFILE_TEST_DEBUG=1` (line tables without full inline DIEs) and resolve
to file:line. The reduced-profile runs dropped the line tables.
3. **Rebuild the frozen candidate** — `642d3e74` predates the `BnCtx` repair.
Use the build transaction that emits its own receipt.

### P1

4. **Measure effective-address observations.** Instruction counts are now
identical across classes; the remaining question is the effective address
(`stage_limbs`' absent limb loads `d[0]`). Trace data addresses with
`valgrind --tool=lackey` or cachegrind and report which cache lines differ.
That converts "source-level only" into a measured statement.
5. **FRC-5 indirect-edge resolution.** The resolver finds 0 of 71,114 indirect
calls while hand disassembly already found one it misses. Either make it see
indirect edges and prove it on that known case, or hand-audit the 50 blocked
sites with witnesses. A tool count is not a census.
6. **Algebraic P-256 proofs, decomposed.** Stop brute-forcing full-width
multiplication. REDC should be split into algebraic identity, carry
conservation, exact divisibility, accumulator bounds and final canonicalisation
— symbolic for the identities, bounded verification for the word-level
obligations. Increasing solver timeout is not a substitute for decomposition.

### P2

7. **External-host reproduction** — still environment-blocked.
8. **OpenSSH and curl end-to-end**, with the caveat the reviewer makes: the
P-256 signing work is statically on OpenSSH's nistp256 signing path, but curl's
relevance is certificate verification, and verification improvements do not
transfer to a signing claim.

### Also from the review, worth acting on

- The evidence package is 1,315 files. A third-party reviewer should not need
to understand 1,315 files to reproduce one claim. Build a compact, single-entry
reproduction path for one claim (the P-256 signing chain) rather than adding
more files.
- The strongest available achievement is one complete, externally checkable
security argument from specification to compiled P-256 signing path. Prefer
that over expansion.

## 4. Original ordering (context only; superseded by §3 above)

1. **7.9 — measure the address channel's magnitude.** Because
   `stage_limbs`-era instruction counts are now identical, the remaining
   question is the *effective address*: an absent limb loads `d[0]` rather than
   its own slot. Trace data addresses (`valgrind --tool=lackey` with address
   records, or cachegrind's data-address output) for the same secret classes as
   `MACHINE-RELATIONAL-TIMING.md`, and report which cache lines differ. That
   converts "source-level only" into a measured statement about whether the
   difference is observable at cache granularity — the instrument the residual
   has been waiting for.
2. **7.7 — decide the unchecked `i2d_ECDSA_SIG` return.** The authority leaves
   it unchecked too. That is compatibility, not permission. Decide: reproduce
   the authority exactly (and record why), or fix it and record the
   divergence. Do not leave it as "flagged".
3. **FRC-5's 50 blocked call sites.** The resolver finds 0 of 71,114 indirect
   calls; hand disassembly already showed at least one indirect edge it misses.
   Either make the resolver see indirect edges (and prove it on a known case),
   or hand-audit the 50 with witnesses. Do not report a tool count as a census.
4. **P2-8 — independent host.** Still blocked: one machine, one kernel, one
   toolchain. `INDEPENDENT-REPRODUCTION.md` states what was and was not shown.
5. **Promotion.** `main` is `57b1d008`; the campaign is 40+ commits ahead.
   Promotion is a deliberate replace-not-add step and needs the protection
   procedure; nothing so far requires it.

## 4. Rules that have cost time when broken

- Orchestrator runs only `git`, `gh api`, `cargo publish`.
- One subagent at a time; it does not commit.
- `env CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0` must be on the `docker
  exec` itself, not set in the parent shell — a batch once looked compliant and
  was not.
- A receipt is a build artifact now; do not reconstruct one by hand.
- Never report a tool's count as a census when its resolution is incomplete.
