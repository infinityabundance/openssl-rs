# Release gate: non-CRT blinded RSA entry — STOP (not closed)

This batch was asked to add `rsa-noncrt-blind` to the mandatory release-gate
matrix on the premise that its 11 contexts are "all the `BN_bn2binpad` export
class". **That premise is false at the rebuilt candidate.** The entry was wired
as requested, but no witness was appended and the gate does not pass: the
non-CRT blinded path carries a fatal carrier and six contexts whose top frame is
outside the measured images.

This is a fail-closed STOP, not a completed conversion. It exposes a real gap
that the existing matrix did not cover.

## Identity

- Source: HEAD `91e84972267ec812864f6b18cc3f23b74a47a402` (`staging`).
- Build: `forensics/tools/build_phase2.sh` in `openssl-rs-court-58-tools`
  (4 GiB cgroup), reproducible; phase-2 ABI courts **11/11 pass**.
- libcrypto `9434e81f1579d96475c3fc9ddfd6d50a4380aafc8e52f76ae45c08c620c9c190`
  (matches the digest already recorded in `docs/TODO-LEDGER.json` for the HEAD
  blinding-path fix).
- libssl `df103ab3f1b5513b332972a9161ac59fd8d40c835479ebad2662e278be95c8a8`.
- Canary `290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef`.
- Memory: host `available` 25–26 GiB before each heavy command; cap
  `min(4g, available-8g) = 4g`; one heavy command at a time; cgroup cap
  4294967296 B; no OOM observed.

## What changed

`forensics/tools/ct_release_gate.py`:

- `REQUIRED_ENTRIES` now includes `rsa-noncrt-blind` (13 entries). It cannot
  shrink by editing the call graph.
- One `run_subject()` entry runs the existing `ct_rsa.c` mode `noncrt_blind`
  (taint `d`, blinding left on) under the `rsa_blind` profile. No existing entry
  was altered.
- No witness was added for it, because its contexts are not witnessable (below).

## Pre-append delta (before any append)

`delta-before-append.txt`, from `pre-append-report.json` (exit 3):

- Baseline PASS: `evidence/release-0.0.59/gate-blinding/gate-runs-post/efeeeaeea3223b88`
  (libcrypto `a83bc089…`).
- New run: `gate-runs-pre/fc26ab1afa94bc16` (libcrypto `9434e81f…`), exit 3.
- **Every one of the 17 existing entries/controls has an identical context set**
  (same context count and same top-frame multiset) to the baseline: **0 added,
  0 removed, 0 changed**. The blinding-path fixes did not alter an existing
  context set.
- All candidate-digest rows are UNCLASSIFIED only because witnesses are
  DSO-digest bound (`a83bc089…` vs `9434e81f…`). `witnesses-8ab3a0a3f0939937.json`
  holds 40 records (37 candidate + 3 canary); the current table holds 45 for
  `a83bc089` (42 candidate + 3 canary). Neither binds to `9434e81f`.
- New row `rsa-noncrt-blind`: **11 contexts**, and they are **not** all
  `BN_bn2binpad`:

| # | top frame | class | source |
|---|-----------|-------|--------|
| 1 | `bn_mod_mul_montgomery_fixed_top` | not export; unblinding Montgomery wrapper | `src/bn/mont.rs:1224`, via `BN_BLINDING_invert_ex` (`src/bn/blinding.rs:539`) |
| 2 | `fixed_mont_mul` | **CARRIER (fatal)**, not export | `src/bn/mont.rs:1073`; line 1075 branches on the secret-derived operand length |
| 3–8 | `memmove` | unwitnessable, not export | valgrind's interceptor, top outside both measured images; called from `fixed_mont_mul`'s `pad_to` copies |
| 9–11 | `BN_bn2binpad` | **export class** (fixed-width length) | `src/rsa/ossl.rs:1007,1227`; same class as `rsa-noncrt` |

All 11 errors are `Conditional jump or move depends on uninitialised value(s)`.
This matches the already-recorded `CT-RSA-NONCRT-BLIND-RESIDUE` finding (8
blind-path + 3 shared export), not the task's "all export" premise.

## Why no witness was appended

- `fixed_mont_mul` (context 2) is the gate's **carrier** class (`CARRIER_RE`
  matches `mont_mul`). Carrier contexts are fatal and are never offered to a
  `Witness`. Relaxing `CARRIER_RE` to make the entry pass would weaken the
  detector — prohibited by the standing standard.
- The six `memmove` contexts have their top frame in
  `vgpreload_memcheck-amd64-linux.so`, outside the candidate DSO and the driver;
  `normalise_context` returns `None` and `ct_witness_record` refuses them.
- `bn_mod_mul_montgomery_fixed_top` is not in the `rsa_blind` symbol registry
  (`BN_bn2binpad`, `rsa_ossl_mod_exp`), so `ct_witness_record` refuses it as
  unattributed.
- Only the three `BN_bn2binpad` contexts are witnessable. Appending them would
  leave the carrier and the six unwitnessable contexts, so the gate would still
  fail; it would also be a partial witness table that hides the reason.

## Gate result

`pre-append-console.log`: verdict **UNCLASSIFIED, exit 3**. This entry cannot
reach PASS at this candidate without a source or design decision about the
`fixed_mont_mul` length branch on the non-CRT unblinding path and the
memmove-visible path. Adding witnesses is not that decision.

## Controls

`control-output.txt`: the five controls have the same context sets as the PASS
baseline — `cmpcmp` 0 (silent), `cmpnaive` 1 (fires), `length-taint` 5 (fires),
`recomb` 0 recombination (silent), canary 2 carrier (fires). The canary is bound
to its own digest and still fires. The enlargement did not change any control or
existing entry context set.

## Not established

- This is ctgrind context coverage, not statistical timing evidence; dudect is
  `NOT_RUN`.
- It does not establish that the non-CRT blinded path is unsafe in the same way
  as the authority (the authority is also variable on the same secret-derived
  top, per `RANKING.md` A.5); it establishes that the release gate's own
  classifier calls one context a carrier and that six others cannot be
  witnessed.
- No witness was appended and no existing witness was altered.

## Next action

Decide whether `fixed_mont_mul`'s input-length branch is to be removed from the
non-CRT unblinding path (e.g. pad before the precondition check) or explicitly
adjudicated with evidence, and whether the six `memmove`-top contexts are to be
eliminated at source or handled by a gate capability that can symbolise valgrind
interceptor frames (not by a witness). Until then the 13-entry matrix is red at
`9434e81f…`; re-binding the DSO's witnesses for the other entries is a separate
human-reviewed step.
