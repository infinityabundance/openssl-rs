# HANDOFF — 2026-12-03 — session 3

Resume from this file. Do not re-derive what is recorded here.

## Source identity

- `staging` HEAD at the end of this session: see the commit that adds this
  file. Working tree clean apart from untracked derived outputs
  (`artifacts/install-*`, `evidence/build-window-2026-12-02/gate-out/`).
- Library test floor: **2755 passed / 0 failed / 56 ignored**.
- `main` is unchanged at `843c91c09` and **cannot be advanced** — see below.
- `release/0.0.55` (tag `v0.0.55`) is published to crates.io. No verified-release
  claim is made.

## Closed in this session (all with receipts)

| item | commit | receipt |
|---|---|---|
| `PQ-MLKEM-LEAKAGE` | `0bc9109a2` | `forensics/mlkem-ct/RECEIPT.md` |
| `TLS-HYBRID-IMPL` | `7a3e0b8f5` | `forensics/tls-hybrid/` |
| RFC 10024 component order pinned | `77967b7e3` | `forensics/tls-hybrid/ORDER-RFC10024.md` |
| `RT-SPLIT-0` | `b44f91544` | `forensics/rt-split/INCREMENT-0.md` |
| Hybrid interop vs OpenSSL 4.1.1, 6/6 | `b2eaecdc8` | `forensics/tls-hybrid/INTEROP.md` |
| R1: `SSL_get_negotiated_group` / `SSL_get0_group_name` | `2f619eac2` | `INTEROP.md` §8 |
| `TLS13-ECDHE-SECP` (secp256r1/384r1 in TLS 1.3) | `510a79712` | `INTEROP.md` §8 |
| `QUARANTINE-MLDSA-SIG` (model failed, repaired, admitted) | `27aaabe1d` | `forensics/reference/QUARANTINE-MLDSA-SIG-DECISION.md` |
| Docs/ledger reconciliation | `b02ec169c` | — |
| Phase-24 gap classification | `1c05191a6` | `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md` §13.9 |
| Group negotiation surface + honest findings | `bb66dd5b0` | `INTEROP.md` §9 |
| RT-SPLIT-1 premise falsified | `79fd44425` | `forensics/rt-split/INCREMENT-1.md` |
| `RT-SPLIT-1` (a) artifact gate | `8b2a8a76b` | `INCREMENT-1.md` |
| `RT-SPLIT-1` (b) explicit boundary | `f4f794900` | `INCREMENT-1.md` |
| Ledger/checkpoint premise correction | `a9a0dfee0` | — |
| `TLS13-RESUMPTION-GROUP` part 1 (`session.kex_group`) | `10ce9bc68` | ledger |
| CT audit scope re-written (register-borne) | `5607b1aea` | `docs/CT-AUDIT-SCOPE.md` |
| `TLS-HYBRID-SECRET-LIFETIME` — secret lived for the whole connection | `fefc23c26` | ledger |
| `DS-CURL-HYBRID` — curl 3/3 hybrid, control refuses | `1decab43e` | `forensics/downstream/curl-hybrid/` |
| Current-digest ctgrind **finds a secret branch** | `876a72179` | `forensics/ct-current-digest/` |
| `SRC-BN-SELECT-CT` fixed with `value_barrier` (+2.5%) | `0b79d8496` | same receipt |
| `CT-RSA-CRT-DSO` artefact-level ctgrind, 0 carrier | `b74ef0245` | `forensics/ct-rsa-crt/` |

Notable results worth not re-litigating:

- ML-KEM decapsulation: 0 secret-derived taint contexts at the release
  digest; the memory-borne canary fires 2× on every parameter set. BINSEC
  `-checkct` is **NOT_RUN** (stalls on GOT-indirect calls), not a pass.
- RFC 10024 order is deliberately asymmetric: `X25519MLKEM768` is ML-KEM
  first, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are ECDHE first.
- The Python ML-DSA reference had a real bug (`_Xof.read` reset its
  position past 512 bytes). Repaired, validated against ACVP, not against
  Rust. It now agrees with Rust on keygen and external signatures for
  44/65/87.
- `RT-SPLIT-1`'s checkpoint premise was false: `ERR_load_SSL_strings`
  was already exported, so `new_abi: 1` was wrong. Do not "make it +1".

## The two hard blockers on `main` (both required checks)

`main` protection has `enforce_admins: true`, so nothing can bypass these.

### 1. `static gates` → `evidence_determinism` — IMPOSSIBLE in-repo

The covering FRF claim `d12f64cf…` records `version_or_commit = 0.0.46` and
its 147 receipts bind libcrypto `1c03ec0a…`; the current tree is `0.0.54`
with libcrypto `897eaf95…`. So the evidence is materially stale, not
mislabelled. `phase_state.py:2489-2521` refuses the mismatch,
`prerequisite_gate.py:544-563` emits 846
`unwired_function_in_the_current_stratum` findings, and
`evidence_determinism.py:1296-1304` aborts on the nonzero exit.

Verified this session:

- No in-repo code writes `.frf/claims`; every reference is a reader
  (`phase_state.py:2326`, `ms_frf_closure.py:304`, `phase20_courts.py:1103`).
  The producer is the external `frf` binary
  (`forensics/frf/run_courts.sh:127`).
- No `frf`/`gemel`/`frf-fuzz`/`dsfb` binary exists on the host, in any
  Docker image, or anywhere in this repository's history. `/mnt/1tb_kingston`
  is absent.
- The phase/claim path has no `UNAVAILABLE_DECLARED` analogue; the only
  such vocabulary is kernel-scoped (`kernel_verification.py:188-194`) and
  it does not yield exit 0.

**Do not hand-write a claim.** Relabelling `0.0.46` as `0.0.54` would
assert an identity the receipts do not carry (earned-trust articles 1, 2,
11; AGENTS §22).

Unblock options, in order of preference:

1. restore the FRF venue and re-run the store at the current candidate
   (`docker/openssl-rs-frf-court.sh up`; `forensics/frf/run_courts.sh`
   admit → run → challenge → receipt → `claim compile --policy
   sensitivity-backed`);
2. owner-authorized change to the required-check configuration. Note this
   discards the whole `static` job (fmt, both unit runs, forbidden
   dependencies, callback gates, determinism, phase predicate, symbol
   ownership, export prototypes, docs consistency, release state,
   regression guard). Not a green result, and not something an agent may
   choose unilaterally.

### 2. `every active stratum's courts` → `DOWNSTREAM-1000-SEAL` — 3 findings

Classified from the committed `p1000-run.json` rows, not from prose:

| gap | family | class | what closes it |
|---|---|---|---|
| measurable but not `L4-linked` (225 vs 226) | `nmh` | transient full-run event | P1000 re-run |
| below baseline (223/226) | `nmh` | transient | P1000 re-run |
| below baseline | `partclone` | transient | P1000 re-run |
| below baseline | `xilinx-bootgen` | **genuine** | a disposition decision |

`nmh` and `partclone` were re-run at the same frozen identity in
`evidence/build-window-2026-12-02/phase24-clear-REPAIR.md` and reached
`L7-functional`. `xilinx-bootgen` reproduces at `L5-loaded`: the consumer
bundles an OpenSSL 1.1.0 private `struct bignum_st` and dereferences
`RSA_get0_*()->d`, so it is consumer-side private-layout UB and cannot be
fixed without patching pristine consumer source.

**The seal cannot pass while `xilinx-bootgen` is honestly measured below
baseline.** Linking the other two takes findings 3 → clear and finding 2
from 223/226 to 225/226; the marker stays false.

The P1000 re-run is `NOT_RUN` and needs: `available >= 28 GiB`, an 8 GiB
cap, and ~2 h 09 m (previous run: `elapsed_seconds 7758.632`,
`memory.peak` 8 GiB saturated, `oom_kill 0`). Commands:

```
docker/openssl-rs-court.sh exec python3 forensics/tools/downstream_p1000_run.py --measure --authority openssl-3.6.4-production
python3 forensics/tools/downstream_reconciliation.py --measure
python3 forensics/tools/phase24_courts.py
```

## Open work, in priority order

0a. **`F-CT-RSA-CRT-RECOMB` — DONE at `282f21615`, with a scoped residue.**
   The recombination at `src/rsa/ossl.rs:2580-2602` now uses fixed-width
   helpers (`mod_sub_fixed_top_into`, `mul_fixed_top_into`, untrimmed
   Montgomery conversion, `copy_magnitude_fixed_width`), and the borrow/T8
   masks pass through `value_barrier` because LLVM was re-branching them.
   Measured at `75d1740c` (gate PASS, 0 carriers; curl 3/3 at `dc301132`):
   contexts 241 → 180 and 220 → 162, with `add_fallible`, `sub_fallible`,
   `BN_nnmod`, `BN_add`, `BN_mul`, `BN_mod_mul_montgomery` and `BN_free`
   gone as top frames; timing flat (−0.12%).

   Step 2 (DSO `67b1a25e`) then ran the tail verify on a fixed schedule via
   `bn_mod_exp_mont_public_exponent` at `LadderWidth::PublicExponent`:
   `crt` 180 to 43, `crt_exp` 162 to 20, `crt_dec` 180 to 43, carrier 0,
   with `divide_fallible`/`mul_fallible`/`memmove`/`memset`/`finish_grow`
   gone as top frames, at +3.38% RSA. Finding on the way: the ladder
   branches on the derived length of `r0` until the base is zero-extended
   to the modulus width.

   Attribution of the then-remaining 180: **none was on the CRT
   recombination path**, and the private-exponent carrier contributed 0. They are the
   tail verification (`rem_fallible` → `mod_exp_core` → `BN_mod_exp_mont`
   with the public `e`), plus public-boundary conversion of the result.
   `divide_fallible` 32 → 42 is not a pure relabel: `BN_nnmod`'s 10 left
   with the recombination, but the tail's `rem_fallible` went 22 → 42
   because fixed-width `store_consttime` now hands the tail an
   unnormalised, zero-padded `r0`, exposing more of the same Algorithm-D
   sites.

   Step 3 (safe fixed-width view, DSO `d6e78597`): the constructor no
   longer grows/trims, so `zero_extend_storage` 6 to 0 and
   `normalise_consttime` 6 to 0, totals 52/29 to **34/11**. This also
   corrected a regression I introduced in step 2b, where the safe
   constructor had raised 43/20 to 52/29; that was recorded as a
   regression, not absorbed.

   Step 4 (fixed-width plaintext export, DSO `7812faaa`): `BN_bn2binpad`
   3 to 0 in `crt_dec`, totals 34 to **31**, with byte-identical
   compatibility across valid PKCS#1, synthetic bad padding and the two
   length refusals.

   Step 5 (admission moved to ingestion, DSO `67371d71`): crt 34 to 11,
   crt_dec 31 to 8, with `BN_MONT_CTX_set`, the stored modulus-context
   check, the prepared exponentiation, `rsa_ossl_mod_exp` path selection
   and both Montgomery conversions gone from the private operation.

   Step 6 (fixed-width tail congruency, DSO `a64e009e`): crt 11 to 4,
   crt_dec 8 to 1, by replacing `BN_sub(vrfy, vrfy, i)` with a branch-free
   fixed-width modular subtraction.

   **Item DONE at `282f21615`, on a classified residue rather than a small
   number.** Net: crt 241 to 4, crt_exp 220 to 4, crt_dec 241 to 1,
   carrier 0 throughout. Three contexts are the authorised
   public-signature export; the fourth, and the single one in `crt_dec`,
   is the one-bit fault-congruency decision the authority also takes.
   Scope and exclusions are in the ledger row and receipt section 16.

   NOT covered by that closure, and still obligations: custom method
   tables, unusual or non-top-bit moduli, non-smooth and multiprime CRT,
   the fault-triggered fallback computation itself, `noncrt`, and physical
   or statistical timing. `derive_crt_kdk` still sizes by prime byte
   length; padding it would change the implicit-rejection plaintext, so it
   is recorded rather than changed.

   `crt_dec` (driving `RSA_private_decrypt`) is now measured: its class
   table matches `crt`, but `mod_exp_core` and `BN_bn2binpad` move from
   RESULT_DECISION to SECRET_DEPENDENT, because the result is secret
   plaintext.

0. **Re-scope or re-run the register-borne branch audits** — see the new
   `docs/CT-AUDIT-SCOPE.md`. The ML-KEM canaries showed the branch
   classifier misses a branch on a memory-borne secret mask (0 jcc;
   ctgrind sees 2 per parameter set). Any kernel verdict resting on the
   audit alone is "register-borne branches only". For each affected
   kernel at the current digest: run ctgrind with a memory canary, or
   re-scope the receipt. Pairing audit + ctgrind at one digest is
   sufficient; an audit-only verdict is not.
1. `RT-ALLOC` — cross-DSO allocation/destruction conservation, recorded as a
   consumer-visible defect. Not yet diagnosed: find the observed evidence
   first (grep `docs/`, `forensics/` for `RT-ALLOC`, `cross-DSO`, the
   `LIBSSL-EMBEDDED-COPY` finding) and say plainly whether it is an observed
   failure or a modelled risk. Do not invent a repro.
2. `TLS13-RESUMPTION-GROUP` — part 1 landed (`session.kex_group` is now
   recorded at completion, `10ce9bc68`). Still open: no in-crate TLS 1.3
   resumption exists, because the client never builds
   `pre_shared_key`/`cookie` (`extensions_clnt.rs:29-31`,
   `ssl_sess.rs:92-94`). The resumption *value* is therefore untested.
3. `TLS-HYBRID-SECRET-LIFETIME` — `tls13_kex_secret`
   (`src/ssl/ssl_lib.rs`) is cleansed in `CtxDestroy`, i.e. at destruction.
   Destruction-time cleansing should be the net, not the boundary: check
   that it is also erased immediately after the key schedule consumes it,
   and on every reset and failure path after it is populated. Needs a code
   audit plus a test with an observer, not a documentation edit.
4. `DS-CURL-HYBRID` — run curl's actual hybrid TLS handshake against the
   candidate, so the PQ work is demonstrated downstream rather than only in
   the dedicated harness. Note that `artifacts/phase2` is stale (below), so
   this needs a fresh build first.
5. `TLS13-HRR` — assessed at ~500–900 lines across five files. Do not start
   it as a side task.
4. `artifacts/phase2/**` is stale relative to source (`libssl 11ec3121…`
   predates the classical key-share batch), so the `fadb2322…` interop
   identity is not reproducible from the installed tree. It is root-owned
   and 248 MB; restoring requires root (`docker run --user 0 … git
   checkout -- artifacts/phase2`). Do not commit it.
5. `DS-COUNT-200`, `DS-SAFECOMPAT-OPENSSH`, `DS-SAFECOMPAT-CURL` — all
   blocked on the FRF venue for their FRC-5/6 closure, not on court runs
   (OpenSSH 31/31 and curl 200/verify 0 already pass).

## Process notes that cost time this session

- `docker/openssl-rs-court.sh` is **not executable**; invoke `sh <path>`.
- Inside the court, prepend `PATH=/usr/local/cargo/bin:$PATH`.
- Debug test builds need ~4.3 GiB and abort on `RLIMIT_DATA` at a 4 GiB
  court (`oom_kill 0`; it is not a cgroup OOM). Use an 8 GiB court with
  `available >= cap + 20 GiB` and record the deviation.
- Root-owned `artifacts/phase2/**` and some `forensics/` outputs cannot be
  restored with `git checkout` as the user. Restore them as root in the
  court image, or leave them and say so.
- A `spawn_agent` call failed with a context-length error at the end of
  this session: 677,793 tokens in messages plus a 384,000-token completion
  reservation, against a 1,048,576 limit. Dispatch then stopped for this
  thread (§25). Resume in a **fresh thread**; the subagents inherit the
  thread's accumulated history, so this ceiling arrives sooner in a long
  session than in a short one. Persist, do not retry at the same size.
- Dispatch failed intermittently at the end of this session with clearly
  irregular accounting: the same-size brief was refused at 4.0M, 17.8M and
  4.4M tokens requested against a 1,048,576 limit, and one refusal at a
  plausible 1,052,486 (668,486 messages + 384,000 completion). Short briefs
  succeeded where longer ones failed. Treat it as a §25 incident: rotate the
  thread rather than retrying, and keep briefs small.
- A `spawn_agent` call failed earlier at 14.4 M tokens requested; that was
  the same class of failure, not a bad brief. Reducing the unit of work
  restored dispatch for four more units before the ceiling returned.

## Verbatim next brief

> Resume from `docs/HANDOFF-2026-12-03-SESSION-3.md` and `docs/TODO-LEDGER.md`.
> Implement `RT-SPLIT-1` under the corrected scope recorded in
> `forensics/rt-split/INCREMENT-1.md`: gate the existing single emitter of
> `ERR_load_SSL_strings` to the SSL artifact, route `openssl_init_crypto`
> through an explicit documented boundary that also serves `ssl_init.rs:76`,
> and prove at-most-once with a default build unchanged at 608 defined
> exports. Update `docs/CHECKPOINT.json` `increment_1` to `new_abi: 0` with
> the corrected acceptance criteria. Gate with fmt, clippy `-D warnings`, and
> `cargo test --lib -- --test-threads=4` at a floor of 2755 passed / 0 failed
> / 56 ignored, in an 8 GiB court with `available >= 28 GiB`. Do not advance
> `main`: its two required checks are blocked by the absent FRF venue and by
> the genuine `xilinx-bootgen` finding, both documented above.

## Session 4 delta — constant-time work beyond RSA

Floor is now **2772 passed / 0 failed / 56 ignored**. Ledger is **53 items
(DONE 27 / OPEN 19 / CLOSED 1 / NOT_RUN 3 / BLOCKED 3)**.

Closed or materially advanced, each with a receipt:

- `F-CT-RSA-CRT-RECOMB` **DONE**, scoped: crt 241 to 4, crt_exp 220 to 4,
crt_dec 241 to 1. Remaining contexts are the authorised public-signature
export (3) and one fault-congruency bit. Receipt `forensics/ct-rsa-crt/`
§16 lists the exclusions (custom method tables, unusual moduli, non-smooth
and multiprime CRT, the fault fallback itself, noncrt, physical channels).
- **CT release gate** strengthened: mandatory matrix (RSA crt_dec plus
ML-KEM 512/768/1024), a distinct `UNCLASSIFIED` exit 3 so an unnamed
secret-bearing context cannot pass, a fatal recombination class, and raw
output retention per identity. Negative controls: legacy `708eea8c`
exits 3, pre-fix `67371d71` exits 1 with recombination contexts, current
PASSes.
- **EC ladder** (`CT-EC-LADDER-MODADD` DONE): the survey's find. Measured
99 contexts / 231,938 errors pre-fix on P-384; nine secret-coordinate adds
(including three in `ladder_post` the survey had missed) now use
`mod_add_reduced_ct`. P-384 +0.67%, P-521 +2.86%.
- **ECDSA signing** (`CT-ECDSA-FIXEDTOP`): 52/47 contexts to 2/2, the two
being the authority's own boundary on the published `s`. DER byte-identical
including caller-supplied nonces. Timing flat.
- **DSA** (`CT-DSA-MODADD` DONE; `CT-DSA-REDUCTION` DONE): masked add, then
Montgomery multiplication in the order domain, so `BN_nnmod` frames go
66 to 0 and `mul_fallible` 9 to 0 at +0.88%, signatures byte-identical and
342/342 authority observations. `CT-DSA-NONCE-REDUCTION` remains (the
`(g^k mod p) mod q` division, authority-identical).
- **SM2** (`CT-SM2-MODADD` DONE): adds fixed. Correction worth keeping: the
authority's `sm2_sign.c` uses plain `BN_mod_add`/`BN_mod_mul`, so this is a
§17 mechanism elimination, not compatibility parity. `CT-SM2-REDUCTION`
remains.
- **Storage abstraction** property-tested at its edges (leading zero limbs,
partial top limb, width boundaries, alias contract, allocation failure).
Miri is `NOT_RUN`: the pinned 1.98.1 toolchain has no miri component and
the installed nightly lacks `cargo-miri`.

The reusable method, worth keeping: find the substitution by reading the
authority, **confirm by ctgrind before fixing**, fix with an existing
fixed-width helper, prove byte-identical behaviour, measure the cost, and
record the residual as its own ledger item rather than inside a closed one.

Next: `CT-DSA-NONCE-REDUCTION` and `CT-SM2-REDUCTION` (both need an
affordable constant-pattern reduction; avoid division via Montgomery where
the modulus is the order), the P-256 typed path, public non-ladder callers,
and the runtime partition.

### Session 4, continued — division eliminated and T8 addressed

Floor **2776**. Ledger **56 items (DONE 30 / OPEN 19 / CLOSED 1 / NOT_RUN 3
/ BLOCKED 3)**.

- **`src/bn/barrett.rs`** (new): fixed-width Barrett with a public-modulus
precomputation and two masked conditional subtractions, plus `reduce_wide`
(fixed-window Horner, because one pass at `k = bits(q)` is only exact below
`2^2k`) and `mul_mod_signed`. Wired into DSA's `(g^k mod p) mod q` and the
signed SM2 product. DSA divide contexts 31 to 0, SM2 12 to 0, timing +0.32%
and -2.33%, vectors byte-identical. Both reduction items DONE.
- **T8 fixed width**: DSA `r`, `kinv` and `blind` staged fixed; SM2 `x1`/`r`
adds fixed. DSA `pad_to` 14 to 0, contexts 61 to 41; SM2 product-A 1 to 0.
Timing +1.07% DSA, -1.70% SM2; P-384 showed +2.29% as a control with no EC
file edited, recorded as code-layout drift rather than a cost.
- **DSA nonce dividend** (`CT-DSA-NONCE-FIXEDSTORE` DONE): a per-call
`bn_mod_exp_mont_fixed_top` stores `g^k mod p` at public width, selected only
by `dsa_sign_setup`. 589/41 to 572/40, the single removed class being the
`SliceIndex::get` window read, with all 17 remaining classes unchanged so
nothing new appeared. -0.8% timing.

Still open, each with the representation change written down:
`CT-SM2-PRODUCT-B` (needs a constant-pattern below-`n` subtraction and a
fixed-store inverse), `CT-EC-FIELD-COORD-WIDTH` (`EC_POINT` at the field's
public width, affecting every P-384/P-521 operation), the P-256 typed path,
public non-ladder callers, CI wiring for the gate, and the runtime
partition.

### Session 4, EC ladder and signing

Floor **2781**. Ledger **59 items (DONE 34 / OPEN 18 / CLOSED 1 / NOT_RUN 3 /
BLOCKED 3)**.

- **`CT-EC-FIELD-COORD-WIDTH` DONE for the ladder step.** The step now keeps
the four projective coordinates at the field's public limb count, with
fixed multiply/add/sub/shift and a ladder-local fixed cswap, gated on the
admitted P-384/P-521 groups. `EC_POINT` and `BN_consttime_swap` untouched.
P-384 scalar-mul 113 to 102, sign 128 to 111, step copy contexts 45 to 0.
A step differential that existed only for P-256 now exists for both curves.
- **`CT-EC-LADDER-POST` DONE.** Measurement decided the severity: ECDH's
shared x is secret and carried 46 copy contexts there. Fixed-width
ladder_post takes them to 0 for ECDH, ECDSA and raw scalar mul, with affine
export zero throughout. ECDH differential includes the leading-zero case
with a zero top byte actually reached.
- **`CT-ECDSA-INV` DONE.** Generic signing derived `k^-1` through a
normalising store; it now uses the per-call fixed-store inverse. Complete
sign 79 to 35 contexts and the copy class 40 to 0, with nothing new.
That class had been invisible because the earlier run exceeded valgrind's
100-context detail cap -- worth remembering when a count looks stable.
- **`CT-ECDSA-PUBLISHED-S` OPEN**: the normalising multiply and
`BN_is_zero` on the published `s` are the authority's own boundary.

Because `fixed_mont_mul`'s kernel dispatch changed, RSA and SM2 were
re-verified at the same digest before that change landed: RSA 161/161 with
crt 4/4/1 unchanged, SM2 Annex A byte-identical at 61 contexts, P-256
courts pass, and the dispatch is gated on admitted curves only (RSA and SM2
contexts carry no special reduction). SM2 at that digest is source-level
only and is marked NOT_RUN where a DSO-bound differential would be needed.

Next: `CT-ECDSA-PUBLISHED-S`, the P-256 typed path, public non-ladder
callers, CI wiring for the gate, and the runtime partition.

## Session 4, shipping

Floor **2788 passed / 0 failed / 56 ignored**. Ledger **65 items (DONE 38 /
OPEN 19 / CLOSED 1 / NOT_RUN 4 / BLOCKED 3)**. `staging` is at `8fc45870f`;
`main` is still at `843c91c0`.

- **`RELEASE-0.0.56` DONE.** `openssl-rs v0.0.56` was published to crates.io on
  2026-12-04 from `release/0.0.56` at `8db300573`, tag `v0.0.56`. The crate is
  **9.77 MiB**, has **zero `evidence/**` entries**, and the packaged source
  compiles: the `.crate` was extracted and `cargo test --lib --no-run` ran in it.
  `release/0.0.56` was fast-forwarded into `staging`. Development snapshot: no
  verified-release or `SAFE_COMPATIBLE` claim.
- **Three P0s closed.** (1) Barrett secret temporaries now use `SecretBuf` with a
  live drop-probe test, an oversized dividend is refused, and the modulus copy is
  fallible (`70f0621f0`). (2) Every RSA key mutation invalidates the admitted
  cache; three defects were fixed, including a use-after-free where blindings held
  a freed Montgomery context, with a mutation control (`5ed3f63d1`). (3) The
  release gate now accepts a context only on a digest-keyed instruction-extent
  plus caller-chain witness, and a moved-context control returns `UNCLASSIFIED`
  (`8fc45870f`).

Still carried, not closed:

- external `RSA_METHOD`/`ENGINE` callbacks can mutate without bumping, recorded at
  `src/rsa/object.rs:531-540` (`RSA-CALLBACK-MUTATION`);
- `CT-ECDSA-PUBLISHED-S`;
- Miri is `NOT_RUN` for toolchain reasons (`MIRI-STORAGE`);
- full CI still fails on static gates, callback enumeration and active-stratum
  courts, so `CI-PROMOTE` stays `OPEN`;
- `main` is unchanged at `843c91c0`.

## Session 5 delta — non-ladder EC, gate re-binding, residue ranking, scalar blinding (2026-12-04)

Floor **2789 passed / 0 failed / 56 ignored**. Ledger **71 items
(DONE 42 / OPEN 21 / CLOSED 1 / NOT_RUN 4 / BLOCKED 3)**. `staging` is at
`d8e90df09`.

- **`CT-EC-NONLADDER` DONE** (`12669e4cf`). The non-ladder survey found most
  work public: `ladder_pre` takes G or the peer's public point, and wNAF is
  driven by a public generator while secret scalars take the ladder. Two were
  not: the P-384 Solinas debug-only overflow branch and assertion on a secret
  limb are gone, and ECDH's shared x is exported at the modulus' public width.
  k*G 15 contexts / 92,430 errors to 13 / 42; ECDH 46 / 92,992 to 14 / 43.
  Named residuals: scalar setup `BN_num_bits(k)`, the `ladder_post`
  canonicalising trim, the infinity checks, and custom-group wNAF.
- **`CT-GATE-REBIND` DONE** (`0c4f98f20`). An inlined top frame can now be
  re-recorded as exact text plus address plus caller chain, so the gate re-binds
  after a source change; acceptance is not loosened and the moved-context
  control still returns `UNCLASSIFIED`.
- **`CT-RESIDUE-RANKING` DONE** (`5148d8001`). Every accepted class carries a
  mechanism and an occurrence estimate. ML-KEM matrix expansion is rank 1 at
  ~59 per scalar and is public; secret EC classes run 2^-9 to 2^-255. The
  ranking is explicitly not a severity claim.
- **`CT-EC-SCALAR-BLIND` DONE** (`d8e90df09`). Fixed-width formation and swap;
  k*G 13 to 11, sign 31 to 29, ECDH 14 to 12. The input scalar's length read is
  relocated into four new contexts and needs a public-width scalar type.

## Verbatim next brief

> Resume from `docs/HANDOFF-2026-12-03-SESSION-3.md` and `docs/TODO-LEDGER.md`
> at `staging@d8e90df09` (floor 2789 passed / 0 failed / 56 ignored).
> (1) Close `CT-EC-PUBLIC-WIDTH-SCALAR`: introduce a public-width scalar type
> for the ladder input scalar, which removes the four relocated
> `add_fixed_width` length reads; re-measure P-384/P-521 k*G, sign and ECDH
> contexts and timing, and re-run PFP-11.
> (2) Close `CT-EC-LADDER-POST-TRIM`: make the shared-x storage/export
> fixed-width without the value-dependent `ladder_post` trim, or record the
> authorised-boundary argument; re-measure ECDH with the scalar and shared x
> tainted.
> (3) Close `CT-ECDSA-PUBLISHED-S` by recording the authorised-boundary argument
> for the published `s` length (or establishing value-identity with the
> authority), re-running P-384/P-521 ctgrind, PFP-11 and timing if changed.
> (4) Move the downstream L7 count toward 200 from a re-measured P1000 plane; do
> not claim 200 before the measurement. (5) Put the two owner decisions to the
> owner: whether to restore the external FRF venue or change the required-check
> configuration, and how to dispose of the genuine `xilinx-bootgen`
> `DROP_IN_FAIL` for the Phase-24 seal. Do not advance `main` and do not
> hand-write a claim while either decision is open.

## Resource rules, corrected against measurements (2026-12-04)

The blanket floor has now refused real work more than once while the actual
builds were small. Replace it with per-job floors taken from measured peaks.

| job | measured peak | cap | operative floor |
|---|---|---|---|
| debug test build, `CARGO_PROFILE_TEST_DEBUG=0` | 3.7-4.2 GiB | 4 GiB | `cap + 12 GiB` |
| debug test build, default `debug=2` | aborts on `RLIMIT_DATA` at 4 GiB | 8 GiB | `cap + 12 GiB` |
| release build, `debug=2` | 2.7-3.9 GiB | 4-8 GiB | `cap + 12 GiB` |
| P1000 downstream run | 8 GiB saturated | 8 GiB | `cap + 20 GiB`, 2 h 09 m |

Consequences that were getting lost:

* A 4 GiB court is admissible at 16 GiB available, not 24. Work was refused
  at 22 GiB that would have fit with room to spare.
* The default `debug=2` test profile aborts on `RLIMIT_DATA` at a 4 GiB
  court (`oom_kill` stays 0 -- it is not a cgroup OOM). Use
  `CARGO_PROFILE_TEST_DEBUG=0` and say so, rather than escalating the cap.
* When swap is exhausted, that is the incident, not the build. At session
  start, before attributing any failure to the code, run:
  `free -g`, `ps -eo rss,comm --sort=-rss | head`, and
  `docker stats --no-stream`. On 2026-12-04 the holder was the editor at
  8.2 GB RSS with all 45 GB of swap consumed, while the four court
  containers together held under 4 MiB.
* Record the four quantities every time: observed peak RSS, cgroup
  `memory.peak`, the cap, and host reserve.

## Next instrument change: taint the stored-length word (do this first)

The length-read class is under-counted by construction and this is now the
blocking item for it. ctgrind taints magnitude limbs, not the BigNum's
stored-length word; `normalise` derives that length by a control-flow loop,
so the length comes out **defined** and every downstream read of it —
`pad_to`, `memmove` sizes, `BN_num_bits`, slice bounds — is invisible.

Consequences already observed: `b73caaff2` removed real source-level length
reads and moved the count by exactly zero (11 / 29 / 12 before and after).
"No new contexts appeared" is therefore weaker evidence here than elsewhere,
and no item in this class may be closed on a measured basis until the
harness changes.

The change: where an input's length can be secret-derived, mark the stored
length word secret with the same `mark_secret` used on the limbs, in the
shared harness so every driver benefits.

The control that decides whether it worked is the **pre-fix** build of
`b73caaff2`: it must report the reads that commit removed. If it does not,
the taint is not reaching them and the counts mean nothing. Then re-measure
P-384 `k*G`, sign and ECDH and either close `CT-EC-PUBLIC-WIDTH-SCALAR` on a
measurement or reopen it with the contexts named.

Ledger: 75 items, DONE 43 / OPEN 22 / CLOSED 3 / NOT_RUN 4 / BLOCKED 3.

### Reuse clause tightened after incident 2026-12-04-1

Reusing a court because its declared peak is "below half of available" is
**not sufficient**. On 2026-12-04 a 4 GiB-cap court was reused repeatedly at
8-9 GiB available, the kernel's global OOM killer fired, and the editor lost
22.7 GB of anonymous RSS and its unsaved state. Every court reported
`oom 0 / oom_kill 0` — the kill was global, outside the cgroup, so cgroup
events alone will never show this.

Operative rule from now on:

* reuse only when `declared peak < 1 GiB` at `available < 14 GiB`;
* a 4 GiB-cap court needs `available >= 16 GiB`, an 8 GiB-cap court `>= 20 GiB`;
* before *every* heavy command, not once per session: `free -g`,
  `ps -eo rss,comm --sort=-rss | head -3`, and the reused court's
  `memory.events`;
* if the largest RSS process is an editor or language server, that is the
  holder to name in the receipt, and the build waits for headroom rather than
  competing with it.

Receipt: `evidence/incidents/2026-12-04-1/RECEIPT.md`.

## P0 before anything else: the internal ECDSA nonce length channel

`forensics/ct-ec-nonce-length/TRACE.md` establishes by reading that the
internally generated nonce is **normalised** after the KDF masks it, so its
stored limb count is 8 or 9 on P-521 — 8 exactly when the top nine bits are
zero, about one signature in 512. `PublicWidthScalar::from_bn` then reads
that count as its copy length, and the setup guard's `BN_num_bits(k)` scans
the same property. That is the input a Minerva-style lattice attack wants.
The authority keeps `r->top` fixed through the same masking step; this is a
port-side divergence.

Fix, in this order:

1. `ossl_bn_mask_bits_fixed_top` must store the masked magnitude at its
   pre-mask public width with `store_consttime_fixed`, not `store`.
2. Route the ladder guard's `BN_num_bits(k)` (`src/ec/mult.rs:574`) through
   `bn_num_bits_consttime`.
3. Measure with `CTGRIND_TAINT=length` on **P-521** (`k*G`, sign, ECDH)
   before and after — P-521 is the case that matters, P-384 and P-256 sit at
   2^-64.
4. Prove values unchanged: PFP-11 byte-identical including the ECDH
   leading-zero arm and caller-supplied nonce.

A caller-side post-draw widening is unsound: it would have to read the
tainted length to do it.

## Resource state and the editor cap

The editor cgroup is now capped at 20 GiB
(`app-dev.zed.Zed@<id>.service`), because 12 GiB sat at its live working set
(anon 11.3 GiB) and would have killed it. A fresh editor reaches that size
quickly, so a cap below ~16 GiB is a deadline, not a remedy. Before every
heavy command: `free -g`, top-3 by RSS, and the reused court's
`memory.events`.
