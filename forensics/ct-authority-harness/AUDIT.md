# Audit: authority-side taint harnesses and the claims that rested on them

Date: 2026-12-05. Source under audit: `staging` @ `426d442e0`.
Standing contract: `AGENTS.md` §§8 (three evidence axes), 11 (instruments are
not interchangeable), 16 (negative controls), 18 (verification schedule).
Companion receipt: `forensics/ct-authority-harness/README.md` (the repair at
`80ebd9ec8`). This document is the inventory and disposition, not a new claim of
constant time.

The repair at `80ebd9ec8` is taken as given: before it, the authority half of
`ct_rsa.c` tainted through this crate's `struct bn_mirror { char pad[8]; BN_ULONG
*d; int top; }`. On the pinned 3.6.4 authority that reads `d` from the packed
`top|dmax<<32` word and `top` from `neg`, so `top` was `0`, no limb was marked,
and every authority run reported `0 errors from 0 contexts`. Those runs cannot
support any authority-side statement.

## 1. Harness inventory

Search terms: `bn_mirror`, `struct bignum`, `VALGRIND_MAKE_MEM_UNDEFINED/DEFINED`,
`mark_secret`, hard-coded offsets/padding, `mincore`, and every `*.c` under
`courts/**/timing/` and `forensics/ct-*`. `docker/` contains no harness (no `*.c`,
no matching token). Verdicts below are about the *marking* harness only; a
statistical or differential harness is listed because it was found, and marked
out of scope rather than silently omitted.

| path | what it taints | layout: assumed or detected | foreign (authority) binary? | positive control | verdict |
|---|---|---|---|---|---|
| `courts/phase18/timing/ct_rsa.c` | RSA private-op key BIGNUMs `d,dmp1,dmq1,p,q` (`VALGRIND_MAKE_MEM_UNDEFINED` on `d[0..top)`) | **detected**: two-limb probe, candidate pointer admitted only if pointer-shaped, `mincore`-mapped and dereferencing to the probe limbs; offsets cached and printed | **yes** (documented authority run, `README.md` "Reproduction") | `cmpnaive` must fire; `cmpcmp` must stay silent | **layout-detected** |
| `courts/phase18/timing/ct_bn.c` | BN exponent/operand limbs via `struct bn_mirror { char pad[8]; BN_ULONG *d; int top; }`; `d@+8`, `top@+16`; `mark_whole_secret` also taints the length word at `+16` | **assumed** — source comment: "verified from the candidate disassembly" | **no** in-tree authority run; every script links it to the candidate DSO (`run_ctrsa.sh:72`, `run_ctgrind.sh:65`). If ever linked to the authority it is **VOID** | `cmpnaive`/`cmpcmp` | **layout-assumed** (VOID on authority; crate-only) |
| `courts/phase18/timing/ecdsa_ct.c` | the 32-byte message digest `g_msg` (taints the derived nonce by data flow) | n/a — no struct introspection | yes, layout-independent | `cmpnaive`/`cmpcmp` | **layout-independent** |
| `courts/phase18/timing/ecdsa_nonce_ct.c` + `nonce_taint_shim.c` | the bytes returned by `RAND_bytes`/`RAND_priv_bytes`, via an `LD_PRELOAD` interposer | n/a — no struct introspection | yes, layout-independent | `cmpnaive`/`cmpcmp` | **layout-independent** |
| `courts/phase18/timing/fixtures/timecop/zz-leaky-control/verify.c` (with `poison.h`) | SUPERCOP input via `poison()` (`VALGRIND_MAKE_MEM_UNDEFINED`) | n/a | SUPERCOP-only, not an OpenSSL binary | the file **is** the leaky canary | **layout-independent** |
| `courts/phase18/timing/dudect_bn.c`, `ecdsa_dudect.c` | no Valgrind marking; statistical classes | n/a | may run against either via `dlopen` | two contrasting classes | not a taint harness (dudect) |
| `forensics/haz15/haz15_harness.c` | no marking; `dlopen` differential of BN results | n/a | yes | none (differential) | not a taint harness |
| `forensics/ct-release-gate/mmapshift.c`, `forensics/ct-rsa-crt/raw-admission/crt_admission_diff.c` | no marking | n/a | yes | n/a | not taint harnesses |

Two consequences follow. (a) The only **foreign-binary taint** harness in the
tree is `ct_rsa.c`, and it is now layout-detected. (b) `ct_bn.c` remains
layout-assumed but has no foreign-binary run; its hard-coded `+8`/`+16` offsets
are a latent repetition of the same defect, not a current authority result.

## 2. Claims that assert authority behaviour, and their disposition

Dispositions: **STANDS** (does not rest on the void harness — e.g. cites
authority source or the repaired binary), **VOID** (rests on the old harness),
**SUPERSEDED** (already corrected, with where).

| # | file:line | wording (abridged) | harness / basis | disposition |
|---|---|---|---|---|
| 1 | `forensics/ct-residue-ranking/RANKING.md:74-87` | authority `noncrt` **2** / `noncrt_blind` **3** contexts at `bn_correct_top`/`bn2binpad` | repaired `ct_rsa.c`, `raw/auth.noncrt{.repaired}.log` | **STANDS** |
| 2 | `forensics/ct-residue-ranking/RANKING.md:109-113` | `authority-variable-on-the-same-secret-derived-top; same-function counterpart not observed` | repaired binary + A.4 | **STANDS** |
| 3 | `forensics/ct-residue-ranking/RANKING.md:95-96,113` | earlier "variable-time on secret exponent bits" and `matches-authority-variable-time` | old source-only verdict; old `ct_rsa.c` produced 0 contexts | **SUPERSEDED** (correction text in A.4/A.5; `80ebd9ec8`) |
| 4 | `forensics/ct-rsa-blinding/README.md:89-95` | "Does the authority also branch there? … the authority does **not** branch" | crate transcription note (`src/bn/blinding.rs:486-493`), **not** a context count | **STANDS** |
| 5 | `forensics/ct-rsa-blinding/README.md:136-137` | "the authority comparison is the crate's transcription note, not an authority run" | explicit disclaimer | **STANDS** |
| 6 | `forensics/ct-rsa-blinding/README.md:297-307` | authority `noncrt`/`noncrt_blind` **2/3** contexts, crate **9/11** | repaired harness | **STANDS** |
| 7 | `forensics/ct-authority-harness/README.md:61-73` | before/after table: old `0/0` (void) → `2`/`3` | repaired harness; old column labelled void | **STANDS** |
| 8 | `docs/TODO-LEDGER.md:52` (CT-RSA-BLINDING-INVERT, residual) | "all current blind-only contexts `matches-authority-variable-time`" | old source-only verdict | **SUPERSEDED** — stale; dated correction appended in place |
| 9 | `docs/TODO-LEDGER.md:54` (CT-RSA-NONCRT-BLIND-RESIDUE) | "Verdict for all 8: `matches-authority-variable-time` … `BN_mod_exp_mont` branches on secret exponent bits" | old source reading | **SUPERSEDED** inside the cell; the exponent-window sub-claim is **contradicted** by the repaired binary (`BN_FLG_CONSTTIME`, `rsa_ossl.c:404`) |
| 10 | `docs/TODO-LEDGER.json:677` (same item) | same sentence | same | **SUPERSEDED** inside the cell |
| 11 | `forensics/ct-ecdsa-fixedtop/RECEIPT.md:38` | "the two residual contexts are the authority's own final boundary" | in-crate debug test binary; source `ecdsa_ossl.c` | **STANDS** |
| 12 | `forensics/ct-t8-fixed-width/RECEIPT.md:64` | `sign_ex` 2 contexts, "the authority's own boundary" | in-crate binary; source | **STANDS** |
| 13 | `forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md:80` | remaining contexts "the authority's own" | source | **STANDS** |
| 14 | `forensics/ct-rsa-crt/RECEIPT.md:73,168,365` | "authority differential", 161/161 | `pfp5_diff` C-ABI transcript, **not** ctgrind | **STANDS** |

Tally: **STANDS 10, SUPERSEDED 4, VOID-uncorrected 0.** The pre-repair authority
logs (`raw/auth.noncrt.log`, `raw/auth.noncrt_blind.log`) are `0 errors from 0
contexts`; they were already recorded as `NOT_RUN`/unusable at `6dbc5fc63`
(`RANKING.md` A.4 of that commit), so no committed claim treats them as positive
evidence. The one claim that *asserted* authority behaviour from the old reading
is the `matches-authority-variable-time` verdict plus the exponent-window source
reading; it is now contradicted, not merely unverified, and is superseded in
items 3, 8, 9, 10.

No claim in items 1–14 could be re-run and failed; the directly applicable case
(`noncrt`, `noncrt_blind`) was re-run with the repaired harness in `80ebd9ec8`
and its logs are committed, so no new court was needed for this audit.

## 3. Corrections applied by this audit (2026-12-05)

Historical text is preserved; each change appends a dated correction, it does not
rewrite the original sentence.

| file:line | change |
|---|---|
| `docs/TODO-LEDGER.md:52` | appended a **Correction 2026-12-05** to CT-RSA-BLINDING-INVERT's residual: the `matches-authority-variable-time` string is source-only and superseded by `RANKING.md` A.5; points to this file |
| `docs/TODO-LEDGER.json` (CT-RSA-BLINDING-INVERT `next`) | same correction appended to the JSON string |
| `docs/TODO-LEDGER.md` / `.json` | new OPEN item `CT-AUTHORITY-LAYOUT-PROBE-SOUNDNESS` (§4) |
| `docs/TODO-LEDGER.md` header / `.json.summary` | recount 84 → 85 items, OPEN 19 → 20 |

The items already corrected before this audit (RANKING A.4/A.5 at `80ebd9ec8`;
CT-RSA-NONCRT-BLIND-RESIDUE and CT-AUTHORITY-TAINT-HARNESS) are left as they are.

## 4. Detector soundness — the `mincore` probe is not a proof of a valid object

`detect_bn_layout()` (`courts/phase18/timing/ct_rsa.c:107-207`) admits a candidate
limb pointer when the header word looks like a pointer, `mincore` reports every
page of the range mapped, and the first two `BN_ULONG`s there equal the two-limb
probe. The reviewer's objection is correct and is recorded, not answered:

- `mincore` answers "is this page mapped", **not** "is this address a live
  `BN_ULONG[2]` object with read permission". It reports mapped pages regardless
  of protection, so a `PROT_NONE` page would pass the probe and fault on the
  dereference. It also says nothing about the object's extent: `p[0]`/`p[1]`
  could lie inside the page but beyond the actual allocation.

Assessment against the two real layouts:

| layout | header read at offset 0 | header read at offset 8 | why no false positive occurs here |
|---|---|---|---|
| authority `struct bignum_st { BN_ULONG *d; int top; int dmax; int neg; int flags; }` (`bn_local.h:240-251`, 24 B) | real `d`; probe limbs match | packed `top|dmax<<32` = `0x3_0000_0002` for the 2-limb probe | rejected before `mincore`: bit 1 is set, so the 8-byte alignment test fails |
| crate `BigNum { Vec<Limb> d; neg; flags }` (`src/bn/bignum.rs:91-99`; detected `d=+8`, `top=+16`, `dmax=+20`) | `Vec` capacity word, a small integer | real `d`; probe limbs match | offset-0 word is below `0x10000` and rejected |

So for these two implementations the *empirical* detection is correct and the
documented offsets (`README.md:29-30`) are right. It is nevertheless **not
sound**: it is a heuristic over memory that happens to be mapped, and nothing in
the type system, the ABI or `mincore` establishes that the word is the limb
pointer. A third implementation, a different allocator layout, or a header word
that aliases a mapped `PROT_NONE`/foreign page could pass. This harness must not
be described as a general BIGNUM-layout oracle.

**Obligation (OPEN, ledger `CT-AUTHORITY-LAYOUT-PROBE-SOUNDNESS`).** Replace
runtime probing with per-implementation adapters compiled against verified layout
information — the authority adapter against the pinned `crypto/bn/bn_local.h`,
the crate adapter against `BigNum` — so each adapter's offsets are fixed by the
type it was built for, not discovered from memory. Each adapter carries a
mandatory **positive control that exercises the BIGNUM marking path**, not only
`cmpnaive` (see §5). Until then, the detector is correct for the two audited
layouts but unproven in general.

## 5. Does the positive control exercise the same path?

`do_cmpnaive()` (`ct_rsa.c:552-580`) allocates its own `a`/`b`, marks `a`
undefined with `VALGRIND_MAKE_MEM_UNDEFINED`, and branches on `a[i] != b[i]`.

- **Same mechanism:** it uses the same Valgrind client request that
  `mark_secret` uses, and memcheck reports a conditional jump on undefined data.
  It therefore proves the *instrument* fires in the authority process.
- **Different path:** it never creates or reads a `BIGNUM`; it does not call
  `detect_bn_layout`, `top_of`, `limbs_of` or `mark_secret`. A wrong-but-mapped
  pointer would make `mark_secret` taint foreign memory while `cmpnaive` still
  fired. It is a control of Valgrind, not a control of the layout-dependent
  marking path.

The layout path is guarded separately — `detect_bn_layout` aborts if no layout is
found, `top_of` aborts when `top <= 0` for a non-zero `BN_num_bits`, and `main`
aborts when taint was requested but `g_marked_limbs == 0` (`ct_rsa.c:192-196,
232-237, 671-672`). Those guards prevent *marking nothing*; they do not prove
that the *correct* object was marked. The audit therefore does **not** treat
`cmpnaive` as evidence for the BIGNUM adapter; §4's obligation requires a
marking-path positive control.

## 6. What was and was not done

- No court was run for this audit: the applicable case was already re-run with the
  repaired harness at `80ebd9ec8` (`raw/auth.noncrt.repaired.log`,
  `raw/auth.noncrt_blind.repaired.log`), and the `cmpnaive`/`cmpcmp` logs are
  committed. Host `available` was 30 GiB; no build, no court, no OOM.
- Nothing in `docker/` was edited (out of scope). `ct_release_gate.py` and its
  witnesses were not modified.
- A context count remains a memcheck observation on one binary and one taint
  model; it is not statistical timing evidence and not a constant-time proof
  (AGENTS.md §§8, 11). The repaired authority run observes limb contents only,
  so absence of a context at the `top`-metadata branches is **not** a
  constant-time claim.
