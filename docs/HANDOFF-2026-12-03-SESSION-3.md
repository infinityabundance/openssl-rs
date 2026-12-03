# HANDOFF — 2026-12-03 — session 3

Resume from this file. Do not re-derive what is recorded here.

## Source identity

- `staging` HEAD at the end of this session: see the commit that adds this
  file. Working tree clean apart from untracked derived outputs
  (`artifacts/install-*`, `evidence/build-window-2026-12-02/gate-out/`).
- Library test floor: **2743 passed / 0 failed / 56 ignored**.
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

0a. **`F-CT-RSA-CRT-RECOMB` (next thread's first task).** The RSA CRT
   recombination at `src/rsa/ossl.rs:2580-2602` uses variable-time
   `BN_sub`/`BN_add`/`BN_mod_add`/`BN_mul` on private `m1,r1,p,q,iqmp`
   instead of the authority's `BN_mod_sub_fixed_top`, and `normalise`
   then carries the secret length into `memmove`/`memset` lengths and
   `finish_grow` sizes. Six classes are classified SECRET_DEPENDENT in
   `forensics/ct-rsa-crt/RECEIPT.md` §8, with addresses. Make the
   recombination fixed-width, prove per-class contexts fall at one digest,
   keep 161/161 authority lines, and add a `crt_dec` mode driving
   `RSA_private_decrypt` (where the result is secret plaintext).
   Verbatim brief is already in `docs/TODO-LEDGER.md` next-action column.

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
> `cargo test --lib -- --test-threads=4` at a floor of 2735 passed / 0 failed
> / 56 ignored, in an 8 GiB court with `available >= 28 GiB`. Do not advance
> `main`: its two required checks are blocked by the absent FRF venue and by
> the genuine `xilinx-bootgen` finding, both documented above.
