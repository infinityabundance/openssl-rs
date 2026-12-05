# Handoff — 2026-12-01, context rotation

Written **before** the limit, not after a failure. A dispatch from the
previous thread failed with
`maximum context length is 1048576 tokens, however you requested 1577607`,
so that thread cannot start new work. Resume here.

Machine state: `docs/CHECKPOINT.json` (parses; `source_commit`,
`next_task`, `state_census`, `split_surface`, `bridge_soundness`).
This file is the prose half, per `AGENTS.md` §25.5.

## Source identity

| | |
|---|---|
| `staging` HEAD | `b587a5704` |
| `main` HEAD | `843c91c09` (untouched this session; gate red) |
| published | `openssl-rs 0.0.54` — a **development snapshot carrying a measured candidate**, permanently; do not upgrade that label |
| library tests | **2682 passed / 0 failed / 56 ignored** |
| frozen pairs | `2ec587d7`/`adc238f3` (older, keep its evidence), `8f61f271`/`2829b9f4` (at `f9c722d39`), **`7f8821ce`/`774e912d` (at `5aea05098`, current)** |
| probe-only DSOs, untracked | `artifacts/install-b3…`, `install-240aa41-b3968391`, `install-3ddeb977…`, `install-64e8a439…` |

Everything below is pushed. Nothing is merged to `main`.

## Closed this session — do not reopen

- **Consumers bound**: `evidence/safe-compatible/` — four-column witnesses
  (imported / linked / static / executed) for OpenSSH and curl.
  OpenSSH: court 31/31, authority differential 31/31 with one diff hunk
  (the `ldd` path), cross-implementation crypto 28/28, regress units 868
  with zero differing outcomes, Wycheproof ECDSA 1530/1530 and ECDH
  5288/5304 with all 16 failures shared with the authority.
- **`x509::v3_asid` UB removed** (`aa9498acb`): `verify_cb.unwrap_unchecked`
  on a callback an application may clear mid-walk. The authority has the
  same UB at `v3_asid.c:708`; not reproduced.
- **Two TLS divergences fixed** (`9df025985`): `SSL_CTX_set_cipher_list`
  now raises `0xa0000b9` on a non-match and stays silent on a NULL stack;
  an early `Certificate` is an unexpected-message protocol violation with
  alert 10, not `WANT_READ`.
- **ec back inside its shipped bound** (`9425a140f`): 1721 → **1674**,
  `extern_c_fns` 547 → 545, 47 sites removed across eleven mechanisms.
  The bound was **not** moved.
- **Runtime state, two families at the root** (`df7c6387e`, `a9010ac71`):
  one allocator table, one init/`stopped` state, one default lib ctx
  (DRBG primary + provider store). Cross-DSO foreign frees 36 → 0;
  post-cleanup re-init matches the authority.
- **Bridge hardened** (`9ec3e0415`): `dlopen(RTLD_NOLOAD)` sibling, same-address
  provenance, layout witness, fail-closed poison, compile-time
  `offset_of(lock) == 0`. The old "exact `repr(C)` layout" claim was false
  (`comp_methods` 144 vs 304).
- **Bridge ownership transitions adjudicated** (`b587a5704`): partial
  triple resolution was a **reproduced** defect (`free(): invalid
  pointer`, exit 134). Now one `AllocatorRouting`, all-or-nothing, once,
  monotone, independent of the layout witness.
- **CI quarantine** (`f9c722d39`): `docs/CI-QUARANTINE.json`, 12 → 10
  entries, item **and** signature matching, stale entries block,
  15 tests. Two entries were *removed* rather than re-signed.
- **Courts recovered by re-execution, not by editing records**: phase 6
  `RT-LIBCTX`, phase 14 `RT-SSL-OBJECT`, phase 21, phase 18
  `HOSTILE-BOUNDARY-REGISTER`, phase 20 `RT-CUSTODIAN-MATURITY`,
  `RT-CUSTODIAN-RESIDUALS`, `CUSTODIAN-BOUNDARY-REGISTER` all pass.
- **Census** (`6bb345baf`): 552 production state carriers — 46 bridged,
  10 unreachable, **488 duplicated**, 8 unknown. Bridging cannot finish.
- **Split surface** (`28170f76d`): 510 distinct items, 0 unresolved,
  0 collisions; 299 already exported, 161 exportable, 40 opaque handles,
  10 generic/trait. Intra-SSL graph is one 27-file SCC.
- **Link-line split disproved by measurement**: without `--whole-archive`
  and with `-lcrypto`, 5,898 crypto definitions still arrive from 18 of
  60 archive members.

## Open, with the exact blocker

| item | blocker |
|---|---|
| `RT-SUBSTITUTION-WITNESS` | corpus `link.detail` is an `ldd` measurement of six programs against `install-2ec587d7`; needs a Phase-17 re-run at the current pair |
| `RT-RECEIPT-CLOSURE` | FRF compiler absent from this venue; claim still records `0.0.46` |
| Phase 25 | multi-program rebuilds + Miri exceed the 900 s bound |
| Phase 12 re-admission | needs a HEAD `clippy-*.jsonl` and the OpenSSH 9.9p1 `ssh` artifact |
| FRC-1 1.11–1.21 | production-width REDC congruence; needs an integer/`Z/2⁶⁴` proof assistant |
| FRC-4 3.1/3.2/3.4/3.6 | no translation-validation prover in the venue |
| FRC-5 | **0/99 discharged**; 1,155 unresolved register targets; 129 `UNIDENTIFIED` dispatches; 2 `mont_mul_cios_into` sites with no FRC item |
| nonce-inverse | `PROHIBITED_OPEN`; needs the Design A/B/C decision |
| MUST_RE-RUN | ctgrind, KEYCLASS, relational traces, full allocation sweep, valgrind arm at the current pair |
| PFP-97 / PFP-101 | 19,445 exposure sites / 42 remaining shared load failures |
| GAP-curl | blocked on the archive split and on libssl being its own evidence subject |
| GAP-openssh | FRC-6 per-site `NO_PATH`, ACVP vectors, constant-time |

## Next task — verbatim brief

> Classify the SSL tree's external surface against the **authority's**
> ABI. A drop-in `libcrypto.so.3` must keep exactly the authority's export
> set, so `libssl` may only import what the authority exports — ideally
> only the **561 symbols the authority's libssl imports**. Re-classify
> `evidence/safe-compatible/SPLIT-SURFACE.json` (510 items, currently
> classified against *our* exports) into three groups:
> **E** exported C symbol (sub-split: also imported by the authority's
> libssl, i.e. the 561, or exported-but-not-imported); **R** internal Rust
> API with an exported C equivalent (name the entry point for each);
> **N** no exported equivalent (code must live inside libssl; say whether
> it is self-contained or reaches crypto state, which would make it a
> blocker). Then check **ex_data exposure** across the consumer corpus:
> grep the recipes for `CRYPTO_get_ex_new_index`, `*_get_ex_new_index`,
> `*_set_ex_data`, `*_get_ex_data`, checking **nginx and HAProxy first**
> because they attach per-connection data; report which families can
> actually trip the duplicated ex_data registry, with file:line. Then
> produce a corpus-exposure ranking of the census's duplicated families.
> Finally add a **known-divergence** entry to the release notes: the
> bridge does not honour a third-party `CRYPTO_malloc` shim where OpenSSL
> does (jemalloc wrappers, leak checkers, sanitizer shims), interim until
> the split. Read-only with respect to `src/`; ship the script so the
> output regenerates identically; update `docs/CHECKPOINT.json`.

## Process rules that cost time here — do not relearn them

- **Backticks in `git commit -m` break the shell.** Two commits had to be
  re-made because of it. Write commit messages with no backticks, or use
  `-F`.
- `git add -A` will pick up multi-hundred-MB untracked `artifacts/install-*`
  directories. Add explicit paths, or exclude them.
- The gate's `run_courts.py` without `--phase` re-runs phase 2 via
  `build_phase2.sh` and rewrites tracked evidence; use `--phase` for
  subsets and say `NOT_RUN` for what you did not run.
- A stale *generated* record is not a passing court: re-execute, then
  regenerate. A stale *authored* register is a finding, and rebaselining
  it without citing the commit that changed the fact is forbidden.
- Root-owned `court/*` subdirectories from privileged containers block the
  courts; clear with
  `docker run --rm -v /home/user/openssl-rs:/w busybox:latest rm -rf /w/court/<name>`.
- `env CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0` must be on the
  `docker exec` line itself, not a parent shell.
- Test floor is now **2682/0/56**. The debug test profile needs the reduced
  profile; `debug=2` OOMs against a 4 GiB `RLIMIT_DATA`.
- Miri is installed into the court's nightly toolchain (container state,
  not repo state).
