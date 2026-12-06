# openssl-rs 0.0.64 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-05 on branch `release/0.0.64`, cut from
`staging` HEAD `4d59a6a84`. The frozen source candidate `S` is the version-bump
commit the orchestrator creates on top of that base; this preparing agent did
not commit, push, tag or publish (`AGENTS.md` §22). The evidence commit `E` —
this document, the witness append in `forensics/tools/ct_release_gate.py`, the
six rebind edits in `forensics/rt-split/*.c`, the witness/downstream logs under
`evidence/release-0.0.64/`, and `evidence/release-0.0.64/runtime-witnesses/` —
names that same `S` and the artefact digests measured from the tree. Those
evidence-layer edits do not participate in the crate build, so the measured DSO
pair remains the pair built from `S`.

## Identity

| | |
|---|---|
| Version | `0.0.64` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `release/0.0.64`, cut from `staging` HEAD `4d59a6a84` |
| Base commit | `4d59a6a84b09f3fad0ce8aa2bed2caa7cb139e36` |
| Previous release | `v0.0.63` at `663c9515a` — **superseded** (see below) |
| Frozen source candidate `S` | `936ef604e8d5034c317ab526e737ddce939fd6f0` (version bump) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | `openssl-rs-court` (build, package, tests, witnesses, downstream) and `openssl-rs-court-58-tools` (valgrind CT gate); each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4`, `CARGO_PROFILE_TEST_DEBUG=0` |

`Cargo.toml` (line 35) and `Cargo.lock` (line 114) moved `0.0.63 -> 0.0.64`.
No source constant asserts the version; the bump is the only build-relevant
delta from the base, so it changes the DSO digests.

## Why 0.0.63 is superseded

`0.0.63` **is published**, and it **regresses libssl certificate
verification**. In the curl-hybrid court it scores **0/3** hybrid groups: the
handshake reaches the intended `NamedGroup`, but verification fails with
`X509_V_ERR_CA_MD_TOO_WEAK` (verify result **68**), while the same generated CA
and leaf verify `OK` with the candidate's own `openssl verify` and passed at
`0.0.62`. The regression is located in the libssl verification path used by
curl.

The bisect and mechanism are recorded in
`forensics/rt-split/REGRESSION-0.0.63.md`: the first bad commit is
`d46ea0151` ("rt-split: bridge initialization…"), which routed libssl's
exported `OPENSSL_init_crypto` to libcrypto and starved libssl's per-DSO
`OBJ_NAME` digest registry. The **fix** is `4d59a6a84` — the routed path runs
the registration-only side effects (`local_registration`) before forwarding, so
libssl's digest registry is populated without giving libssl init state.
`0.0.64` carries that fix. **Do not publish `0.0.63` further; `0.0.64`
supersedes it.**

### Commits in `663c9515a..HEAD` (cited by id)

| Commit | Change |
|---|---|
| `00cae2a1d06c79da8fd5e0618e7212ed4aebd679` | `downstream: 0.0.63 regresses curl verification, and it is published` |
| `4d59a6a84b09f3fad0ce8aa2bed2caa7cb139e36` | `rt-split: run local registrations when init is bridged` (the fix) |

## Distribution pair and six digests

Built at this tree with `forensics/tools/build_phase2.sh` (Phase-2 ABI courts
`all_pass=True`, **11/11**); the canary is built by
`forensics/mlkem-ct/build_canary.sh ci memory` inside the CT gate and re-built
by `ci_ct_release_gate.sh`. The pair was built **after** the version bump.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061` |
| `artifacts/phase2/libssl.so.3` | `4978ccf4159c0ab164c0f34ec7c33b79abb8369e07b7369569cda8ef2dd25db7` |
| `artifacts/phase2/install/lib/libcrypto.a` | `6559b0caaee2b20203d738496e4898d8092589cd4bf3b1b69911b35752eede83` |
| `artifacts/phase2/install/lib/libssl.a` | `060e9a5c2d6d6f36b447aa290ae9d8e1092bf31e36b018f5600d1bff27ed6a5d` |
| `artifacts/phase2/legacy.so` | `4f2ed63fb9d4d6fb79a93266fee209512cf5c8158900a819e319248288f14391` |
| memory-borne canary (`build_canary.sh ci memory`) | `10bf1d1ba473fc7bbadea29faa505c2b7e97c1075acd1a276b5493177c0076b1` |

## Court and memory record (§24.4)

`free -g` measured **33 GiB available** before every heavy command, so
`cap = min(4g, available - 8g)` was **4 GiB** on every run. Both courts were
capped at **4 GiB** memory and **4 GiB** memory-swap, with `RLIMIT_DATA`
**4 GiB**. One heavy command ran at a time.

- **Main court:** `memory.max` **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B**, `oom 0`, `oom_kill 0` (`max` reclaim events 399039).
- **Tools court:** `memory.max` **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B**, `oom 0`, `oom_kill 0` (`max` reclaim events 118533).
- **Host reserve:** 33 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures are the bound.

No `RLIMIT_DATA` abort and no OOM kill occurred.

## Witness delta and constant-time artefact gate

The pre-bind gate at identity **`81eb6d94fa07ea06`** returned exit **3
UNCLASSIFIED** (fail-closed): the new `libcrypto` digest had no recorded witness
table. Retained under `court/tmp/ct-release-gate/runs/81eb6d94fa07ea06/`. The
delta was printed **before** appending, against the `0.0.63` table
`evidence/release-0.0.63/witnesses-9cc4bf0a5ee9dcfe.json` (42 records):

```
witness delta: 42 now, 42 in the baseline
  unchanged: 1
  added:     0
  removed:   0
  chains:    13 (caller chain changed -- review these)
  moved:     13 (address ranges shifted -- expected on a new build)
```

**0 added, 0 removed, address moves only.** All thirteen `CHAIN` entries carry
unchanged frame names and order; only the address ranges shift. No category
change occurred, so the STOP condition was not triggered.

- **Witnesses appended, data only.** The 42 subject-plus-canary records
  (`dso_sha256 = 6efce37e…` for the 39 subject records, `10bf1d1b…` for the 3
  canary records) were inserted into `ct_release_gate.py` `WITNESSES`:
  **168 insertions, 0 deletions**, no logic change.
- **Final result: PASS, exit 0.** Gate identity **`f11e56d124fdaadc`**, matrix
  **13/13**, **0 carrier, 0 recombination, 0 unclassified**, canary fired. Full
  table in `evidence/release-0.0.64/gate-post-bind-console.log` and
  `evidence/release-0.0.64/ct-gate-report.json`.

Controls at `f11e56d124fdaadc`: `control-bn-cmpcmp` PASS (silent, 0);
`control-bn-cmpnaive` **FIRED** (1); `control-length-taint` PASS (fires, 5);
`control-recomb` **SILENT** (1 non-recombination); `control-canary-B` **FIRED**
(5 contexts, 2 carrier, 2 decap). Residue is reported and is not certified
clean.

## Downstream courts (release check)

The new pair was installed into both consumer prefixes
(`court/curl-hybrid/install/lib`, `court/openssh-release/install/lib`), and both
consumer binaries were unchanged. This court is a **release check** because it
caught the `0.0.63` regression.

### curl hybrid — PASS (3/3)

`forensics/downstream/curl-hybrid/hybrid_probe.sh`; log
`evidence/release-0.0.64/downstream/curl-hybrid.log`.

| group | curl exit | ssl_verify | HTTP | result |
|---|---|---|---|---|
| X25519MLKEM768 | 0 | 0 | 200 | PASS |
| SecP256r1MLKEM768 | 0 | 0 | 200 | PASS |
| SecP384r1MLKEM1024 | 0 | 0 | 200 | PASS |

Refusal control: **PASS** — `neg_curl_exit=35`, `neg_body_bytes=0`.
`SUMMARY failures=0`. The `0.0.63` verify failure (exit 60 / verify 68) is gone.

### OpenSSH — PASS (31/31, 16/16)

`courts/phase17/downstream/openssh/probe.sh` against the rebound prefix; log
`evidence/release-0.0.64/downstream/openssh-cand.log`.

- **31 pass / 0 fail**; **16/16** concurrent logins.
- Default negotiated kex **`mlkem768x25519-sha256`**.
- `sshd` links `libcrypto.so.3` from the rebound prefix (no libssl).

## Runtime witnesses at the released digests

The six witnesses requested for this release were **re-run against this pair**.
Every `st_value` offset and digest header in `forensics/rt-split/` was re-read
from `libcrypto.so.3 6efce37e…` / `libssl.so.3 4978ccf4…` and updated before
compilation. All programs exited **0**; raw outputs are under
`evidence/release-0.0.64/runtime-witnesses/` (runner:
`runtime-witnesses/run-witnesses.sh`, console `runtime-witnesses/console.log`).

| State class | Witness | Verdict at `6efce37e` / `4978ccf4` |
|---|---|---|
| OBJ/NID | `obj-witness` | **SHARED** — OID `1.3.6.1.4.1.99999.1` created via libcrypto returns NID 1501 and is seen by libssl's LOCAL lookup (1501); `OBJ_new_nid` 1502 via libcrypto then 1503 via libssl LOCAL (successor). |
| RNG/DRBG | `rng-witness` | **SHARED** — `default_ctx_equal=1 primary_equal=1 public_equal=1 private_equal=1 status_agree=1`. |
| init/thread | `init-thread-witness` | **SHARED / no re-init after cleanup** — `GOT[ASYNC→init]` LOCAL on both sides; after libssl's LOCAL `ASYNC_init_thread` both copies report the same thread-event register pointer; after `OPENSSL_cleanup`, `OPENSSL_init_crypto=0`, `OPENSSL_init_ssl=0`, libssl LOCAL init=0; libssl `BASE_INITED` stays 0 (the live state is libcrypto's). |
| provider | `provider-witness` | **SHARED** — `default_ctx_equal=1 store_equal=1 store_null_equal=1`; `second_load_same_object=1`. |
| interposition | `interposition-probe` | **SHARED survives `LD_PRELOAD`** — under the shim `dlsym(RTLD_DEFAULT,"CRYPTO_malloc") ≠` libcrypto-own (`interposed`), yet `triple all-sibling=1`, libssl LOCAL `CRYPTO_malloc` routes to the recorder (shim not entered for the sibling call), and `queue shared=1`. Control mode shares too. |
| allocator | `allocator-witness` | **SHARED (conditional)** — default and install: cross-free routes to the same table, `is_shared()=1`; install wrapper fires through libssl LOCAL (`wrapper malloc fired=1`, `cross free … fired=1`). The libssl static hook-slot storage still reads 0/nil (a dead duplicate) while the effective shared branch is on. |

Not covered by these witnesses: fork behaviour and provider-thread-stop
ordering (see non-claims).

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit **0**, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2817 passed, 0 failed, 56 ignored**, 129.30 s |
| `cargo clippy --all-targets -- -D warnings` | exit **0**, clean |
| `cargo package --no-verify --allow-dirty` | exit **0** |
| extracted `.crate`: `cargo test --lib --no-run` | **exit 0** (test binary built) |
| `python3 forensics/tools/docs_consistency.py` | exit **0** (log `evidence/release-0.0.64/docs-consistency.log`) |

Floor `2817` is met exactly (56 ignored, no newly ignored tests). The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Packaging

`cargo package --no-verify --allow-dirty` (exit 0; `--no-verify` because the
extracted-crate build re-proves the archive, `--allow-dirty` only because the
version bump and evidence are intentionally left uncommitted).

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.64.crate` |
| Size | **10,338,626 B = 9.86 MiB** (under the 10 MiB / 10,485,760 B cap) |
| SHA-256 | `c98676650e5ab6797d2095ad4e8657b7550426a02f67346b2bc1339ca026ca86` |
| Files | 1324 |

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate-064/openssl-rs-0.0.64` (container-local, outside `/work`) and
`cargo test --lib --no-run` built the test binary: **exit 0**. The packaged
suite has fewer tests than the in-repo 2817 because the
`ossl_rs_authority_vectors` CFG excludes the authority source tree, exactly as
documented in `build.rs`.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**; it is a development
  snapshot and is **not published**;
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no exact authority parity**: the export set is the authority symbol set
  **plus four declared internal symbols** (`openssl_rs_thread_local_get_ex`,
  `openssl_rs_thread_local_set_ex`, `openssl_rs_thread_event_key`,
  `openssl_rs_thread_event_register`, all `@@OPENSSL_3.0.0`), so exact authority
  symbol parity is not claimed;
- no memory-safety, downstream or cryptographic parity claim, and no FIPS
  validation.

Specific to this release:

- The CT gate's context counts are **ctgrind context counts, not statistical
  timing evidence** and not a proof of constant time (`AGENTS.md` §5, §8, §11).
- The four added symbols are **declared internal exports**, not authority
  exports; their presence is a divergence from the authority's dynamic symbol
  table.
- The runtime witnesses do **not** cover fork behaviour or provider-thread-stop
  ordering.
- The `0.0.63` regression and its bisect are recorded in
  `forensics/rt-split/REGRESSION-0.0.63.md`; this document carries the fix and
  its downstream evidence, but does not re-derive the bisect.
- dudect, BINSEC and physical channels remain `NOT_RUN`.

## Publish hand-off

The preparing agent did not commit, push, tag or publish. Publication requires
committing the release inputs and evidence; do not publish from this working
tree.

```sh
# 1. Restore build-generated outputs (not release inputs).
git checkout -- artifacts/phase2
# 2. Commit the release inputs and evidence.
git add Cargo.toml Cargo.lock forensics/tools/ct_release_gate.py \
        forensics/rt-split/obj-witness.c forensics/rt-split/rng-witness.c \
        forensics/rt-split/init-thread-witness.c forensics/rt-split/provider-witness.c \
        forensics/rt-split/interposition-probe.c forensics/rt-split/allocator-witness.c \
        docs/RELEASE-0.0.64-CANDIDATE.md evidence/release-0.0.64
git commit -m "release: 0.0.64 development snapshot"
git tag -a v0.0.64 -m "openssl-rs 0.0.64 (development snapshot)"
git push origin release/0.0.64
git push origin v0.0.64
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report.
