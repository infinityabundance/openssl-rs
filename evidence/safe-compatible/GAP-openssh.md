# GAP — OpenSSH 10.5p1

**Verdict: `SAFE_COMPATIBLE` NOT MET.** OpenSSH is a candidate-bound,
dynamically-executed L7 consumer of the frozen `2ec587d7` libcrypto, but its
dependency closure is not established and no applicable mechanism is
`SAFETY_DISCHARGED`.

The compatibility differential against an authority-linked OpenSSH and the
cross-implementation ECDSA/ECDH/DH witnesses **have now been run** (2026-12-01;
`openssh/DIFFERENTIAL.md`). They add compatibility and cross-implementation
correctness evidence only; they do not discharge any safety obligation and do
not change the verdict.

Identity: libcrypto `2ec587d7…` (build-id `9ec9249d…`) / libssl `adc238f3…`
(build-id `9d99245e…`); source `d44d28a8…`; executed binaries in
`openssh/linked-identity.txt`. OpenSSH links **libcrypto only** (no libssl).

## §7 / §21 criteria

| # | criterion | status | witness / reason | smallest next action |
|---|---|---|---|---|
| 1 | Build (L4) at the frozen prefix | **MET** | `/court/openssh` binary, source sha = pinned tarball | — |
| 2 | Link resolves to the frozen pair | **MET** | `openssh/linked-identity.txt` (libcrypto → prefix, no libssl) | — |
| 3 | Runs and reports the candidate | **MET** | `ssh -V` → OpenSSL 3.6.4 | — |
| 4 | Functional L7 | **MET** | `openssh/run-witness.txt`: 31 pass, 0 fail | — |
| 5 | OpenSSH regress unit suite | **MET** | `openssh/REGRESS-UNITTESTS.md`: 13 unit binaries run on each arm; 12 pass / 1 fail each; **868 tests ok** each; **0 differing outcomes**. `utf8` aborts at test #1 on **both** arms (`setlocale("en_US.UTF-8")`; image has only `C`/`C.utf8`/`POSIX`, `en_US` locale source absent) — shared environmental property, not a candidate defect | — |
| 6 | Imported-symbol inventory | **MET** | `openssh/imported-crypto-symbols.txt` (union 187; per binary 169/136/169/134/133) | — |
| 7 | Static reachability with source citations | **MET** | `openssh/static-reachability.md` | — |
| 8 | Dynamic execution witness (imported ≠ executed) | **MET** | `openssh/dynamic-reachability.md`, `openssh/call-witness/` (`BIND_NOW` ⇒ attributed `LD_PRELOAD` shim, not `LD_DEBUG`) | — |
| 9 | Dependency closure `SAFETY_DISCHARGED` (§7) | **NOT MET** | FRC-5 0/99 discharged; BN_CTX poison source-level only; see intersection below | discharge or exclude the applicable kernel sites (needs FRC-1/2/4) |
| 10 | FRC-6 candidate-bound reachability closure at `2ec587d7` | **NOT_RUN** | only historical `179 NO_PATH` at another candidate (`evidence/frc/CONSUMER-CLOSURE-REEVAL.md`) | re-run `forensics/tools/frc_consumer.py` against the `2ec587d7` DSO + these binaries |
| 11 | Unresolved dependencies accounted | **MET (accounted), NOT discharged** | enumerated below; unknown ≠ safe | — (covered by #9/#10) |
| 12 | Compatibility vs authority on exact implementation | **MET (differential)** | `openssh/DIFFERENTIAL.md` / `.json`: same `probe.sh` on authority-linked and candidate-linked OpenSSH, 31 pass / 0 fail each; normalized diff is one hunk (the library path). 28/28 cross-implementation crypto cells pass | — |
| 13a | Cross-implementation crypto: ECDSA/ECDH/DH (§8) | **MET** | ECDSA P-256/384/521 sign↔verify both directions; SPKI DER byte-identical from fixed scalars; ECDH P-256/384/521 and DH group14 shared secrets identical in 8/8 arm combinations; negative controls fire (`openssh/DIFFERENTIAL.md` §3) | — |
| 13b | Standards-vector assurance (Wycheproof/ACVP) at this DSO | **PARTIAL** | `openssh/WYCHEPROOF.md` (Wycheproof `c0cfeee0`, `testvectors_v1`): ECDSA P-256/384/521 **1,530/1,530 pass**; ECDH P-256/384/521 via `EVP_PKEY_derive` **and** `ECDH_compute_key` **5,288/5,304** scored case-runs pass; **16** differ from expected (all shared — the authority accepts identically); **1,376** `acceptable` reported, not passed; 3 compressed-point arm divergences (expected `acceptable`; unreachable via OpenSSH's uncompressed-only `get_ec`). **ACVP NOT_RUN** (no local ECDSA-sig-ver/KAS vector set); Wycheproof has no finite-field-DH corpus | obtain pinned NIST ACVP ECDSA + KAS-ECDH/DH vectors and a schema adapter, then run them at this DSO |
| 13c | Constant-time assurance for these consumer ops | **NOT_RUN** | no ctgrind/dudect run; cross-implementation agreement is not a timing result (§8/§11) | run the constant-time instrument named for the operation, on the target arch/compiler/profile, and record it |
| 14 | Three axes kept separate (§8) | **MET** | this directory separates compatibility/safety/cryptography | — |
| 15 | Nonce-inverse caller-`kinv` residual | **EXCLUDED_WITH_WITNESS** | imports no `ECDSA_do_sign*/ECDSA_sign*`; traces show no such call | — |
| 16 | Signature-serialization divergence (item 7.7) | **MET (on path, FIXED deliberate)** | ECDSA sign executes `d2i_ECDSA_SIG` (consumer) + `i2d_ECDSA_SIG` (in-process); sign/verify PASS | record the divergence in the compatibility note (§17) |

Counts: **MET 13**, **PARTIAL 1** (#13b), **NOT MET 1** (#9),
**EXCLUDED_WITH_WITNESS 1** (#15), **NOT_RUN 2** (#10, #13c).

## Obligation intersection (deduplicated mechanism → FRC obligation)

| obligation | on the demonstrated path? | deciding witness |
|---|---|---|
| nonce-inverse, **caller-supplied `kinv`** (`ECDSA_do_sign_ex`/`ECDSA_sign_ex`) | **NO** | `imported-crypto-symbols.txt` (no `ECDSA_do_sign*`/`ECDSA_sign*`); `call-witness/sign-id_ecdsa.counts.txt` (only `EVP_DigestSign`) — the provider path uses `kinv = NULL`, a different arm |
| **FRC-5** blocked kernel sites (99-site inventory; 63 `BLOCKED`; inventory candidate-bound to `2ec587d7`) | **YES** | ECDSA P-256 sign, ECDH P-256/P-384 and DH execute; the P-256 typed path routes through `mont_reduce_into`/`wide_mul_x86`, P-384 through `BN_mod_exp_mont_consttime`→`mod_exp_core_consttime_staged` (`static-reachability.md`, `evidence/frc/CONSUMER-CLOSURE-REEVAL.md` §3.2) — call sites are `BLOCKED`, 0 discharged |
| **BN_CTX poison** obligation | **mechanism YES; poison transition NO** | `call-witness/*.counts.txt`: `BN_CTX_start/get/end` executed inside libcrypto during every op; the `StartFail`/poisoned transition requires allocation-failure injection, which was **not run** |
| **signature-serialization divergence** (item 7.7, unchecked `i2d_ECDSA_SIG`) | **YES (not the refusal branch)** | `call-witness/sign-id_ecdsa.counts.txt`: `d2i_ECDSA_SIG` consumer-direct, `i2d_ECDSA_SIG` in-process; the divergence is only on encoder refusal, and valid signatures are byte-identical; sign/verify PASS |

The caller-supplied-arm exclusion is the specific, witness-backed answer the
release note asks for (`docs/CHECKPOINT.json` `release_gate_0_0_54.unblock_action`):
**no measured consumer uses `ECDSA_do_sign_ex`/`ECDSA_sign_ex`/`ECDSA_sign_setup`.**

## Differential and cross-implementation crypto (2026-12-01)

`openssh/DIFFERENTIAL.md` and `openssh/DIFFERENTIAL.json` record:

- the authority arm — same pinned tarball, same `build.sh`, linked against
  `forensics/authorities/prefix/openssl-3.6.4-production` (libcrypto
  `611e511d…`, build-id `5b4871ce…`) — built in 19 s at a 1.06 GB sampled peak
  under the 4 GiB cap, `oom_kill 0`;
- both arms' executable hashes and `ldd` resolution, and the exact commands;
- the court differential: 31 pass / 0 fail on each arm, one normalized hunk
  (library path), classification **environmental**;
- the cross-verification matrix: ECDSA P-256/384/521 both directions (with a
  negative control that a foreign key is rejected), byte-identical SPKI DER
  from fixed private values, and identical ECDH/DH shared secrets across all
  eight arm combinations.

No divergence and no defect was found. The unit did not touch `src/`.

## Regress-unit and standards vectors (2026-12-01)

`openssh/REGRESS-UNITTESTS.md` (+ `.json`, raw logs under
`openssh/regress/{candidate,authority}/`):

- the unmodified tree's `regress-unit-binaries` built or confirmed per arm
  (`make -j4`, rc 0; sampled peaks 166 MB candidate / 321 MB authority at the
  4 GiB cap); `ssh`/`sshd`/`ssh-keygen` hashes unchanged;
- 13 binaries run one per process per arm: **12 pass / 1 fail** each, **868
tests ok** each, **0 differing outcomes**; no test excluded;
- `utf8` aborts at `utf8_setlocale` on both arms — environmental (no
  `en_US.UTF-8` locale, and `/usr/share/i18n/locales/en_US` is absent), recorded
  as a shared property, not a pass and not a candidate defect.

`openssh/WYCHEPROOF.md` (+ `.json`, instrument under `openssh/wycheproof/`):

- Project Wycheproof at commit `c0cfeee0654850a5f407628a00381e6e685227cd`,
  six vector files pinned by URL and sha256 in the JSON; 4,105 distinct vectors,
  ECDH run twice (6,680 case-runs), 0 skipped;
- ECDSA via `EVP_DigestVerify` (the `sshkey.c` path) 1,530/1,530 pass;
- ECDH via `EVP_PKEY_derive` and via `ECDH_compute_key` (the `kexecdh.c` path):
  5,288/5,304 scored pass; 16 `invalid` vectors are accepted by **both** arms
  (shared properties, itemised in the receipt), 1,376 `acceptable` results
  reported and not scored;
- the only arm divergence is Wycheproof `acceptable` compressed-point vectors
  (tcId 2, all three curves, both operations): authority accepts, candidate
  rejects. OpenSSH's `get_ec()` handles only uncompressed points, so the
  divergence is outside the consumer's reachable path; it is recorded, not
  passed;
- **ACVP was not run**: no ECDSA-sig-ver / KAS vector set is present locally;
  Wycheproof has no finite-field-DH corpus. The DH group14 path therefore has
  cross-implementation agreement but no standards-vector result.

Neither instrument is safety evidence; rows #9, #10 and #13c are unchanged.

## Obligations

- **Discharged:** none newly. This batch produces evidence, not discharge.
  Compatibility evidence and cross-implementation agreement are a different
  axis from safety (§8) and do not move any mechanism toward
  `SAFETY_DISCHARGED`.
- **Retained:** FRC-5 (0/99); BN_CTX poison (source-level bounded model); the
  nonce-inverse residual (globally `PROHIBITED_OPEN`, excluded here only for the
  consumer path). Still-open vector/instrument items: **ACVP** ECDSA and
  KAS-ECDH/DH vectors, a **finite-field-DH** standards corpus, and the
  **constant-time** instruments for ECDSA/ECDH/DH (rows 13b–13c). The
  regress-unit suite (row 5) is now run and is no longer retained.
- **Retained observations (not obligations):** the 16 Wycheproof `invalid`
  ECDH vectors both arms accept (explicit-parameter keys; shared with the
  authority), and the compressed-point divergence in an `acceptable` case
  (unreachable through OpenSSH's uncompressed-only parser). Neither is a
  candidate defect and neither is a pass.
- **Newly introduced:** none in memory safety. One **evidence-identity**
  obligation is recorded (not hidden-unsafe): the consumer's executed typed
  P-256 kernels are internal to `libcrypto` and have no per-call-site consumer
  witness beyond the successful operation.
- **Hidden obligations: 0.**
