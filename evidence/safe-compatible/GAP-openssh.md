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
| 5 | OpenSSH regress unit suite | **NOT_RUN** | not re-run this batch; historical 12 pass / 1 fail (`utf8`, locale-environmental, shared with authority) at this identity (`courts/phase17/downstream/openssh/result.json`) | run `regress_unit.sh` bounded and record the locale failure as environmental |
| 6 | Imported-symbol inventory | **MET** | `openssh/imported-crypto-symbols.txt` (union 187; per binary 169/136/169/134/133) | — |
| 7 | Static reachability with source citations | **MET** | `openssh/static-reachability.md` | — |
| 8 | Dynamic execution witness (imported ≠ executed) | **MET** | `openssh/dynamic-reachability.md`, `openssh/call-witness/` (`BIND_NOW` ⇒ attributed `LD_PRELOAD` shim, not `LD_DEBUG`) | — |
| 9 | Dependency closure `SAFETY_DISCHARGED` (§7) | **NOT MET** | FRC-5 0/99 discharged; BN_CTX poison source-level only; see intersection below | discharge or exclude the applicable kernel sites (needs FRC-1/2/4) |
| 10 | FRC-6 candidate-bound reachability closure at `2ec587d7` | **NOT_RUN** | only historical `179 NO_PATH` at another candidate (`evidence/frc/CONSUMER-CLOSURE-REEVAL.md`) | re-run `forensics/tools/frc_consumer.py` against the `2ec587d7` DSO + these binaries |
| 11 | Unresolved dependencies accounted | **MET (accounted), NOT discharged** | enumerated below; unknown ≠ safe | — (covered by #9/#10) |
| 12 | Compatibility vs authority on exact implementation | **MET (differential)** | `openssh/DIFFERENTIAL.md` / `.json`: same `probe.sh` on authority-linked and candidate-linked OpenSSH, 31 pass / 0 fail each; normalized diff is one hunk (the library path). 28/28 cross-implementation crypto cells pass | — |
| 13a | Cross-implementation crypto: ECDSA/ECDH/DH (§8) | **MET** | ECDSA P-256/384/521 sign↔verify both directions; SPKI DER byte-identical from fixed scalars; ECDH P-256/384/521 and DH group14 shared secrets identical in 8/8 arm combinations; negative controls fire (`openssh/DIFFERENTIAL.md` §3) | — |
| 13b | Standards-vector assurance (Wycheproof/ACVP) at this DSO | **NOT_RUN** | no Wycheproof/ACVP vector run for ECDSA/ECDH/DH at `2ec587d7` | run the applicable vectors at this DSO and record coverage/limits |
| 13c | Constant-time assurance for these consumer ops | **NOT_RUN** | no ctgrind/dudect run; cross-implementation agreement is not a timing result (§8/§11) | run the constant-time instrument named for the operation, on the target arch/compiler/profile, and record it |
| 14 | Three axes kept separate (§8) | **MET** | this directory separates compatibility/safety/cryptography | — |
| 15 | Nonce-inverse caller-`kinv` residual | **EXCLUDED_WITH_WITNESS** | imports no `ECDSA_do_sign*/ECDSA_sign*`; traces show no such call | — |
| 16 | Signature-serialization divergence (item 7.7) | **MET (on path, FIXED deliberate)** | ECDSA sign executes `d2i_ECDSA_SIG` (consumer) + `i2d_ECDSA_SIG` (in-process); sign/verify PASS | record the divergence in the compatibility note (§17) |

Counts: **MET 12**, **NOT MET 1** (#9), **EXCLUDED_WITH_WITNESS 1** (#15),
**NOT_RUN 4** (#5, #10, #13b, #13c).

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

## Obligations

- **Discharged:** none newly. This batch produces evidence, not discharge.
  Compatibility evidence and cross-implementation agreement are a different
  axis from safety (§8) and do not move any mechanism toward
  `SAFETY_DISCHARGED`.
- **Retained:** FRC-5 (0/99); BN_CTX poison (source-level bounded model); the
  nonce-inverse residual (globally `PROHIBITED_OPEN`, excluded here only for the
  consumer path). Added retained items: Wycheproof/ACVP vectors and
  constant-time instruments for ECDSA/ECDH/DH (rows 13b/13c), and the
  regress-unit suite (row 5).
- **Newly introduced:** none in memory safety. One **evidence-identity**
  obligation is recorded (not hidden-unsafe): the consumer's executed typed
  P-256 kernels are internal to `libcrypto` and have no per-call-site consumer
  witness beyond the successful operation.
- **Hidden obligations: 0.**
