# GAP — OpenSSH 10.5p1

**Verdict: `SAFE_COMPATIBLE` NOT MET.** OpenSSH is a candidate-bound,
dynamically-executed L7 consumer of the frozen `2ec587d7` libcrypto, but its
dependency closure is not established and no applicable mechanism is
`SAFETY_DISCHARGED`.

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
| 12 | Compatibility vs authority on exact implementation | **NOT_RUN (differential)** | functional replay only; no authority-linked OpenSSH differential at `2ec587d7` | run the same probe against an authority-linked OpenSSH and diff transcripts |
| 13 | Cryptographic assurance axis (§8/§11) | **NOT_RUN** | no Wycheproof/ACVP/constant-time run for these consumer ops at `2ec587d7` | run the applicable ECDSA/ECDH/DH vectors at this DSO |
| 14 | Three axes kept separate (§8) | **MET** | this directory separates compatibility/safety/cryptography | — |
| 15 | Nonce-inverse caller-`kinv` residual | **EXCLUDED_WITH_WITNESS** | imports no `ECDSA_do_sign*/ECDSA_sign*`; traces show no such call | — |
| 16 | Signature-serialization divergence (item 7.7) | **MET (on path, FIXED deliberate)** | ECDSA sign executes `d2i_ECDSA_SIG` (consumer) + `i2d_ECDSA_SIG` (in-process); sign/verify PASS | record the divergence in the compatibility note (§17) |

Counts: **MET 10**, **NOT MET 1** (#9), **EXCLUDED_WITH_WITNESS 1** (#15),
**NOT_RUN 4** (#5, #10, #12, #13).

## Obligation intersection (deduplicated mechanism → FRC obligation)

| obligation | on the demonstrated path? | deciding witness |
|---|---|---|
| nonce-inverse, **caller-supplied `kinv`** (`ECDSA_do_sign_ex`/`ECDSA_sign_ex`) | **NO** | `imported-crypto-symbols.txt` (no `ECDSA_do_sign*`/`ECDSA_sign*`); `call-witness/sign-id_ecdsa.counts.txt` (only `EVP_DigestSign`) — the provider path uses `kinv = NULL`, a different arm |
| **FRC-5** blocked kernel sites (99-site inventory; 63 `BLOCKED`; inventory bound to `642d3e74`, not `2ec587d7`) | **YES** | ECDSA P-256 sign, ECDH P-256/P-384 and DH execute; the P-256 typed path routes through `mont_reduce_into`/`wide_mul_x86`, P-384 through `BN_mod_exp_mont_consttime`→`mod_exp_core_consttime_staged` (`static-reachability.md`, `evidence/frc/CONSUMER-CLOSURE-REEVAL.md` §3.2) — call sites are `BLOCKED`, 0 discharged |
| **BN_CTX poison** obligation | **mechanism YES; poison transition NO** | `call-witness/*.counts.txt`: `BN_CTX_start/get/end` executed inside libcrypto during every op; the `StartFail`/poisoned transition requires allocation-failure injection, which was **not run** |
| **signature-serialization divergence** (item 7.7, unchecked `i2d_ECDSA_SIG`) | **YES (not the refusal branch)** | `call-witness/sign-id_ecdsa.counts.txt`: `d2i_ECDSA_SIG` consumer-direct, `i2d_ECDSA_SIG` in-process; the divergence is only on encoder refusal, and valid signatures are byte-identical; sign/verify PASS |

The caller-supplied-arm exclusion is the specific, witness-backed answer the
release note asks for (`docs/CHECKPOINT.json` `release_gate_0_0_54.unblock_action`):
**no measured consumer uses `ECDSA_do_sign_ex`/`ECDSA_sign_ex`/`ECDSA_sign_setup`.**

## Obligations

- **Discharged:** none newly. This batch produces evidence, not discharge.
- **Retained:** FRC-5 (0/99); BN_CTX poison (source-level bounded model); the
  nonce-inverse residual (globally `PROHIBITED_OPEN`, excluded here only for the
  consumer path).
- **Newly introduced:** none in memory safety. One **evidence-identity**
  obligation is recorded (not hidden-unsafe): the consumer's executed typed
  P-256 kernels are internal to `libcrypto` and have no per-call-site consumer
  witness beyond the successful operation.
- **Hidden obligations: 0.**
