# GAP — curl 8.22.0

**Verdict: `SAFE_COMPATIBLE` NOT MET.** curl is a candidate-bound, dynamically
executed L7 TLS client, but (a) its dependency closure is not established, no
applicable mechanism is `SAFETY_DISCHARGED`, and (b) an **executed-library
identity gap**: the handshake and certificate-verification primitives execute
`libssl.so.3`'s *embedded* crypto copy, not the frozen `libcrypto.so.3` DSO.

Identity: libcrypto `2ec587d7…` (build-id `9ec9249d…`) / libssl `adc238f3…`
(build-id `9d99245e…`); source `d54dd598…`; executed binary `946e17ac…`
(`curl/linked-identity.txt`). curl links and imports **both** libs.

## §7 / §21 criteria

| # | criterion | status | witness / reason | smallest next action |
|---|---|---|---|---|
| 1 | Build (L4) at the frozen prefix | **MET** | `/court/curl` binary, source sha = pinned tarball | — |
| 2 | Link resolves to the frozen pair | **MET** | `curl/linked-identity.txt` (libssl + libcrypto → prefix) | — |
| 3 | Runs and reports the candidate | **MET** | `curl -V` → OpenSSL 3.6.4 | — |
| 4 | Functional L7 | **MET** | `curl/run-witness.txt`: HTTP 200, verify 0; negative CA exit 60/20; 16/16 | — |
| 5 | Imported-symbol inventory | **MET** | `curl/imported-crypto-symbols.txt` (242 crypto symbols) | — |
| 6 | Static reachability with source citations | **MET** | `curl/static-reachability.md` | — |
| 7 | Dynamic execution witness | **MET** | `curl/dynamic-reachability.md` (`BIND_NOW: no`, `LD_DEBUG` valid) | — |
| 8 | Executed-library identity of the primitives | **NOT MET** | libssl embeds crypto/X509/EVP; `libssl→libcrypto` = 5 non-primitive symbols; handshake/verify do not execute `2ec587d7` | bind the embedded copy as an evidence subject (its own FRC-5/FRC-6), or relink libssl to import crypto and re-freeze the pair |
| 9 | Dependency closure `SAFETY_DISCHARGED` (§7) | **NOT MET** | no applicable mechanism discharged; see intersection | discharge/exclude the executed kernel sites (inside libssl's copy) |
| 10 | FRC-6 candidate-bound closure at `2ec587d7` incl. libssl imports | **NOT_RUN** | historical `167 NO_PATH + 60 UNRESOLVED` at another candidate (`evidence/frc/CONSUMER-CLOSURE-REEVAL.md`); the 60 unresolved are exactly the libssl symbols | re-run `frc_consumer.py` against the frozen pair; resolve the 33 libssl imports |
| 11 | Unresolved dependencies accounted | **MET (accounted), NOT resolved** | enumerated below | — (covered by #8/#9/#10) |
| 12 | Compatibility vs authority on exact implementation | **NOT_RUN (differential)** | functional replay only; no authority-linked curl differential at the pair | replay the same fetch/differential against an authority-linked curl |
| 13 | Cryptographic assurance axis (§8/§11) | **NOT_RUN** | no ACVP/Wycheproof/constant-time run for this pair | run the TLS 1.3 / X25519 / AES-GCM vectors at this pair |
| 14 | Three axes kept separate (§8) | **MET** | this directory separates them | — |
| 15 | Nonce-inverse caller-`kinv` residual | **EXCLUDED_WITH_WITNESS** | curl imports no `ECDSA*`/`EC_KEY*` and has no signing call site | — |
| 16 | BN_CTX poison obligation | **EXCLUDED_WITH_WITNESS** | curl imports no `BN_CTX_*` (handshake BN_CTX runs inside libssl's copy, not the DSO) | — |
| 17 | Signature-serialization divergence (item 7.7) | **EXCLUDED_WITH_WITNESS** | no `i2d/d2i_ECDSA_SIG` import (only `i2d_X509_PUBKEY`, `i2d_SSL_SESSION`) | — |

Counts: **MET 9**, **NOT MET 2** (#8, #9), **EXCLUDED_WITH_WITNESS 3**
(#15, #16, #17), **NOT_RUN 3** (#10, #12, #13).

## Obligation intersection

| obligation | on the demonstrated path? | deciding witness |
|---|---|---|
| nonce-inverse caller-supplied `kinv` | **NO** | `imported-crypto-symbols.txt`: no `ECDSA*`/`EC_KEY*`/signing import; `curl/static-reachability.md` |
| **FRC-5** blocked kernel sites | **on the executed path, but inside libssl's embedded copy** | `curl/dynamic-reachability.md`: `libssl→libcrypto` = 5 non-primitive symbols; the FRC-5 inventory is bound to a libcrypto DSO and does not describe libssl's copy |
| **BN_CTX poison** obligation | **NO (for this DSO)** | curl imports no `BN_CTX_*`; any BN_CTX in the handshake runs in libssl's copy |
| **signature-serialization divergence** | **NO** | no ECDSA signature encoder imported or bound |

## The whole-archive identity gap (carry forward)

`libssl.so.3` (`adc238f3`) has zero undefined `EVP_/BN_/EC_/RSA/AES_/RAND_/X509/
BIO_/SSL_` symbols; its crypto is an embedded static copy from the same source
archive (`d6b0c395`). So the **compatibility** axis is tested against the pair,
but the **safety** axis evidence (`2ec587d7` DSO: ctgrind, allocation-failure,
relational-address, FRC-5) does not cover the code the handshake actually runs.
This is not a new divergence — it is the recorded whole-archive divergence
(`evidence/frc4/l7-2ec587d7/RECEIPT.json`) — but it is now an explicit
`SAFE_COMPATIBLE` blocker for curl.

## Obligations

- **Discharged:** none newly.
- **Retained:** FRC-5 (0/99); BN_CTX poison (DSO-level); nonce-inverse
  (globally `PROHIBITED_OPEN`, excluded for curl).
- **Newly introduced:** the **libssl embedded-copy evidence-identity obligation**
  (not a memory-safety hidden assumption, but a subject-binding gap). It must be
  resolved before any curl `SAFE_COMPATIBLE` claim.
- **Hidden memory-safety obligations: 0.**
