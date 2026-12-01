# SAFE_COMPATIBLE gap summary — OpenSSH 10.5p1 and curl 8.22.0

**Both consumers: `SAFE_COMPATIBLE` NOT MET.** This batch advances them from
"L7-functional at a historical identity" to candidate-bound, adjudicable gap
statements against the frozen pair. No consumer graduates; no mechanism is
newly discharged.

Frozen pair (verified by `sha256sum` + `readelf -n` on the install prefix):
libcrypto `2ec587d7…` build-id `9ec9249d…`; libssl `adc238f3…` build-id
`9d99245e…`. Authority `openssl-rt-3.6.4-r2`.

## Court re-runs (this batch, frozen prefix)

| consumer | command | wall | exit | result |
|---|---|---|---|---|
| OpenSSH | `probe.sh` | 4 s | 0 | `SUMMARY: 31 pass, 0 fail` |
| curl | `live_tls_probe.sh` | 2 s | 0 | `http_code=200 verify=0`; neg `exit=60 verify=20`; `16/16` |

`run_all.sh` was not used (it rewrites all six programs' records); the
per-program probes are the pinned L7 drivers.

## Criteria counts

| consumer | MET | NOT MET | EXCLUDED_WITH_WITNESS | NOT_RUN |
|---|---:|---:|---:|---:|
| OpenSSH | 10 | 1 | 1 | 4 |
| curl | 9 | 2 | 3 | 3 |

(The OpenSSH `NOT_RUN` set is #5 regress-unit, #10 FRC-6, #12 differential, #13
crypto assurance, plus #11 accounted; curl's is #10, #12, #13.)

## Reachability — four separate columns

`I` imported, `L` linked to the frozen pair, `S` statically reachable from
consumer source, `D` dynamically executed (witness type noted). These are never
collapsed; `D` is never inferred from `S`.

### OpenSSH (links libcrypto only)

| mechanism | I | L | S | D (witness) |
|---|:-:|:-:|:-:|---|
| ECDSA P-256/384/521 sign+verify | ✓ | ✓ | ✓ | ✓ consumer `EVP_DigestSign*`/`EVP_DigestVerify*` (SCALL) |
| ECDSA sig (de)serialisation `d2i/i2d_ECDSA_SIG` | ✓ | ✓ | ✓ | ✓ `d2i` consumer-direct, `i2d` in-process (SCALL) |
| ECDH P-256/P-384 | ✓ | ✓ | ✓ | ✓ `ECDH_compute_key` consumer-direct, rc=0 |
| finite-field DH + BN modexp | ✓ | ✓ | ✓ | ✓ `DH_compute_key` consumer-direct; `BN_mod_exp_mont_consttime` in-process |
| BN_CTX | ✓ | ✓ | ✓ | ✓ `BN_CTX_start/get/end` in-process; **poison transition NOT_RUN** |
| RAND | ✓ | ✓ | ✓ | `RAND_status` ✓; `RAND_bytes` **not executed** in traced ops |
| AES-GCM/CTR, ChaCha20-Poly1305 | ✓ | ✓ | ✓ | ✓ forced-matrix probe PASS |
| RSA sign/keygen | ✓ | ✓ | ✓ | ✓ `EVP_DigestSign` + in-process modexp |
| Ed25519 | ✓ | ✓ | ✓ | ✓ consumer `EVP_DigestSign` |
| nonce-inverse caller `kinv` | ✗ | — | ✗ | ✗ |

### curl (links libssl + libcrypto; libssl embeds crypto)

| mechanism | I | L | S | D (witness) |
|---|:-:|:-:|:-:|---|
| TLS 1.3 handshake / record | ✓ | ✓ | ✓ | ✓ `curl→libssl` 33 bindings; **primitives run in libssl's embedded copy** |
| X.509 chain verification | ✓ | ✓ | ✓ | verification inside libssl copy; `curl→libcrypto X509_*` is cert-display/CA-load |
| CA store loading | ✓ | ✓ | ✓ | ✓ `curl→libcrypto` `X509_STORE_load_*` |
| RAND | ✓ | ✓ | ✓ | ✗ (`RAND_bytes` not bound; only `RAND_status`) |
| SHA-256 / SHA-512-256 | ✓ | ✓ | ✓ | ✗ (not bound on a plain GET) |
| session (de)serialisation | ✓ | ✓ | ✓ | ✗ (no session resume) |
| ECDSA / BN_CTX / caller-`kinv` | ✗ | — | ✗ | ✗ |

## Obligation intersection (deduplicated mechanism × open FRC obligation)

| obligation | OpenSSH | curl | witness |
|---|---|---|---|
| nonce-inverse, caller-supplied `kinv` | **NO (excluded)** | **NO (excluded)** | neither imports `ECDSA_do_sign*/ECDSA_sign*` |
| FRC-5 blocked kernel sites (99-site inventory, 63 `BLOCKED`) | **YES** — on the executed path, not discharged | **identity gap** — executes inside libssl's embedded copy, FRC-5 bound to the DSO | `dynamic-reachability.md` of each; `evidence/frc5/*`, `evidence/frc/FRC5-RESOLVER.md` |
| BN_CTX poison | **mechanism YES, poison transition NOT_RUN** | **NO (excluded)** | SCALL `BN_CTX_*` for OpenSSH; no `BN_CTX` import for curl |
| signature-serialization divergence (item 7.7) | **YES on path, FIXED deliberate** | **NO (excluded)** | ECDSA sign executes `d2i`/`i2d_ECDSA_SIG`; curl imports neither |

> **Candidate-binding caveat.** The 99-site / 63-`BLOCKED` FRC-5 inventory is
> derived at candidate `642d3e74…` (`evidence/frc/closure-reeval/CALL-SITES-642d3e74.json`),
> not at `2ec587d7`. No `2ec587d7`-bound call-site inventory exists. The
> intersection above is therefore mechanism-level, not artifact-identity-level;
> producing the `2ec587d7`-bound inventory is part of the next action.

The release note's open nonce question is answered for the measured consumers:
**no measured consumer uses `ECDSA_do_sign_ex`/`ECDSA_sign_ex`/`ECDSA_sign_setup`**
(the `kinv` arm is a different operand class; the provider uses `kinv = NULL`).

## Top unmet criteria and the smallest next action

**OpenSSH**
1. **§7 closure (`SAFETY_DISCHARGED`)** — FRC-5 0/99, and the executed P-256/DH/
   modexp kernel sites are `BLOCKED`. *Smallest:* bind the kernel call sites
   reachable from `EVP_DigestSign`/`ECDH_compute_key`/`DH_compute_key` at
   `2ec587d7` with per-site witnesses, then mark each `DISCHARGED` or `EXCLUDED`
   (gated on FRC-1/2/4).
2. **FRC-6 candidate-bound closure** — only historical `179 NO_PATH`. *Smallest:*
   re-run `forensics/tools/frc_consumer.py` against the `2ec587d7` DSO and these
   binaries.
3. **Compatibility differential / crypto assurance** — `NOT_RUN`. *Smallest:* run
   the same probe against an authority-linked OpenSSH and diff; run the
   ECDSA/ECDH/DH vectors at this DSO.

**curl**
1. **Executed-library identity (whole-archive)** — handshake/verification run
   libssl's embedded copy, not `2ec587d7`. *Smallest:* bind `libssl.so.3`
   `adc238f3`'s embedded copy as its own evidence subject (FRC-5/FRC-6 on that
   copy), or relink libssl to import crypto and re-freeze the pair.
2. **§7 closure** — the executed primitives (inside the copy) are not discharged.
   *Smallest:* discharge/exclude those kernel sites.
3. **FRC-6 for the 33 libssl imports** — historical 60 `UNRESOLVED`. *Smallest:*
   re-run `frc_consumer.py` against the frozen pair and resolve the libssl
   imports.

## Phase 17 corpus / atlas

**Unchanged.** `courts/phase17/downstream/{openssh,curl}/result.json` and
`forensics/atlas/downstream-corpus.json` still bind to
`install-2ec587d7-adc238f3` and candidate `0.0.54`; re-running the driver would
regenerate all six programs and rewrite history. No `record.py`/`build_corpus.py`
was run.

## Obligations

- **Discharged:** 0 (this batch is evidence, not promotion).
- **Retained:** FRC-5 (0/99); BN_CTX poison (DSO-level, source model); nonce-inverse
  (global `PROHIBITED_OPEN`, excluded for these consumers only);
  signature-serialization divergence (FIXED deliberate, §17).
- **Newly introduced:** the libssl embedded-copy **evidence-identity** obligation
  for curl (not a memory-safety assumption).
- **Hidden memory-safety obligations: 0.**
