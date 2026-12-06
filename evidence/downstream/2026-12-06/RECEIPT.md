# Downstream verification — 2026-12-06 — source `f2b818834` (staging)

Purpose: after a large structural change set, check by observation that the
downstream consumers still work, because the 0.0.63 regression passed every
in-repo gate while curl's hybrid court went 0/3
(`forensics/rt-split/REGRESSION-0.0.63.md`).

## Change set being checked

On top of the published 0.0.64 candidate, `staging` accumulated:

- 32 erased pointer and callback fields restored to typed pointers across the
  shared EVP and X.509 leaves (batches A, B, C).
- The COMPUTE set routed to zero at source level (server ticket digest, SRP
  verifier).
- `OwnedBuf`, `OwnedCStr`, `SecretArray` moved to `src/owned_leaf`, now calling
  the authority-exported `CRYPTO_*` allocator symbols rather than the Rust
  module functions; the allocator seam definitions themselves did not move.
- `guard_ffi` moved to `src/ffi_guard`, with its panic counter behind
  `openssl_rs_ffi_panic_recorded@@OPENSSL_RS_INTERNAL_1.0`.
- `openssl_rs_err_set_error` and `openssl_rs_evp_pkey_q_keygen` exported in the
  internal node (both were `LOCAL`, i.e. unresolved in a two-DSO link).
- `OpenSslStack` named from the shared leaf.
- `runtime/obj_table.rs` made reproducible from `gen_nid_table.py` (verified
  zero semantic divergence before regenerating).

## Results (observed, not inferred)

| suite | command | result |
|---|---|---|
| Phase-2 ABI/platform courts | `python3 forensics/tools/phase2_courts.py` | **PASS 11/11**, `all_pass=True` |
| curl hybrid functional | `sh /work/court/curl-hybrid/hybrid_probe.sh` | **PASS**, `SUMMARY failures=0`; X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and the negative refusal control all PASS |
| OpenSSH functional | `sh /work/courts/phase17/downstream/openssh/probe.sh` | **PASS (31/31, 16/16)**, `31 pass, 0 fail`, `concurrent_logins=16/16` |

`phase2_courts.py` returns 0 unconditionally, so the exit code is not the
verdict; the judgement is the observed `all_pass=True`.

The curl `16/16 concurrent HTTP successes` figure recorded for 0.0.64 comes
from a different invocation than `hybrid_probe.sh` and is **NOT_RUN** here. The
hybrid suite issues one request per group (3 requests, `curl_exit=0
http_code=200` each) and reports no concurrent-HTTP count.

## Environmental note

A first attempt at the OpenSSH court was `NOT_RUN`: the probe aborted at section
6 because the rebound prefix `/court/openssh/openssh-10.5p1/` no longer existed
in the court container (the container had been up 40 hours). The consumer was
rebuilt with `courts/phase17/downstream/openssh/build.sh` — source tree and
tarball were both absent, so the script fetched `openssh-10.5p1.tar.gz`,
verified its sha256, and configured `--with-ssl-dir` at the current candidate
install prefix. All OpenSSH binaries link against
`.../lib/libcrypto.so.3` from that prefix. The court then passed. The earlier
`NOT_RUN` is preserved here rather than overwritten by the later pass.

## What this does and does not establish

Establishes: the current tree builds, links, and runs these consumer
configurations with the observed results, including the hybrid post-quantum
groups and the negative refusal control.

Does not establish: any `SAFE_COMPATIBLE` graduation, whole-library
constant-time or parity claims, independent reproduction on a separate host, or
anything about consumers not named above. OpenSSH and curl are rebound to this
tree's build, not to the published 0.0.64 artefact, whose digests differ.

## Resource discipline

Host `available` was 20 GiB immediately before each heavy command; cap
`min(4g, available-8g)` = 4 GiB (`OPENSSL_RS_COURT_MEM`/`_MEMSWAP` exported);
one heavy command at a time; the running court was reused, never duplicated.
