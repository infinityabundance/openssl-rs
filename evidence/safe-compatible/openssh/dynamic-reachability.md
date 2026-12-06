# OpenSSH 10.5p1 — dynamic execution witness

The accepted functional witness is the clean probe run (no instrumentation):
`run-witness.txt` — **SUMMARY: 31 pass, 0 fail**, exit 0, 4 s wall.

## Method: why not `LD_DEBUG`

`readelf -d` reports `BIND_NOW` (full RELRO) for `ssh`, `sshd`, `ssh-keygen`,
`ssh-agent`, `ssh-add` (`linked-identity.txt`). With `BIND_NOW`, the loader
resolves every PLT entry at startup, so `LD_DEBUG=bindings` logs load-time
relocations, **not executed calls**. It is therefore not used as OpenSSH
execution evidence. (curl is `BIND_NOW: no`; `LD_DEBUG` is valid there.)

The court image ships no `gdb`/`valgrind`/`ltrace`/`perf`. The witness is an
`LD_PRELOAD` logging shim, `tools/sc_trace.c` (shim sha256
`57acc707692075002d2a627c75bd596f79a7ae57d48378865da4e1051c3244c5`): each wrapper
logs `SCALL <name> from=<caller module>` (via `dladdr` on the return address) and
forwards to `dlsym(RTLD_NEXT, …)`. The module attribution matters because
`LD_PRELOAD` interposes libcrypto-internal PLT calls as well as consumer calls;
`from=consumer:*` is a consumer-direct call, `from=lib:libcrypto.so.3` is an
in-process call made inside the frozen DSO.

> A full-probe run with the shim preloaded into `sshd` was **discarded**: it
> changed behaviour (22 pass / 9 fail) because the shim propagated into the
> server. The kex witnesses below preload **only the client**, against a
> normally-started local `sshd`.

## Observed calls (attributed)

Counts are in `call-witness/<op>.counts.txt`; small raw traces are
`call-witness/<op>.raw.txt`.

| operation | rc | consumer-direct (`from=consumer:*`) | in-process libcrypto (`from=lib:libcrypto.so.3`) |
|---|---|---|---|
| `ssh-keygen -Y sign` Ed25519 key | 0 | `EVP_DigestSignInit`, `EVP_DigestSign`, `RAND_status` | — |
| `ssh-keygen -Y sign` RSA key | 0 | `EVP_DigestSignInit`, `EVP_DigestSign`, `RAND_status` | `BN_CTX_start/get/end`, `BN_mod_exp_mont_consttime` |
| `ssh-keygen -Y sign` ECDSA key | 0 | `EVP_DigestSignInit`, `EVP_DigestSign`, `d2i_ECDSA_SIG`, `EC_KEY_new_by_curve_name`, `RAND_status` | `BN_CTX_start/get/end`, `i2d_ECDSA_SIG` |
| `ssh-keygen -t ecdsa` keygen | 0 | `EC_KEY_new_by_curve_name`, `RAND_status` | `BN_CTX_*`, `i2d_ECDSA_SIG` |
| `ssh-keygen -t rsa` keygen | 0 | `RAND_status` | `BN_CTX_*` (heavy) |
| `ssh -o KexAlgorithms=ecdh-sha2-nistp256` | 0 | `ECDH_compute_key`, `EC_KEY_new_by_curve_name`, `EC_KEY_generate_key`, `EVP_DigestSign*`, `EVP_DigestVerify*`, `RAND_status` | `BN_CTX_*` |
| `… ecdh-sha2-nistp384` | 0 | same as P-256 | `BN_CTX_*` + `BN_mod_exp_mont_consttime` (generic BIGNUM path) |
| `… diffie-hellman-group14-sha256` | 0 | `DH_compute_key`, `EVP_DigestSign*`, `EVP_DigestVerify*`, `RAND_status` | `BN_CTX_*` |
| `… diffie-hellman-group16-sha512` | 0 | `DH_compute_key`, `EVP_DigestSign*`, `EVP_DigestVerify*`, `RAND_status` | `BN_CTX_*` |

Kex witnesses ran against the clean probe tree; only the client was preloaded,
the server was an ordinary candidate-linked `sshd` (`/court/openssh/probe/sshd_config`).

## Consequences for the obligations

- **ECDSA signing is executed** (`EVP_DigestSign` from the consumer) and the
  **signature-serialisation mechanism is executed in-process**
  (`d2i_ECDSA_SIG` consumer-direct, `i2d_ECDSA_SIG` inside libcrypto) — the
  item-7.7 divergence surface is on the executed path.
- **ECDH and finite-field DH are executed** (`ECDH_compute_key`,
  `DH_compute_key` consumer-direct, rc=0). P-384 ECDH additionally executes
  `BN_mod_exp_mont_consttime` (generic BIGNUM), consistent with the typed
  P-256-only admission documented in `evidence/frc/CONSUMER-CLOSURE-REEVAL.md` §3.2.
- **BN_CTX is executed**, but only the clean `start → get → end` transitions.
  The **poison transition is not exercised**: no allocation-failure injection
  was run, so `StartFail`/poisoned state is `NOT_RUN` at consumer level (the
  source-level bounded model in `evidence/frc/BNCTX-POISON-MODEL.md` is the only
  evidence for it).
- **No `ECDSA_do_sign*` call appears** in any trace (the shim would log it); it
  is also not imported. The caller-supplied-`kinv` arm is not executed.
- **`RAND_bytes` was not called** in these operations (`RAND_status` only);
  execution of `RAND_bytes` on other paths is `NOT_RUN` here.
