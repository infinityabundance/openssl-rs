# FRC-6 execution witness — candidate `2ec587d7-adc238f3`

Status: **EXECUTED traces recorded for the kernels that ran.** This closes the
`EXECUTED: ABSENT` gap in `WITNESSES-2ec587d7.json` and
`WITNESSES-libssl-adc238f3.json` for the kernels actually observed to execute,
with the digest of the loaded DSOs and the consumer binaries bound to the trace.
The per-site static result (`NO_PATH`) is **retained unchanged** for all 187
(OpenSSH) and 33 (curl) imported-symbol sites: a higher-level hit is **not**
used to convert a site to `EXECUTED`.

Machine-readable record: `evidence/frc6/executed-2ec587d7.json`.

## Method — why this observes execution, not static reachability

Instrument: **valgrind callgrind 3.19.0** (dynamic binary instrumentation),
run inside the court container `openssl-rs-execwitness`
(`openssl-rs-court-tools:1`, cap 4g). Memory cap before every heavy command:
`available ≥ 14 GiB`, `cap = min(4g, available − 8g) = 4g`, floor 2g met.

Callgrind instruments every executed instruction and symbolises the frozen DSO's
`.symtab` (which retains the non-exported Rust kernels). A reported kernel
`fn=` block with non-zero Ir, or a `calls=` call-arc into it, is therefore an
**executed** machine-code observation. This is categorically different from the
static resolver, which can only report `NO_PATH` (a static direct-call graph).
`LD_PRELOAD` (the earlier OpenSSH witness) cannot see these kernels because they
are non-exported and not interposable; callgrind can, because it uses the symbol
table and full code instrumentation.

Callers are read from callgrind call arcs (per-arc counts). The "nearest
exported entry" is derived by walking caller arcs up to an exported `dynsym`
symbol. Where a kernel is multi-rooted (e.g. a one-time precomputed-table build
vs. the signing path) the record keeps the full reachable exported set rather
than collapsing it to one heuristic root.

**Canary (must-not-fire).** On every workload, `Camellia_encrypt`,
`IDEA_encrypt`, and `DES_encrypt1` produced **zero** frames and **zero** call
arcs, although they are present and exported in the same DSO. The instrument
therefore *can* report absence. Positive control that the same detection path
fires when code executes: exported entries are observed executing
(`EVP_DigestSignFinal`, `EC_POINT_mul`, `DH_compute_key`, `BN_mod_exp_mont`,
`BN_mod_mul_montgomery`, `SSL_do_handshake`) and `AES_encrypt` fired in the
P-256 sign pilot (DRBG path).

## Identity (verified before running)

Consumer binaries (hashes match `evidence/safe-compatible/{openssh,curl}/linked-identity.txt`):

| binary | sha256 | build-id |
|---|---|---|
| `ssh` | `ab8a6b41…c71cb7c1` | `155b789d…` |
| `ssh-keygen` | `401cbccf…44936a85d1` | `fb98f8a3…` |
| `sshd` | `15de9603…f97ad6` | `f4d6d8e8…` |
| `curl` (8.22.0) | `946e17ac…7803aa1e2` | `ad3fd75a…` |

The `install/bin` copies in `/court/openssh` are a **different build** and were
**not** used; only the source-tree binaries whose hashes match the identity
ledger were run.

Frozen DSOs:

| DSO | sha256 | build-id |
|---|---|---|
| `libcrypto.so.3` | `2ec587d7…38a933bb` | `9ec9249d…` |
| `libssl.so.3` | `adc238f3…873028ac` | `9d99245e…` |

Both binaries and DSOs are the frozen pair; the consumer processes resolved
`libcrypto`/`libssl` from `/work/artifacts/install-2ec587d7-adc238f3/lib` via
their own `RUNPATH` (confirmed with `ldd`).

## Workloads run (consumer process under callgrind)

OpenSSH 10.5p1 (`ssh-keygen` / `ssh`), libcrypto.so.3:

| workload | command (abridged) | rc | note |
|---|---|---|---|
| ECDSA P-256 sign | `ssh-keygen -Y sign -f id_ecdsa -n file msg` | 0 | |
| ECDSA P-256 verify | `ssh-keygen -Y verify … -s msg.sig < msg` | 0 | `Good "file" signature … ECDSA` |
| ECDSA P-384 sign | `ssh-keygen -Y sign -f id_ecdsa384 …` | 0 | |
| ECDSA P-384 verify | `ssh-keygen -Y verify …` | 0 | `Good "file" signature … ECDSA` |
| RSA-2048 sign | `ssh-keygen -Y sign -f id_rsa …` | 0 | |
| RSA-2048 verify | `ssh-keygen -Y verify …` | 0 | `Good "file" signature … RSA` |
| ECDH P-256 kex | `ssh -o KexAlgorithms=ecdh-sha2-nistp256 -o HostKeyAlgorithms=ssh-ed25519 … true` | 0 | real `sshd` on 127.0.0.1 |
| ECDH P-384 kex | `ssh -o KexAlgorithms=ecdh-sha2-nistp384 …` | 0 | |
| DH group14 kex | `ssh -o KexAlgorithms=diffie-hellman-group14-sha256 …` | 0 | |

curl 8.22.0, libssl.so.3 (embedded static crypto copy) against the **authority**
`openssl s_server` (TLS 1.3, RSA-2048 server cert, SAN `IP:127.0.0.1`):

| workload | command (abridged) | rc | note |
|---|---|---|---|
| verified HTTPS GET | `curl --cacert ca.crt --tlsv1.3 --tls-max 1.3 https://127.0.0.1:8443/` | 0 | `http_code=200` |
| P-256 variant (attempted) | `curl --curves prime256v1 …` | 35 | TLS connect error; handshake did not complete → **NOT_RUN** for claims |

## Kernel results

`calls` is the total call-arc count over all completed workloads; `DSO` is the
object that produced the executed frame (the identity answer). Immediate callers
and the nearest exported entry are from the trace.

### Named / resolver kernels

| symbol | hit | calls | DSO | representative caller → exported entry |
|---|---|---|---|---|
| `mont_reduce_into` | **yes** | 16170 | `libcrypto.so.3` | `p256 Mont::mul/sqr`, `P256Scalar::invert` → `EVP_DigestSignFinal` / `EVP_DigestVerifyFinal` / `EC_POINT_mul` (also a one-time table build rooted at `OPENSSL_init_crypto`) |
| `to_affine` | **yes** | 2 | `libcrypto.so.3` | `fixed_base::typed_base_mul_x` → `EVP_DigestSignFinal`; `ossl_ec_wNAF_mul` → `EC_POINT_mul` |
| `run_mont_ladder` | **yes** | 12 | `libcrypto.so.3` | `mod_exp_core_consttime_{,from_parts_}prepared` → `BN_mod_exp_mont_consttime` / `DH_compute_key` |
| `mont_mul_ladder_into` | **yes** | 8604 | `libcrypto.so.3` | `run_mont_ladder` → `BN_mod_exp_mont_consttime` |
| `bn_mod_exp_mont_impl` | **yes** | 7 (5 libcrypto, 2 libssl) | `libcrypto.so.3`, `libssl.so.3` | `BN_mod_exp_mont` / `DH_compute_key`; in curl → `SSL_do_handshake` |
| `mod_exp_core` | **yes** | 4 (2 libcrypto, 2 libssl) | `libcrypto.so.3`, `libssl.so.3` | `bn_mod_exp_mont_impl` → `BN_mod_exp_mont`; in curl → `SSL_do_handshake` |
| `mod_exp_core_consttime_prepared` | **yes** | 3 | `libcrypto.so.3` | `bn_mod_exp_mont_impl` → `BN_mod_exp_mont` / `DH_compute_key` |
| `mod_exp_core_consttime_from_parts_prepared` | **yes** | 9 | `libcrypto.so.3` | `BN_mod_exp_mont_consttime` |
| `bn_mod_exp_mont_policy` | no | 0 | — | the *policy* entry itself did not run; the family's `bn_mod_exp_mont_impl` did |
| `mod_exp_core_consttime_staged` | no | 0 | — | the `_prepared` / `_from_parts_prepared` variants ran instead |
| `wide_mul_x86` | no | 0 | — | present in `.symtab`, no executed frame (may be inlined into `mont_reduce_into`; symbol-level absence is not a claim the logic never ran) |
| `wide_mul_into` | no | 0 | — | not a symbol in the frozen DSOs (resolver name maps to `wide_mul_x86`) |
| `mont_mul_cios_dispatch` | no | 0 | — | CIOS/SOS dispatcher not taken by these workloads |
| `mont_mul_cios_into` / `mont_mul_sos_into` | no | 0 | — | not taken by these workloads |
| `redc_into` | no | 0 | — | P-384 uses `redc_p384_in_place`, which did run |
| `mont_n0` / `mul_add_carry` | no | 0 | — | not taken by these workloads |
| `sc_montmul` | no | 0 | — | curve448 kernel; no curve448 workload |

### Additional kernels observed (not in the resolver's five)

| symbol | hit | calls | DSO |
|---|---|---|---|
| `mont_mul_fallible` | yes | 119 (117 libcrypto, 2 libssl) | `libcrypto.so.3`, `libssl.so.3` |
| `mont_mul_p384_fallible` | yes | 27977 | `libcrypto.so.3` |
| `redc_p384_in_place` | yes | 28015 | `libcrypto.so.3` |
| `solinas384_active` | yes | 27978 | `libcrypto.so.3` |
| `mont_reduce_p384_fallible` | yes | 38 | `libcrypto.so.3` |

All `calls` above are genuine executed call arcs; the corresponding `fn` blocks
carry non-zero Ir (e.g. `mont_reduce_into` 1,634,808 Ir in the single P-256
sign; `redc_p384_in_place` 12,201,966 Ir in the P-384 ECDH kex).

## DSO-identity finding (executed, not assumed)

- **OpenSSH** consumers execute the kernels inside **`libcrypto.so.3`**.
- **curl** executes `bn_mod_exp_mont_impl`, `mod_exp_core`, and
  `mont_mul_fallible` inside **`libssl.so.3`**'s embedded static crypto copy
  (nearest exported entry `SSL_do_handshake`), **not** in `libcrypto.so.3`.

This answers the identity question in `WITNESSES-libssl-adc238f3.json`'s
`dso.subject` ("libssl executes this copy, not the libcrypto DSO") empirically
for the observed kernels, and shows that the same mangled symbol exists and runs
in whichever DSO is loaded, with the mapping reported per hit.

## What this discharges, and what it does not

- **Moves `ABSENT` → `EXECUTED`:** the global `executed_witness` summary for both
  witness files, for the kernels observed executing (see tables). The kernel
  execution trace is now bound to the verified DSO/consumer digests.
- **Resolver five, per DSO:**
  - `libcrypto.so.3`: `mont_reduce_into`, `mont_mul_fallible`,
    `mont_mul_ladder_into` **executed**; `mod_exp_core_consttime_staged`,
    `wide_mul_x86` **not executed** under these workloads.
  - `libssl.so.3` (curl): `mont_mul_fallible` **executed**;
    `mont_reduce_into`, `mont_mul_ladder_into`,
    `mod_exp_core_consttime_staged`, `wide_mul_x86` **not executed** under the
    single verified GET (the GET's RSA verify used
    `bn_mod_exp_mont_impl`/`mod_exp_core`, which are outside the resolver's five).
- **Stays `NO_PATH`:** every per-site imported-symbol entry (187 OpenSSH, 33
  curl) retains `witness_level: NO_PATH`. Execution of a kernel does **not**
  convert a site.
- **FRC-5 sites to `DISCHARGED`: none.** FRC-6 reachability was only one input;
  the sites remain `BLOCKED_TECHNICAL` on FRC-1/FRC-2/FRC-4 safety/mathematical
  items, and the per-site `NO_PATH` disposition is unchanged. The kernels that
  did not execute (`wide_mul_x86`, the CIOS/SOS dispatchers) keep their
  reachability question open.

## Obligations

- Discharged (this batch): the FRC-6 "no executed trace bound to a DSO digest"
  evidence gap for the kernels actually observed; instrument can fail (canary).
- Retained: per-site `NO_PATH` for all 187/33; FRC-1/FRC-2/FRC-4 safety items;
  FRC-5 site discharge; reachability of the not-executed kernels.
- Newly introduced: none. No `unsafe` code was added or changed; this is a
  read-only execution measurement.
- Hidden unsafe assumptions: **0**.

## Reproduction (inside the court, no build)

Stage the identity-verified source-tree binaries (`/court/openssh/openssh-10.5p1/{ssh,ssh-keygen,sshd,sshd-session,sshd-auth}`
and `/court/curl/curl-8.22.0/src/curl`) plus the probe keys, then run each
consumer process under:

```sh
valgrind --tool=callgrind --callgrind-out-file=<trace> --quiet <consumer> <args>
```

Parse the trace by resolving its ID compression: a kernel executed if it has an
`fn=(id)` block with non-zero Ir and/or a `calls=` arc following
`cfn=(id) <name>`. The containing object is the last preceding `ob=`/`cob=`
(**not** `cfi=`, which is a callee *file*, not an object). Export-entry
attribution uses `nm -D` on each DSO. Raw traces are disposable;
`executed-2ec587d7.json` records the parsed result.
