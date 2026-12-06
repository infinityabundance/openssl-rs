# FRC-6 — candidate-bound exported-entry reachability at libcrypto `2ec587d7`

**Result: `LINKED` 0, `NO_PATH` 187, `UNRESOLVED` 0. `EXECUTED` remains
`ABSENT`.** This is a bounded candidate-bound re-run, not a closure and not a
pass.

| item | value |
|---|---|
| DSO | `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3` (`2ec587d7…`, build-id `9ec9249d…`) |
| consumer binaries | `/court/openssh/openssh-10.5p1/{ssh,sshd,ssh-keygen}` — sha256 match `evidence/safe-compatible/openssh/linked-identity.txt` (`ab8a6b41…`, `15de9603…`, `401cbccf…`) |
| imports | 187 OpenSSL imports (ssh 169, ssh-keygen 169, sshd 136), matching `evidence/safe-compatible/openssh/imported-crypto-symbols.txt` |
| record | `evidence/frc6/WITNESSES-2ec587d7.json` |
| runner | `evidence/frc5/run_frc6_2ec587d7.py` |
| historical record | `evidence/frc6/WITNESSES.json` (shipped `6188dbdc…`; **not edited**) |

## Method and finding

The established `forensics/tools/frc_consumer.py` graph functions are used
unchanged: a direct-call graph from `objdump -d`, symbols from `nm`, PLT stubs
aliased to their exported bodies, fall-through edges kept inside function
boundaries. Only the identity is overridden — the DSO is the frozen artifact, and
the imported set is read from the exact binaries rather than the historical
`usage-fingerprints.json` entry.

Every one of the 187 OpenSSL imports is `NO_PATH`: no direct-call path from the
imported entry point reaches one of the five kernels. This is the same structural
finding as the shipped-DSO run (179 `NO_PATH`), now bound to `2ec587d7` and the
executed binaries. It is **not** a claim that the kernels are not invoked: the
EVP and provider layers dispatch through function pointers, which this graph
does not follow. FRC-6's acceptance is `EXECUTED`, and this record says
`executed_witness: ABSENT`.

The 242 non-OpenSSL undefined symbols in the binaries (libc and others) are
recorded as `non_openssl_undefined_ignored`; they are not FRC-6 sites.

## Gate that would move it

An `EXECUTED` per-kernel witness at this exact DSO and these exact binaries is
still required. Either an executed-binary trace that links the loaded DSO digest
to an observed path from an EVP/ECDH/DH entry to a kernel, or an indirect-call
(points-to) resolution over the provider dispatch tables, would supply it. No
such evidence exists at this identity today.
