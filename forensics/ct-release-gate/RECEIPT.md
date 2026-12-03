# CT-RELEASE-GATE — artefact-level ctgrind as a release gate

Status: **IMPLEMENTED AND NEGATIVE-CONTROLLED**. `forensics/tools/ct_release_gate.py`
turns the 2026-12-03 `run_mont_ladder` catch into a release step. It passed on
the post-fix DSO `d848e173…` (exit 0) and failed on the pre-fix DSO `708eea8c…`
(exit 1) with the canary firing in both runs. No source changed in this batch.

## 1. Interface

```
python3 forensics/tools/ct_release_gate.py \
  --libcrypto <path> --libcrypto-sha256 <sha256> \
  --libssl    <path> --libssl-sha256    <sha256> \
  --canary-dso <path> --canary-sha256   <sha256> \
  [--rsa-key <der>] [--include <dir>] [--workdir <dir>] [--json <path>]
```

Every digest is required; there is no implicit "current build". A path whose
file does not hash to the supplied digest is refused before any driver runs.
`libssl` is an identity input only: none of the four entry points loads it, and
the gate does not exercise TLS. The ctgrind claim is about the supplied
`libcrypto` digest.

## 2. Drivers reused (no new instrument)

| entry point | driver | mode(s) |
|---|---|---|
| BN exponentiation | `courts/phase18/timing/ct_bn.c` | `modexp` (plus `cmpcmp`, `cmpnaive`, `modexp_len`) |
| RSA CRT | `courts/phase18/timing/ct_rsa.c` | `crt`, `crt_exp`, `crt_primes`, `noncrt` |
| ML-KEM decapsulation | `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c` | `--mode taint --param 512` |
| ECDSA signing | `courts/phase18/timing/ecdsa_ct.c` | `ecdsa` |
| memory-borne canary | `pfp31_mlkem.c` on `forensics/mlkem-ct/build_canary.sh NAME memory` | `--mode taint` |

The canary is mandatory. A run in which it does not produce a `key::decap`
context is a failure, not a pass.

## 3. Fatal class and exit codes

A memcheck error whose **top frame** names `run_mont_ladder`,
`select_window_digit`, `mont_mul_*` or `ml_kem::key::decap` is a carrier
context. Everything else is printed as `residue` and is not certified clean.

| code | meaning |
|---|---|
| `0` | PASS — all entry points ran, 0 carrier contexts, canary fired, controls behaved |
| `1` | FAIL — carrier context, canary silent, control failure, or driver incomplete |
| `2` | REFUSED — missing path, digest not supplied/mismatched, wrong venue/tooling |

## 4. Negative control (the gate run against two recorded DSOs)

Venue: `openssl-rs-court-tools:1`, cgroup `memory.max=4 GiB`, valgrind 3.19.0,
cc `Debian 12.2.0-14+deb12u1`. Court `memory.peak` 110,272,512 B (105 MiB),
`memory.events` `oom=0 oom_kill=0`; host `available` 18 GiB before the runs.
Canary `1d919706…`; libssl identity `b98a8ef1…`.

### Post-fix `d848e173…` — PASS, exit 0

| entry point | errors | ctx | carrier | decap | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 0 | 0 | 0 | 0 | 0 | PASS |
| rsa-crt | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-crt-exp | 49,203 | 220 | 0 | 0 | 220 | PASS |
| rsa-crt-primes | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-noncrt | 263 | 9 | 0 | 0 | 9 | PASS |
| ecdsa-sign | 9 | 6 | 0 | 0 | 6 | PASS |
| mlkem-decap | 1,271 | 3 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 4,096 | 1 | 0 | 0 | 1 | FIRED |
| control-length-taint | 5 | 5 | 0 | 0 | 5 | PASS |
| control-canary-B | 1,273 | 5 | 2 | 2 | 3 | FIRED |

### Pre-fix `708eea8c…` — FAIL, exit 1

| entry point | errors | ctx | carrier | decap | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 1,024 | 1 | **1** | 0 | 0 | CARRIER |
| rsa-crt | 62,314 | 242 | **1** | 0 | 241 | CARRIER |
| rsa-crt-exp | 13,088 | 1 | **1** | 0 | 0 | CARRIER |
| rsa-crt-primes | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-noncrt | 13,096 | 1 | **1** | 0 | 0 | CARRIER |
| ecdsa-sign | 9 | 6 | 0 | 0 | 6 | PASS |
| mlkem-decap | 1,271 | 3 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 4,096 | 1 | 0 | 0 | 1 | FIRED |
| control-length-taint | 1,029 | 6 | **1** | 0 | 5 | CARRIER |
| control-canary-B | 1,273 | 5 | 2 | 2 | 3 | FIRED |

The pre-fix carrier top frame is `openssl_rs::bn::arith::run_mont_ladder`, the
same `+0x1076` transfer recorded in `forensics/ct-current-digest/RECEIPT.md`.
`rsa-crt-primes` is clean at the pre-fix digest because the branch is reached
from the exponent path, not from the primes alone — the same attribution the
`CT-RSA-CRT-DSO` receipt records.

The post-fix residue is not a pass claim. In particular `ecdsa-sign`'s six
contexts are in `ecdsa_sign_setup` / `fixed_base::typed_base_mul_x` /
`sign_sig_impl` / nonce derivation, and the RSA/ML-KEM residue is the known
PFP-7 / PFP-31 baseline. The gate's positive claim is the carrier class only.

## 5. CI

Not wired into `.github/workflows/ci.yml`. It needs the tools image (valgrind
is absent from `openssl-rs-court:1`), an already-linked distribution pair, and
the canary DSO; the existing court job has none of those. Documented as a
separate release step in `docs/RELEASE_GATES.md` §8a and `docs/CI.md`.

## 6. Files

* `forensics/tools/ct_release_gate.py`
* `docs/RELEASE_GATES.md` (§8a and the release sequence step 0b)
* `docs/CI.md` (why CI is unchanged)
* logs and JSON reports from the two runs: `court/tmp/ctgate-post/`,
  `court/tmp/ctgate-pre/` (court scratch; not committed)
