# FRC-5/FRC-6 — libssl `adc238f3` as an evidence subject (curl-reachable adjudication)

**Status: `PARTIAL`; curl `SAFE_COMPATIBLE` still NOT MET, but the embedded-code
identity gap is now *narrowed*, not erased.** libssl `adc238f3` is now a bound
FRC-5 subject (99 sites: 26 object + 73 source, **0 discharged**, 36 `EXCLUDED`,
63 `BLOCKED`) and a bound FRC-6 subject (33 curl→libssl imports, all `NO_PATH`,
`EXECUTED` `ABSENT`). All 26 object sites are **the same code** as the libcrypto
`2ec587d7` inventory at shifted addresses, and the five kernel instruction
streams are identical after address normalisation. No label here is a safety
certificate.

## 1. Identity

| item | value |
|---|---|
| subject DSO | `artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3` |
| sha256 / build-id | `adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac` / `9d99245edb5d200b3e9224b4dc03a04e677bc673` |
| source commit | `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac` (tree `f6cf959b…`, `INSTALL-IDENTITY.json`) — **the same source as libcrypto `2ec587d7`** |
| libcrypto reference | `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3` (`2ec587d7…`, `9ec9249d…`) |
| inventory | `evidence/frc5/CALL-SITES-libssl-adc238f3.json` |
| reconciliation | `evidence/frc5/candidate-libssl-adc238f3.delta.json` |
| adjudication | `evidence/frc5/candidate-libssl-adc238f3.json` |
| resolver runner | `evidence/frc5/run_callsites_libssl_adc238f3.py` |
| adjudicator | `evidence/frc5/adjudicate_libssl_adc238f3.py` |
| kernel code check | `evidence/frc5/kernel_identical_check.py` |
| FRC-6 record | `evidence/frc6/WITNESSES-libssl-adc238f3.json` |
| FRC-6 runner | `evidence/frc6/run_frc6_libssl_adc238f3.py` |

## 2. Resolver change — the subject is now a parameter

The established resolver `forensics/tools/frc_callsites.py` is **not** written a
second time. Its method was already subject-agnostic: the five kernels are found
by their Rust-v0-mangled suffix (`<len><name>`), there is **no** libcrypto
symbol-prefix filter, and the DSO is consumed only through `objdump -d`, `nm` and
`readelf -rW`. The only libcrypto-specific values were **identity**: the module
default `DSO` path, `EXPECTED_SHA256`, and two prose strings naming the DSO.

Those are now explicit parameters of `derive_inventory`
(`dso_path`, `expected_sha256`, `artifact_path`, `artifact_desc`), whose
**defaults remain the shipped libcrypto DSO**, so the shipped-DSO gate is
byte-for-byte unchanged:

```text
python3 forensics/tools/frc_callsites.py --self-test   → ok
python3 -m unittest forensics.tools.tests.test_frc_callsites → 21 tests, OK
python3 forensics/tools/frc_callsites.py --check       → recorded inventory matches derived
```

The predecessor runner `run_callsites_2ec587d7.py` still works unchanged: its
string monkeypatches match the default strings the parameterised tool emits.

## 3. Counts at libssl `adc238f3`

| disposition | object | source | total |
|---|---:|---:|---:|
| `DISCHARGED` | 0 | 0 | **0** |
| `EXCLUDED` | 0 | 36 | **36** |
| `BLOCKED` | 26 | 37 | **63** |
| **total** | **26** | **73** | **99** |

Object sites by class: **13 direct + 2 register-reaching-def + 11
rip-relative-memory-slot = 26** (identical split to libcrypto `2ec587d7`).
Indirect `call`/`jmp` instructions: **71,299**, of which **13** resolve to a
kernel. Address-reference census: **13 direct calls, 1 address materialisation,
1 data slot, 0 other** — identical to libcrypto. The one data slot is
`0x8acec0`, written by the single `R_X86_64_RELATIVE` relocation whose addend is
`0x390b30` (`mont_reduce_into`).

## 4. Reconciliation against libcrypto `2ec587d7` (same source, different DSO)

Both DSOs carry the **same Rust crate disambiguator** `Cs1uDuBDmqPpp_10openssl_rs`
(embedded in every kernel symbol) **and the same LLVM module hash**
`.llvm.4742558309013170001` on the two `P256Scalar` callers, and the 21 distinct
object-caller symbols are the **identical set**. A matching `(caller, callee,
class)` key is therefore the same monomorphised code by both symbol and module
hash.

| class | count |
|---|---:|
| common **same code** object sites | **26 of 26** (22 distinct keys; `to_affine` ×2 register calls, `run_mont_ladder` ×4 direct calls) |
| present only in libssl | **0** |
| present only in libcrypto | **0** |
| keys with differing multiplicity | **0** |
| kernel sizes identical | **5 of 5** |

Kernel extents (identical size, shifted address):

| kernel | libssl | libcrypto | size |
|---|---|---|---|
| `mont_mul_fallible` | `0x11bfa0` | `0x161fc0` | `0x7ff` |
| `mont_mul_ladder_into` | `0x30b4e0` | `0x3514f0` | `0x2432` |
| `mod_exp_core_consttime_staged` | `0x30dbb0` | `0x353bc0` | `0x3a2` |
| `wide_mul_x86` | `0x3909a0` | `0x3d69b0` | `0x18c` |
| `mont_reduce_into` | `0x390b30` | `0x3d6b40` | `0x43e` |

`kernel_identical_check.py` disassembles each kernel by its `nm` extent in both
DSOs and compares the instruction stream with every `0x…` operand, immediate,
displacement and bare-hex direct branch target normalised to a placeholder:
**all five streams are identical** (equal sha256 of the normalised stream). The
only numerical difference in the whole inventory is **2 fewer raw indirect
`call`/`jmp` instructions** in libssl (71,299 vs 71,301, none resolving to a
kernel) — an unrelated non-kernel codegen/GC difference, not a vanished site.

**Mechanism explaining the differences:** *layout* (the pair is linked as two
separate DSOs, so every address shifts) and *unrelated non-kernel codegen*
(±2 indirect instructions elsewhere). **No site vanished or appeared**, and no
difference is a resolver blind spot: the address-reference census accounts for
every kernel-address reference in each artifact.

This is a stronger statement than "the copy is present": the five kernel object
extents in libssl are the **same code bytes** as the libcrypto kernels the FRC-1/
FRC-2 work names.

## 5. curl-executed mechanism groups

Reachability axis: the executed entry points are `evidence/safe-compatible/curl/`
(`run-witness.txt` functional, `dynamic-reachability.md` binding trace); the path
from an entry point to a kernel group is a source-level call chain plus that
recorded dynamic witness. The dynamic witness attributes **executed exported
calls**; it does **not** trace internal kernels, so per-kernel `EXECUTED` remains
`ABSENT` (the FRC-6 gate).

The witnessed GET: **TLS 1.3 / TLS_AES_256_GCM_SHA384**, RSA-2048
`sha256WithRSAEncryption` leaf+issuer, `ssl_verify_result=0`, `http_code=200`;
negative control (unrelated CA) → `curl_exit=60`, `ssl_verify_result=20`.

| mechanism group | object sites | reachable from | adjudication |
|---|---:|---|---|
| `TLS-HANDSHAKE` (ECDHE + HKDF-SHA384) | 0 | `SSL_connect` | **`BLOCKED_TECHNICAL`** |
| `TLS-RECORD` (AES-256-GCM/GHASH + HMAC-SHA384) | 0 | `SSL_read`/`SSL_write` | **`BLOCKED_TECHNICAL`** |
| `CERT-CHAIN-VERIFY` (RSA-2048 PKCS#1 v1.5 / SHA-256) | 0 | built-in verify (result 0; negative control rejects) | **`BLOCKED_TECHNICAL`** |
| `X509-PARSE` (chain ASN.1/X.509 in the copy) | 0 | handshake cert message | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MONT-MUL` (`mont_mul_fallible`) | 5 | RSA verify → BN modexp | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MONT-LADDER` (`mont_mul_ladder_into`) | 4 | `BN_mod_exp_mont_consttime` | **`BLOCKED_TECHNICAL`** |
| `GENERIC-MODEXP-STAGED` (`mod_exp_core_consttime_staged`) | 2 | `BN_mod_exp_mont_consttime` | **`BLOCKED_TECHNICAL`** |
| `P256-MONT-REDUCE` (`mont_reduce_into`) | 13 | ECDSA/ECDH P-256 — **not witnessed on this GET** | **`BLOCKED_TECHNICAL`** |
| `P256-WIDE-MUL` (`wide_mul_x86`) | 2 | ECDSA/ECDH P-256 — **not witnessed on this GET** | **`BLOCKED_TECHNICAL`** |

**Deciding witness for every `BLOCKED_TECHNICAL` row** is the same technical
dependency, carried per mechanism in `candidate-libssl-adc238f3.json`:
the mechanism executes libssl `adc238f3`'s embedded copy; where it is one of the
five kernels, its object code is the **same code** as the evidenced libcrypto
kernels **but FRC-1/FRC-2/FRC-4 are `PARTIAL`, so `Pre(c) ⇒ P` is not
established and 0/99 sites are discharged**; where it is *not* one of the five
kernels (AES-GCM/GHASH, HKDF/ECDHE, RSA/BIGNUM glue, ASN.1/X.509), **no FRC-5
inventory covers it at all** and no safety evidence names that code. Per-kernel
`EXECUTED` reachability is `ABSENT` (FRC-6).

The P-256 groups are **not `EXCLUDED`**: the certificate is RSA (witnessed), but
the TLS 1.3 key-exchange group is **not recorded** (the trace group field is
blank), so P-256 ECDHE execution is neither witnessed nor excluded. An exclusion
requires a witness; there is none, so the group stays `BLOCKED_TECHNICAL`.

**No contract class absorbs an application callback.** The three resolved classes
are compiler/loader materialisations of the kernel's own entry address: a direct
call encodes its target; `register-reaching-def` materialises it with a
RIP-relative `lea` in the same basic block; `rip-relative-memory-slot` is filled
by the DSO's own `R_X86_64_RELATIVE` relocation before RELRO. None is an
application-written function pointer. The curl GET set no application verify
callback (built-in verification returned 0), and callbacks (`SSL_CTX_set_verify`,
session-new, ex-data) are outside the FRC-5 kernel-site scope and are not treated
as kernel edges.

## 6. FRC-6 at libssl `adc238f3`

`evidence/frc6/WITNESSES-libssl-adc238f3.json` (same tool and method as the
libcrypto run, re-pointed at libssl and at **curl's 33 libssl imports**):

- subject `adc238f3` (`9d99245e…`); kernel locator cross-checked against the
  FRC-5 inventory (exact addresses agree).
- imports: the **33** lazily-bound `curl→libssl` bindings recorded in
  `curl/call-witness/curl.dyn-to-libssl.txt`; re-derived from the executed curl
  binary (`/court/curl/…/curl`, sha256 `946e17ac…`). The binary has **64**
  undefined libssl symbols; the recorded 33 are a **subset** (`recorded_only: 0`);
  the 31 extra are libssl references on code paths the plain GET does not execute.
- counts: **`NO_PATH` 33, `LINKED` 0, `UNRESOLVED` 0**; `imported_symbol_count` 33.
- `witness_level: LINKED`; **`EXECUTED` `ABSENT`** — the TLS state machine and
  EVP/provider layers dispatch through function pointers a direct-call graph does
  not follow. `NO_PATH` is the limit of the method, **not** a claim of
  non-invocation.

## 7. What this does and does not establish

**Establishes (new, candidate-bound):**

- libssl `adc238f3` is now an FRC-5 subject: the same 26 kernel call sites with
  per-call-site witnesses, bound to this DSO's sha256/build-id and the frozen
  source commit.
- The five kernels in libssl are the **same code** as the libcrypto kernels
  (same crate disambiguator, same size, identical normalised instruction
  stream), so the *kernel-level object code the handshake may execute inside
  libssl is described by the existing kernel evidence*, not by an unknown copy.
- libssl `adc238f3` is now an FRC-6 subject for curl's 33 imports.

**Does not establish (the gap is narrowed, not erased):**

- **No discharge.** FRC-1 (mathematical correctness), FRC-2 (memory correctness)
  and FRC-4 (source→binary correspondence) remain `PARTIAL` at this source
  commit; a per-call-site target witness is not a discharged precondition
  (AGENTS.md §7, §22). The count is 0 of 99 at **both** DSOs.
- **The non-kernel crypto is still uncovered.** AES-256-GCM/GHASH, HKDF-SHA384,
  ECDHE, the RSA-2048 PKCS#1 verify and the ASN.1/X.509 chain parse execute the
  embedded copy but are **not among the five kernels** and have **no FRC-5
  inventory** and **no safety evidence** bound to `adc238f3`. Making the five
  kernels an evidence subject does not cover the mechanisms that dominate the
  GET.
- **No `EXECUTED` reachability.** FRC-6 is a static direct-call graph; all 33
  imports are `NO_PATH`, which does not prove the kernels are or are not run. A
  per-kernel/per-mechanism executed trace is still `ABSENT`.
- **Same code ≠ transferred evidence.** §22 binds evidence to the exact
  source/build identity. "Instruction-identical" is a strong observation that
  *narrows* the embedded-copy identity question; it does not transplant a
  discharge (there is none to transplant) nor certify the surrounding crypto.
- The STOP-class **memory-safety** defect of the whole-archive copy (two crypto
  states; `CRYPTO_set_mem_functions` does not see libssl's allocations;
  post-`OPENSSL_cleanup` re-init succeeds) is a separate, still-open finding
  (`evidence/safe-compatible/LIBSSL-EMBEDDED-COPY.md`), unaffected by this record.

**Conclusion:** curl remains **NOT `SAFE_COMPATIBLE`**. The largest prior blocker
— "the handshake executes code the evidence does not describe" — is now reduced
from *unidentified* to *identified for the five kernels (same code, 0 discharged)
and still unidentified for the non-kernel crypto*. That is progress in identity,
not in safety.

## 8. Obligations

- **Discharged:** 0.
- **Retained:** FRC-1/FRC-2/FRC-4 (`PARTIAL`); FRC-5 (0/99 at libssl `adc238f3`
  and 0/99 at libcrypto `2ec587d7`); FRC-6 `EXECUTED` (`ABSENT`); BN_CTX poison
  transition (`NOT_RUN`); the STOP-class embedded-copy memory-safety defect.
- **Newly introduced:** none in memory safety. One **evidence-identity**
  obligation is *narrowed*: the libssl subject now has its own FRC-5/FRC-6; the
  remaining identity gap is the non-kernel crypto, which must be inventoried
  before any curl `SAFE_COMPATIBLE` claim.
- **Hidden memory-safety obligations: 0.**

## 9. Reproduction

```text
export OPENSSL_RS_SUBAGENT=1
# memory cap before anything heavy: cap = min(4g, available-8g), floor 2g
bash docker/openssl-rs-court.sh exec \
  env CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc5/run_callsites_libssl_adc238f3.py
bash docker/openssl-rs-court.sh exec \
  env CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc5/kernel_identical_check.py
bash docker/openssl-rs-court.sh exec \
  env CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc5/adjudicate_libssl_adc238f3.py
bash docker/openssl-rs-court.sh exec \
  env CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc6/run_frc6_libssl_adc238f3.py
```

The resolver was run at a **4 GiB** court cap (`min(4g, available−8g)` with
`available` 15 GiB); wall time 7.8 s, exit 0. The FRC-6 run 3.9 s, exit 0. No OOM
(`memory.events oom` unchanged); the observed peak is far below half of
`available`.
