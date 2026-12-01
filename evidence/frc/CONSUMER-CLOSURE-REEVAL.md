# Consumer closure re-evaluation after the P-256 changes

**Subject candidate:** `642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52`
(stripped `libcrypto.so.3`, build-id `d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35`,
source commit `df5952ee512fc09400c4b36dbc6ac386002cbd87`).
**Shipped comparison DSO:** `6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52`
(build-id `929a451c16f821efeabe38bd17f06ccf96193b6c`, install tree built at
`4d93c937`; `docs/HANDOFF.md`, `docs/HANDOFF-FRC3-MECH03.md`).
**Source identity:** `src/`, `Cargo.toml`, `Cargo.lock`, `build.rs` are **identical**
between `df5952ee` and the staging tip `d8f8465e` (`git diff --stat` empty), so the
candidate source is the current source.

**This document upgrades no consumer.** It re-runs FRC-5/FRC-6 tooling against
the current candidate, records what changed and what did not, and states plainly
why `SAFE_COMPATIBLE` is not available for OpenSSH or curl. Machine records:

- `evidence/frc/closure-reeval/ABI-DIFF.json`
- `evidence/frc/closure-reeval/CALL-SITES-642d3e74.json`
- `evidence/frc/closure-reeval/WITNESSES-642d3e74.json`
- `evidence/frc/closure-reeval/CONSUMER-CLOSURE-NOTRUN.json`
- runners: `abi_diff.py`, `sig_diff.py`, `run_callsites.py`, `run_consumer.py`
  in the same directory.

Tooling used: GNU objdump/nm/readelf 2.47, Python 3.14.10.
`forensics/tools/frc_callsites.py` and `forensics/tools/frc_consumer.py` were used
**unchanged**; only their pinned DSO path and expected digest were overridden to
`642d3e74` by the runners. The FRC-5 inventory's source half reads the current
`src/`, which is the candidate source.

---

## 1. ABI surface: exported symbols unchanged; one internal `#[repr(C)]` layout changed

### 1.1 Exported dynamic symbols

Both `.dynsym` tables contain the same 5,906 defined symbols (5,896 `FUNC`,
10 `OBJECT`).

| property | shipped `6188dbdc` | candidate `642d3e74` | delta |
|---|---:|---:|---|
| defined dynamic symbols | 5,906 | 5,906 | **0 added, 0 removed** |
| `FUNC` / `OBJECT` | 5,896 / 10 | 5,896 / 10 | identical |
| symbol version suffixes | 11 distinct | the same 11, same counts | identical |
| type / binding / visibility changes | — | — | **0** |
| size changes | — | — | **364 `FUNC`, 0 `OBJECT`** |

The version distribution is byte-for-byte the same in both (e.g. 5,374
`OPENSSL_3.0.0`, 190 `OPENSSL_3.5.0`, 186 `OPENSSL_3.4.0`, 103 `OPENSSL_3.2.0`,
23 `OPENSSL_3.6.0`, 12 `OPENSSL_3.3.0`, 4 `OPENSSL_3.1.0`, plus `3.0.3`,
`3.0.8`, `3.0.9` and 10 unversioned). Because the versioned *names* are identical,
the version-definition relationship is identical.

The 364 changed symbols changed **size only**: no exported symbol changed name,
type, binding, visibility or version. Examples (old → new bytes): `BN_CTX_new`
7→229, `BN_CTX_start` 281→448, `BN_new` 69→276, `BN_mod_exp` 1334→1479,
`BN_mod_mul_montgomery` 1878→2049, `EC_KEY_set_private_key` 811→660,
`EC_POINT_mul` 470→340. These are code-generation changes from the internal
rewrites (inlining, the fallible-allocation path, the P-256 engine), not ABI
changes.

**All 14 `ECDSA_*` exports are size-unchanged**, including `ECDSA_do_sign`,
`ECDSA_do_sign_ex`, `ECDSA_sign`, `ECDSA_sign_ex`, `ECDSA_sign_setup`,
`ECDSA_size`, the `ECDSA_SIG_*` family and `d2i_/i2d_ECDSA_SIG`. The
`EC_KEY_METHOD_*` exports are also unchanged. The full 364-entry list is in
`ABI-DIFF.json`.

### 1.2 Arity and calling convention

ELF does not encode arity, so arity was checked at source, not inferred from the
symbol table. At the two source identities `4d93c937` (shipped) and `df5952ee`
(candidate):

- 9,776 `extern "C" fn` signatures each; **0 added, 0 removed, 0 changed**;
- 6,097 `#[no_mangle]` / `#[export_name]` items each; **0 added, 0 removed**.

The System V AMD64 calling convention is unchanged (same target, same rustc
1.98.1, same `#[repr(C)]`/`extern "C"` declarations). So no exported symbol
changed arity or signature.

### 1.3 `#[repr(C)]` layouts

Source-level comparison of every `#[repr(C)]` item at `4d93c937` and `df5952ee`:
895 items shipped, 896 candidate — **0 removed, 1 added, 1 body changed**.

| item | change | ABI consequence |
|---|---|---|
| `src/ec/ecdsa_ossl.rs::SignaturePublic` | added | **none**: declared inside `#[cfg(test)] mod tests` (line 1587), so it is not compiled into the release DSO |
| `src/bn/ctx.rs::BnCtx` | body changed: `unmarked_frames: usize` inserted between `mont` and `libctx` | **no consumer-visible ABI change**, but the campaign's "preserve `#[repr(C)]` layouts" invariant was touched — **resolved (see below)** |

`BnCtx` is the implementation of `BN_CTX`. In the authority's public headers
`BN_CTX` is opaque — `include/openssl/types.h` has `typedef struct bignum_ctx
BN_CTX;` — so no consumer dereferences it and no exported symbol's type, size or
arity exposes the field offsets. The layout change therefore does not alter the
consumer ABI, but it is a real change to a `#[repr(C)]` type and is recorded
here rather than absorbed into the phrase "internals only". The added field is
the poison counter for a refused `BN_CTX_start` mark-stack growth
(`src/bn/ctx.rs`, `BN_CTX_start`/`BN_CTX_get`/`BN_CTX_end`); it is the allocation
sweep's change, not a P-256 change.

**Resolved (2026-11-30).** The added field is gone. The refused-frame poison is
now encoded in the existing `used` counter instead of a new field: a real borrow
count is always `<= pool.len()`, so the context splits `used` at the bit above
`pool.len()` — the poisoned-frame count occupies the high bits and the frozen
real count the low bits (`BnCtx::poison_shift`). The ranges cannot collide: a
clean `used` is strictly below the split (`used <= pool.len() < 2^shift`), so a
legitimate frame can be neither mistaken for a poisoned one nor forged into one,
and `pool.len()` cannot change during a poisoning episode because `BN_CTX_get`
refuses temporaries. `size_of::<BnCtx>()` is again **72 bytes** on 64-bit — the
pre-F2 size at `2f1b034b` (72), down from HEAD's 80 — and no `#[repr(C)]` item was
added or removed, so the crate-wide item count is unchanged and the "preserve
`#[repr(C)]` layouts" invariant holds for this type. The F2 behaviour is kept: a
refused `BN_CTX_start` poisons its frame, `BN_CTX_get` refuses temporaries in it,
and `BN_CTX_end` unwinds it, including nested refused frames.

A binary struct-layout comparison against the shipped artefact is **not
possible**: the shipped DSO carries DWARF for `std`/`core`/`compiler-builtins`
only and **no crate type DIEs** (checked with `llvm-dwarfdump --name=BigNum`;
the candidate's `debug = 2` build does have them). The source comparison above is
the evidence that exists; it is not a substitute for a compiled-layout diff.

### 1.4 Verdict on the ABI claim

**Consumer-visible ABI is unchanged:** no exported symbol added, removed, or
changed type/version/arity; all exported object sizes unchanged; all `ECDSA_*`
sizes unchanged. **The stronger claim "internals only" is not literally true at
the `#[repr(C)]` level:** `BnCtx` changed, and one test-only `#[repr(C)]` type was
added. The `BnCtx` change is ABI-neutral because `BN_CTX` is opaque. (The
`BnCtx` body change has since been **resolved** — §1.3 above — by encoding the
poison in existing storage, restoring the pre-F2 layout.)

---

## 2. Closure analysis re-run

### 2.1 FRC-5 call-site inventory (OpenSSH *and* curl scope: the kernels)

`forensics/tools/frc_callsites.py` re-derived against `642d3e74`:

| disposition | shipped `6188dbdc` | candidate `642d3e74` |
|---|---:|---:|
| `DISCHARGED` | 0 | **0** |
| `EXCLUDED` | 36 | **36** |
| `BLOCKED` | 51 | **50** |
| total | 87 | **86** |
| object / source | 14 / 73 | **13 / 73** |

All five kernels survive as symbols (`mont_mul_fallible` `0x161200`,
`mont_mul_ladder_into` `0x271470`, `mod_exp_core_consttime_staged` `0x273b40`,
`wide_mul_x86` `0x2bc8b0`, `mont_reduce_into` `0x2bca40`). Every source site keeps
its disposition (line numbers shifted; 36 `EXCLUDED`, 37 `BLOCKED`). **No site
became `DISCHARGED`; no `BLOCKED` site became `EXCLUDED`.**

**The one object-site change.** The shipped inventory resolved one indirect call,
`P256Scalar::invert → mont_reduce_into` at `0x50129a` (`indirect-resolved`). In
the candidate that edge does not exist: `P256Scalar::invert` now calls
`P256Scalar::mul` and `from_canonical_reduced`, and the tool's one-step indirect
resolver finds none (0 resolved of 71,114 indirect `call`/`jmp` instructions).

The tool's count is a **lower bound**, and the reason is visible in the
disassembly: there is an address-taken reference and a call through it to
`mont_reduce_into` inside `fixed_base::to_affine<Mont<FieldDomain>>`:

```text
2b273d: lea    0xa2fc(%rip),%r12    # 2bca40 <...16mont_reduce_into>
...
2b275d: call   *%r12
```

The register load is several instructions before the call, so the FRC-5 rule
("resolve an indirect call only from the immediately preceding register load")
does not resolve it. A hand count therefore has **at least 14 object sites** at
the candidate (13 resolved + this one), not 13. The tool's documented limitation
(`frc5/RECEIPT.md` §6) is the cause; the kernel is not dead. This is not a
status improvement or regression in the obligations — the site is reachable and
`BLOCKED` either way — but the inventory must not be read as "one fewer reachable
site".

> **Correction (2026-11-30).** The limitation above was a resolver defect, not a
> bound. `forensics/tools/frc_callsites.py` now resolves same-basic-block
> reaching definitions and `R_X86_64_RELATIVE` memory slots with per-site
> witnesses. At this candidate it reports **99 sites — 0 `DISCHARGED`, 36
> `EXCLUDED`, 63 `BLOCKED`** (object 26 = 13 direct + 2 register-reaching-def +
> 11 GOT-slot), and **13 of 71,114** indirect instructions resolve (not 0). The
> hand count of "at least 14" was itself short: `0x2b275d` and `0x2b2a7c` share the
> definition at `0x2b273d`, and the `.got` slot `0x8f3e20`
> (`R_X86_64_RELATIVE 2bca40`) is called at eleven sites. The shipped DSO moves
> from 87 to 94 sites (7 new GOT edges). Diagnosis, fix, coverage statement and
> refusal: `evidence/frc/FRC5-RESOLVER.md`. No site is discharged.

### 2.2 FRC-6 consumer witnesses

`forensics/tools/frc_consumer.py` re-derived against `642d3e74`, using the
recorded consumer import fingerprints (`forensics/downstream/usage-fingerprints.json`):

| family | imports | `LINKED` | `NO_PATH` | `UNRESOLVED` |
|---|---:|---:|---:|---:|
| `family:openssh` | 179 | 0 | **179** | 0 |
| `family:curl` | 227 | 0 | **167** | **60** |

OpenSSH's result is **identical to FRC-6's recorded `0 of 179`**: the direct-call
graph still finds no path from any imported symbol to a kernel, because the EVP
and provider layers dispatch through function pointers.

curl is **not** an equivalent run. 60 of its 227 imports are `libssl.so.3`
symbols (`SSL_*`, `TLS_*`, `OPENSSL_init_ssl`, `d2i_/i2d_SSL_SESSION`, …), which
are not defined in a libcrypto DSO; `frc_consumer.py` reports them `UNRESOLVED`.
Of the 167 libcrypto imports, none reaches a kernel by direct calls. The tool has
no libssl graph and no indirect resolution, so this is not a curl closure result;
it is a partial, libcrypto-only reachability result.

**No `LINKED` witness exists for either family, and no `EXECUTED` witness exists
for either.** FRC-6's acceptance is `EXECUTED`; it remains `ABSENT`.

### 2.3 Full `consumer_closure.py` re-run: NOT_RUN

`forensics/tools/consumer_closure.py` needs the exact downstream consumer
artifact. Both recorded artifacts are **absent from this venue**:

```text
artifact not found: /home/user/openssl-rs/court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh
artifact not found: /home/user/openssl-rs/court/tmp/curl-049/curl-8.10.1/lib/.libs/libcurl.so.4.8.0
```

The receipt-recorded identities are `c7fe11e1…` (OpenSSH `ssh`, b86) and
`7dfe9b54…` (`libcurl.so.4.8.0`, curl-049). The current install tree also has no
`libssl.so.3` at candidate identity (the candidate build packaged libcrypto
only), so even a rebuilt curl could not be bound end-to-end to `642d3e74` through
libssl. Machine record: `CONSUMER-CLOSURE-NOTRUN.json`.

**Consequence:** no closure status change is claimed for either family from
`consumer_closure.py`. The earlier receipts are not current to `642d3e74`:
`closure-ssh-b86.json` is `REFUSED` (2 reachable `BLOCKED` obligations) at its own
candidate, and `closure-curl-049.json` is `ACCEPTED` with
`safe_compatible: false` at its own candidate. Neither is evidence about
`642d3e74`.

### 2.4 What did and did not change

| analysis | can it be re-run at `642d3e74`? | result |
|---|---|---|
| FRC-5 call-site inventory | yes (identity override only) | 86 sites, 0 `DISCHARGED`; one indirect edge disappeared structurally; a replacement indirect edge exists but is below the tool's resolution rule |
| FRC-6 OpenSSH witnesses | yes | 179 `NO_PATH`, identical |
| FRC-6 curl witnesses | partially (libcrypto only) | 167 `NO_PATH`, 60 `UNRESOLVED` (libssl imports) |
| `consumer_closure.py` obligations | **no** — consumer binaries and candidate libssl absent | `NOT_RUN` |

---

## 3. The P-256 signing path as a consumer sees it

### 3.1 Imported symbols

**OpenSSH** (179 imports) imports no `ECDSA_do_sign`/`ECDSA_sign*`; it imports the
EVP entry points and the EC key/group/point surface:

- EVP: `EVP_DigestSignInit`, `EVP_DigestSign`, `EVP_DigestVerifyInit`,
  `EVP_DigestVerify`, `EVP_PKEY_get1_EC_KEY`, `EVP_PKEY_get0_EC_KEY`,
  `EVP_PKEY_set1_EC_KEY`, `EVP_PKEY_cmp`, `EVP_PKEY_get_bits`,
  `EVP_PKEY_get_size`, `EVP_PKEY_CTX_new_id`, `EVP_PKEY_keygen*`;
- ECDSA: `ECDSA_SIG_new/free/get0/set0`, `ECDSA_size`, `d2i_ECDSA_SIG`,
  `i2d_ECDSA_SIG`;
- EC: `EC_KEY_new*`, `EC_KEY_generate_key`, `EC_KEY_set_private_key`,
  `EC_KEY_set_public_key`, `EC_KEY_set_group`, `EC_KEY_get0_*`, `EC_KEY_dup`,
  `EC_GROUP_new_by_curve_name`, `EC_GROUP_cmp/get_curve_name/get_degree/
  get_order`, `EC_POINT_*`, and the `EC_KEY_METHOD_*` / `EC_KEY_OpenSSL` /
  `EC_KEY_set_method` family.

**curl** (227 imports) imports **no ECDSA or EC_KEY symbol at all**. Its
OpenSSL use is `EVP_Digest*`, `EVP_PKEY_get*` introspection, and 60 libssl
symbols. It has no signing call site of its own.

### 3.2 OpenSSH, file-backed ECDSA key

Pinned OpenSSH 9.9p1 (`V_9_9_P1`, `ssh-ecdsa.c`) signs with
`sshkey_pkey_digest_sign()`, which calls `EVP_DigestSignInit`/`EVP_DigestSign`
(`sshkey.c`). The path in the candidate is:

```text
EVP_DigestSign
  → provider ecdsa_sign_directly                  (src/provider/ecdsa_sig.rs:400)
  → nonce_type == 0 → ECDSA_sign_ex               (:432-459)
  → EC_KEY_METHOD.sign = ossl_ecdsa_sign          (default method; src/ec/ecdsa.rs:156)
  → ECDSA_do_sign_ex                              (src/ec/ecdsa.rs:93)
  → EC_KEY_METHOD.sign_sig = ossl_ecdsa_sign_sig  (src/ec/ecdsa_ossl.rs:132)
  → group ecdsa_sign_sig = ossl_ecdsa_simple_sign_sig (:877)
  → sign_sig_impl(dgst, …, preset_typed = None)   (:912)
  → ecdsa_sign_setup(…, &mut typed_setup)         (:1061)
  → typed_nonce_admits(group) && adopts_scalar(d) (src/ec/p256/fixed_base.rs:1336, :888)
  → draw_typed_nonce (KDF/range draw)             (:1426)
  → typed_base_mul_x → table_mul → to_affine     (:1246, :426, :482)
       to_affine → mont_reduce_into (indirect, 0x2b275d) + wide_mul_x86
  → typed order inverse via P256Scalar::invert
  → try_sign_scalar_typed                         (:1599)
  → P256Scalar mul/add → mont_reduce_into + wide_mul_x86 (order domain)
  → declassify_coordinate_fixed(r/s) → BIGNUM
```

The typed path is live in release: `#[cfg(not(test))] let typed_disabled =
false` (`src/ec/ecdsa_ossl.rs:494-496`), and `default_kernel_id()` returns
`KernelId::Mont` unconditionally (`src/ec/p256.rs:1132-1141`). The ordinary
(random-nonce) `ECDSA_do_sign_ex` path reaches `ecdsa_sign_setup` with a
non-NULL typed slot, so the typed nonce is **not** limited to the deterministic
provider entry. `EC_KEY_set_private_key` establishes the four-limb private
scalar for P-256 (`src/ec/key.rs:1440`), so `adopts_scalar` accepts a normal
file-loaded key.

**Which arm by key type:**

| OpenSSH ECDSA key | admission | arm |
|---|---|---|
| `nistp256` (file/agent key, default method) | `admits` true (`p`, `n`, `a`, `b`, cofactor 1 and `G` exactly; plain ladder; no method `mul`/`field_inverse_mod_ord`; `mont_data` present; Mont kernel) | **fully typed** nonce + typed `k·G` + typed inverse + typed `s` |
| `nistp384`, `nistp521` | `admits` false (field/order/generator differ) | **generic BIGNUM** Montgomery sequence; typed kernels not used |
| Ed25519/RSA | not an ECDSA key | not this path |

This is a source-level path statement, not an executed observation: the `ssh`
binary is absent (§2.3), so the key actually used at run time and the observed
call chain are **NOT ESTABLISHED**. What is established is that the library's
dispatch, given a P-256 group and the default key method, takes the typed arm.

### 3.3 OpenSSH, PKCS#11-backed ECDSA key

OpenSSH imports `EC_KEY_METHOD_new`, `EC_KEY_METHOD_get_sign`,
`EC_KEY_METHOD_set_sign`, `EC_KEY_OpenSSL` and `EC_KEY_set_method` from
`ssh-pkcs11-client.c`, which is linked into `ssh`. In `V_9_9_P1` that file does:

```c
ec_meth = EC_KEY_METHOD_new(EC_KEY_OpenSSL());
EC_KEY_METHOD_get_sign(ec_meth, &ec_sign, NULL, NULL);
EC_KEY_METHOD_set_sign(ec_meth, ec_sign, NULL, ecdsa_do_sign);
```

`ecdsa_do_sign` is OpenSSH's forwarding callback that sends the digest to
`ssh-pkcs11-helper`; it is **not** `ossl_ecdsa_sign_sig`. `ECDSA_do_sign_ex`
dispatches through `(*eckey).meth.sign_sig` (`src/ec/ecdsa.rs:102`), so for a
PKCS#11 ECDSA key the crate's `sign_sig_impl`, the typed nonce, the typed
`k·G`, the typed inverse and the typed `s` are **all bypassed**; the signing
happens in the helper. The typed kernels are not on that path.

### 3.4 curl

curl has no ECDSA import and no signing call site. Two cases:

- **Server-certificate ECDSA (the normal TLS client case):** curl asks libssl
  to verify the peer; that is the **verify** arm, not `sign_sig_impl`. No typed
  signing kernel is involved.
- **ECDSA client certificate (TLS client auth):** libssl would call the same
  EVP/provider signing path as §3.2, and a P-256 key would reach the typed arm.
  But libssl at `642d3e74` is **absent from this venue**, and the curl artifact
  is absent, so this is **NOT ESTABLISHED** for curl at the candidate.

The 60 `UNRESOLVED` FRC-6 entries are exactly the libssl symbols that carry this
case; a libcrypto-only direct-call analysis cannot resolve them.

---

## 4. Graduation: nothing graduates

`SAFE_COMPATIBLE` requires **every** mechanism in a consumer's conservatively
established dependency closure to be `SAFETY_DISCHARGED`, with unresolved
dependencies accounted for. That is not the state of the campaign, and none of
the work above changes it:

1. **FRC-5 still has 0 `DISCHARGED` sites** (0 of 86). `DISCHARGED` is gated on
   FRC-1 (mathematical correctness) and FRC-2 (memory correctness), both
   `PARTIAL`, and on FRC-4 (source↔binary correspondence) for the inlined
   helpers, also `PARTIAL`/`BLOCKED`.
2. **The residuals document still records `BLOCKED` items**
   (`evidence/frc3/RESIDUALS-FINAL.md` §1): item 1 (caller-supplied `kinv`
   address read), item 5 (non-P-256 generic arithmetic), 6c (unattributed
   `sign_setup` branch), 6d (unattributed `limbs::cmp`), 7.2 (generic `r`/`s`
   length), 7.3 (generic nonce-KDF), 7.7 (unchecked `i2d_ECDSA_SIG` return),
   7.8 (no release-DSO/SEAL measurement of the post-§20 candidate), 7.9 (the
   magnitude of the address observations). `ACCEPTED` residuals are still
   residuals and are not `FIXED` or `PASS`.
3. **The most recent recorded OpenSSH closure is itself `REFUSED`**
   (`evidence/closure-ssh-b86.json`: 2 reachable `BLOCKED` obligations), and the
   recorded curl closure is `ACCEPTED` but with `safe_compatible: false` and at a
   different candidate. Neither is `SAFE_COMPATIBLE`, and neither describes
   `642d3e74`.
4. **No `EXECUTED` FRC-6 witness exists** for either consumer; a `LINKED` witness
   does not exist either. FRC-6's acceptance is not met.

Therefore: **no consumer's state is upgraded. OpenSSH and curl remain
not-`SAFE_COMPATIBLE`; nothing in this re-evaluation is a graduation.** The
P-256 typed path running in release changes performance and the residual-risk
shape, not the discharge state of the kernels or the consumers.

---

## 5. What could not be determined

- **No consumer-executed witness.** The `ssh` (`c7fe11e1…`) and
  `libcurl.so.4.8.0` (`7dfe9b54…`) artifacts are absent, so the actual imported
  binary's call chain, and the key type actually used, are not observed.
  §3.2–3.4 are static source/dispatch arguments.
- **No full `consumer_closure.py` result at `642d3e74`.** The tool refuses on the
  absent artifacts; the failure is recorded, not converted into a result.
- **No candidate libssl.** curl's TLS signing path cannot be bound to
  `642d3e74`; the 60 libssl imports remain `UNRESOLVED`.
- **No binary layout diff for the shipped DSO.** It has no crate type DWARF.
  The `#[repr(C)]` comparison is source-level.
- **No arity from ELF.** Arity is established only by the source signature
  comparison at the two commits.
- **FRC-5 object counts are a lower bound.** The resolver misses the
  multi-instruction address-taken indirect call at `0x2b275d`; the hand count is
  at least 14 object sites.
- **No test gate was run.** No source was modified, so no `cargo test`,
  `fmt` or `clippy` was required or run; the test gate is **NOT_RUN** for that
  reason. The only repository changes are this document, the machine records
  above, and the regenerated `evidence/frc/PACKAGE.json`.

---

## 6. Reproduction

```sh
# ABI: exported symbols, arity (source), #[repr(C)] items
python3 evidence/frc/closure-reeval/abi_diff.py \
  artifacts/phase2/install/lib/libcrypto.so.3 \
  court/frc4/canddf59/candidate/libcrypto.so.3.stripped \
  4d93c937 df5952ee

# FRC-5 inventory at the candidate (writes CALL-SITES-642d3e74.json)
python3 evidence/frc/closure-reeval/run_callsites.py

# FRC-6 witnesses at the candidate (writes WITNESSES-642d3e74.json)
python3 evidence/frc/closure-reeval/run_consumer.py

# Full closure: refused on the absent consumer artifacts
python3 forensics/tools/consumer_closure.py --family openssh \
  --artifact court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh \
  --install artifacts/phase2/install --output /tmp/closure-ssh-reeval.json
```

The FRC-5/FRC-6 runners import the established tools unchanged and override only
`DSO` and the expected digest; the analysis code is the recorded tool, not a
rewrite.
