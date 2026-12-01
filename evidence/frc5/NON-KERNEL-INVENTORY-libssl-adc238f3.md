# Non-kernel indirect-call inventory — libssl `adc238f3`

**Status: `PARTIAL`; this is an inventory, not a discharge.** The four
mechanism groups reachable from curl's verified HTTPS GET —
`TLS-HANDSHAKE`, `TLS-RECORD`, `CERT-CHAIN-VERIFY`, `X509-PARSE` — were
recorded as `BLOCKED_NO_FRC_COVERAGE` because no FRC-5 inventory described
the non-kernel crypto they execute. This record supplies that inventory:
every indirect `call`/`jmp` inside the mechanism modules is classified
from its own witness. **No site is `DISCHARGED`.**

## 1. Identity

| item | value |
|---|---|
| subject DSO | `artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3` |
| sha256 | `adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac` |
| build-id | `9d99245edb5d200b3e9224b4dc03a04e677bc673` |
| source commit | `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac` |
| inventory | `evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json` |
| runner | `evidence/frc5/run_nonkernel_libssl_adc238f3.py` |
| adjudicator | `evidence/frc5/adjudicate_nonkernel_libssl_adc238f3.py` |

## 2. Method

The established resolver `forensics/tools/frc_callsites.py` is extended,
not replaced: `derive_module_inventory` takes the subject DSO and the
module filter as parameters and reuses the same reaching-definition /
relocation-witness discipline as the five-kernel inventory. Each site is
classified by the mechanism that writes its target:

| class | witness | caller obligation |
|---|---|---|
| `compiler-materialised` | the call encodes its target; a same-block `lea` loads a local entry; or a computed jump table over read-only data | none for the dispatch |
| `loader-relocation` | a RIP-relative slot whose only writer is an `R_X86_64_RELATIVE` / `GLOB_DAT` / `JUMP_SLOT` relocation | none for the dispatch |
| `application-callback` | the target is read from an application-writable slot (allocator hook, verify callback, method/template registry) | needs a per-call-site witness; **not excludable by class** |
| `interface-dispatch` | the target is read from a library-filled method table (provider cipher hw, EC_METHOD, AES block selector) | not excludable by assumed class; witness names the table |
| `unresolved` | the reaching definition is outside the basic block or is an incoming argument | the conservative limit of the method |

## 3. Sites per group

| group | total | compiler | loader | application | interface | unresolved |
|---|---:|---:|---:|---:|---:|---:|
| `TLS-HANDSHAKE` | 3686 | 334 | 2407 | 486 | 1 | 458 |
| `TLS-RECORD` | 2535 | 65 | 1944 | 238 | 100 | 188 |
| `CERT-CHAIN-VERIFY` | 4532 | 240 | 3576 | 316 | 0 | 400 |
| `X509-PARSE` | 1203 | 46 | 884 | 160 | 4 | 109 |

Total: **11956** indirect sites
(8811 loader-relocation, 685 compiler-materialised, 1200 application-callback, 105 library interface dispatch, 1155 unresolved).

Exact per-site records (address, caller, instruction, class, target,
interface) are in the machine inventory.

## 4. Interfaces behind the dispatch sites

| interface | sites | application-fillable | filled by |
|---|---:|---|---|
| `ASN1_ITEM.funcs` | 11 | yes | ASN1_ITEM.funcs at offset 0x20, read as ASN1_AUX (asn1_cb/asn1_const_cb), ASN1_EXTERN_FUNCS (asn1_ex_*) or ASN1_PRIMITIVE_FUNCS (prim_*); a caller may build an ASN1_ITEM and hand it to the ASN1_item_* entry points |
| `BIO_METHOD` | 1 | yes | BIO_meth_new / a caller-supplied BIO writes the DER (BIO->method->bwrite) |
| `CRYPTO_set_mem_functions allocation hooks` | 1176 | yes | CRYPTO_set_mem_functions (runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN) |
| `EC_METHOD` | 1 | no | EC_GF2m_simple_method group method table ((*group).meth) |
| `EVP_PKEY_METHOD` | 3 | yes | EVP_PKEY_meth_add0 / ENGINE-registered method; the application table is searched before standard_methods |
| `EvpAesKey.block` | 1 | no | AES block-function selector set by aes_*_init_key (aes_encrypt_block / aes_encrypt_ni) |
| `FnMut closure (rfunc)` | 4 | no | a compiler-generated Rust closure parameter inside ASN1_mbstring_ncopy; not an application interface |
| `PROV_CIPHER_HW` | 99 | no | built-in provider per-cipher implementation table (hw->cipher / hw->cipherupdate / hw->cipherfinal) |
| `X509_STORE_CTX.verify_cb` | 9 | yes | X509_STORE_CTX_set_verify_cb (application verify callback) |

### Deciding witnesses

- **TLS-HANDSHAKE** — `CRYPTO_set_mem_functions allocation hooks` at `0x1470a5` in `openssl_rs::provider::kdf::hkdf_reset` (`call *%rcx`), filled by CRYPTO_set_mem_functions (runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN).
- **TLS-RECORD** — `CRYPTO_set_mem_functions allocation hooks` at `0x162813` in `openssl_rs::provider::mac::siphash_free` (`jmp *%rcx`), filled by CRYPTO_set_mem_functions (runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN).
- **CERT-CHAIN-VERIFY** — `CRYPTO_set_mem_functions allocation hooks` at `0x13ca1a` in `openssl_rs::rsa::ossl::derive_kdk` (`call *%rcx`), filled by CRYPTO_set_mem_functions (runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN).
- **X509-PARSE** — `CRYPTO_set_mem_functions allocation hooks` at `0x176f59` in `<openssl_rs::x509::x509_acert::AttDataBuf as core::ops::drop::Drop>::drop` (`jmp *%rcx`), filled by CRYPTO_set_mem_functions (runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN).

## 5. Adjudication

| group | verdict | specific dependency |
|---|---|---|
| `TLS-HANDSHAKE` | **BLOCKED_TECHNICAL** | 486 application-controlled sites (the allocator seam, CRYPTO_set_mem_functions FREE_FN dispatch) and 458 unresolved register targets; the one library interface dispatch is EC_METHOD. |
| `TLS-RECORD` | **BLOCKED_TECHNICAL** | 238 application-controlled sites (the allocator seam) and 100 library interface dispatches (PROV_CIPHER_HW 99, EvpAesKey.block 1), plus 188 unresolved register targets. |
| `CERT-CHAIN-VERIFY` | **BLOCKED_TECHNICAL** | X509_STORE_CTX.verify_cb (9 sites, application verify callback, called through unwrap_unchecked in asid_validate_path_internal), EVP_PKEY_METHOD (3 sites, application/ENGINE method registry), the allocator seam, and 400 unresolved register targets. |
| `X509-PARSE` | **BLOCKED_TECHNICAL** | ASN1_ITEM.funcs (11 sites: ASN1_AUX/ASN1_EXTERN_FUNCS/ASN1_PRIMITIVE_FUNCS callbacks; a caller may build an ASN1_ITEM), BIO_METHOD (1 site), the allocator seam (148 sites), 4 FnMut-closure interface dispatches, and 109 unresolved register targets. |

All four groups **narrow from `BLOCKED_NO_FRC_COVERAGE` to
`BLOCKED_TECHNICAL`**: an inventory now exists and the blocking dependency
is named per site. None is `EXCLUDED`, because each group contains
application-controlled function pointers (the allocator seam in all four;
`verify_cb` and `EVP_PKEY_METHOD` in certificate verification;
`ASN1_ITEM.funcs` and `BIO_METHOD` in parsing), and each contains
unresolved register targets.

The allocator seam is the dominant application-controlled interface.
`CRYPTO_set_mem_functions` stores `MALLOC_FN` / `REALLOC_FN` / `FREE_FN`
(`src/runtime/mem.rs:158-160`) and the code selects the installed hook or
`default_free` with `mov; test; lea; cmovne; call`
(`src/runtime/mem.rs:490`). Those sites are application-controlled by
contract; the source also documents the re-entrancy contract on the hooks
(`CRYPTO_set_mem_functions`, `src/runtime/mem.rs:1200-1212`).

## 6. What this does and does not establish

**Establishes (candidate-bound):**

- the four non-kernel groups now have a per-site indirect-call inventory
  bound to libssl `adc238f3` and source `d6b0c395`;
- the bulk of indirect transfers are loader relocations to libc
  (`memcpy`, `memset`, `free`, …) and compiler-materialised local targets,
  which impose no caller obligation on the dispatch;
- the application-controlled interfaces are named and located: allocator
  hooks (all groups), `verify_cb`, `EVP_PKEY_METHOD`, `ASN1_ITEM.funcs`,
  `BIO_METHOD`;
- the library-filled interface tables are distinguished from
  application-fillable ones (`PROV_CIPHER_HW`, `EC_METHOD`,
  `EvpAesKey.block`, `FnMut` closure).

**Does not establish:**

- any algorithmic or memory-safety discharge (FRC-1/2/4 remain `PARTIAL`;
  0 sites `DISCHARGED`);
- that the callees of loader/compiler targets are safe;
- that any site is or is not executed on curl's GET (FRC-6 `EXECUTED` is
  `ABSENT`); a configuration observation (curl installs no custom
  allocator, verify callback, provider, ENGINE or ASN1_ITEM) is not a
  dispatch exclusion;
- a resolution of the 1,155 unresolved register targets, which need a
  function-scope dominator analysis.

## 7. Safety-relevant findings

- **Allocator seam on the crypto path.** 1,176 indirect sites in the four
  groups dispatch through `CRYPTO_set_mem_functions` hooks. This is the
  same seam as the STOP-class embedded-copy finding (two crypto states;
  `CRYPTO_set_mem_functions` does not see libssl's allocations). The
  inventory locates every dispatch site; it does not prove a
  mismatched-allocation free at any of them.
- **`verify_cb` is called through `unwrap_unchecked`.** In
  `x509::v3_asid::asid_validate_path_internal` the application verify
  callback is invoked as `((*ctx).verify_cb.unwrap_unchecked())`. The
  non-NULL precondition is a caller/external-ABI obligation; the inventory
  names the site, and whether every construction establishes it is a
  retained obligation (not proven here).
- **No new unsafe site was introduced by this inventory**; `src/` was not
  modified.

## 8. Obligations

- **Discharged:** 0.
- **Retained:** FRC-1/2/4 (`PARTIAL`); the 1,200 application-callback
  sites; the 105 library interface dispatches; the 1,155 unresolved
  register targets; FRC-6 `EXECUTED` (`ABSENT`); the STOP-class
  embedded-copy allocator-state defect.
- **Newly introduced:** none in memory safety. One evidence-identity
  obligation is *closed for the dispatch axis*: the four groups now have a
  per-site inventory bound to `adc238f3`.
- **Hidden: 0.** Every indirect transfer in the inventoried modules is
  counted under exactly one class; nothing is silently omitted.

## 9. Reproduction

```text
export OPENSSL_RS_SUBAGENT=1
# cap = min(4g, available-8g), floor 2g; reuse a running court only when
# the declared peak is below half of available
bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc5/run_nonkernel_libssl_adc238f3.py
bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 evidence/frc5/adjudicate_nonkernel_libssl_adc238f3.py
```
