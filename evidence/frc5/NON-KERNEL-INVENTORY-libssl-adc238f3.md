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

### 3.1 Exclusive partition (machine-checked, 2026-12-01)

Each site carries exactly one `class` (the JSON record has a single string
field), so the five classes are an **exclusive partition**. The rows below are
the per-group sums of the per-site records; every row sums to its site total.

| group | total | loader | compiler | application | interface | unresolved |
|---|---:|---:|---:|---:|---:|---:|
| `TLS-HANDSHAKE` | 3,686 | 2,407 | 334 | 486 | 1 | 458 |
| `TLS-RECORD` | 2,535 | 1,944 | 65 | 238 | 100 | 188 |
| `CERT-CHAIN-VERIFY` | 4,532 | 3,576 | 240 | 316 | 0 | 400 |
| `X509-PARSE` | 1,203 | 884 | 46 | 160 | 4 | 109 |
| **GRAND** | **11,956** | **8,811** | **685** | **1,200** | **105** | **1,155** |

Total: **11,956** indirect sites
(8,811 loader-relocation, 685 compiler-materialised, 1,200
application-callback, 105 library interface dispatch, 1,155 unresolved).

**Reconciliation (2026-12-01).** A review reported that the classification
counts did not sum to 11,956, using **9,811** loader relocations. That figure is
a transposition of the measured **8,811**; it does not occur in this inventory or
in the machine record. The review's 12,851 (four classes) and 12,956 (adding the
105 `interface-dispatch` sites) are each exactly **1,000** too high, and that
1,000 is the whole of the error: `9,811 − 8,811 = 1,000`. There is no overlap and
no missing site. The 105 `interface-dispatch` sites are disjoint from the 1,200
`application-callback` sites, so counting both is valid (they sum to 1,305); the
defect is solely the loader figure.

Two exclusive partitions therefore exist, and each totals 11,956:

| record | loader | compiler | application | interface | unresolved | total |
|---|---:|---:|---:|---:|---:|---:|
| this record (5 classes) | 8,811 | 685 | 1,200 | 105 | 1,155 | 11,956 |
| `…basetype.json` (4 classes) | 8,811 | 685 | 1,305 | — | 1,155 | 11,956 |

The corrected record folds the 105 `interface-dispatch` sites into
`application-callback` (they are not excludable after the base-type correction;
see `INTERFACE-BASE-TYPE-CORRECTION.md`), so 1,200 + 105 = 1,305. Neither
partition is a re-count of the other: they are two classifications of the same
11,956 sites, and the base-type record is the superseding one for the *interface*
question only. `check_partition_libssl_adc238f3.py` recomputes both from the
per-site JSON and fails if any row or grand total differs.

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

> **Correction (2026-12-01, §7.2).** The 11 sites grouped here as
> `ASN1_ITEM.funcs` are in fact calls through `ASN1_TEMPLATE.item` (the
> `ASN1_ITEM_EXP` accessor, `utl::call_item_exp`). The offset heuristic matched
> `ASN1_ITEM.funcs` at 0x20, but the base register is the template, whose `item`
> field is also at 0x20. The `funcs` members named in the row are adjudicated
> separately in §7.2; none is a defect.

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
- **`verify_cb` — ADJUDICATED 2026-12-01 (this batch), see §7.1.** In
  `x509::v3_asid::asid_validate_path_internal` the application verify
  callback was invoked as `((*ctx).verify_cb.unwrap_unchecked())`. The
  inventory recorded the non-NULL precondition as a retained external-ABI
  obligation. Adjudication split it into two axes; the entry axis is not a
  defect (obligation discharged), the mid-walk axis is a real defect that
  has been fixed. §7.1 carries the verdict and witnesses.
- **No new unsafe site was introduced by this inventory**; `src/` was not
  modified.

### 7.1 `verify_cb` adjudication (FRC-5, bounded unit, 2026-12-01)

- **Entry axis — NOT a defect; obligation discharged, not retained.** A
  C-valid caller can clear the callback and still reach the ASID entry:
  `X509_STORE_CTX_set_verify_cb(ctx, NULL)` is a plain assignment in the
  authority (`crypto/x509/x509_vfy.c:2958-2962`); the non-NULL default comes
  only from `X509_STORE_CTX_init` (`:2788-2790`, `null_callback`). Both the
  public `X509v3_asid_validate_path` (`src/x509/v3_asid.rs:2097`) and
  `asid_validate_path_internal` (`:1894`) reject `verify_cb == NULL` exactly
  as the authority does (`crypto/x509/v3_asid.c:848` and `:729`) and return
  0 before `validation_err`. Witness:
  `evidence/frc5/tools/verify_cb_asid_probe.c` (runner
  `run_verify_cb_asid_probe.sh`) drives a populated chain with the callback
  cleared; both the candidate and the pinned authority answer
  `asid_with_null_cb=0`, no crash.
- **Mid-walk axis — REAL defect (fixed).** The `unsafe fn`'s contract
  "`verify_cb` non-NULL whenever `ctx` is non-NULL" cannot be established at
  the `validation_err` call sites: `validation_err` itself invokes the
  application callback (`src/x509/v3_asid.rs:1863`), which may call
  `X509_STORE_CTX_set_verify_cb(ctx, NULL)`; a later `validation_err` in the
  same walk then ran `unwrap_unchecked()` on `None` — a hidden,
  undischargeable obligation and UB. The authority has the same UB (it calls
  through the NULL slot, `v3_asid.c:708`); §17 says do not reproduce it. The
  sibling `v3_addr` already treated this as a defect
  (`validation_err_after_the_callback_clears_itself_uses_the_default`). Fixed
  to match: `None => 0` (the default callback returns its `ok` argument, 0).
  Witness: the new test
  `x509::v3_asid::tests::validation_err_after_the_callback_clears_itself_uses_the_default`
  aborts on the pre-fix code (`unsafe precondition(s) violated:
  hint::unreachable_unchecked must never be reached`, SIGABRT) and passes
  after the fix. A C differential cannot distinguish this axis (the cached
  `rfc3779_asid` field is internal, and the authority crashes too).
- **`ASN1_ITEM.funcs` (11 sites) — ADJUDICATED 2026-12-01 (this batch), see §7.2.**
  The inventory's interface label was wrong: all 11 are `ASN1_TEMPLATE.item`
  (`ASN1_ITEM_EXP`) accessor calls. Adjudication finds no defect; the gate is
  discharged as `EXTERNAL_ABI_CONTRACT_SATISFIED` with a caller-built-item court.

### 7.2 `ASN1_ITEM` dispatch family (11 sites) — adjudicated 2026-12-01

**Verdict: no defect. 11/11 `EXTERNAL_ABI_CONTRACT_SATISFIED` (and
`NO_CALLER_OBLIGATION` for crate-owned statics); `hidden = 0`; no source change.**

**What the pointer actually is.** Disassembly of the frozen candidate (libssl
`adc238f3`; the same asn1 code is in libcrypto `2ec587d7` from the same prefix)
shows every one of the 11 sites is `call *0x20(<template>)`: the
`ASN1_TEMPLATE.item` slot, an `ASN1_ITEM_EXP` accessor invoked by
`utl::call_item_exp` (`src/asn1/utl.rs:89`), not an `ASN1_ITEM.funcs` member.
The authority calls the same accessor unconditionally through `ASN1_ITEM_ptr`
(`tasn_new.c:208,251`, `tasn_fre.c:141,146`, `tasn_dec.c:653,678,683,689,700,709`,
`tasn_enc.c:304,333,347,360,368`, `tasn_prn.c:270,313,325`) and `ASN1_ADB_ptr`
(`tasn_utl.c:240`).

| # | address | caller (module) | source call site |
|---|---|---|---|
| 1 | `0x2d8836` | `asn1::new::item_embed_new` | `template_new`, `src/asn1/new.rs:458` |
| 2 | `0x2d89b0` | `asn1::new::item_embed_new` | second inlined `template_new`, `src/asn1/new.rs:458` |
| 3 | `0x2d8a4a` | `asn1::new::template_clear` | `src/asn1/new.rs:482` |
| 4 | `0x3f1c2a` | `asn1::d2i::template_noexp_d2i` | `src/asn1/d2i.rs:2347` |
| 5 | `0x3f302d` | `asn1::fre::template_free` | `SET OF`/`SEQUENCE OF` path, `src/asn1/fre.rs:420` |
| 6 | `0x3f308e` | `asn1::fre::template_free` | field path, `src/asn1/fre.rs:432` |
| 7 | `0x3f36f2` | `asn1::utl::do_adb` | `src/asn1/utl.rs:549` |
| 8 | `0x3f4ae2` | `asn1::tasn_prn::asn1_template_print_ctx` | `sname`, `src/asn1/tasn_prn.rs:443` |
| 9 | `0x3f4b57` | `asn1::tasn_prn::asn1_template_print_ctx` | final item print, `src/asn1/tasn_prn.rs:563` |
| 10 | `0x3f4bfe` | `asn1::tasn_prn::asn1_template_print_ctx` | `SET OF`/`SEQUENCE OF` element, `src/asn1/tasn_prn.rs:523` |
| 11 | `0x4ad964` | `asn1::i2d::template_ex_i2d` | `src/asn1/i2d.rs:800` |

**Owner classification.** For a crate-owned item the template and its accessor
are a crate-internal static: every crate `Asn1Template` initialiser names a
getter function (`ASN1_ANY_it`, `INT32_it`, `item_ref(...)`; none is null). For a
*caller-built* item — reachable only through the exported
`ASN1_item_new/_d2i/_i2d/_free/_print` C ABI, all `pub unsafe extern "C"`, so
no safe-Rust caller — the accessor is caller-supplied, but it is exactly the
`ASN1_ITEM_ref` accessor the documented `ASN1_ITEM_*` macros install, and the
authority calls it under the same precondition. A caller that leaves
`tt->item` NULL or dangling is ABI-invalid in both; that is the boundary, not a
crate assumption the authority does not also make.

**The `funcs` members the inventory named — checked separately.** The authority
permits NULL in `asn1_cb` (`tasn_new.c:68-71`, `tasn_fre.c:40-43`),
`asn1_ex_new`/`asn1_ex_new_ex`/`asn1_ex_clear` (`tasn_new.c:78-84,180`),
`asn1_ex_free` (`tasn_fre.c:82`) and `asn1_ex_print` (`tasn_prn.c:182-184`); it
requires non-NULL `asn1_ex_d2i`/`asn1_ex_d2i_ex` and `asn1_ex_i2d`, dereferencing
them with no guard (`tasn_dec.c:284-290`, `tasn_enc.c:141-144`). The crate guards
**every** member with `Option`/`is_null` and returns an error instead of
calling a NULL required hook (`new.rs:150-179,215,265,342,371`;
`fre.rs:216-225,307`; `tasn_prn.rs:274-281`; `d2i.rs:1713-1749`;
`i2d.rs:310-322`), and it also rejects a NULL accessor *result* where the
authority would deref it (`d2i.rs:2347-2350`, `i2d.rs:800-803`). That is a
deliberate safety divergence on ABI-invalid input (§17: do not reproduce UB), not
a compatibility change for a C-valid caller.

**Demonstration (deciding case).** `evidence/frc5/tools/asn1_item_court.c`,
runner `run_asn1_item_court.sh`; candidate
`artifacts/install-2ec587d7-adc238f3` (libssl `adc238f3`, libcrypto `2ec587d7`),
authority `forensics/authorities/prefix/openssl-3.6.4-production`. A caller-built
`ASN1_SEQUENCE` (selector-first `ANY DEFINED BY` + SIMPLE + OPTIONAL + `SEQUENCE
OF`) driven through `ASN1_item_new/_i2d/_d2i/_free/_print` gives byte-identical
DER (`3015060355...`), `d2i=ok`, `re_i2d_len equal same=1`, and byte-identical
print output on both: `valid: candidate == authority`. The control — an
`ASN1_ITYPE_EXTERN` item with all-NULL `ASN1_EXTERN_FUNCS` — answers
`extern_i2d_ret=0` / `extern_d2i_ret=null` on the candidate but **SIGSEGV
(exit 139)** on the authority, i.e. the candidate refuses the required-NULL hook
instead of reproducing the authority's UB. Coverage limit: the court exercises
the dispatch *classes* (the four interpreter entry points and `do_adb`), not
necessarily each duplicated inlined address; the address→source mapping above
is by disassembly.

## 8. Obligations

- **Discharged:** the `verify_cb` entry-axis precondition (identical guards to
  the authority; witness §7.1); the `ASN1_ITEM` dispatch gate (11 sites, witness
  §7.2) — reclassified from `ASN1_ITEM.funcs` to `ASN1_TEMPLATE.item` and
  satisfied by the caller-built-item court, no defect and no retained obligation.
- **Retained:** FRC-1/2/4 (`PARTIAL`); the 1,200 application-callback
  sites (excluding the now-adjudicated `verify_cb` mid-walk and `ASN1_ITEM`
  families); the 105 library interface dispatches; the 1,155 unresolved
  register targets; FRC-6 `EXECUTED` (`ABSENT`); the STOP-class
  embedded-copy allocator-state defect.
- **Newly introduced:** none in memory safety. The mid-walk `verify_cb`
  hidden obligation was *eliminated* by the fix in §7.1 (one unsafe
  `unwrap_unchecked` op removed; the entry guard is unchanged). One
  evidence-identity obligation is *closed for the dispatch axis*: the four
  groups now have a per-site inventory bound to `adc238f3`; the `ASN1_ITEM`
  dispatch unit is now adjudicated (§7.2), not merely recorded.
- **Hidden: 0.** The dispatch classification still counts every indirect
  transfer under exactly one class (unchanged). Adjudication found one *hidden
  safety obligation* the inventory had not separated (the mid-walk `verify_cb`
  precondition); it is eliminated, not reclassified. The `ASN1_ITEM` family was
  a mislabel, not a hidden obligation, and is now adjudicated to zero retained
  obligations with a witness.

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
# ASN1_ITEM dispatch family (\u00a77.2): caller-built item vs the pinned authority
bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \
  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  sh evidence/frc5/tools/run_asn1_item_court.sh
```
