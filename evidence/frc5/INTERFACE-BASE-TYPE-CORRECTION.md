# Interface base-type correction — non-kernel inventory (libssl `adc238f3`)

**Status:** correction of the interface classification, 2026-12-01.
**Subject:** `artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3`
(`sha256 adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac`,
build-id `9d99245edb5d200b3e9224b4dc03a04e677bc673`).
**Supersedes (classification only):** `NON-KERNEL-INVENTORY-libssl-adc238f3.md`
§4 and `NON-KERNEL-CALL-SITES-libssl-adc238f3.json`. Both are left unchanged as
records of the earlier, weaker classification.
**Corrected records:**
`NON-KERNEL-CALL-SITES-libssl-adc238f3.basetype.json`
(`sha256 51f97f1de9d23cca3a218b99e9d29e34160830a227161b85683f01ba673598f5`),
runner `run_nonkernel_basetype_libssl_adc238f3.py`.

## 1. What was wrong

The earlier interface detector named a `field-dispatch` site from **the caller
module and the displacement**. That is a classification, not a witness, and it
is the §22 defect class again. The displacement `0x20` is shared by four
distinct structures — `ASN1_TEMPLATE.item`, `ASN1_ITEM.funcs`,
`ASN1_EXTERN_FUNCS.asn1_ex_d2i` and `ASN1_PRIMITIVE_FUNCS.prim_clear` — so a
site at `call *0x20(%base)` cannot be named `ASN1_ITEM.funcs` from its
displacement, and the caller module is not the base struct type either.

The earlier §4 correction note already recorded that the 11 `openssl_rs::asn1::`
sites are `ASN1_TEMPLATE.item`, not `ASN1_ITEM.funcs`. This unit generalises the
correction: **no interface name is emitted unless the base type is established
by a symbol the binary actually carries.** Where it cannot be established the
site is `UNIDENTIFIED`, not a guess.

## 2. What now establishes a base type

`frc_callsites.py` now attaches a `base_witness` to every field dispatch and
exposes `interface_name(site)`. The accepted witnesses are:

| witness | mechanism | what it establishes |
|---|---|---|
| `named-global` | the reaching definition is `mov SYM(%rip),%reg` and the operand names a writable global (no loader relocation); `reg` is then called | the function pointer is stored in the **named global** — the symbol is the type witness |
| `named-static` | the reaching definition is `lea SYM(%rip),%reg` of a **named static object** (a method / accessor table); a chained field load inherits the witness | the dispatch reads the **named static** — the symbol is the type witness |
| `unestablished` | the base is an incoming argument, a call result, a field of either, or a stack slot not defined in the same basic block | **no type is named** |

The caller module and the displacement are never consulted. A field load
records the witness of *its* base, so a chain `lea TABLE → field → call` stays
established, while `incoming-arg → field → call` does not.

### Per interface class

| interface (old name) | what establishes the base type now |
|---|---|
| `CRYPTO_set_mem_functions allocation hooks` (1,176) | **Established, `named-global`.** The reaching `mov` names `runtime::mem::FREE_FN` (1,173 sites) or `runtime::mem::MALLOC_FN` (3 sites); no `REALLOC_FN` site occurs in these four groups. These are writable data/BSS globals with no loader relocation, so the writer is the runtime, not the loader. |
| `ASN1_ITEM.funcs` (11) | **`UNIDENTIFIED`.** Base is a template argument / field chain (`%rdx` incoming in `template_noexp_d2i`, `%r13`/`%rsi` field chains in `item_embed_new`/`template_clear`); no symbol names the struct. The separate §7.2 adjudication of the same 11 sites remains valid on its own source+disassembly witness; the detector does not independently name them, so it does not overclaim. |
| `PROV_CIPHER_HW` (99) | **`UNIDENTIFIED`.** Base is `0xf0(%rdi)` (a field of an incoming provider context) then `call *(%rax)` / `call *0x10(%r13)`; no symbol names the `PROV_CIPHER_HW` struct. |
| `X509_STORE_CTX.verify_cb` (9) | **`UNIDENTIFIED`.** Base is the incoming `%rsi` of `asid_validate_path_internal` (reloaded from a stack slot); the offset `0x40` alone does not name `X509_STORE_CTX`. |
| `EVP_PKEY_METHOD` (3) | **`UNIDENTIFIED`.** Base is a lookup **call result** (`%rax`) or a field of it (`0x38(%r14)`); no symbol names the method struct. |
| `BIO_METHOD` (1) | **`UNIDENTIFIED`.** Base is a double indirection from the incoming `%rcx`; no symbol names the method struct. |
| `EC_METHOD` (1) | **`UNIDENTIFIED`.** Base is `0x100(%rax)` from a context field chain; no symbol names the method struct. |
| `EvpAesKey.block` (1) | **`UNIDENTIFIED`.** Base is `0x78(%rdi)` of the incoming argument; no symbol names the struct. |
| `FnMut closure (rfunc)` (4) | **`UNIDENTIFIED`.** Base is `(%rcx)` / `(%rbx)` of an incoming closure; no symbol names the closure. |

## 3. Delta table

| interface | old count | new count | what decides the base type |
|---|---:|---:|---|
| `CRYPTO_set_mem_functions allocation hooks` | 1,176 | **1,176** | `named-global`: `runtime::mem::FREE_FN` / `MALLOC_FN` in the reaching `mov` |
| `UNIDENTIFIED` | 0 | **129** | no symbol-backed base witness |
| `ASN1_ITEM.funcs` | 11 | 0 | collapsed into `UNIDENTIFIED` |
| `PROV_CIPHER_HW` | 99 | 0 | collapsed into `UNIDENTIFIED` |
| `X509_STORE_CTX.verify_cb` | 9 | 0 | collapsed into `UNIDENTIFIED` |
| `EVP_PKEY_METHOD` | 3 | 0 | collapsed into `UNIDENTIFIED` |
| `BIO_METHOD` | 1 | 0 | collapsed into `UNIDENTIFIED` |
| `EC_METHOD` | 1 | 0 | collapsed into `UNIDENTIFIED` |
| `EvpAesKey.block` | 1 | 0 | collapsed into `UNIDENTIFIED` |
| `FnMut closure (rfunc)` | 4 | 0 | collapsed into `UNIDENTIFIED` |

**The named field interfaces evaporate entirely.** The point of the unit is that
the 129 names were inferences from caller + offset, not observations; only the
allocator seam is established by a witness the binary carries. The interface
total is still 1,305 sites (1,176 + 129), and the 129 stay not-excludable, so no
group is unblocked.

### Group totals (corrected class counts)

| group | total | compiler | loader | application-callback | unresolved |
|---|---:|---:|---:|---:|---:|
| `TLS-HANDSHAKE` | 3,686 | 334 | 2,407 | 487 | 458 |
| `TLS-RECORD` | 2,535 | 65 | 1,944 | 338 | 188 |
| `CERT-CHAIN-VERIFY` | 4,532 | 240 | 3,576 | 316 | 400 |
| `X509-PARSE` | 1,203 | 46 | 884 | 164 | 109 |

`application-callback` now includes the 129 `UNIDENTIFIED` dispatches (1,176
allocator + 129), because an unidentified dispatch is not excludable. The old
"library interface dispatch" class is empty: it existed only because the caller
prefix was taken as proof that the interface was library-filled. That inference
is withdrawn. `BLOCKED_TECHNICAL` is unchanged — the 129 were never discharged.

## 4. What remains `UNIDENTIFIED`

129 sites (CERT-CHAIN-VERIFY 12, TLS-HANDSHAKE 1, TLS-RECORD 100, X509-PARSE 16).
Every one is a field dispatch whose base is not identified by a symbol:

- 121 — base register has no reaching definition in the same basic block
  (incoming argument or call result), e.g. `0x23edd0` `call *(%rax)` where
  `%rax = 0xf0(%rdi)`; `0x28add8` `call *(%rax)` where `%rax` is a lookup result;
- 8 — base reloaded from a stack slot not defined in the same basic block,
  e.g. `0x4f3bd4` `call *0x40(%rsi)` with `%rsi` from `0x8(%rsp)`.

Each record retains its distinguishing facts (`caller`, `instruction`, base
register, displacement, and the `base_witness` reason), so the sites are not
conflated with one another: they share the `UNIDENTIFIED` bucket but keep
per-site identity. Naming them requires a type witness this method does not yet
have (DWARF is absent from the DSO; a function-scope dominator analysis or a
recorded `#[repr(C)]` layout cross-checked against the disassembly would be the
next step).

## 5. Controls (§3.2 / §16)

Added to `forensics/tools/tests/test_frc_callsites.py` (class `BaseTypeWitness`):

- **Conflation negative control** — two different structs at the same
  displacement `0x20`, reached from an incoming argument in an `asn1` caller
  and a `provider::cipher_gcm` caller. Both must be `UNIDENTIFIED` and must not
  be `ASN1_ITEM.funcs` / `PROV_CIPHER_HW`. The test fails if caller-prefix
  naming returns. A standalone canary confirmed the old rule still yields
  `ASN1_ITEM.funcs` / `PROV_CIPHER_HW` on those inputs, so the control fires.
- **Positive control** — a `lea` of a named static gives the base a
  `named-static` witness; two different named statics at `0x20` resolve to two
  distinct interface names, proving the detector is not merely refusing
  everything.
- **Allocator positive control** — `runtime::mem::FREE_FN` resolves through its
  named global to `CRYPTO_set_mem_functions allocation hooks`.

`python3 forensics/tools/tests/test_frc_callsites.py`: **30 tests, OK**.

## 6. Kernel path unaffected

`derive_inventory` (the five-kernel path) does not use `_apply_general` /
`_classify_general` and is unchanged:

- `python3 forensics/tools/frc_callsites.py --self-test` → `self-test: ok`
- `python3 forensics/tools/frc_callsites.py --check` → `ok: the recorded call-site
  inventory matches the derived one` (the shipped five-kernel inventory is
  reproduced byte for byte)

## 7. Obligations

- **Discharged:** the interface *classification* defect — an interface name is
  now emitted only from a symbol-backed base witness; the caller-prefix and
  displacement inferences are withdrawn from the machine inventory.
- **Retained:** the 129 field dispatches remain un-adjudicated and not
  excludable (they were already retained as `BLOCKED_TECHNICAL`; they are now
  honestly `UNIDENTIFIED`). FRC-1/2/4 remain `PARTIAL`; 0 sites `DISCHARGED`.
  The §7.2 `ASN1_TEMPLATE.item` adjudication stands on its own witness.
- **Newly introduced:** an evidence-identity obligation — the corrected
  inventory supersedes the earlier classification and is bound to the same
  candidate sha256/build-id; the earlier inventory is retained unchanged.
- **Hidden: 0.** No obligation was reclassified to hide it. The 129 stay
  not-excludable; `application-callback` grew by exactly the 129 that lost a
  (wrong) library-filled label, which is the conservative direction.

## 8. Reproduction

```text
export OPENSSL_RS_SUBAGENT=1
# cap = min(4g, available-8g), floor 2g; reuse a running court only when the
# declared peak is below half of available
docker exec -w /work -e OPENSSL_RS_SUBAGENT=1 \
  -e CARGO_BUILD_JOBS=4 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 \
  openssl-rs-court sh -c \
  'python3 evidence/frc5/run_nonkernel_basetype_libssl_adc238f3.py'
docker exec -w /work -e OPENSSL_RS_SUBAGENT=1 \
  -e CARGO_BUILD_JOBS=4 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 \
  openssl-rs-court sh -c 'python3 forensics/tools/tests/test_frc_callsites.py'
```

## 9. What this does and does not establish

**Establishes:** the interface counts are now evidence-backed; the allocator
seam is established by its named global; 129 previously-named field interfaces
were caller/offset guesses and are now `UNIDENTIFIED`; no type is named from a
displacement alone.

**Does not establish:** the type behind the 129 `UNIDENTIFIED` sites (needs
DWARF, a dominator analysis, or a recorded layout cross-check); any memory-safety
discharge (FRC-1/2/4 `PARTIAL`, 0 `DISCHARGED`); that the allocator hooks are
safe (only that the storage is the named global).
