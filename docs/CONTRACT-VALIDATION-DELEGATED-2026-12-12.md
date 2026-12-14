# Contract validation — delegated adoption sites traced to their C-ABI landing points (2026-12-12)

**Status: PARTIAL — specific delegated contract implementations were read, not the
memory-safety property of the system.** This is the next step after
`docs/CONTRACT-VALIDATION-ADOPTION-2026-12-11.md`: that audit left **493
DELEGATED** adoption sites whose obligation is transferred to a caller that is
itself an `unsafe fn`/`unsafe impl` or a C-ABI contract. This record traces those
delegations to the functions that discharge them.

Branch `staging`, source HEAD `74fb44b80`. Scope is the current tree; no build,
sanitizer, differential or compatibility claim is made, and nothing here is
`SAFETY_DISCHARGED`.

## Scope and re-derivation

The adoption audit's verdict split was taken at `f7082dac9`. Re-deriving the raw
constructor sites in this tree gives:

| quantity | value |
|---|---:|
| raw constructor sites (re-derived) | **927** |
| inside `unsafe fn` / `extern "C"` / `unsafe impl` | **532** |
| distinct file-qualified landing functions | **390** |
| delegated sites from the adoption audit | **493** |

The gap between 532 and 493 is **test-only `CtxDestroy` probes**: constructor
calls that live inside test bodies and are not production delegations. The audit
works on the 532, which is the production-relevant set, and reports verdicts
against that denominator. All 390 landing functions are distinct
`file:function` pairs.

### Delegated sites by family

| family | delegated sites |
|---|---:|
| `*_free` | **178** |
| `*_freectx` | **67** |
| `CtxDestroy::destroy_body` | **33** |
| `*_cleanup` | **28** |
| `*_dup` / `*_dupctx` | **25** |
| `*_set_params` | **25** |
| `*_new` | **12** |
| `*_init` | **6** |
| `*_close` | **1** |
| other | **157** |
| **total** | **532** |

## Method

Each delegated site was followed to the function that lands it. A verdict is
`HONOURED` only when the landing function was read and the contract its caller
relies on was checked at the implementation: the NULL/ownership guard, the single
release path, what happens to a replaced or mutated value, the failure path, and
any callback veto. A family representative does **not** stand in for its
siblings; the caveat at the end quantifies that limit.

## Verdicts

| landing function | verdict | evidence read |
|---|---|---|
| `X509_free` | **HONOURED** | NULL guard; the value is freed once through the template walk; the block is released once and the slot nulled. |
| `EVP_MD_CTX_free` | **HONOURED** | NULL guard; `reset` is used as the destroy body; a single block free in `Drop`; the all-zero state is a valid initial state. |
| `BIO_free` | **HONOURED** | refcount claim, destroy, ex_data and one free; a callback veto that leaves a leak matches the authority. |
| `EVP_PKEY_free` | **HONOURED (ownership)** | ownership is honoured, but its `destroy_body` was not read, so member-level release is unverified. |
| provider `freectx` | **HONOURED** | the provider context free path. |
| `CtxDestroy::destroy_body` | **HONOURED (mechanism)** | `Drop` runs the body and then exactly one block free; not every individual body was read. |
| `ASN1_STRING_dup` | **HONOURED** | a copy failure frees before returning NULL. |
| provider `dupctx` | **HONOURED** | a fresh block, NULL on failure. |
| `ec_gen_cleanup` | **HONOURED** | the generation cleanup path. |
| `OSSL_STORE_close` | **HONOURED** | empty destroy body plus one block free. |
| `ASN1_item_dup` | **DEFECT — fixed** | see below. |

## The defect: `ASN1_item_dup` leaked on a `DUP_POST` veto

When an `ASN1_AUX.asn1_cb` callback vetoed the `ASN1_OP_DUP_POST` step,
`ASN1_item_dup` raised `ASN1_R_AUX_ERROR` and returned without releasing the
duplicate it had just decoded. This is a **leak, not undefined behaviour**, and
it is reachable only by a C caller that installs an `ASN1_AUX.asn1_cb` on the
item.

It is a **divergence from the authority, not preserved behaviour**: upstream
OpenSSL frees there (`ASN1_item_free(ret, it)` immediately before
`ERR_raise_data`). Fixing it therefore conserves the intended interface rather
than changing it.

**Fix at `74fb44b80`.** The callback arm now releases through the crate's own
`ASN1_item_free(ret, it)` on the slot the callback was handed (`retslot`), which
is the value the authority frees, including any replacement the callback
installed. The returned error, library code and reason code are unchanged. The
test runs in an isolated child process because the allocator seam latches per
process; it builds a real `X509_ALGOR` with a local `ASN1_AUX` whose callback
vetoes `DUP_POST` while recording the duplicate pointer, and asserts that exactly
that pointer reaches the seam's free arm. A negative control with the free
removed fails at that assertion, so the test is shown to detect the leak it was
written for. It proves the top-level duplicate is released; it does not
independently audit each member.

## Quantified split of the 532

| verdict class | sites | share |
|---|---:|---:|
| verified at the exact implementation | **14** | 2.6% |
| verified through a shared mechanism | **58** | 10.9% |
| defect found | **1** | 0.2% |
| **unverified** | **459** | **86.3%** |
| **total** | **532** | |

The 14 exact and 58 shared-mechanism readings are the functions in the table
above and the mechanism-level results (the `CtxDestroy::destroy_body` mechanism,
the provider `freectx`/`dupctx` pair). The 459 unverified sites are delegations
to functions that were not read in this pass.

## Caveat — what a family representative does not prove

**Family representatives do not prove every member.** The 178 `*_free` sites
span about **293 functions, of which four were read**. A verdict such as
`X509_free` HONOURED therefore validates *that* contract implementation; it does
not establish that the other `*_free` landings honour the same contract. The
86.3% unverified figure is the honest description of coverage, and this record
validates specific contract implementations, not the memory-safety property of
the system.

## What this does not establish

- It is **not** `SAFETY_DISCHARGED` under AGENTS.md §7: 459 delegations are
  unread, and the 58 shared-mechanism and 14 exact readings are still per-function
  source reviews, not proofs that no safe-Rust caller can cause UB.
- It is **not** a Miri, sanitizer, differential or whole-library result, and not
  a compatibility or cryptographic-assurance claim.
- It does **not** clear the 19 comment-only provenances from the adoption audit.
- The `ASN1_item_dup` fix is a leak repair with a negative-control test; it is not
  a general audit of the other fields in the same item, nor of every `ASN1_AUX`
  callback arm.
