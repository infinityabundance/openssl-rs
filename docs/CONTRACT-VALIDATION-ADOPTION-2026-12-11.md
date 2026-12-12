# Contract validation — ownership-adoption constructors (2026-12-11)

**Status: PARTIAL — contract validated at call sites, not discharged.** This is
the first *contract validated* step for the ownership-adoption constructors. It
is distinct from *contract documented*: a written `# Safety` section is not
evidence that its callers establish the preconditions.

Branch `staging`, source HEAD `f7082dac9`. Scope is the current tree; no build is
claimed and no safety property is established by this record.

## Scope

The ownership-adoption constructors and their callers:

- `OwnedBuf::adopt_plain`, `adopt_cleansed`, `adopt_conditional`,
  `adopt_secure_cleansed` (and the `_nullable` forms of the plain/cleansed pair);
- `OwnedStr::adopt`;
- `OwnedRaw::adopt`;
- `OwnedBlock::take`, `OwnedBuf::take`, `OwnedStr::take`;
- every owner `from_raw` implementation (shared and module-local).

**93 constructor definitions, 941 call sites.** The site counts below are direct
counts of call expressions over `src/**/*.rs` for the ten listed entry points;
the audit's inclusion rule — which excludes test-only matches, non-constructor
`from_raw`/`take` helpers, module-local owner `adopt` implementations outside the
listed entry points, and definitions/doc references — is what yields the audited
**941**.

## Method

Each call site was classified by reading it, not by counting `# Safety`
sections. A site is recorded with the preconditions it must establish:

1. allocator seam provenance (plain `CRYPTO_*` versus secure heap);
2. whole-block base and extent (never a sub-range);
3. allocator alignment;
4. initialisation state for every operation the owner performs (including the
   cleansing length);
5. exclusive ownership (no other owner will release it);
6. the exact release mechanism and coordinates (`CRYPTO_free` /
   `CRYPTO_secure_clear_free`, including `file`/`line`);
7. for the cleansed forms, a cleansing length within the allocation.

Verdicts:

- **ESTABLISHED (visible)** — the preconditions are established by expressions
  or bindings in the enclosing function at the site.
- **ESTABLISHED (comment)** — the site carries a written provenance assertion
  instead of a traced allocator binding. Comment-only is weaker than traced.
- **DELEGATED** — the obligation is transferred to a caller that is itself an
  `unsafe fn`/`unsafe impl` (or a C-ABI contract) carrying its own contract.
- **UNPROVEN** — no route to the preconditions was found.

## Result

| verdict | sites | share |
|---|---:|---:|
| ESTABLISHED — preconditions visible at the site | **428** | 45.5% |
| ESTABLISHED — written provenance assertion (comment-only) | **19** | 2.0% |
| DELEGATED — caller `unsafe fn`/`unsafe impl`/C-ABI contract | **493** | 52.4% |
| UNPROVEN after inspection | **0** | 0% |
| **Classified call sites** | **940** | |
| additionally flagged and covered | **1** | |
| **Audited call sites** | **941** | |

The 428 + 19 + 493 cover 940 sites. The 941st is the one flagged site,
`src/x509/pcy_tree.rs:339` (`OwnedLevels::from_raw(levels)`): it is
owner-derived (the level array read from the tree header inside the owner's own
`Drop`) and is covered by the block `SAFETY:` at `pcy_tree.rs:311`. It is not
unproven, and it is not counted twice in the table above.

### Per-family sites

| constructor family | call sites | EST-visible | EST-comment | DELEGATED | UNPROVEN |
|---|---:|---:|---:|---:|---:|
| `OwnedBuf::adopt_plain` (+`_nullable`) | 409 | — | — | — | 0 |
| `OwnedBuf::adopt_cleansed` (+`_nullable`) | 41 | — | — | — | 0 |
| `OwnedBuf::adopt_conditional` | 17 | — | — | — | 0 |
| `OwnedBuf::adopt_secure_cleansed` | 11 | — | — | — | 0 |
| `OwnedStr::adopt` | 135 | — | — | — | 0 |
| `OwnedRaw::adopt` | 0 (no call site) | — | — | — | 0 |
| `OwnedBlock::take` | 33 | — | — | — | 0 |
| `OwnedBuf::take` | 12 | — | — | — | 0 |
| `OwnedStr::take` | 2 | — | — | — | 0 |
| owner `from_raw` implementations | 281 | — | — | — | 0 |
| **Total (93 definitions)** | **941** | **428** | **19** | **493** | **0** |

The per-family *site* counts are recorded. The verdict split is the audit's
aggregate: the audit's call-site table, not this summary, carries the per-site
verdict, so no per-family verdict partition is inferred here. `UNPROVEN` is 0 in
every family because it is 0 overall.

## Preconditions validated per constructor (condensed)

- **Plain versus secure seam provenance** — a block from the plain `CRYPTO_*`
  allocator must not be adopted by a secure-cleansing owner, and a secure-heap
  block must not be adopted by a plain owner except through the secure
  allocator's documented plain fallback.
- **Whole-block base and extent** — the adopted pointer is the start of the
  allocation and the length is the allocation's full extent (or a documented
  shorter cleansing length), never a sub-range.
- **Alignment** — the pointer is aligned for the type the owner will read; a
  misaligned adoption must fail or be refused rather than produce UB.
- **Initialisation state** — no read (including a full `T` destructor) before the
  value is valid for that read. `OwnedRaw::adopt` in particular may hold a
  partially built copy and must therefore only ever be **plain-freed, never
  destructed as `T`**.
- **Exclusive ownership** — no other owner will release the block; the adopting
  handle's `Drop` is the single release.
- **Exact release site** — the `CRYPTO_free`/`CRYPTO_secure_clear_free` call,
  including its `file`/`line`, matches the allocator seam and the authority.
- **Cleansing length** — for `adopt_cleansed`, `adopt_conditional` and
  `adopt_secure_cleansed`, the cleansing length is within the allocation extent.

## Caveats

1. **This validates contract reference and local discharge or transfer, not the
   memory-safety property.** A site marked ESTABLISHED has its documented
   preconditions referenced and either visible or transferred at the call site;
   it is not evidence that the allocator provenance, extent or exclusivity
   actually holds at run time.
2. **493 DELEGATED sites (52%) pass the obligation elsewhere.** The receiving
   caller is an `unsafe fn`/`unsafe impl` or a C-ABI contract (`X509_free`,
   `*_dupctx` and similar) that is **asserted rather than verified**. Auditing
   those callers is the next step, and until it is done the delegation is a
   transfer of an obligation, not its discharge.
3. **19 comment-only sites rest on a written provenance assertion** rather than a
   traced allocator. Examples: `src/bn/blinding.rs:380`,
   `src/runtime/conf/conf_ssl.rs:205-209`, `src/ssl/record/rec_layer_s3.rs:286`.
   These should be confirmed independently; a comment is not a witness.
4. **Allocator-direct construction is preferable where provenance is known
   in-function** (AGENTS.md §1): constructing from the allocator call directly
   (`new`/`new_zeroed`) instead of `adopt`/`take` removes the re-assertion and
   would shrink the delegation surface. No defect was found in this audit, but
   that surface is 493 sites wide.

## Follow-up — the delegated audit (cross-reference, 2026-12-12)

The 493 delegated sites were the next step. That audit is recorded in
`docs/CONTRACT-VALIDATION-DELEGATED-2026-12-12.md` and is **not restated here**:
it re-derives 927 raw constructor sites, 532 inside `unsafe fn`/`extern "C"`/
`unsafe impl` (the 493 gap is test-only `CtxDestroy` probes) landing in 390
distinct file-qualified functions; 14 sites are verified at the exact
implementation, 58 through a shared mechanism, **459 remain unverified
(86.3%)**, and one defect was found and fixed.

**Defect and fix (cross-reference).** `ASN1_item_dup` leaked the duplicate when
an `ASN1_AUX.asn1_cb` callback vetoed `ASN1_OP_DUP_POST`: a leak, not UB,
reachable only by a C caller installing the callback. Upstream OpenSSL frees
there, so this was a divergence, not parity. Fixed at `74fb44b80` using the
crate's own `ASN1_item_free(ret, it)` on the slot the callback was handed, with a
child-process allocator-seam test whose negative control fails without the fix.
The evidence and the coverage caveat are in the delegated record.

## What this does not establish

- It is **not** `SAFETY_DISCHARGED`. §7 conditions — every remaining unsafe
  operation with an explicit validity contract, every precondition established
  by callers or an external ABI contract, and no safe-Rust caller able to cause
  UB — are not shown.
- It does **not** validate the 493 delegated callers or the external C-ABI
  contracts they rely on.
- It does **not** verify the 19 comment-only provenances.
- It is **not** a Miri, sanitizer, differential or whole-library result, and it
  is not a compatibility or cryptographic-assurance claim. It is a source-level
  per-caller precondition review at `f7082dac9`, and its evidence is bound to
  that tree.
