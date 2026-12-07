# Campaign B — common-mode implementation assumptions

Status: build-free propagation model. No file under `src/` was modified; no
build, test, benchmark or runtime execution was performed. This document is the
one-page finding behind the `IMPLEMENTATION_SOUNDNESS` binding in
`docs/CAMPAIGN-B/assumptions.json`.

Identity: graph `docs/CAMPAIGN-B/assumptions.json`, SHA-256
`46246f3b18442c67dbe842a2be5ab0f6713ca1f99c162acfc0e9ea6aea967993`;
allocator-routing commit `b587a5704` ("runtime: allocator routing is
all-or-nothing, once, and never revised").

---

## 1. The claim

A mathematical assumption such as `MODULE_LWE` can fail a *family*. A shared
runtime assumption does not: the allocator, the entropy source and the mutable
runtime/provider state are used by every family at once. The graph therefore
distinguishes:

| | `MODULE_LWE` | `ALLOC_ROUTING` |
|---|---|---|
| kind | `MODULE_LWE` (mathematical) | `IMPLEMENTATION` |
| cited by | the ML-KEM and ML-DSA security reductions | every mechanism's `IMPLEMENTATION_SOUNDNESS` |
| affected mechanisms | **10 / 31** | **31 / 31** |
| affected obligations | 8 / 14 | **14 / 14** |
| affected consumers | 3 / 5 (`NGINX`, `HAPROXY`, `REDIS`) | **5 / 5** (adds `CURL`, `OPENSSH`) |

The counts are produced by the existing dependency-driven tool, not asserted:

```
python3 docs/CAMPAIGN-B/impact.py --assumption MODULE_LWE
# SUMMARY: ... affected_mechanisms=10 ... affected_consumers=3 ...
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING
# SUMMARY: ... affected_mechanisms=31 ... affected_consumers=5 ...
```

The reach is a property of the dependency, not a blanket all-to-all rule:
`ALLOC_ROUTING` has no family edge because there is no reduction from a family
to the allocator. It is cited directly by the `IMPLEMENTATION_SOUNDNESS`
property that every mechanism carries.

**Provenance of the dependency.** The binding is `DECLARED` on every mechanism,
not `WITNESSED_SOURCE`. `SOURCE-AUDIT-PQ-BOUNDARIES.json` is a source-only
reading and does not witness cross-DSO allocator routing, single-owner runtime
state, or OS entropy sufficiency as an executed dependency. The experiment below
therefore demonstrates propagation over **declarations**, not measured
reachability. A `DECLARED` edge is not evidence that the dependency executes.

`impact.py` is relation-aware: an implementation dependency affects
implementation soundness, not a mathematical claim, and an attack implication is
reported as attack capability rather than automatic claim invalidation.

## 2. The mutation control proves it is dependency-driven

`--drop-common-mode MECHANISM` removes `ALLOC_ROUTING`, `DSO_STATE_OWNERSHIP`
and `ENTROPY` from that one mechanism's `IMPLEMENTATION_SOUNDNESS` property,
then runs the *same* propagation:

```
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING \
    --drop-common-mode MLKEM_512
```

Observed (`impact-common-mode-control.log`):

```
DROP_COMMON_MODE: removed ALLOC_ROUTING, DSO_STATE_OWNERSHIP, ENTROPY from MLKEM_512 IMPLEMENTATION_SOUNDNESS
SUMMARY: direct_properties=28 ... affected_mechanisms=28 ... unaffected_mechanisms=1
UNAFFECTED_MECHANISMS (1):
  MLKEM_512
```

Exactly one mechanism leaves the affected set; the other 28 stay. If propagation
were a hard-coded "common-mode means everything" rule, the control could not
change the result. Consumer completeness is derived from the affected mechanism
set for the same reason: with 28/29 the set is no longer complete, so consumers
fall back to their declared family exposure (`CURL` and `OPENSSH` become
unaffected again).

## 3. Why mathematical diversity does not mitigate this class

- **Hybrids do not help.** The combiners are `AT_LEAST_ONE` over a classical and
  a post-quantum component, but both components allocate with the same
  `CRYPTO_*` table, draw from the same runtime entropy source, and run against
  the same mutable runtime state. A runtime failure is not a component failure,
  so it reaches both halves and the combiner cannot select a survivor.
- **A family-subset failure leaves a migration path; a common-mode failure does
  not.** `MODULE_LWE` leaves 19 mechanisms unaffected; `ALLOC_ROUTING` leaves
  none, so "switch to another family" is not a mitigation.
- **Consumers with no observed PQC negotiation are not exempt.** `CURL` and
  `OPENSSH` declare empty `families_exposed`; they are still reached when every
  mechanism is affected, because they use the same runtime. A family-scoped
  model would miss them.

## 4. The P0 prerequisite

`DSO_STATE_OWNERSHIP` is `ACTIVE_DEVELOPMENT`, not `ASSUMED_HARD`. The
`LIBSSL-EMBEDDED-COPY` STOP finding records duplicated mutable runtime/provider
state (allocator table, DRBG, provider/lib-ctx registry, ex_data, method tables,
init/stopped state) across the two artifacts, and the split-increment task in
`docs/CHECKPOINT.json` is the open work that would establish a single-owner
runtime.

The conclusion is an ordering constraint:

> The single-owner runtime partition (P0) is a prerequisite to any
> mathematical-diversity claim. While mutable runtime state is duplicated, a
> failure in either copy can reach every family, so a family-diverse design does
> not bound the failure.

`ALLOC_ROUTING` is `ASSUMED_HARD` only in the narrow sense that the
all-or-nothing, once, monotone allocator routing unit landed and was
gate-verified at `b587a5704`; it is not a single-owner-runtime claim, and
`ASSUMED_HARD` is not a proof. That is why the two nodes are separate and why
the common-mode finding remains open.

## 5. Reproduce

```sh
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING
python3 docs/CAMPAIGN-B/impact.py --assumption MODULE_LWE
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING --drop-common-mode MLKEM_512
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-013
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-014
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-009   # canary: AFFECTED: 0
```

Captured: `impact-ALLOC_ROUTING.log`, `impact-MODULE_LWE.log`,
`impact-common-mode-control.log`, `validate.log`, and
`docs/CAMPAIGN-E/rehearsal.log` (the `SYN-2026-013`/`014` blocks print
`COMMON_MODE: ... mathematical diversity does NOT mitigate this class`).

## 6. NON-CLAIMS

- This models **propagation**, not a live defect. It does not assert that the
  allocator routing is currently broken, that the RNG is defective, or that a
  consumer is exploitable. `SYN-2026-013`/`014` are synthetic labels.
- The allocator-routing fix has its own evidence (`COMMIT-b587a5704`,
  `src/runtime/dso_shared.rs`, `evidence/safe-compatible/BRIDGE-SOUNDNESS.md`);
  this document does not re-measure it.
- `DSO_STATE_OWNERSHIP` records an open architecture task. The STOP finding is
  bound to a specific measured candidate and is not re-measured here.
- `IMPLEMENTATION_SOUNDNESS` is an over-approximation: every mechanism is treated
  as depending on the shared runtime even where a particular operation draws no
  entropy or performs no allocation.
- No cryptographic, timing, numeric-security or NIST-category claim is made.
- Mathematical diversity is not claimed useless; it is claimed not to mitigate
  *this* class of shared-runtime failure.
