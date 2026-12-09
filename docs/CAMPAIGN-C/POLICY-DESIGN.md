# CAMPAIGN-C — Provider-level cryptographic policy design (build-window-ready, not implementation)

Status: **design only.** No policy engine, schema validator or `src/` file was
written or modified. No build, test or runtime run was performed. This document
defines a design for provider-level cryptographic policy for the campaign brief's
plan §20–21.

The brief names plan §20–21; the plan document itself is not committed under
`docs/`, so the mapping from clause numbers to text is **`UNVERIFIED`**. What is
specified below is the requirement set stated in the brief, grounded in
committed repository artefacts.

Evidence axes: **Compatibility (policy semantics)** and **Safety (decision
contract)**. No Cryptography-axis evidence. `AGENTS.md` §8: a policy decision is
not a cryptographic result.

## 0. Identity

- Observed working tree `HEAD = aba1aafe8a5660a6bfbf463b1359712f76654d0f`; last
  `src/` commit `b587a5704222755ecf44a7e106a2d56636fab939`; `src/` unmodified.
- Existing policy machinery this design must reuse, not duplicate:
  `docs/POLICY-ENGINE.md`, `forensics/tools/policy_engine.py`,
  release-gate item 9 (`check_policy` in `forensics/tools/release_gate.py`).

## 1. The two axes: availability is not admission

This is the central rule of the design.

| axis | question | owner | failure mode if conflated |
|---|---|---|---|
| **AVAILABILITY** | can this build/provider perform the algorithm or parameter set at all? | provider rows and linkage (`src/provider/kem.rs`, `src/provider/keymgmt.rs`, `src/provider/capabilities.rs`) | deleting a row to "deny" it also destroys historical verification and archived decryption |
| **ADMISSION** | is this algorithm/parameter set/operation permitted by policy now? | policy record + decision | a missing row silently becomes "nothing to check", i.e. a pass |

**Rule A1.** Availability MUST NOT imply admission. A present provider row is
necessary, never sufficient.

**Rule A2.** Admission MUST NOT be implemented by removing availability. Denial
is a policy decision that returns `DENY` while the primitive remains callable for
the operations admission still allows (historical verify, archived decrypt).

**Rule A3.** A missing capability is a `DENY` for the operations that need it,
never a silent fallback and never an accidental pass. This mirrors
`docs/POLICY-ENGINE.md` §1: an unevaluated obligation must not become a pass.

Grounded example: the Campaign-D register records FrodoKEM/HQC as
`NOT_ADMITTED` / `NOT_IMPLEMENTED`. "Not admitted" and "not implemented" are
distinct axes and must stay distinct; absence of code is not itself the policy.

## 2. Policy record (design fields, no engine implemented)

A policy record has two independent sections. The names below are design
vocabulary, not a committed schema.

### 2.1 Availability view (read-only, derived from the provider)

- `algorithms_present[]` — algorithm names with a provider row.
- `parameter_sets_present[]` — for each algorithm, its parameter sets.
- `families_present[]` — mathematical families exposed by those rows (for
  example the Campaign-B assumptions `MODULE_LWE`, classical `EC_DLOG`).
- `build_identity` — the exact source/binary identity of the availability view
  (`AGENTS.md` §22). A policy decision bound to a different build is not the same
  decision.

### 2.2 Admission view (the policy)

- `permitted` — algorithms and parameter sets allowed for new use.
- `denied` — algorithms and parameter sets forbidden, with a reason.
- `required_families` — families that must be present for a permitted operation
  (for example "classical EC **and** ML-KEM" for a hybrid requirement).
- `minimum_assurance` — a **named** assurance class expressed as required
  obligations that must all be `MET` (for example the Campaign-B obligation
  `HYBRID_COMBINER_BINDING`). It is deliberately **not** a numeric security
  level: the campaign admits no numeric security data, and a number would hide
  which obligation failed (`docs/POLICY-ENGINE.md` §2.1).
- `experimental_gate` — default `deny`; a per-algorithm opt-in for experimental
  mechanisms, never enabled by the compatibility default.
- `legacy_gate` — default `deny` for new use; may allow the **narrow** operations
  in §4 (historical verify, archived decrypt) while still denying new
  generation/sessions.
- `required_hybrid_component` — if set, every admitted new key agreement must
  include both a classical and a post-quantum component.
- `downgrade_prohibition` — if set, selecting a mechanism weaker than the policy
  requires is an error, not a successful negotiation.
- `default` — MUST be `"deny"` (`docs/POLICY-ENGINE.md` §2.2).
- `profile` — the named opt-in that activates this admission view; absent a
  selected profile, the OpenSSL-compatible default applies (§6).

## 3. Decision semantics (reuse the existing engine)

The decision is a **conjunction**, not a score:

- `ADMIT` only if every required obligation is `MET`.
- `UNKNOWN` is never `MET`; `NOT_APPLICABLE` on a required obligation is a
  refusal (`docs/POLICY-ENGINE.md` §2.1).
- `default: "deny"`; a permissive default is refused, not evaluated.
- The decision **names** the obligation that failed. No aggregate number may
  stand in for the decision.

A per-algorithm decision is the pair `(availability_ok, admission_ok)`. Both must
hold for the requested operation; either failing yields `DENY` with the failing
axis named.

**Policy decision is separated from primitive execution.** The decision function
reads the policy and the availability view and returns a decision object. It does
not call `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate`, `EVP_PKEY_derive`, or
any provider primitive. The caller consults the decision, then executes. This
keeps the decision auditable and prevents "the operation succeeded, therefore it
was permitted" reasoning.

## 4. Migration semantics (distinct per operation)

A single "algorithm allowed" bit is insufficient. The same algorithm may be
denied for new use while remaining allowed for verification or decryption. The
policy therefore keys admission on **operation class**, not only on algorithm.

| operation | default (no profile) | restrictive profile | must not do | required record |
|---|---|---|---|---|
| **new key generation** | OpenSSL-compatible | only permitted algorithms; `experimental_gate` and `legacy_gate` deny new generation | generate a denied/legacy key silently | algorithm + parameter set + policy version |
| **continued use of existing keys** | unchanged | allowed for its existing purpose; does not authorise a new purpose | treat "key exists" as "new use admitted" | key identity + purpose + policy version |
| **historical signature verification** | unchanged | may stay allowed even when signatures are denied for issuance | require a live capability that was removed to "deny" issuance | verifier result + policy version; explicit historical scope |
| **archived decryption** | unchanged | may stay allowed for a bounded archive scope | re-encrypt to a denied algorithm | archive scope + policy version |
| **new sessions** | OpenSSL-compatible | permitted algorithms only; if `required_hybrid_component` is set, a classical-only session is `DENY` | silently negotiate a classical group | negotiated group + hybrid-execution witness |
| **new certificates** | OpenSSL-compatible | permitted issuance algorithms only; legacy gate denies new issuance | issue with a denied algorithm because it still verifies | issuer key purpose + parameter set |
| **trust-anchor migration** | OpenSSL-compatible | explicit migration record; old and new anchors both identified | drop an anchor implicitly, or accept an unmapped anchor | anchor identity before/after + policy version |
| **revoking permissions** | n/a | a new policy version that removes a permission; deny-by-default thereafter | mutate the old policy in place or rely on rollback | revocation record + version + effective time |

Two consequences are deliberate:

1. Verification and decryption are **read** operations on historical material;
   they may remain available after issuance/encryption is denied. Removing
   availability would make old evidence unverifiable.
2. Revocation is a **new version**, never an in-place edit (§5).

## 5. Fail-safe rules

**F1 — No silent fallback to a weaker mechanism.** If a permitted mechanism is
unavailable, fails, or is not selected, the operation fails. It does not retry
with a classical-or-weaker mechanism. For TLS this is the downgrade prohibition
in `docs/CAMPAIGN-C/HYBRID-TLS-DESIGN.md` §6.5: a classical selection under a
hybrid-required policy aborts.

**F2 — Policy changes are versioned, auditable and rollback-resistant.** Every
policy carries a version and an effective time; a decision records the version
it used. A change is a new version, not an in-place mutation. Rollback to a
weaker policy must be an explicit, recorded act, not an unnoticed side effect.
The decision record names the version, so a later change cannot retroactively
change what an earlier decision meant (`AGENTS.md` §22 identity; §23 Article 10).

**F3 — The policy decision is separated from primitive execution.** The decision
is computed before execution and returned as its own object (§3). Execution does
not infer permission from success.

**F4 — No network dependency in the core.** The core decision is a pure function
of the policy record, the availability view and the operation request. It must
not fetch a revocation list, a policy update, or an admission decision over the
network. Distribution/refresh of policy records is an outer concern; the core
must remain deterministic and offline. A missing or stale record is `DENY` under
the default-deny rule, never "assume unchanged".

**F5 — Default deny and no score.** Reuse `docs/POLICY-ENGINE.md`: permissive
defaults are refused, `UNKNOWN` is never `MET`, and no aggregate number decides.

**F6 — Required family is a conjunction, not a diversity claim.** A
`required_families` rule (for example classical EC **and** ML-KEM) is admitted
only when both families are present and their obligations are `MET`. It must not
be read as "if one family fails, the other survives": Campaign-B
`docs/CAMPAIGN-B/COMMON-MODE.md` §3 records that a shared-runtime failure reaches
both halves and the combiner cannot select a survivor. Policy therefore also
binds the `IMPLEMENTATION_SOUNDNESS` obligations, not only family names.

**F7 — Availability is per build identity.** A decision is bound to the
availability view of an exact build (`build_identity`). Reusing a decision
against a different build is invalid (`AGENTS.md` §22).

## 6. OpenSSL-compatible default is preserved

With no explicit opt-in profile selected:

- the policy reports the OpenSSL-compatible availability and admission for the
  existing mechanism set;
- no algorithm is newly denied, and no new required family or hybrid component
  is imposed;
- `experimental_gate` and `legacy_gate` do not change existing behaviour;
- the default profile is not "restrictive", and selecting it never silently
  activates restrictions.

A restrictive profile is an explicit, named opt-in. This preserves compatibility
in the sense of `AGENTS.md` §0/§17: preserve OpenSSL behaviour where required, and
record any deliberate deviation rather than implying it was always there.

## 7. Where policy touch-points would live (design, not implementation)

This section identifies candidate files for a future window; it does not assert
that the policy must be implemented inside the crate.

- Availability view: provider rows and capability metadata —
  `src/provider/kem.rs:87-110`, `src/provider/keymgmt.rs:2071-2098`,
  `src/provider/capabilities.rs:227-232,341-346,424,444-445`.
- Decision semantics reference: `docs/POLICY-ENGINE.md`,
  `forensics/tools/policy_engine.py`.
- TLS downgrade point (consumer of the policy, not the policy itself):
  `docs/CAMPAIGN-C/HYBRID-TLS-DESIGN.md` §6.5, with the change sites pinned
  there.
- Admission for experimental/legacy algorithms: must not be implemented by
  deleting provider rows (§1 Rule A2).

## 8. UNVERIFIED

- The plan §20–21 text is not committed under `docs/`; clause-to-text mapping is
  `UNVERIFIED`. The requirements above are the brief's stated set.
- Whether the final normative hybrid interface is KEM-based (see the companion
  design §8); policy that names "hybrid" inherits that uncertainty.
- The exact obligation names for `minimum_assurance` are drawn from Campaign B;
  their normative binding is `UNVERIFIED` (Campaign B records every obligation
  `OPEN`/`UNVERIFIED`).
- No policy engine, schema or test was written; all engine behaviour described is
  a design target, not an observed result.

## 9. NON-CLAIMS

This document does **not** claim:

- that a policy engine, schema, validator or provider hook was implemented;
- that any algorithm is admitted, denied, conformant or secure;
- that the migration semantics were executed or tested;
- any numeric security level, cryptographic assurance or interoperability;
- that the plan's §20–21 text says what this design states.

It is a design with fail-safe rules and deferred evidence.
