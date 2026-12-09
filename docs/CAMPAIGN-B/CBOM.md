# Campaign B — CycloneDX cryptographic BOM (structural export)

Status: structural export only. No source under `src/` was modified, and no
build, test, or benchmark was run to produce it. This document describes
`forensics/tools/cbom_export.py`, the document it emits
(`docs/CAMPAIGN-B/cbom.cdx.json`), the structural checker
`forensics/tools/cbom_check.py`, and where the output is gated.

The project brief asks for an existing, standard inventory format rather than a
bespoke one. This export therefore reuses **CycloneDX 1.6** cryptographic-asset
components instead of inventing a parallel graph format. It is a *projection* of
the assumption graph, not a second source of truth.

---

## 1. What the export contains

`cbom_export.py` reads `docs/CAMPAIGN-B/assumptions.json` and writes a single
JSON document with:

| Part | Content |
|------|---------|
| `bomFormat` / `specVersion` / `version` | `"CycloneDX"` / `"1.6"` / `1` |
| `serialNumber` | deterministic `urn:uuid:` derived from the graph's SHA-256 (§4) |
| `metadata` | present; `component` is the crate root `root:openssl-rs` read from `Cargo.toml` (name, version, `pkg:cargo/` purl); `timestamp` only when `SOURCE_DATE_EPOCH` is set (§4) |
| `components[]` | **one `cryptographic-asset` component per mechanism** (31 today) |
| `dependencies[]` | one root entry (`root:openssl-rs`) naming the 31 bundled mechanisms in `dependsOn`, plus one entry per mechanism whose `dependsOn` is explicitly empty (§3) |
| `properties[]` (top level) | graph SHA-256, validator result, `generated-by`, and the omission/non-claim notes |

Each component carries:

- `bom-ref` = `mechanism:<id>` and `name` = the mechanism id (e.g. `MLKEM_768`);
- `type` = `cryptographic-asset`;
- `cryptoProperties.assetType` = `algorithm`;
- `cryptoProperties.algorithmProperties.primitive` — a **project-local**
  descriptor derived from the graph's `family` (`kem`, `signature`,
  `key-agree`, `ae`, or `unknown`);
- `cryptoProperties.algorithmProperties.parameterSetIdentifier` — the graph's
  `parameter_set` verbatim;
- `properties[]` — metadata (`family`, `parameter_set`, `standard_ref`), each
  property's `status` and `reduction_ref`, and one entry per assumption
  (mathematical or implementation) it depends on:

  ```
  { "name": "assumption:<ID>", "value": "<health_state>" }
  ```

  where `<health_state>` is read verbatim from `assumptions.json`
  (`ASSUMED_HARD`, `ASYMPTOTIC_WEAKENING`, `UNKNOWN`, …). `ASSUMED_HARD` means
  the hardness is assumed, not established. Every mechanism also
  carries an `IMPLEMENTATION_SOUNDNESS` property citing `ALLOC_ROUTING`,
  `DSO_STATE_OWNERSHIP` and `ENTROPY`, so every component carries those three
  assumption properties. That is the common-mode binding of `COMMON-MODE.md`, a
  property of each component, not a mechanism-to-mechanism edge.

## 2. How the graph maps to cryptographic-asset components

- **Mechanism → component.** Every object in `mechanisms[]` becomes exactly one
  component. The component count therefore equals the mechanism count by
  construction; the checker enforces this.
- **Property → component property.** A mechanism's `properties[]` entries do not
  become separate components. Each contributes `openssl-rs:property_status:<P>`
  and `openssl-rs:reduction_ref:<P>` properties, so the security property and
  its (UNVERIFIED) reduction reference stay attached to the mechanism.
- **Assumption → component property.** The union of assumption ids named across
  a mechanism's properties becomes the `assumption:<ID>` properties, each
  valued with the assumption's current `health_state`. This is the only place a
  health state appears; the export never re-derives or upgrades it.
- **Hybrid combiners.** A hybrid mechanism's `combiner` and
  `surviving_component_model` are carried as `openssl-rs:*` properties. They are
  recorded, not re-interpreted.

## 3. Dependencies — root edges and the empty mechanism edges

`Cargo.toml` declares **no `[dependencies]` and no `[build-dependencies]`**
(`docs/CUSTODIAN_CONTRACT.md` §2 requires the implementation to be self-contained;
the only dev dependency is `loom` under `cfg(loom)`, which is not linked into the
product). The BOM therefore has no external Cargo component to name.

The root component `root:openssl-rs` is read from `Cargo.toml` and its
`dependsOn` lists the 31 mechanism components. That edge expresses
**containment**: the single staticlib bundles those in-tree implementations, and
each mechanism's `source_refs` in `assumptions.json` names the `src/` files that
implement it. It is not an external link and adds no component the manifests do
not show.

Mechanism → mechanism edges remain explicitly empty. The graph models
dependency as **assumption → assumption** edges (`edges[]`, e.g.
`EC_DH_CDH → EC_DLOG`); it contains no mechanism → mechanism edge. The four hybrid
mechanisms name *assumption* ids (`combiner.components = [EC_DH_CDH]`,
`combiner.pq_components = [MLKEM_INDCCA_REDUCTION]`), not mechanism ids. The
classical halves of the RFC 10024 hybrids are now their own components: `X448`
(the base of `X448MLKEM1024`) and `P384_ECDH` (the base of
`SecP384r1MLKEM1024`), each with a graph mechanism record and `source_refs`
naming the `src/` implementation. No hybrid → base edge is derived, because the
graph still records no mechanism → mechanism edge; deriving one would invent an
edge the graph does not state. Every mechanism component carries an explicit
empty `dependsOn`, which is the schema's way to say "declared to have no
dependencies".

### 3.1 Why the hybrid → base edges are not derived (2026-12-08)

`CBOM-DEPS` asks for `dependsOn` edges from each hybrid to its base components.
The assumption graph cannot supply them, and the export does not invent them:

- **No mechanism → mechanism edge exists.** All 19 `edges[]` entries name
  assumption ids at both ends (0 mechanism endpoints), and no mechanism record
  carries a field whose value is another mechanism id. `check_combiner` in
  `validate.py` (lines 173–181) *requires* `components`/`pq_components` to be
  assumption ids.
- **The combiner does not identify the halves.** Apart from `spec_ref`, all four
  hybrids carry the same combiner:
  `{surviving: AT_LEAST_ONE, components: [EC_DH_CDH],
  pq_components: [MLKEM_INDCCA_REDUCTION]}`. It cannot distinguish X25519 from
  X448 or P-256/P-384 ECDH, nor ML-KEM-768 from ML-KEM-1024.
- **Assumption → mechanism is many-to-many.** Four base mechanisms cite
  `EC_DH_CDH` (X25519, X448, P256_ECDH, P384_ECDH) and three cite
  `MLKEM_INDCCA_REDUCTION` (MLKEM_512/768/1024). Projecting the combiner onto
  mechanisms would therefore attach every hybrid to 7 candidates, of which only
  2 are correct — 5 false edges per hybrid.
- **Source references are not composition edges.** Exact `source_refs` overlap
  yields only `SecP256r1MLKEM768 → P256_ECDH` and
  `SecP384r1MLKEM1024 → P384_ECDH` (2 of the 8 expected edges), plus one false
  edge (`SecP256r1MLKEM768 → P256_ECDSA`, same `P256Scalar` symbol);
  `X25519MLKEM768` and `X448MLKEM1024` share no exact symbol with X25519/X448,
  and no hybrid shares one with an ML-KEM parameter set.
- **The composition exists only as prose.** `surviving_component_model` says,
  for example, "over X448 and ML-KEM-1024", but parsing natural-language
  algorithm names would need a hand-coded alias table — inventing the edge
  rather than projecting the graph.

The smallest next step is a graph modelling change with its own evidence: add a
structured composition field to each hybrid mechanism record (for example
`composition: {classical: [mechanism-id], pq: [mechanism-id]}`), validate it
against `mechanisms[].id` and the source binder, and only then project it to
`dependsOn` in `cbom_export.py`. Until that field exists, every mechanism
component keeps its explicit empty `dependsOn`.

## 4. Reproducibility

The output is byte-identical across runs:

- **No wall-clock time.** `metadata.timestamp` is written only when
  `SOURCE_DATE_EPOCH` is set, and is then formatted deterministically as
  `YYYY-MM-DDTHH:MM:SSZ` in UTC. When unset, the timestamp is omitted.
- **Deterministic `serialNumber`.** It is derived from the graph's SHA-256:
  the first 32 hex digits are shaped into a UUID with the RFC 4122 version-5 and
  variant nibbles set, then prefixed `urn:uuid:`. Any party with the same graph
  bytes reproduces the same serial. Changing the graph changes the serial, so a
  stale export is detectable.
- **Stable serialisation.** Components are emitted in graph order and the JSON is
  written with `sort_keys=True`, `indent=2`, and a trailing newline.

Measured on the current graph:

```
sha256(assumptions.json) = 46246f3b18442c67dbe842a2be5ab0f6713ca1f99c162acfc0e9ea6aea967993
serialNumber             = urn:uuid:46246f3b-1844-5c67-9be8-42a2be5ab0f6
sha256(cbom.cdx.json)    = fff6f1eebdcfc7eb93d1bbde2dba055b2147904ee0e4ff9daa63a870e198f3a6
```

A second export produced the identical file (`cmp` silent, equal SHA-256); the
record is in `docs/CAMPAIGN-B/cbom-export.log`.

## 5. Schema conformance and NON-CLAIM — read this before citing the BOM

### 5.1 Official schema validation

On 2026-12-05 the document was validated against the **official CycloneDX 1.6
JSON Schema**, fetched at that time from
`https://cyclonedx.org/schema/bom-1.6.schema.json` (with its `spdx.schema.json`
and `jsf-0.82.schema.json` siblings). Result: **valid, 0 violations**. The court
image does not ship `jsonschema`, so the check is self-contained:
`forensics/tools/cbom_schema_check.py` implements the draft-07 subset the
CycloneDX schema uses. `format` annotations are not enforced, which is stated in
the tool's output. Reproduction:

```
curl -sSL -o /tmp/bom-1.6.schema.json https://cyclonedx.org/schema/bom-1.6.schema.json
curl -sSL -o /tmp/spdx.schema.json    https://cyclonedx.org/schema/spdx.schema.json
curl -sSL -o /tmp/jsf-0.82.schema.json https://cyclonedx.org/schema/jsf-0.82.schema.json
python3 forensics/tools/cbom_schema_check.py docs/CAMPAIGN-B/cbom.cdx.json \
    --schema /tmp/bom-1.6.schema.json
```

The schema does **not** require `version` or `purl` on a component (only `type`
and `name`); the 31 mechanism components therefore carry neither, and that is not
a violation. The root component does carry both, read from `Cargo.toml`.

**Schema conformance is not conformance to CycloneDX semantics, and neither is a
safety or cryptographic result** (AGENTS.md §8).

- **Structural export, not a certified CycloneDX conformance claim.** It now
  passes the official 1.6 JSON Schema, but no CycloneDX conformance tool was run
  and the security-number fields remain omitted.
- **No security number is invented.** `nistQuantumSecurityLevel` and
  `classicalSecurityLevel` are emitted only if the graph itself carries a value;
  the graph carries none, so both are absent. The graph deliberately records no
  probability, bit-security, or NIST category (see `ASSUMPTION-GRAPH.md` §4 and
  `validate.py`).
- **No cryptographic claim.** A component's presence says a mechanism exists in
  the graph; it does not assert the mechanism is secure, admitted, or verified.
  Every property `status` and `reduction_ref` is `UNVERIFIED` where the graph
  says so.
- **No upgrade of an assumption.** `health_state` is copied verbatim; the export
  never infers health from a component type or parameter size.

### Fields omitted as unverifiable offline

Recorded in the top-level `openssl-rs:omitted-fields` property:

- `nistQuantumSecurityLevel`, `classicalSecurityLevel` — the graph records no
  numeric security level and none may be invented.
- `certificationLevel`, `curve`, `mode`, `padding`, `cryptoFunctions`,
  `executionEnvironment`, `implementationPlatform` — not derivable from the
  graph, and their CycloneDX 1.6 field semantics were not verified offline.
- `metadata.tools` — its 1.6 shape was not verified offline; `metadata` carries
  only the deterministic timestamp when `SOURCE_DATE_EPOCH` is set.
- `primitive` **values** are a project-local descriptor table
  (`FAMILY_PRIMITIVE` in `cbom_export.py`); their membership in any particular
  CycloneDX primitive enumeration is not claimed.

## 6. Where it is gated

- **`forensics/tools/cbom_schema_check.py`** — validates the committed BOM against
  the official CycloneDX 1.6 JSON Schema (path supplied with `--schema`; the
  court has no `jsonschema`). It reports `format` annotations as unenforced.
- **`forensics/tools/cbom_check.py`** — structural checker. It verifies the
  required top-level keys, `bomFormat`/`specVersion`/`version`, the deterministic
  `serialNumber`, the `metadata.component` root (name/version/`pkg:cargo/` purl
  read from `Cargo.toml`), per-component `name`/`type`/`assetType`/
  `algorithmProperties`, that every mechanism has a component, that every component
  carries at least one `assumption:<ID>` whose id exists in `assumptions.json`
  **and whose health_state matches the graph**, that dependencies name only known
  refs and the root's `dependsOn` names exactly the bundled mechanism components,
  that the top-level properties record the current `graph_sha256`, validator
  result and `generated-by`, and that **no forbidden numeric security field**
  appears at any depth. It exits nonzero with named violations. Because it
  compares the serial and `graph_sha256` to the *current* graph, a stale BOM fails
  rather than passes.
- **`forensics/tools/docs_consistency.py`** — the release-gate script runs
  `cbom_check.py` on the committed BOM as a subprocess, **immediately after** the
  Campaign-B `campaign-b-assumption-graph` check, and fails closed if the checker,
  the BOM, or the graph is missing or if the checker exits nonzero. Listed in
  `--list` as `campaign-b-cbom`.
- **`forensics/tools/tests/test_cbom.py`** — controls: export is deterministic
  and the committed BOM is a fresh export; the checker passes on the committed
  file with component count equal to the mechanism count; and a negative control
  (a copy missing `cryptoProperties` and carrying `security_level: 128`) is
  rejected with both faults named.

Run it yourself:

```
python3 forensics/tools/cbom_export.py            # regenerate the BOM
python3 forensics/tools/cbom_check.py docs/CAMPAIGN-B/cbom.cdx.json
python3 forensics/tools/cbom_schema_check.py docs/CAMPAIGN-B/cbom.cdx.json --schema /tmp/bom-1.6.schema.json
python3 -m unittest forensics.tools.tests.test_cbom -v
python3 forensics/tools/docs_consistency.py
```
