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
| `metadata` | present; `timestamp` only when `SOURCE_DATE_EPOCH` is set (§4) |
| `components[]` | **one `cryptographic-asset` component per mechanism** (29 today) |
| `dependencies[]` | one entry per component; `dependsOn` is empty (§3) |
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

## 3. Dependencies — and why they are empty

The graph models dependency as **assumption → assumption** edges
(`edges[]`, e.g. `EC_DH_CDH → EC_DLOG`). It does not contain mechanism →
mechanism edges: mechanisms are leaves that consume an assumption set, and no
mechanism is expressed in terms of another mechanism's output. A CycloneDX
`dependencies[]` array links *components to components*, so there is no
faithful non-empty mapping to emit.

The export therefore emits one dependency entry per component with an empty
`dependsOn`, and records the reason in the top-level
`openssl-rs:dependency-semantics` property. Emitting an invented mechanism
graph (for example, drawing hybrid → base-mechanism edges the graph does not
state) would be fabrication, so it is not done.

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
sha256(assumptions.json) = 40fa502fd6096102088ee2b885361c21e86cab7b9896a87dc8580d260c453764
serialNumber             = urn:uuid:40fa502f-d609-5102-888e-e2b885361c21
sha256(cbom.cdx.json)    = 3fa7324848f2258ea10fc4b541c6f5d10d8aaf808163633301ce7f8be53448b0
```

A second export produced the identical file (`cmp` silent, equal SHA-256); the
record is in `docs/CAMPAIGN-B/cbom-export.log`.

## 5. NON-CLAIM — read this before citing the BOM

- **Structural export, not certified CycloneDX conformance.** This document has
  not been validated against the official CycloneDX 1.6 JSON schema or a
  conformance tool. It uses a small, conservative subset of the format.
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

- **`forensics/tools/cbom_check.py`** — structural checker. It verifies the
  required top-level keys, `bomFormat`/`specVersion`/`version`, the deterministic
  `serialNumber`, per-component `name`/`type`/`assetType`/`algorithmProperties`,
  that every mechanism has a component, that every component carries at least one
  `assumption:<ID>` whose id exists in `assumptions.json` **and whose
  health_state matches the graph**, that dependencies name only known refs, that
  the top-level properties record the current `graph_sha256`, validator result and
  `generated-by`, and that **no forbidden numeric security field** appears at any
  depth. It exits nonzero with named violations. Because it compares the serial
  and `graph_sha256` to the *current* graph, a stale BOM fails rather than passes.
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
python3 -m unittest forensics.tools.tests.test_cbom -v
python3 forensics/tools/docs_consistency.py
```
