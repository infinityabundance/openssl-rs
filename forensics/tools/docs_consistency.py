#!/usr/bin/env python3
"""openssl-rs — the hand-written documents must not contradict the generated evidence.

Why this gate exists
--------------------
The *generated* projections cannot go stale: `evidence_determinism.py` regenerates
`docs/SEAL-CENSUS.md`, `forensics/STATUS.md` and `forensics/phase-state.md` from their
generators and fails if the committed bytes differ. The *hand-written* documents have no
such protection, and they accumulated claims the evidence contradicts -- a status sentence
naming the wrong current stratum, a court count that a later phase moved, a "not yet
implemented" that has since landed. `README.md` is explicit that a document should not type
a quantity a generator can supply ("a number written into prose has no generator to correct
it"), but prose still needs the *shape* claims, so prohibition alone is not enough. This is
the corrected version of that rule: a small, explicit set of quantities, each traceable to
the generated file that holds it.

Design: precise rather than broad
---------------------------------
A gate that cries wolf gets disabled, so this one checks a short list of named claims, each
anchored to an exact phrase in one named document and each compared against one named
generator's output. It does not scan free-form prose for numbers. Three properties make it
hard to weaken by accident:

* **An anchor that disappears is a failure.** If a checked phrase is reworded away, the
  check reports "claim not found" rather than silently passing, so the registry has to be
  kept in step with the documents.
* **An exemption must still be doing work.** A `(check, document)` pair named in
  `EXEMPTIONS` is reported as exempt only while the claim it covers actually contradicts the
  evidence and still exists; an exemption that has become unnecessary, or that names a claim
  that is gone, is itself a failure. "It is historical" is therefore never a blanket escape
  hatch -- it is a per-claim statement with a reason string.
* **The failure names both values and the source.** Every message says what the document
  asserts, what the generated file holds, and which file that is.

What it does not do
-------------------
It does not check the generated documents (they are compared byte-for-byte elsewhere), the
`.frf/`, `.gemel/`, `forensics/receipts/` or `forensics/atlas/*.json` evidence (never
edited), or `docs/DECISIONS.md` (append-only, and every numeral in it is a record of
the moment it was written).

The constitution check is separate: `forensics/tools/earned_trust.py` binds
`docs/EARNED-TRUST.md` to `evidence/etp-t14/ARTICLES.json`, to the rule identifiers
the credited tools actually emit, to `AGENTS.md` and to the release-gate table in
`docs/RELEASE_GATES.md`. It is run here so that release-gate item 6 covers it.

Usage
-----
    python3 forensics/tools/docs_consistency.py          # check
    python3 forensics/tools/docs_consistency.py --list    # print the registry
    python3 forensics/tools/docs_consistency.py --require-inputs  # strict, release

Absent build inputs are `UNAVAILABLE`, never `PASS`
----------------------------------------------------
A gate whose required build input is absent (a gitignored `artifacts/` pair, an
unbuilt authority source tree) cannot run. It is reported as `UNAVAILABLE`, never
as a pass. The default run still exits 0 for it, so a clean checkout without the
built artifacts can run every portable gate. Release qualification must run with
`--require-inputs`, which fails closed on any `UNAVAILABLE`. A present-but-wrong
input is still a `FAIL` in both modes; only absence is downgraded to a reported
non-pass.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atlas_common import REPO_ROOT  # noqa: E402
import earned_trust  # noqa: E402
import gen_frf_courts  # noqa: E402
import kernel_verification  # noqa: E402
import release_state  # noqa: E402


def load_json(relpath: str) -> dict:
    return json.loads((REPO_ROOT / relpath).read_text(encoding="utf-8"))


def as_int(text: str) -> int:
    return int(text.replace(",", ""))


# ---------------------------------------------------------------------------
# The generated sources. Each expected value below is read from exactly one of
# these, and a failure names it.
# ---------------------------------------------------------------------------
FRF_COURTS = gen_frf_courts.COURTS
FRF_RUNTIME_COURTS = len(FRF_COURTS)
FRF_BY_PHASE = Counter(phase for _id, phase, _probe, _desc in FRF_COURTS)
CANDIDATE_VERSION = gen_frf_courts.CANDIDATE_VERSION

SURFACE = load_json("forensics/atlas/implemented-surface.json")["body"]
LIBCRYPTO = SURFACE["libraries"]["libcrypto"]
# `LIBCRYPTO["implemented"]` and `["authority_exports"]` had constants here for the two seals'
# typed counts. D205 removed those anchors -- a seal defers to the census rather than naming a
# number -- and D205's CI.md half removed the baseline-snapshot tuple, so `BASELINE`'s four
# derived figures are gone too. The module-level `LIBCRYPTO` is kept because the C-identifier
# count below still reads it.

P1 = load_json("forensics/atlas/phase1-completeness.json")["body"]
P7 = load_json("forensics/phase7-obligations.json")["body"]
STATE = load_json("forensics/phase-state.json")["body"]
STATUS = load_json("forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json")

SRC_FRF = "forensics/tools/gen_frf_courts.py's COURTS table"
SRC_SURFACE = "forensics/atlas/implemented-surface.json"
SRC_BASELINE = "forensics/regression-baseline.json"
SRC_P1 = "forensics/atlas/phase1-completeness.json"
SRC_P7 = "forensics/phase7-obligations.json"
SRC_STATE = "forensics/phase-state.json"
SRC_CARGO = "Cargo.toml, through gen_frf_courts.py"
SRC_STATUS = ("forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json"
              "#/scoped_boundary_discharges")

# Campaign-B's assumption graph is checked by its own validator, run as a
# subprocess. The validator stays the single authority for the graph's
# invariants (duplicate ids, dangling refs, forbidden numeric security fields);
# this gate only wires it in, so there are not two definitions of validity to
# drift apart.
CAMPAIGN_B_CHECK = "campaign-b-assumption-graph"
CAMPAIGN_B_VALIDATOR = "docs/CAMPAIGN-B/validate.py"
CAMPAIGN_B_GRAPH = "docs/CAMPAIGN-B/assumptions.json"

# The CycloneDX cryptographic BOM is a derived projection of the assumption
# graph. Its structural checker (forensics/tools/cbom_check.py) is run here as a
# subprocess, fail-closed, so a stale or hand-edited BOM cannot pass unnoticed.
# The checker does not re-implement CycloneDX conformance; it enforces the
# properties this repository's export promises (see docs/CAMPAIGN-B/CBOM.md).
CBOM_CHECK = "campaign-b-cbom"
CBOM_CHECKER = "forensics/tools/cbom_check.py"
CBOM_FILE = "docs/CAMPAIGN-B/cbom.cdx.json"
CBOM_GRAPH = "docs/CAMPAIGN-B/assumptions.json"

# Each mechanism's `source_refs` bind it to a source witness (AGENTS.md 22). The
# binder (forensics/tools/graph_source_bind.py) is run as a subprocess here,
# fail-closed, so a mechanism can no longer be grounded in an unverified or
# vanished source symbol while the graph still validates. An UNBOUND mechanism is
# a listing, not a refusal; a *failed* binding is a refusal.
SOURCE_BIND_CHECK = "campaign-b-source-bind"
SOURCE_BINDER = "forensics/tools/graph_source_bind.py"

# A crate-internal symbol defined in one artifact and called from the other must
# be listed in `internal_exports.INTERNAL_EXPORTS`, or the generated version
# script's `local: *` makes it LOCAL and the two-DSO link leaves the caller
# unresolved. ABI-SYMBOL cannot catch the omission: a LOCAL symbol is absent from
# the candidate's dynamic table, so it is in neither the expected nor the extra
# set. The static check (forensics/tools/internal_export_check.py) needs no build
# and is run here as a subprocess, fail-closed; a missing atlas input is reported
# as NOT_RUN rather than passed.
INTERNAL_EXPORT_CHECK = "internal-export-seam"
INTERNAL_EXPORT_CHECKER = "forensics/tools/internal_export_check.py"

# A split `libssl.so.3` is only valid with a `libcrypto.so.3` that provides every
# versioned symbol it imports; the `OPENSSL_RS_INTERNAL_1.0` node is a contract
# between exactly those two artifacts (forensics/rt-split/SPLIT-L7.md records a
# real load failure from a mismatched pair). The check
# (forensics/tools/pair_contract_check.py) uses `readelf`/`nm` on the built
# artifacts and is run here as a subprocess, fail-closed; an absent artifact is
# reported as `UNAVAILABLE`, never passed.
#
# Subject: the *tracked* split pair. The historical `artifacts/phase2` pair is
# gitignored, so naming it here made this seam `NOT_RUN` on every clean checkout
# (including CI). `artifacts/split/libssl.so.3` (`3dbc6e45…`) and its tracked
# `libcrypto` partner are the same symbol interface this seam exists to enforce,
# and they are present in a clean checkout. The substitution is deliberate and
# named in the gate output; the split artifact's link properties are separately
# enforced by `split_artifact_seam` below.
PAIR_CONTRACT_CHECK = "pair-contract-seam"
PAIR_CONTRACT_CHECKER = "forensics/tools/pair_contract_check.py"
PAIR_CONTRACT_LIBSSL = "artifacts/split/libssl.so.3"
PAIR_CONTRACT_LIBCRYPTO = "artifacts/phase2/install/lib/libcrypto.so.3"

# The split milestone's link properties were established once by hand: the
# split libssl needs libcrypto, leaves nothing unresolved, defines no crypto
# implementation, exports exactly the authority's 603 symbols, and duplicates
# no libcrypto definition. `forensics/tools/split_artifact_check.py` turns those
# into five ELF assertions. The split artifact is now tracked at
# `artifacts/split/libssl.so.3` with a digest manifest, so this gate runs it at
# full `--scope split` against the *tracked* libcrypto at
# `artifacts/phase2/install/lib/libcrypto.so.3`: all five assertions are
# enforced on a clean checkout, including the two that were previously `NOT_RUN`
# while the split lived under the ignored `court/` tree. The provenance partner
# this libssl was built and tested against (`artifacts/phase2/libcrypto.so.3`,
# `147b7b72…`) is gitignored and absent from a clean checkout; the tracked
# partner is a different artifact (`0ba5490f…`) that still satisfies every
# assertion. `artifacts/split/IDENTITY.json` records both roles separately. The
# `--identity` manifest pins the libssl digest, so a silent relink is
# `identity-mismatch`.
SPLIT_ARTIFACT_CHECK = "split-artifact-link"
SPLIT_ARTIFACT_CHECKER = "forensics/tools/split_artifact_check.py"
SPLIT_ARTIFACT_LIBSSL = "artifacts/split/libssl.so.3"
SPLIT_ARTIFACT_LIBCRYPTO = "artifacts/phase2/install/lib/libcrypto.so.3"
SPLIT_ARTIFACT_IDENTITY = "artifacts/split/IDENTITY.json"
SPLIT_ARTIFACT_AUTHORITY = "forensics/atlas/openssl-3.6.4-production"

# A split libssl and libcrypto must agree on the shared source ABI surface
# (private structure layouts and ownership semantics), not only on symbol names.
# The manifest is recorded from the files compiled into both artifacts by
# forensics/tools/abi_surface_fingerprint.py and verified here on every run. A
# change to a covered source file is a refusal until the pair is rebuilt and the
# manifest re-recorded; an absent manifest or an unreadable tree is reported as
# NOT_RUN, never passed. This binds source layout only: it does not prove a
# built pair was compiled from the manifest's tree until the build records the
# fingerprint into the artifacts (SPLIT-ABI-SURFACE-FINGERPRINT).
ABI_SURFACE_CHECK = "split-abi-surface-fingerprint"
ABI_SURFACE_CHECKER = "forensics/tools/abi_surface_fingerprint.py"
ABI_SURFACE_MANIFEST = "evidence/abi-surface/fingerprint.json"

# Several committed sources are generated by a named generator and carry data
# where a wrong value silently changes semantics: the OID/NID table, the CLI
# dispatch/option tables, the repr(C) façades, the named-group DH constants and
# the ML-DSA/ML-KEM NTT root tables. A committed generated file that cannot be
# regenerated from its generator is a data-integrity defect. The static check
# (forensics/tools/generated_obj_table_check.py) needs no build and is run here
# as a subprocess, fail-closed; missing authority inputs or a generator that
# cannot run (the checker's exit 2 / `NOT_RUN`) are reported here as
# `UNAVAILABLE`, never passed.
GENERATED_OBJ_TABLE_CHECK = "generated-obj-table"
GENERATED_OBJ_TABLE_CHECKER = "forensics/tools/generated_obj_table_check.py"

# Checks only the registries declared current in forensics/tools/live-registries.txt.
# Historical evidence registries and documented label registries are excluded there
# deliberately; an unreadable declaration is `NOT_RUN`, never a pass.
REGISTRY_PATHS_CHECK = "registry-paths-live"
REGISTRY_PATHS_CHECKER = "forensics/tools/registry_paths_check.py"

# The two tracked backlogs must agree: `docs/TODO-LEDGER.json` holds the items,
# and `docs/TODO-LEDGER.md` is the hand-readable projection whose summary line
# and one-row-per-item table are read directly. This pair drifted by hand more
# than once (a summary that lagged the item list, and items added to the JSON
# with no markdown row), so it is checked structurally rather than by eye. Only
# the five counted statuses and the total are compared; a markdown row that
# names no JSON id is a curated alias and is reported, not failed.
TODO_LEDGER_CHECK = "todo-ledger-consistency"
TODO_LEDGER_JSON = "docs/TODO-LEDGER.json"
TODO_LEDGER_MD = "docs/TODO-LEDGER.md"

# The evidence graph is not acyclic and has dangling references. The enforceable
# property is "no new cycle and no new dangling edge": the baseline records the
# known defects (a record, not a certificate), and the check fails on any
# deviation absent from it. A stale baseline entry is reported, never folded
# into a pass.
EVIDENCE_GRAPH_CHECK = "evidence-graph-baseline"
EVIDENCE_GRAPH_TOOL = "forensics/tools/evidence_graph.py"
EVIDENCE_GRAPH_BASELINE = "forensics/evidence-graph-baseline.json"

# The three instrument-defect classes that had no proactive control
# (``ID-LINK-PERMISSIVE``, ``ID-CONSUMER-CASCADE`` and
# ``ID-RECEIPT-OVERSHOOT``) are checked by ``instrument_controls.py``.  The
# real tree carries known findings (the five permissive link sites and the
# stale consumer pins), so the enforceable property is "no finding absent from
# the known-findings baseline".  The baseline is a record of known defects,
# never a certificate; a new occurrence fails, and a stale entry is reported.
INSTRUMENT_CONTROLS_CHECK = "instrument-controls-baseline"
INSTRUMENT_CONTROLS_TOOL = "forensics/tools/instrument_controls.py"
INSTRUMENT_CONTROLS_BASELINE = "forensics/instrument-controls-baseline.json"

# A document that asserts `SAFE_COMPATIBLE` graduation must cite a receipt and
# that receipt must record `safe_compatible = true`. Without this, a graduation
# sentence survives the superseded or `false` receipt it described. The check
# lives in ``claim_consistency.py`` and is run here as a subprocess, fail-closed.
CLAIM_CONSISTENCY_CHECK = "claim-consistency"
CLAIM_CONSISTENCY_TOOL = "forensics/tools/claim_consistency.py"
TODO_LEDGER_STATUSES = ("DONE", "OPEN", "CLOSED", "NOT_RUN", "BLOCKED")

#: Path of the compact evidence-graph snapshot written by the evidence-graph
#: check and reused by the instrument-controls check in the same run.  Both
#: need the graph; building it twice would re-traverse the 2.6 GB corpus, which
#: the project deliberately removed.  The snapshot is bound to this run's tree.
_EVIDENCE_GRAPH_SNAPSHOT: str | None = None


def _claim_graph_snapshot() -> str | None:
    """Return a fresh temp path the evidence-graph check may populate."""
    try:
        handle = tempfile.NamedTemporaryFile(
            prefix="openssl-rs-evidence-graph-", suffix=".json", delete=False)
        handle.close()
    except OSError:
        return None
    atexit.register(_discard_snapshot, handle.name)
    return handle.name


def _discard_snapshot(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass

# Spelled numerals, for the prose counts that are written as words.
NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20,
}


class ClaimMissing(Exception):
    """The document no longer carries the phrase a check is anchored to."""


class LedgerUnparseable(Exception):
    """The JSON or markdown ledger cannot be parsed, so agreement is `NOT_RUN`."""


@dataclass
class Check:
    id: str
    path: str
    source: str
    # verify(text) -> list of (claim, found, expected) that contradict the evidence,
    # [] when the document agrees, or raises ClaimMissing when the anchor is gone.
    verify: Callable[[str], list[tuple[str, str, str]]]


@dataclass
class Finding:
    path: str
    claim: str
    found: str
    expected: str
    source: str


def regex_check(check_id: str, path: str, source: str, pattern: str,
                expected: object, transform: Callable[[str], object] = as_int) -> Check:
    """A check over exactly one anchored quantity captured as group `n`."""
    rx = re.compile(pattern, re.S)

    def verify(text: str) -> list[tuple[str, str, str]]:
        m = rx.search(text)
        if m is None:
            raise ClaimMissing(f"the phrase matching /{pattern}/")
        found = transform(m.group("n"))
        if found != expected:
            return [(m.group(0).strip(), str(found), str(expected))]
        return []

    return Check(check_id, path, source, verify)


def multi_check(check_id: str, path: str, source: str,
                patterns: list[tuple[str, str, object]]) -> Check:
    """Several anchored quantities in one document, each `(label, pattern, expected)`."""
    compiled = [(label, re.compile(pattern, re.S), expected)
                for label, pattern, expected in patterns]

    def verify(text: str) -> list[tuple[str, str, str]]:
        out: list[tuple[str, str, str]] = []
        for label, rx, expected in compiled:
            m = rx.search(text)
            if m is None:
                raise ClaimMissing(f"the {label} phrase matching /{rx.pattern}/")
            found = as_int(m.group("n"))
            if found != int(expected):
                out.append((label, str(found), str(expected)))
        return out

    return Check(check_id, path, source, verify)


def frf_phase_breakdown(text: str) -> list[tuple[str, str, str]]:
    """The per-phase breakdown sentence in `forensics/frf/README.md`."""
    m = re.search(r"runtime count is (?P<total>\d+) as of this revision:(?P<seg>.*?)"
                  r"(?=\(D200\)|\.)", text, re.S)
    if m is None:
        raise ClaimMissing("the runtime-count breakdown sentence")
    pairs = re.findall(r"(?P<w>[A-Za-z]+)\s+Phase\s+(?P<ph>\d+)", m.group("seg"))
    if not pairs:
        raise ClaimMissing("the per-phase numerals in the runtime-count sentence")
    found: dict[int, int] = {}
    for word, phase in pairs:
        if word.lower() not in NUMBER_WORDS:
            raise ClaimMissing(f"a spelled numeral this tool does not know ({word!r})")
        found[int(phase)] = NUMBER_WORDS[word.lower()]
    expected = dict(FRF_BY_PHASE)
    if found != expected:
        return [("the per-phase runtime-court breakdown", str(found), str(expected))]
    return []


def defers_to_baseline(text: str) -> list[tuple[str, str, str]]:
    """`docs/CI.md` must not type the regression baseline's figures.

    Worse than the seals' case (D205): `regression_guard.py --update` **rewrites the baseline at
    the end of every run**, so a typed snapshot in this document is stale by construction rather
    than merely late -- the pipeline itself proved it, by passing a comparison made against the
    pre-update file and then failing the same comparison one run later. So this fails if the
    deferral is removed, and if the snapshot tuple is typed back in. `docs/CI.md`'s own subject is
    the baseline, so there is no moment for it to bind: it defers, or it lies.
    """
    if "`forensics/regression-baseline.json`" not in text:
        raise ClaimMissing("the deferral to `forensics/regression-baseline.json`")
    m = re.search(r"[\d,]+ implemented `libcrypto` symbols", text)
    if m is not None:
        return [(m.group(0), "a typed snapshot",
                 "no numbers: the generated baseline carries them")]
    return []


def phase7_headers(text: str) -> list[tuple[str, str, str]]:
    anchor = "owned rows, the stratum is:"
    if anchor not in text:
        raise ClaimMissing("the declared-header breakdown sentence")
    segment = text[text.index(anchor):]
    if "By library:" in segment:
        segment = segment[: segment.index("By library:")]
    found = {h: int(n) for h, n in re.findall(r"`(?P<h>[a-z0-9_]+\.h)` (?P<n>\d+)", segment)}
    expected = {h: int(n) for h, n in P7["owned_by_header"].items()}
    if found != expected:
        return [("the declared-header breakdown", str(found), str(expected))]
    return []


def defers_to_census(text: str) -> list[tuple[str, str, str]]:
    """A seal whose own preamble sends the reader to the census must not type a count.

    D203 replaced these documents' historical figure (932, which was correct for the moment
    each seal records) with the figure current at the time (1841), which turned a *record* into
    a *live* claim and put it on a treadmill: it read stale two slices later, at 1879. The
    seal's preamble already says `docs/SEAL-CENSUS.md` is authoritative and "cannot go stale",
    so the honest shape is a deferral with no numeral -- and what is worth checking is the
    deferral, not a number. So this fails in two directions: if the deferral is removed, and
    if a `<n> of <m> `libcrypto`` count is reintroduced beside it.
    """
    if "`docs/SEAL-CENSUS.md`" not in text:
        raise ClaimMissing("the deferral to `docs/SEAL-CENSUS.md`")
    m = re.search(r"[\d,]+ of [\d,]+ `libcrypto`", text)
    if m is not None:
        return [(m.group(0), "a typed count", "no count: the generated census carries it")]
    return []


# ---------------------------------------------------------------------------
# The active-stratum status gate (D208)
# ---------------------------------------------------------------------------
#
# D203's checks are all against *settled* artefacts -- a seal, a census, a court table -- and
# an **active** stratum's status prose is the one thing that moves every slice. The Phase-8 plan
# said the five `sha.h` one-shots and the truncated SHA-2 rows were "Still open" long after the
# ledger recorded them implemented, because nothing compared the plan's status sentences with
# `forensics/phase8-obligations.json`.
#
# The mechanism is stratum-generic: an active stratum is discovered from `forensics/phase-state.json`
# (so the next one inherits this without a code change), its plan is `docs/PHASE-<n>-SUBPHASES.md`
# and its ledger is `forensics/phase<n>-obligations.json`. Two clause headings in the plan are the
# anchors, and the symbols inside them are compared per symbol with the ledger:
#
#   * a symbol in the **landed** clause must be in the ledger's `implemented` list;
#   * a symbol in the **open** clause must be in the ledger's `open` list.
#
# That fails in both directions on purpose: a symbol claimed open while implemented, and a symbol
# claimed landed while open, are each a finding. A missing clause is a `ClaimMissing` failure, so
# the gate cannot be dropped by deleting the anchor, and a symbol in neither ledger list is also a
# finding rather than a silent pass.
LANDED_CLAUSE = "**Landed exports (checked against the ledger):**"
OPEN_CLAUSE = "**Open exports (checked against the ledger):**"


def active_phases() -> list[int]:
    """The phases `forensics/phase-state.json` currently reports as `in-progress`."""
    return [int(p["phase"]) for p in STATE["phases"] if p.get("state") == "in-progress"]


def _clause_symbols(text: str, heading: str) -> list[str]:
    """The backticked symbols of the paragraph that starts at `heading`.

    A blank line between the heading and its paragraph is part of the clause, not the end of it:
    Phases 9 through 11 write the heading on a line of its own and the paragraph under it. Before
    D483 this function stopped at the first `\\n\\n` -- which, for that shape, is the blank line
    immediately after the heading -- and returned an empty list, so the gate found the heading,
    checked no symbol, and passed. Phase 8, whose paragraph begins on the heading's own line, kept
    working, so the regression the heading style introduced was silent. The empty-clause guard in
    `verify` below is what keeps it from recurring.
    """
    at = text.find(heading)
    if at < 0:
        raise ClaimMissing(f"the anchored status clause {heading!r}")
    segment = text[at + len(heading):].lstrip("\n")
    stop = segment.find("\n\n")
    if stop >= 0:
        segment = segment[:stop]
    return re.findall(r"`([A-Za-z_][A-Za-z0-9_]*)`", segment)


def scoped_boundary_discharges(text: str) -> list[tuple[str, str, str]]:
    """The README's generated scoped-boundary count against the applied ledger.

    The renderer decides what to publish, so this gate re-derives the number from
    the authoritative ledger: only `boundary-sweep-*` receipts that the ledger
    actually applied may be counted.  A mismatch names both numbers.
    """
    m = re.search(r"(?P<n>\d+) scoped boundary discharges?", text)
    if m is None:
        raise ClaimMissing("the generated scoped-boundary discharge count")
    claimed = as_int(m.group("n"))
    applied = sorted(
        str(entry.get("receipt"))
        for entry in STATUS.get("scoped_boundary_discharges") or []
        if isinstance(entry, dict)
        and str(entry.get("receipt", "")).startswith("boundary-sweep-")
        and entry.get("discharged_boundaries")
    )
    if claimed != len(applied):
        return [("the scoped-boundary discharge count", str(claimed),
                 f"{len(applied)} ({', '.join(applied)})")]
    return []


def active_status_check(phase: int, path: str) -> Check:
    """The active stratum's plan status sentences against its obligation ledger."""
    ledger = load_json(f"forensics/phase{phase}-obligations.json")["body"]
    implemented = set(ledger["implemented"])
    open_symbols = {row["symbol"] for row in ledger["open"]}
    source = f"forensics/phase{phase}-obligations.json"

    def verify(text: str) -> list[tuple[str, str, str]]:
        findings: list[tuple[str, str, str]] = []
        clauses = (
            (LANDED_CLAUSE, "landed", implemented, open_symbols),
            (OPEN_CLAUSE, "open", open_symbols, implemented),
        )
        for heading, claimed, pool, other in clauses:
            symbols = _clause_symbols(text, heading)
            # A clause that names no symbol binds nothing: the gate would pass while making no
            # claim at all. That is the state D483 found (a blank line after the heading emptied
            # every clause), so a non-empty pool with an empty clause is a finding rather than a
            # pass. The exemption D203 allows, for a quantity bound to a past moment, is an
            # `EXEMPTIONS` entry on this check, not an empty clause.
            if not symbols and pool:
                findings.append((f"the status clause {heading!r} names no symbol, so it binds "
                                 f"nothing", "an empty clause",
                                 f"{len(pool)} symbol(s) in {source}"))
            for symbol in symbols:
                claim = f"the status clause {heading!r} names `{symbol}` as {claimed}"
                if symbol in other:
                    actual = "open" if claimed == "landed" else "implemented"
                    findings.append((claim, claimed, actual))
                elif symbol not in pool:
                    findings.append((claim, claimed, "in neither ledger list"))
        return findings

    return Check(f"phase{phase}_active_status", path, source, verify)


CHECKS: list[Check] = [
    regex_check("frf_readme_runtime_total_all", "forensics/frf/README.md", SRC_FRF,
                r"\(all (?P<n>\d+) runtime courts\)", FRF_RUNTIME_COURTS),
    regex_check("frf_readme_runtime_total", "forensics/frf/README.md", SRC_FRF,
                r"runtime count is (?P<n>\d+) as of this revision", FRF_RUNTIME_COURTS),
    Check("frf_readme_phase_breakdown", "forensics/frf/README.md", SRC_FRF,
          frf_phase_breakdown),
    Check("ci_defers_to_baseline", "docs/CI.md", SRC_BASELINE, defers_to_baseline),
    regex_check("ci_c_style_count", "docs/CI.md", SRC_SURFACE,
                r"the (?P<n>\d+) plain C identifiers",
                len(SURFACE["internal_symbols"]["c_style"])),
    regex_check("release_gates_manifest_count", "docs/RELEASE_GATES.md", SRC_FRF,
                r"the alternative is (?P<n>\d+) YAML", FRF_RUNTIME_COURTS),
    multi_check("phase1_census", "docs/PHASE-1-ARCHAEOLOGY-SEAL.md", SRC_P1, [
        ("planes complete", r"\*\*(?P<n>\d+)\*\* planes complete", P1["complete_count"]),
        ("missing planes", r"\*\*(?P<n>\d+)\*\* missing", P1["missing_count"]),
        ("deferred planes", r"\*\*(?P<n>\d+)\*\* deliberately deferred",
         P1["deferred_count"]),
        ("dispositioned residual classes",
         r"\*\*(?P<n>\d+)\*\* residual classes dispositioned",
         len(P1["residual_dispositions"])),
        ("open unknowns", r"\*\*(?P<n>\d+)\*\* open unknowns", P1["open_unknown_count"]),
    ]),
    multi_check("phase1_status_block", "docs/PHASE-1-ARCHAEOLOGY-SEAL.md", SRC_P1, [
        ("OPEN UNKNOWNS", r"OPEN UNKNOWNS:\s*(?P<n>\d+)", P1["open_unknown_count"]),
        ("DEFERRED PLANES", r"DEFERRED PLANES:\s*(?P<n>\d+)", P1["deferred_count"]),
    ]),
    Check("readme_scoped_boundary_discharges", "README.md", SRC_STATUS,
          scoped_boundary_discharges),
    Check("phase4_defers_to_census", "docs/PHASE-4-BIO-CONF-SEAL.md", SRC_SURFACE,
          defers_to_census),
    Check("phase5_defers_to_census", "docs/PHASE-5-BN-ASN1-PEM-SEAL.md", SRC_SURFACE,
          defers_to_census),
    Check("phase7_headers", "docs/PHASE-7-SUBPHASES.md", SRC_P7, phase7_headers),
    regex_check("phase7_claim_candidate_version", "docs/PHASE-7-EVP-SEAL.md", SRC_CARGO,
                r"candidate `openssl-rs (?P<n>\d+\.\d+\.\d+)",
                CANDIDATE_VERSION, transform=str),
]

# Every active stratum's plan, discovered rather than listed: the next stratum to move to
# `in-progress` inherits this gate by carrying the two anchored clause headings in its plan, and
# a plan that has them removed fails `ClaimMissing` rather than passing silently.
#
# The gate binds a plan's *status sentences* to its *obligation ledger*, so it applies only to a
# stratum that has both. Phase 22 is an atlas stratum rather than an export stratum: it owns no
# exports, its plan carries neither clause, and its own closure rule lives in
# `forensics/tools/phase_state.py`. Requiring the anchor rather than the file keeps that a
# property of the document rather than a phase number special-cased here -- a plan that carries
# the anchor and has no ledger still fails, in `active_status_check`.
for _phase in active_phases():
    # A stratum's plan may carry a slug between the number and `SUBPHASES` (Phase 23's is
    # `PHASE-23-MULTITRACK-SUBPHASES.md`), so the plan is discovered by glob rather than by
    # composing the conventional name: composing it would silently skip a more specific plan, and
    # a plan whose status clause is never checked is a clause that cannot fail.
    _candidates = sorted(REPO_ROOT.glob(f"docs/PHASE-{_phase}-*SUBPHASES.md"))
    if not _candidates:
        continue
    _path = _candidates[0]
    _plan = _path.relative_to(REPO_ROOT).as_posix()
    if LANDED_CLAUSE not in _path.read_text(encoding="utf-8"):
        continue
    CHECKS.append(active_status_check(_phase, _plan))

# A `(check id, document)` pair here is exempt from the numeric comparison, and the
# reason is printed with every run. An entry is a quantity a document legitimately binds
# to a *past* moment rather than to the present state, and it names the moment. An entry
# that stops contradicting the evidence -- or whose claim is gone -- fails, so this is not
# a place to park a check that is inconvenient. README.md's status narrative used to carry
# one of these; D432 removed the narrative, so the entry went with it. The
# `phase7_claim_candidate_version` entry went the same way when the 0.0.18 release recreated
# the FRF store from clean and recompiled Phase 7's claim: the seal now records the current
# claim, so the exemption no longer does any work and is removed rather than retained.
EXEMPTIONS: dict[tuple[str, str], str] = {
    ("phase7_claim_candidate_version", "docs/PHASE-7-EVP-SEAL.md"):
        "the Phase-7 seal's claim and its measurements are bound to the 0.0.27 candidate "
        "(e4f60d8b) at which the FRF store was generated. The seal records that past moment, "
        "not the current crate version, so it legitimately contradicts Cargo.toml. Re-created "
        "when the 0.0.44/0.0.45 releases advanced the crate version; the same exemption existed "
        "before the 0.0.18 FRF regeneration made it unnecessary.",
}


def campaign_b_assumption_graph() -> list[str]:
    """Run the Campaign-B graph validator and fail closed on any refusal.

    Implementation lives in `docs/CAMPAIGN-B/validate.py`; this function does not
    reproduce its rules. A missing validator, a missing graph, a failure to start
    the subprocess, or a nonzero exit are each a finding, so the check cannot be
    disabled by deleting or neutering an input.
    """
    validator = REPO_ROOT / CAMPAIGN_B_VALIDATOR
    graph = REPO_ROOT / CAMPAIGN_B_GRAPH
    if not validator.is_file():
        return [f"{CAMPAIGN_B_GRAPH}: the validator {CAMPAIGN_B_VALIDATOR} is missing, "
                "so the assumption graph's invariants cannot be enforced"]
    if not graph.is_file():
        return [f"{CAMPAIGN_B_GRAPH}: the assumption graph is missing"]
    try:
        completed = subprocess.run(
            [sys.executable, str(validator), str(graph)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{CAMPAIGN_B_GRAPH}: the validator could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{CAMPAIGN_B_GRAPH}: {CAMPAIGN_B_VALIDATOR} exited "
                f"{completed.returncode}; the assumption graph is invalid: {summary}"]
    return []


def campaign_b_cbom() -> list[str]:
    """Run the CycloneDX BOM structural checker and fail closed on any refusal.

    Implementation lives in `forensics/tools/cbom_check.py`; this function does
    not reproduce its rules. A missing checker, BOM or graph, a failure to start
    the subprocess, or a nonzero exit are each a finding, so the check cannot be
    disabled by deleting or neutering an input. The checker also rejects a BOM
    whose serialNumber/graph_sha256 no longer match the current graph, so a stale
    export is a failure rather than a silent pass.
    """
    checker = REPO_ROOT / CBOM_CHECKER
    bom = REPO_ROOT / CBOM_FILE
    graph = REPO_ROOT / CBOM_GRAPH
    if not checker.is_file():
        return [f"{CBOM_FILE}: the checker {CBOM_CHECKER} is missing, so the "
                "CycloneDX BOM's structure cannot be enforced"]
    if not bom.is_file():
        return [f"{CBOM_FILE}: the CycloneDX BOM is missing"]
    if not graph.is_file():
        return [f"{CBOM_FILE}: the assumption graph {CBOM_GRAPH} is missing"]
    try:
        completed = subprocess.run(
            [sys.executable, str(checker), str(bom), "--graph", str(graph)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{CBOM_FILE}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{CBOM_FILE}: {CBOM_CHECKER} exited {completed.returncode}; the "
                f"CycloneDX BOM is invalid or stale: {summary}"]
    return []


def campaign_b_source_bind() -> list[str]:
    """Run the mechanism-to-source binder and fail closed on any failed binding.

    The binder lives in `forensics/tools/graph_source_bind.py`; this function
    does not reproduce its rules. A missing binder or graph, a failure to start
    the subprocess, or a nonzero exit are each a finding. An UNBOUND mechanism
    (no `source_refs`) is reported by the binder but is not a nonzero exit; only
    a missing file or absent symbol refuses.
    """
    binder = REPO_ROOT / SOURCE_BINDER
    graph = REPO_ROOT / CAMPAIGN_B_GRAPH
    if not binder.is_file():
        return [f"{CAMPAIGN_B_GRAPH}: the source binder {SOURCE_BINDER} is missing, "
                "so mechanism source witnesses cannot be enforced"]
    if not graph.is_file():
        return [f"{CAMPAIGN_B_GRAPH}: the assumption graph is missing"]
    try:
        completed = subprocess.run(
            [sys.executable, str(binder), "--graph", str(graph),
             "--root", str(REPO_ROOT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{CAMPAIGN_B_GRAPH}: the source binder could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{CAMPAIGN_B_GRAPH}: {SOURCE_BINDER} exited {completed.returncode}; "
                f"a mechanism source witness failed to bind: {summary}"]
    return []


def self_test() -> int:
    """Prove the active-status clause gate binds symbols rather than passing vacuously.

    D483 found the gate empty: a heading followed by a blank line made `_clause_symbols` return
    nothing, so a plan could name a landed export that was still open and still pass. This
    reconstructs that shape and its opposite and asserts each verdict, so the regression cannot
    return unnoticed.
    """
    phases = active_phases()
    if not phases:
        print("docs-consistency: self-test skipped: no stratum is in-progress")
        return 0
    phase = phases[0]
    ledger = load_json(f"forensics/phase{phase}-obligations.json")["body"]
    implemented = sorted(ledger["implemented"])
    open_symbols = sorted(row["symbol"] for row in ledger["open"])
    if not implemented or not open_symbols:
        print("docs-consistency: self-test skipped: the ledger has an empty side")
        return 0
    check = active_status_check(phase, f"docs/PHASE-{phase}-SUBPHASES.md")

    def text(landed: str, opened: str) -> str:
        return f"{LANDED_CLAUSE}\n\n{landed}\n\n{OPEN_CLAUSE}\n\n{opened}\n"

    ok = f"`{implemented[0]}`"
    is_open = f"`{open_symbols[0]}`"
    cases = [
        # The blank-line shape: an open symbol claimed landed must be a finding.
        ("a blank line then an open symbol claimed landed", text(is_open, is_open), True),
        # An empty clause binds nothing, so it must be a finding when its pool is non-empty.
        ("a blank line then no symbol",
         text("No export of this stratum has landed.", is_open), True),
        # The truthful shape must pass.
        ("a blank line then a landed symbol claimed landed", text(ok, is_open), False),
    ]
    failures = []
    for desc, body, expect in cases:
        try:
            findings = check.verify(body)
        except ClaimMissing as exc:
            findings = [(str(exc), "missing", "")]
        if bool(findings) != expect:
            failures.append(f"{desc}: expected finding={expect}, got {findings!r}")
    if failures:
        print("docs-consistency: self-test: FAIL")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print(f"docs-consistency: self-test: ok ({len(cases)} cases against phase {phase})")
    return 0


def internal_export_seam() -> list[str]:
    """Run the cross-DSO internal-export check, fail closed on any refusal.

    Implementation lives in `forensics/tools/internal_export_check.py`; this
    function only wires it in. A missing checker, a failure to start the
    subprocess, or a nonzero exit are each a finding. Exit 2 means the static
    inputs (the authority atlas) are missing, so the check could not run: that
    is reported as `NOT_RUN` and is still a refusal, never a silent pass.
    """
    checker = REPO_ROOT / INTERNAL_EXPORT_CHECKER
    if not checker.is_file():
        return [f"{INTERNAL_EXPORT_CHECKER}: the checker is missing, so a "
                "cross-DSO symbol omitted from the internal export node cannot be "
                "detected"]
    try:
        completed = subprocess.run(
            [sys.executable, str(checker), "--static-only"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{INTERNAL_EXPORT_CHECKER}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return [f"{INTERNAL_EXPORT_CHECK}: NOT_RUN: {summary}"]
        return [f"{INTERNAL_EXPORT_CHECKER} exited {completed.returncode}; a "
                f"cross-DSO symbol is missing from the internal export node or a "
                f"declared export is invalid: {summary}"]
    return []


def live_registry_paths() -> list[str]:
    """Run `registry_paths_check.py --live-only`, fail closed on any refusal.

    Implementation lives in `forensics/tools/registry_paths_check.py`; this
    function only wires it in. Exit 1 means a declared live registry names a path
    that does not exist. Exit 2 means the declaration or a registry could not be
    read: that is `NOT_RUN` and is still a refusal, never a silent pass.
    """
    checker = REPO_ROOT / REGISTRY_PATHS_CHECKER
    if not checker.is_file():
        return [f"{REGISTRY_PATHS_CHECKER}: the checker is missing, so a declared "
                "live registry may name a path that no longer exists"]
    try:
        completed = subprocess.run(
            [sys.executable, str(checker), "--live-only"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{REGISTRY_PATHS_CHECKER}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return [f"{REGISTRY_PATHS_CHECK}: NOT_RUN: {summary}"]
        return [f"{REGISTRY_PATHS_CHECKER} exited {completed.returncode}; a declared "
                f"live registry names a path that does not exist: {summary}"]
    return []


def _unavailable_fails(require_inputs: bool, unavailable: list[str]) -> bool:
    """True only when a strict run is asked for and something was unavailable.

    `UNAVAILABLE` is never a pass: it is always reported. In the default mode an
    absent build input does not fail the run, so a clean checkout can run the
    portable gates (the artifacts and authority sources are gitignored/unbuilt).
    Release qualification must pass `--require-inputs`, which fails closed.
    """
    return bool(require_inputs and unavailable)


def _verdict(hard_failure: bool, require_inputs: bool,
             unavailable: list[str]) -> int:
    """Map a definite failure and the unavailable inputs to an exit code."""
    if hard_failure or _unavailable_fails(require_inputs, unavailable):
        return 1
    return 0


@dataclass
class SeamResult:
    """Outcome of a subprocess-backed gate.

    ``problems`` are definite failures — a present input disagreed, or the gate
    itself is broken — and fail the run. ``unavailable`` records a gate whose
    required input or tool is absent, so it could not run: that is
    ``UNAVAILABLE`` (never a pass). The default run reports it and exits 0;
    ``--require-inputs`` fails closed on it.
    """

    problems: list[str]
    unavailable: list[str] = field(default_factory=list)


def pair_contract_seam() -> SeamResult:
    """Run the split-pair symbol-contract check, fail closed on any refusal.

    Implementation lives in `forensics/tools/pair_contract_check.py`; this
    function only wires it in against the tracked split pair (see
    `PAIR_CONTRACT_LIBSSL`). A missing checker, a failure to start the
    subprocess, or a nonzero exit are each a finding. Exit 2 means an artifact
    is absent (or `readelf`/`nm` is unavailable), so the check could not run:
    that is `UNAVAILABLE` — a refusal, never a silent pass — and only
    `--require-inputs` makes it fail the run.
    """
    checker = REPO_ROOT / PAIR_CONTRACT_CHECKER
    if not checker.is_file():
        return SeamResult([f"{PAIR_CONTRACT_CHECKER}: the checker is missing, so a "
                "libssl/libcrypto pair that disagrees on its symbol interface "
                "cannot be detected"])
    try:
        completed = subprocess.run(
            [
                sys.executable,
                str(checker),
                "--libssl",
                str(REPO_ROOT / PAIR_CONTRACT_LIBSSL),
                "--libcrypto",
                str(REPO_ROOT / PAIR_CONTRACT_LIBCRYPTO),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return SeamResult([f"{PAIR_CONTRACT_CHECKER}: the checker could not be started: {exc}"])
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return SeamResult([], [f"{PAIR_CONTRACT_CHECK}: {summary}"])
        return SeamResult([f"{PAIR_CONTRACT_CHECKER} exited {completed.returncode}; the "
                f"libssl/libcrypto pair disagrees on its symbol interface: {summary}"])
    return SeamResult([])


def split_artifact_seam() -> list[str]:
    """Run the split-artifact link-property check, fail closed on refusal.

    Implementation lives in `forensics/tools/split_artifact_check.py`; this
    function wires it in against the tracked split `artifacts/split/libssl.so.3`
    paired with the tracked `artifacts/phase2/install/lib/libcrypto.so.3`, at
    full `--scope split`, so all five milestone properties are enforced on a
    clean checkout. The `--identity`
    manifest pins the target's digest: a rebuilt-but-unrecorded artifact is an
    `identity-mismatch` failure, never a silent pass against drifted bytes. A
    missing checker, a failure to start the subprocess, or a nonzero exit are
    each a finding. Exit 2 means an artifact is absent (or `readelf`/`nm` is
    unavailable), so the check could not run: that is reported as `NOT_RUN` and
    is still a refusal, never a silent pass.
    """
    checker = REPO_ROOT / SPLIT_ARTIFACT_CHECKER
    if not checker.is_file():
        return [f"{SPLIT_ARTIFACT_CHECKER}: the checker is missing, so a relink "
                "that reintroduces a crypto body or a duplicate definition "
                "cannot be detected"]
    try:
        completed = subprocess.run(
            [
                sys.executable,
                str(checker),
                "--scope",
                "split",
                "--libssl",
                str(REPO_ROOT / SPLIT_ARTIFACT_LIBSSL),
                "--libcrypto",
                str(REPO_ROOT / SPLIT_ARTIFACT_LIBCRYPTO),
                "--identity",
                str(REPO_ROOT / SPLIT_ARTIFACT_IDENTITY),
                "--authority",
                str(REPO_ROOT / SPLIT_ARTIFACT_AUTHORITY),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{SPLIT_ARTIFACT_CHECKER}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return [f"{SPLIT_ARTIFACT_CHECK}: NOT_RUN: {summary}"]
        if "identity-mismatch" in detail:
            return [f"{SPLIT_ARTIFACT_CHECK}: identity-mismatch: the tracked "
                    f"artifact's sha256 does not match {SPLIT_ARTIFACT_IDENTITY}; "
                    f"rebuild and update the manifest deliberately: {summary}"]
        return [f"{SPLIT_ARTIFACT_CHECKER} exited {completed.returncode}; a "
                f"split link property failed: {summary}"]
    return []


def abi_surface_fingerprint_seam() -> list[str]:
    """Verify the shared ABI-surface fingerprint against the current tree.

    Implementation lives in `forensics/tools/abi_surface_fingerprint.py`; this
    function only wires it in against the recorded manifest. A missing checker
    or a failure to start the subprocess is a finding. Exit 1 means a covered
    source file changed (the manifest is stale and the pair must be rebuilt);
    exit 2 means the check could not run (absent manifest or unreadable file)
    and is reported as `NOT_RUN`, still a refusal, never a silent pass.
    """
    checker = REPO_ROOT / ABI_SURFACE_CHECKER
    manifest = REPO_ROOT / ABI_SURFACE_MANIFEST
    if not checker.is_file():
        return [f"{ABI_SURFACE_CHECKER}: the checker is missing, so a change to "
                "the shared ABI-surface source cannot be detected"]
    try:
        completed = subprocess.run(
            [sys.executable, str(checker), "--check", str(manifest)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{ABI_SURFACE_CHECKER}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return [f"{ABI_SURFACE_CHECK}: NOT_RUN: {summary}"]
        return [f"{ABI_SURFACE_CHECKER} exited {completed.returncode}; the shared "
                f"ABI-surface source changed since {ABI_SURFACE_MANIFEST} was "
                f"recorded (rebuild the pair and re-record it): {summary}"]
    return []


def generated_obj_table() -> SeamResult:
    """Regenerate every generated source and compare it byte-for-byte.

    Implementation lives in `forensics/tools/generated_obj_table_check.py`; this
    function only wires it in. It covers `src/nid_leaf.rs` and
    `src/runtime/obj_table.rs` (one generator, two outputs),
    `src/apps/tables.rs`, `src/compat/layout_generated.rs`, `src/bn/dh_data.rs`,
    `src/ml_dsa/tables.rs` and `src/ml_kem/tables.rs`. A missing checker, a
    failure to start the subprocess, or a nonzero exit are each a finding. Exit
    2 means a generator or its inputs are unavailable, so the check could not
    run: that is `UNAVAILABLE` — a refusal, never a silent pass — and only
    `--require-inputs` makes it fail the run.
    """
    checker = REPO_ROOT / GENERATED_OBJ_TABLE_CHECKER
    if not checker.is_file():
        return SeamResult([f"{GENERATED_OBJ_TABLE_CHECKER}: the checker is missing, so a "
                "generated object/NID table that cannot be reproduced from its "
                "generator cannot be detected"])
    try:
        completed = subprocess.run(
            [sys.executable, str(checker)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return SeamResult([f"{GENERATED_OBJ_TABLE_CHECKER}: the checker could not be started: {exc}"])
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip()
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        if completed.returncode == 2:
            return SeamResult([], [f"{GENERATED_OBJ_TABLE_CHECK}: {summary}"])
        return SeamResult([f"{GENERATED_OBJ_TABLE_CHECKER} exited {completed.returncode}; a "
                f"committed generated source is not reproducible from its "
                f"generator: {summary}"])
    return SeamResult([])


def _ledger_json(text: str) -> tuple[dict, list[dict]]:
    """Parse the ledger JSON, raising `LedgerUnparseable` on any structural defect."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LedgerUnparseable(f"the JSON does not parse: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise LedgerUnparseable("the JSON has no `items` list")
    known = set(TODO_LEDGER_STATUSES)
    declared_statuses = data.get("statuses")
    if isinstance(declared_statuses, list):
        known.update(s for s in declared_statuses if isinstance(s, str))
    items = data["items"]
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise LedgerUnparseable(f"item {index} is not an object")
        item_id = item.get("id")
        status = item.get("status")
        if not isinstance(item_id, str) or not item_id:
            raise LedgerUnparseable(f"item {index} has no string `id`")
        if not isinstance(status, str) or status not in known:
            raise LedgerUnparseable(
                f"item {item_id!r} has unknown status {status!r}")
    return data, items


def _ledger_summary_line(text: str) -> str:
    """Return the markdown summary line that states the counts and the total."""
    match = re.search(r"^.*\bSummary\b.*\(\s*\d+\s+items\s*\).*$", text, re.M)
    if match is None:
        raise LedgerUnparseable("the markdown has no summary line with `(N items)`")
    return match.group(0)


def _ledger_md_row_ids(text: str) -> list[str]:
    """Return the first cell of every markdown table row that looks like an id."""
    row_ids = []
    for line in text.splitlines():
        match = re.match(r"^\|\s*([A-Za-z][A-Za-z0-9._-]*)\s*\|", line)
        if match is None or match.group(1) == "ID":
            continue
        row_ids.append(match.group(1))
    return row_ids


def ledger_findings(json_text: str, md_text: str) -> tuple[list[str], list[str]]:
    """Compare the markdown projection against a recount of the JSON items.

    Returns `(failures, notes)`. `notes` are reported without failing: a curated
    markdown row that names no JSON id is an alias, not drift. Raises
    `LedgerUnparseable` when either input cannot be parsed, so the caller can
    report `NOT_RUN` rather than a vacuous pass.
    """
    data, items = _ledger_json(json_text)
    recount = Counter(item["status"] for item in items)

    summary = _ledger_summary_line(md_text)
    failures: list[str] = []
    for status in TODO_LEDGER_STATUSES:
        match = re.search(rf"\b{re.escape(status)}\s+(\d+)\b", summary)
        if match is None:
            raise LedgerUnparseable(
                f"the markdown summary line does not state {status}")
        stated = int(match.group(1))
        if stated != recount.get(status, 0):
            failures.append(
                f"the markdown summary says {status} {stated}, but the JSON items "
                f"recount to {recount.get(status, 0)}")

    total_match = re.search(r"\(\s*(\d+)\s+items\s*\)", summary)
    if total_match is None:
        raise LedgerUnparseable(
            "the markdown summary line does not state the item total")
    stated_total = int(total_match.group(1))
    if stated_total != len(items):
        failures.append(
            f"the markdown summary says {stated_total} items, but the JSON items "
            f"list holds {len(items)}")

    declared = data.get("summary")
    if isinstance(declared, dict):
        for status in TODO_LEDGER_STATUSES:
            if status in declared and declared[status] != recount.get(status, 0):
                failures.append(
                    f"the JSON `summary` says {status} {declared[status]}, but its own "
                    f"items recount to {recount.get(status, 0)}")
        if "total" in declared and declared["total"] != len(items):
            failures.append(
                f"the JSON `summary` says {declared['total']} items, but its own items "
                f"list holds {len(items)}")

    json_ids = {item["id"] for item in items}
    row_ids = set(_ledger_md_row_ids(md_text))
    missing = sorted(json_ids - row_ids)
    if missing:
        failures.append(
            "the JSON item(s) with no markdown row: " + ", ".join(missing))

    aliases = sorted(row_ids - json_ids)
    notes = []
    if aliases:
        notes.append(
            f"{len(aliases)} markdown row(s) name no JSON id (curated alias rows, "
            "not failed): " + ", ".join(aliases))
    return failures, notes


def todo_ledger_seam() -> list[str]:
    """Check the markdown ledger against a recount of the JSON items, fail closed.

    An unreadable or unparseable JSON or markdown is `NOT_RUN`, never a pass: the
    check cannot establish agreement from bytes it cannot parse.
    """
    try:
        json_text = (REPO_ROOT / TODO_LEDGER_JSON).read_text(encoding="utf-8")
        md_text = (REPO_ROOT / TODO_LEDGER_MD).read_text(encoding="utf-8")
    except OSError as exc:
        return [f"{TODO_LEDGER_CHECK}: NOT_RUN: cannot read the ledger pair: {exc}"]
    try:
        failures, notes = ledger_findings(json_text, md_text)
    except LedgerUnparseable as exc:
        return [f"{TODO_LEDGER_CHECK}: NOT_RUN: {exc}"]
    for note in notes:
        print(f"[docs-consistency] NOTE: {TODO_LEDGER_CHECK}: {note}")
    return failures


def evidence_graph_baseline() -> list[str]:
    """Run the evidence graph against its known-deviation baseline, fail closed.

    The graph tool owns the comparison; this gate only wires it in. A missing
    tool or baseline, a failure to start the subprocess, or a nonzero exit are
    each a finding. Exit 0 means no cycle or dangling edge is absent from the
    baseline; ``STALE-BASELINE`` lines are surfaced as notes, because a baseline
    that outlives its defect hides that the defect is fixed.
    """
    tool = REPO_ROOT / EVIDENCE_GRAPH_TOOL
    baseline = REPO_ROOT / EVIDENCE_GRAPH_BASELINE
    if not tool.is_file():
        return [f"{EVIDENCE_GRAPH_BASELINE}: the graph tool "
                f"{EVIDENCE_GRAPH_TOOL} is missing, so new cycles cannot be "
                "detected"]
    if not baseline.is_file():
        return [f"{EVIDENCE_GRAPH_BASELINE}: the known-deviation baseline is "
                "missing"]
    # Emit the graph this check already builds, so the instrument-controls
    # check reuses it instead of re-traversing the whole corpus.
    global _EVIDENCE_GRAPH_SNAPSHOT
    snapshot = _claim_graph_snapshot()
    _EVIDENCE_GRAPH_SNAPSHOT = snapshot
    command = [sys.executable, str(tool), "--root", str(REPO_ROOT),
               "--check-baseline", str(baseline)]
    if snapshot is not None:
        command += ["--emit-graph", snapshot]
    try:
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{EVIDENCE_GRAPH_BASELINE}: the graph tool could not be "
                f"started: {exc}"]
    if snapshot is not None and not Path(snapshot).is_file():
        # No snapshot means the instrument-controls check must rebuild; that is
        # correct, just slower.  It never means the graph check is skipped.
        _EVIDENCE_GRAPH_SNAPSHOT = None
    detail = (completed.stdout + completed.stderr).strip()
    for line in detail.splitlines():
        if "STALE-BASELINE" in line:
            print(f"[docs-consistency] NOTE: {EVIDENCE_GRAPH_CHECK}: "
                  f"{line.strip()}")
    if completed.returncode != 0:
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{EVIDENCE_GRAPH_BASELINE}: {EVIDENCE_GRAPH_TOOL} exited "
                f"{completed.returncode}; a cycle or dangling edge is absent "
                f"from the known-deviation baseline: {summary}"]
    return []


def instrument_controls_baseline() -> list[str]:
    """Run the three instrument-defect controls against their baseline.

    ``forensics/tools/instrument_controls.py`` owns the checks for
    ``ID-LINK-PERMISSIVE``, ``ID-CONSUMER-CASCADE`` and
    ``ID-RECEIPT-OVERSHOOT``; this gate only wires it in.  A missing tool or
    baseline, a failure to start the subprocess, or a nonzero exit are each a
    finding.  Exit 0 means no finding is absent from the known-findings
    baseline; ``STALE-BASELINE`` lines are surfaced as notes, because a
    baseline that outlives its defect hides that the defect is fixed.
    """
    tool = REPO_ROOT / INSTRUMENT_CONTROLS_TOOL
    baseline = REPO_ROOT / INSTRUMENT_CONTROLS_BASELINE
    if not tool.is_file():
        return [f"{INSTRUMENT_CONTROLS_BASELINE}: the instrument-controls tool "
                f"{INSTRUMENT_CONTROLS_TOOL} is missing, so the three "
                "unrepresented defect classes cannot be checked"]
    if not baseline.is_file():
        return [f"{INSTRUMENT_CONTROLS_BASELINE}: the known-findings baseline "
                "is missing"]
    try:
        command = [sys.executable, str(tool), "--root", str(REPO_ROOT),
                   "--check-baseline", str(baseline)]
        snapshot = _EVIDENCE_GRAPH_SNAPSHOT
        if snapshot is not None and Path(snapshot).is_file():
            # Reuse the graph the evidence-graph check already built.  The
            # cheap default scope (no --deep) never verifies binary artefacts.
            command += ["--graph", snapshot]
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{INSTRUMENT_CONTROLS_BASELINE}: the instrument-controls tool "
                f"could not be started: {exc}"]
    detail = (completed.stdout + completed.stderr).strip()
    for line in detail.splitlines():
        if "STALE-BASELINE" in line:
            print(f"[docs-consistency] NOTE: {INSTRUMENT_CONTROLS_CHECK}: "
                  f"{line.strip()}")
    if completed.returncode != 0:
        lines = [line for line in detail.splitlines() if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{INSTRUMENT_CONTROLS_BASELINE}: {INSTRUMENT_CONTROLS_TOOL} "
                f"exited {completed.returncode}; an instrument-defect finding "
                f"is absent from the known-findings baseline: {summary}"]
    return []


def claim_consistency_seam() -> list[str]:
    """Run the graduation-claim consistency check, fail closed on any refusal.

    Implementation lives in ``forensics/tools/claim_consistency.py``; this
    function only wires it in. A missing checker, a failure to start the
    subprocess, or a nonzero exit are each a finding: a positive
    ``SAFE_COMPATIBLE`` assertion must cite a receipt whose
    ``verdict.safe_compatible`` is literally ``true``.
    """
    tool = REPO_ROOT / CLAIM_CONSISTENCY_TOOL
    if not tool.is_file():
        return [f"{CLAIM_CONSISTENCY_TOOL}: the checker is missing, so a stale "
                "SAFE_COMPATIBLE graduation claim cannot be detected"]
    try:
        completed = subprocess.run(
            [sys.executable, str(tool)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"{CLAIM_CONSISTENCY_TOOL}: the checker could not be started: {exc}"]
    if completed.returncode != 0:
        lines = [line for line in (completed.stdout + completed.stderr).splitlines()
                 if line.strip()]
        summary = "; ".join(lines[-12:]) if lines else "(no output)"
        return [f"{CLAIM_CONSISTENCY_TOOL} exited {completed.returncode}; a "
                f"positive SAFE_COMPATIBLE assertion lacks a true receipt: "
                f"{summary}"]
    return []


def ledger_negative_control() -> int:
    """Perturb one count and one item id and prove both are detected.

    Operates on in-memory copies of the tracked pair and never writes either
    file. It fails if a perturbation is not reported, so the check cannot pass
    vacuously.
    """
    try:
        json_text = (REPO_ROOT / TODO_LEDGER_JSON).read_text(encoding="utf-8")
        md_text = (REPO_ROOT / TODO_LEDGER_MD).read_text(encoding="utf-8")
        baseline, _ = ledger_findings(json_text, md_text)
    except (OSError, LedgerUnparseable) as exc:
        print(f"docs-consistency: negative-control: FAIL: the tracked pair does "
              f"not parse: {exc}")
        return 1

    count_bad = re.sub(r"\bDONE\s+\d+", "DONE 999", md_text, count=1)
    count_findings, _ = ledger_findings(json_text, count_bad)
    count_new = set(count_findings) - set(baseline)
    count_detected = any("DONE 999" in finding for finding in count_new)

    data = json.loads(json_text)
    victim = data["items"][0]["id"]
    bogus = victim + "-NC"
    pattern = re.compile(r'("id"\s*:\s*)"' + re.escape(victim) + '"')
    id_bad, replaced = pattern.subn(r'\1"' + bogus + '"', json_text, count=1)
    id_findings, _ = ledger_findings(id_bad, md_text)
    id_new = set(id_findings) - set(baseline)
    id_detected = replaced == 1 and any(bogus in finding for finding in id_new)

    if not count_detected or not id_detected:
        print("docs-consistency: negative-control: FAIL")
        print(f"  count perturbation detected={count_detected}: {sorted(count_new)!r}")
        print(f"  id perturbation detected={id_detected}: {sorted(id_new)!r}")
        return 1
    print("docs-consistency: negative-control: ok (a count perturbation and an "
          "item-id perturbation are both detected)")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true",
                    help="print the checked quantities and their generated sources")
    ap.add_argument("--self-test", action="store_true",
                    help="prove the active-status clause gate binds symbols rather than "
                         "passing vacuously")
    ap.add_argument("--negative-control", action="store_true",
                    help="perturb one ledger count and one item id and prove both are "
                         "detected")
    ap.add_argument("--require-inputs", action="store_true",
                    help="fail closed when a required build input (a gitignored "
                         "artifact pair or an unbuilt authority source) is absent: "
                         "UNAVAILABLE then fails the run. Release qualification must "
                         "use this mode; the default run reports UNAVAILABLE and still "
                         "exits 0 for a clean checkout.")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.negative_control:
        return ledger_negative_control()

    if args.list:
        for check in CHECKS:
            exempt = "  [EXEMPT]" if (check.id, check.path) in EXEMPTIONS else ""
            print(f"{check.path}: {check.id}\n    expect from {check.source}{exempt}")
        print("docs/EARNED-TRUST.md: earned_trust_constitution\n"
              "    expect from evidence/etp-t14/ARTICLES.json and the tools it credits")
        print("forensics/performance/KERNELS.json: kernel_register_assurance\n"
              "    expect from forensics/tools/kernel_verification.py")
        print("README.md + atlas-refresh/publish-*.json: release_state_consistency\n"
              "    expect from each receipt's own status and the release README prose")
        print(f"{CAMPAIGN_B_GRAPH}: {CAMPAIGN_B_CHECK}\n"
              f"    expect from {CAMPAIGN_B_VALIDATOR} (run as a subprocess)")
        print(f"{CBOM_FILE}: {CBOM_CHECK}\n"
              f"    expect from {CBOM_CHECKER} (run as a subprocess)")
        print(f"{CAMPAIGN_B_GRAPH}: {SOURCE_BIND_CHECK}\n"
              f"    expect from {SOURCE_BINDER} (run as a subprocess)")
        print(f"forensics/tools/internal_exports.py: {INTERNAL_EXPORT_CHECK}\n"
              f"    expect from {INTERNAL_EXPORT_CHECKER} (run as a subprocess)")
        print(f"{PAIR_CONTRACT_LIBSSL} + {PAIR_CONTRACT_LIBCRYPTO}: "
              f"{PAIR_CONTRACT_CHECK}\n"
              f"    expect from {PAIR_CONTRACT_CHECKER} (run as a subprocess)")
        print(f"{SPLIT_ARTIFACT_LIBSSL} + {SPLIT_ARTIFACT_LIBCRYPTO}: "
              f"{SPLIT_ARTIFACT_CHECK}\n"
              f"    expect from {SPLIT_ARTIFACT_CHECKER} (run as a subprocess; "
              "split-only assertions NOT_RUN until the split is canonical)")
        print(f"{ABI_SURFACE_MANIFEST}: {ABI_SURFACE_CHECK}\n"
              f"    expect from {ABI_SURFACE_CHECKER} (run as a subprocess)")
        print(f"src/runtime/obj_table.rs + src/nid_leaf.rs: {GENERATED_OBJ_TABLE_CHECK}\n"
              f"    expect from {GENERATED_OBJ_TABLE_CHECKER} (run as a subprocess)")
        print(f"forensics/tools/live-registries.txt: {REGISTRY_PATHS_CHECK}\n"
              f"    expect from {REGISTRY_PATHS_CHECKER} (run as a subprocess)")
        print(f"{TODO_LEDGER_JSON} + {TODO_LEDGER_MD}: {TODO_LEDGER_CHECK}\n"
              "    expect from a recount of the JSON items, compared to the markdown "
              "summary line and one row per JSON id")
        print(f"{EVIDENCE_GRAPH_BASELINE}: {EVIDENCE_GRAPH_CHECK}\n"
              f"    expect from {EVIDENCE_GRAPH_TOOL} (run as a subprocess; "
              "known cycles and dangling edges are accepted-known)")
        print(f"{INSTRUMENT_CONTROLS_BASELINE}: {INSTRUMENT_CONTROLS_CHECK}\n"
              f"    expect from {INSTRUMENT_CONTROLS_TOOL} (run as a subprocess; "
              "known link/cascade/overshoot findings are accepted-known, a new "
              "one fails)")
        return 0

    problems: list[str] = []
    exempt_seen: list[str] = []
    for check in CHECKS:
        key = (check.id, check.path)
        text = (REPO_ROOT / check.path).read_text(encoding="utf-8")
        try:
            findings = check.verify(text)
        except ClaimMissing as exc:
            if key in EXEMPTIONS:
                problems.append(
                    f"{check.path}: the exemption for {check.id!r} names {exc}, which is no "
                    f"longer present; remove the exemption or restore the claim")
            else:
                problems.append(
                    f"{check.path}: the claim for {check.id!r} is not found ({exc}); update "
                    f"forensics/tools/docs_consistency.py or the document, so this gate "
                    f"cannot be silently disabled by a reword")
            continue

        if key in EXEMPTIONS:
            if findings:
                exempt_seen.append(
                    f"{check.path}: {check.id!r} is exempt -- {EXEMPTIONS[key]}")
            else:
                problems.append(
                    f"{check.path}: the exemption for {check.id!r} is no longer needed "
                    f"(the document now agrees with {check.source}); remove it")
            continue

        for claim, found, expected in findings:
            problems.append(
                f"{check.path}: {claim!r} asserts {found}, but {check.source} holds "
                f"{expected}")

    for line in exempt_seen:
        print(f"[docs-consistency] EXEMPT: {line}")

    constitution = earned_trust.check_root(REPO_ROOT)

    release_problems = release_state.check_root(REPO_ROOT)
    if release_problems:
        print(f"[docs-consistency] FAIL: {len(release_problems)} release-state "
              f"problem(s)")
        for problem in release_problems:
            print(f"  STALE: {problem.render()}")
        print("  A publish receipt must agree with itself, with its build identity, "
              "and with the README lifecycle; a contradiction is a refusal, not "
              "a stale document.")

    kernel_found = kernel_verification.check_root(REPO_ROOT)
    declared_kernel = [
        problem
        for problem in kernel_found
        if problem.code in kernel_verification.DECLARED_SUBJECT_CODES
    ]
    kernel_problems = [
        f"forensics/performance/KERNELS.json: {problem.code} {problem.pointer}: "
        f"{problem.detail}"
        for problem in kernel_found
        if problem.code not in kernel_verification.DECLARED_SUBJECT_CODES
    ]
    # A declared non-pass is reported and counted, never folded into the green
    # result: an artefact whose bytes are gone is inventory-only evidence, not a
    # validated measurement.
    if declared_kernel:
        print(
            f"[docs-consistency] DECLARED: {len(declared_kernel)} kernel artefact-"
            "subject non-pass(es); these are not passes"
        )
        for problem in declared_kernel:
            print(f"  DECLARED: {problem.code} {problem.pointer}: {problem.detail}")
    summary = kernel_verification.artefact_subject_summary(REPO_ROOT)
    print(
        "[docs-consistency] artefact-audited subjects: "
        f"{summary['VALIDATED']} VALIDATED, "
        f"{summary['REPRODUCIBLE_NOT_RETRIEVED']} REPRODUCIBLE_NOT_RETRIEVED, "
        f"{summary['UNAVAILABLE_DECLARED']} UNAVAILABLE_DECLARED"
    )
    # The summary must name every declared non-pass the checker found.  A
    # mismatch means a declaration could have escaped the count and been read as
    # green, so it is a refusal rather than a cosmetic difference.
    declared_counts = {
        kernel_verification.KV_SUBJECT_UNAVAILABLE_DECLARED: summary[
            "UNAVAILABLE_DECLARED"
        ],
        kernel_verification.KV_SUBJECT_REPRODUCIBLE_NOT_RETRIEVED: summary[
            "REPRODUCIBLE_NOT_RETRIEVED"
        ],
    }
    for code, counted in declared_counts.items():
        found = sum(1 for problem in declared_kernel if problem.code == code)
        if found != counted:
            kernel_problems.append(
                f"forensics/performance/KERNELS.json: the {code} summary reports "
                f"{counted}, but the checker found {found}; a declared non-pass must "
                "be reported, never omitted from the green result"
            )
    if kernel_problems:
        print(f"[docs-consistency] FAIL: {len(kernel_problems)} kernel-register problem(s)")
        for line in kernel_problems:
            print(f"  STALE: {line}")

    campaign_b_problems = campaign_b_assumption_graph()
    if campaign_b_problems:
        print(f"[docs-consistency] FAIL: {len(campaign_b_problems)} "
              f"{CAMPAIGN_B_CHECK} problem(s)")
        for line in campaign_b_problems:
            print(f"  STALE: {line}")
        print("  The Campaign-B assumption graph must satisfy its own validator. "
              "Fix the graph or the validator; do not bypass this check.")

    cbom_problems = campaign_b_cbom()
    if cbom_problems:
        print(f"[docs-consistency] FAIL: {len(cbom_problems)} "
              f"{CBOM_CHECK} problem(s)")
        for line in cbom_problems:
            print(f"  STALE: {line}")
        print("  The Campaign-B CycloneDX BOM must satisfy its structural checker "
              "and match the current graph. Re-run "
              "forensics/tools/cbom_export.py; do not bypass this check.")

    source_bind_problems = campaign_b_source_bind()
    if source_bind_problems:
        print(f"[docs-consistency] FAIL: {len(source_bind_problems)} "
              f"{SOURCE_BIND_CHECK} problem(s)")
        for line in source_bind_problems:
            print(f"  STALE: {line}")
        print("  Every Campaign-B mechanism `source_refs` entry must name an "
              "existing file and a present symbol. Fix the binding or the graph; "
              "do not bypass this check.")

    internal_export_problems = internal_export_seam()
    if internal_export_problems:
        print(f"[docs-consistency] FAIL: {len(internal_export_problems)} "
              f"{INTERNAL_EXPORT_CHECK} problem(s)")
        for line in internal_export_problems:
            print(f"  STALE: {line}")
        print("  Every symbol a module of one artifact calls from the other must be "
              "in forensics/tools/internal_exports.py, or the linker makes it LOCAL. "
              "Add it and regenerate the version script; do not bypass this check.")

    unavailable: list[str] = []

    pair_contract_result = pair_contract_seam()
    unavailable.extend(pair_contract_result.unavailable)
    pair_contract_problems = pair_contract_result.problems
    print(f"[docs-consistency] NOTE: {PAIR_CONTRACT_CHECK} subject: "
          f"{PAIR_CONTRACT_LIBSSL} + {PAIR_CONTRACT_LIBCRYPTO} "
          "(tracked split pair; the historical artifacts/phase2 pair is "
          "gitignored and absent on a clean checkout)")
    if pair_contract_problems:
        print(f"[docs-consistency] FAIL: {len(pair_contract_problems)} "
              f"{PAIR_CONTRACT_CHECK} problem(s)")
        for line in pair_contract_problems:
            print(f"  STALE: {line}")
        print("  A split libssl is only valid with a libcrypto that exports every "
              "versioned symbol it imports (the OPENSSL_RS_INTERNAL_1.0 node is a "
              "pair contract). Build/point at a matching pair; do not bypass this "
              "check.")

    split_artifact_problems = split_artifact_seam()
    if split_artifact_problems:
        print(f"[docs-consistency] FAIL: {len(split_artifact_problems)} "
              f"{SPLIT_ARTIFACT_CHECK} problem(s)")
        for line in split_artifact_problems:
            print(f"  STALE: {line}")
        print("  A relinked libssl must keep the split milestone's link properties "
              "(needs libcrypto, no unresolved symbol, no crypto body, the "
              "authority surface, no duplicate definition). Rebuild from the "
              "current source; do not bypass this check.")

    abi_surface_problems = abi_surface_fingerprint_seam()
    if abi_surface_problems:
        print(f"[docs-consistency] FAIL: {len(abi_surface_problems)} "
              f"{ABI_SURFACE_CHECK} problem(s)")
        for line in abi_surface_problems:
            print(f"  STALE: {line}")
        print("  A split pair must also agree on the shared source ABI surface "
              "(private layouts and ownership semantics). Rebuild the pair from "
              "the current tree and re-record "
              f"{ABI_SURFACE_MANIFEST}; do not hand-edit the manifest.")

    generated_obj_table_result = generated_obj_table()
    unavailable.extend(generated_obj_table_result.unavailable)
    generated_obj_table_problems = generated_obj_table_result.problems
    if generated_obj_table_problems:
        print(f"[docs-consistency] FAIL: {len(generated_obj_table_problems)} "
              f"{GENERATED_OBJ_TABLE_CHECK} problem(s)")
        for line in generated_obj_table_problems:
            print(f"  STALE: {line}")
        print("  Regenerate each stale source with its own generator "
              "(see forensics/tools/generated_obj_table_check.py); do not "
              "hand-edit a generated file.")

    registry_paths_problems = live_registry_paths()
    if registry_paths_problems:
        print(f"[docs-consistency] FAIL: {len(registry_paths_problems)} "
              f"{REGISTRY_PATHS_CHECK} problem(s)")
        for line in registry_paths_problems:
            print(f"  STALE: {line}")
        print("  A registry declared live in forensics/tools/live-registries.txt "
              "must name paths that exist today. Fix the registry, or move a "
              "candidate-bound registry out of the declared live list; do not "
              "weaken this check.")

    ledger_problems = todo_ledger_seam()
    if ledger_problems:
        print(f"[docs-consistency] FAIL: {len(ledger_problems)} "
              f"{TODO_LEDGER_CHECK} problem(s)")
        for line in ledger_problems:
            print(f"  STALE: {line}")
        print("  The markdown ledger is a projection of the JSON items. Fix the "
              "markdown (and the JSON `summary` cache) to match a recount of the "
              "JSON items; never move the items to match the prose.")

    evidence_graph_problems = evidence_graph_baseline()
    if evidence_graph_problems:
        print(f"[docs-consistency] FAIL: {len(evidence_graph_problems)} "
              f"{EVIDENCE_GRAPH_CHECK} problem(s)")
        for line in evidence_graph_problems:
            print(f"  STALE: {line}")
        print("  The evidence graph may keep its known cycles and dangling "
              "edges, but a new one is a refusal. Repair the new dependency or "
              "add it to the baseline with its ledger id and reason; the "
              "baseline is a record of known defects, not a certificate.")

    instrument_problems = instrument_controls_baseline()
    if instrument_problems:
        print(f"[docs-consistency] FAIL: {len(instrument_problems)} "
              f"{INSTRUMENT_CONTROLS_CHECK} problem(s)")
        for line in instrument_problems:
            print(f"  STALE: {line}")
        print("  The three previously unrepresented instrument-defect classes "
              "(permissive link flag, consumer cascade, receipt overshoot) may "
              "keep their known findings, but a new one is a refusal. Repair "
              "the new occurrence, or record it in "
              f"{INSTRUMENT_CONTROLS_BASELINE} with its reason; the baseline "
              "is a record of known defects, not a certificate.")

    claim_consistency_problems = claim_consistency_seam()
    if claim_consistency_problems:
        print(f"[docs-consistency] FAIL: {len(claim_consistency_problems)} "
              f"{CLAIM_CONSISTENCY_CHECK} problem(s)")
        for line in claim_consistency_problems:
            print(f"  STALE: {line}")
        print("  A document that asserts SAFE_COMPATIBLE graduation must cite a "
              "receipt whose verdict.safe_compatible is true. Cite a true "
              "receipt, soften the claim, or record the refusal; do not bypass "
              "this check.")

    if problems:
        print(f"[docs-consistency] FAIL: {len(problems)} stale hand-written claim(s)")
        for p in problems:
            print(f"  STALE: {p}")
        print("  A hand-written document may not contradict the generated evidence. "
              "Fix the document, or add a reasoned exemption if the quantity is bound to "
              "a past moment (docs/DECISIONS.md D203).")

    if constitution:
        print(f"[docs-consistency] FAIL: {len(constitution)} earned-trust constitution "
              f"problem(s)")
        for p in constitution:
            print(f"  STALE: {p}")
        print("  docs/EARNED-TRUST.md is normative and its mapping is machine-checked. "
              "Fix the article, evidence/etp-t14/ARTICLES.json, AGENTS.md or "
              "docs/RELEASE_GATES.md; an article with no enforcement must say so rather "
              "than imply an enforcement that does not exist.")

    if unavailable:
        for detail in unavailable:
            print(f"[docs-consistency] UNAVAILABLE: {detail}")
        if args.require_inputs:
            print("[docs-consistency] FAIL: --require-inputs is set and a required "
                  "build input is absent; UNAVAILABLE fails closed in release "
                  "qualification.")
        else:
            print("[docs-consistency] NOTE: UNAVAILABLE is not a pass; the default "
                  "run tolerates an absent build input. Release qualification must "
                  "run with --require-inputs.")

    hard_failure = bool(
        problems or constitution or kernel_problems or release_problems
        or campaign_b_problems or cbom_problems or source_bind_problems
        or internal_export_problems or pair_contract_problems
        or split_artifact_problems
        or abi_surface_problems
        or generated_obj_table_problems or registry_paths_problems
        or ledger_problems or evidence_graph_problems
        or instrument_problems or claim_consistency_problems
    )
    if _verdict(hard_failure, args.require_inputs, unavailable):
        return 1

    suffix = ""
    if unavailable:
        suffix = (f" ({len(unavailable)} input(s) UNAVAILABLE \u2014 reported, not a "
                  "pass; release qualification must run --require-inputs)")
    print(f"[docs-consistency] ok: {len(CHECKS)} hand-written claim(s) agree with "
          f"their generated sources; the earned-trust constitution, the kernel "
          f"register, the release-state checker, the {CAMPAIGN_B_CHECK} check, "
          f"the {CBOM_CHECK} check, the {SOURCE_BIND_CHECK} check, the "
          f"{INTERNAL_EXPORT_CHECK} check, the {PAIR_CONTRACT_CHECK} check, the "
          f"{SPLIT_ARTIFACT_CHECK} check, the "
          f"{ABI_SURFACE_CHECK} check, the "
          f"{GENERATED_OBJ_TABLE_CHECK} check, the {REGISTRY_PATHS_CHECK} check, "
          f"the {TODO_LEDGER_CHECK} check and the {EVIDENCE_GRAPH_CHECK} check "
          f"and the {INSTRUMENT_CONTROLS_CHECK} check and the "
          f"{CLAIM_CONSISTENCY_CHECK} check "
          f"are wired{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
