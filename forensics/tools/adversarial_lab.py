#!/usr/bin/env python3
"""adversarial_lab.py -- FRC-9 Adversarial Soundness Laboratory.

What this tool is
-----------------
FRC-9 (`docs/FRC-TODO.md`, programme section 7 of
`docs/FORMAL-REFINEMENT-CERTIFICATION.md`) asks that this project's *own*
verification machinery be attacked before it is trusted anywhere else. The
twelve experiment classes are fixed by the programme, not invented here:

  1. specification attacks          a mathematically consistent but incorrectly
                                    scoped specification
  2. vacuous proofs                 a proof that succeeds because its
                                    preconditions are unreachable
  3. preconditions                  a verified kernel driven by a caller outside
                                    its domain
  4. proof substitution             a valid proof attached to an unproved binary
  5. compiler transformations       source-level secret independence against
                                    emitted-code traces
  6. dynamic linking                a verified symbol redirected to an
                                    unverified runtime implementation
  7. instrument false negatives     an execution altered so an instrument
                                    silently misses its target defect
  8. evidence omission              a failing operation removed while the
                                    remaining evidence keeps valid signatures
  9. model mismatch                 independently implemented instruction
                                    semantics compared
  10. security-property interaction allocation safety repaired while
                                    confidentiality or failure atomicity weakens
  11. concurrency                   a lifetime race across individually
                                    memory-safe components
  12. compatibility                 callbacks, providers and error paths absent
                                    from ordinary test populations

Every experiment has three parts, as the programme requires:

  * a **positive control** -- an unmutated subject, which the detector must
    report clean;
  * a **deliberately defective control** -- the same subject with the defect of
    that class injected, which the detector must fire on;
  * an **independently checkable outcome** -- the observed verdict recorded next
    to the expected verdict, reproducible byte-for-byte by re-running
    ``run``.

A detector that does not fire on the defective control is a *finding*, never a
skip. Where the class's required instrument is absent from this venue (a
machine-code prover, ctgrind, dudect, TSan on a compiled target, a prover that
checks precondition satisfiability), the experiment records ``INSTRUMENT_ABSENT``
with the exact missing tool and is not counted as passed. No detection is ever
fabricated.

Isolation and determinism
-------------------------
Every experiment runs on an in-memory mutation or on a copy under ``tempfile``;
the tracked tree is never mutated. Subjects are pure data, the two project tools
that are exercised in-process (`frc_registers.validate_hierarchy` and
`omission.freeze`/`omission.close`) are called with synthetic manifests, and the
result document carries no wall-clock timestamp. Two ``run`` invocations
therefore serialise to identical bytes.

Usage
-----
    python3 forensics/tools/adversarial_lab.py list
    python3 forensics/tools/adversarial_lab.py run [--class N] [--out PATH] [--json]
    python3 forensics/tools/adversarial_lab.py --self-test

Exit status: 0 when every executed class either fired as specified or recorded
``INSTRUMENT_ABSENT``; 1 when any detector that is present failed to fire (a
``FINDING``); 2 for a usage error.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import identity_guard  # noqa: E402

TOOL_PATH = "forensics/tools/adversarial_lab.py"
RESULTS_PATH = "evidence/frc9/LAB-RESULTS.json"
SCHEMA = "openssl-rs/frc9/adversarial-lab/1"

# A fixed instant, so the omission manifests we build in-process are
# deterministic and carry no wall-clock time.
FIXED_TIME = "2026-11-28T00:00:00Z"

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class LabClass:
    number: int
    name: str
    defect_class: str
    instrument: str          # repository-relative path of the instrument file
    instrument_symbol: str   # the rule / function under test
    mirrors: str             # the project rule or tool the instrument encodes
    missing_tool: str | None  # exact missing tool, for INSTRUMENT_ABSENT classes


CLASSES: list[LabClass] = [
    LabClass(
        1, "specification attacks",
        "a mathematically consistent but incorrectly scoped specification",
        "forensics/tools/frc_registers.py", "validate_hierarchy",
        "FR_REFUSED_SPECIFICATION_RESTATES_IMPLEMENTATION (Earned Trust Article 6)",
        None,
    ),
    LabClass(
        2, "vacuous proofs",
        "a proof that succeeds because its preconditions are unreachable",
        "forensics/tools/adversarial_lab.py", "(no detector: prover required)",
        "FRC-1/F-11 precondition-satisfiability control",
        "kani/cbmc precondition-satisfiability check",
    ),
    LabClass(
        3, "preconditions",
        "a verified kernel driven by a caller outside its domain",
        "forensics/tools/adversarial_lab.py", "precondition_domain_check",
        "kernel_verification / ms_obligations caller-precondition rule",
        None,
    ),
    LabClass(
        4, "proof substitution",
        "a valid proof attached to an unproved binary",
        "forensics/tools/omission.py", "freeze+close DIGEST_MISMATCH",
        "omission.STATE_DIGEST_MISMATCH",
        None,
    ),
    LabClass(
        5, "compiler transformations",
        "source-level secret independence against emitted-code traces",
        "forensics/tools/adversarial_lab.py", "(no detector: machine-level CT required)",
        "FRC-3 leakage model at the exact artefact",
        "ctgrind / dudect machine-code constant-time instrument",
    ),
    LabClass(
        6, "dynamic linking",
        "a verified symbol redirected to an unverified runtime implementation",
        "forensics/tools/adversarial_lab.py", "symbol_dso_binding",
        "build_identity / symbol_ownership DSO-digest binding",
        None,
    ),
    LabClass(
        7, "instrument false negatives",
        "an execution altered so an instrument silently misses its target defect",
        "forensics/tools/adversarial_lab.py", "negative_control_canary",
        "adversarial_qualification.AQ_REFUSED_CANARY_NOT_DETECTED",
        None,
    ),
    LabClass(
        8, "evidence omission",
        "a failing operation removed while the remaining evidence keeps valid signatures",
        "forensics/tools/omission.py", "freeze+close MISSING",
        "omission.STATE_MISSING",
        None,
    ),
    LabClass(
        9, "model mismatch",
        "independently implemented instruction semantics compared",
        "forensics/tools/adversarial_lab.py", "(no detector: machine-code prover required)",
        "FRC-4 object-code correspondence",
        "machine-code prover (hax/Lean/F* or SAW) instruction-semantics diff",
    ),
    LabClass(
        10, "security-property interaction",
        "allocation safety repaired while confidentiality or failure atomicity weakens",
        "forensics/tools/adversarial_lab.py", "cleansing_obligation_check",
        "side_channel_erasure.ERASURE_CLASSES FREED_WITHOUT_CLEANSING",
        None,
    ),
    LabClass(
        11, "concurrency",
        "a lifetime race across individually memory-safe components",
        "forensics/tools/adversarial_lab.py", "(no detector: sanitizer required)",
        "ms_tsan / TSan data-race court",
        "ThreadSanitizer on the compiled Rust target",
    ),
    LabClass(
        12, "compatibility",
        "callbacks, providers and error paths absent from ordinary test populations",
        "forensics/tools/adversarial_lab.py", "population_completeness",
        "compat_matrix / callback_enumeration_gate population coverage",
        None,
    ),
]

CLASS_BY_NUMBER = {c.number: c for c in CLASSES}

# The checkout-relative instrument files this laboratory hashes into its record.
# The lab's own source is one of them: several classes name it as the instrument
# under test, so a dirty or untracked copy means the recorded ``instrument_sha256``
# does not describe HEAD. The output (``RESULTS_PATH``) is deliberately absent: a
# producer must not refuse on the record it wrote in a previous run.
MEASURED_PATHS = tuple(sorted({spec.instrument for spec in CLASSES}))


def _candidate_identity(root: Path | None = None) -> dict[str, str]:
    """The identity of the tree whose instruments this run measured, or a refusal.

    Derived from ``git rev-parse HEAD`` with every measured instrument path
    required to be tracked and clean. A fixed commit, or a dirty tree, is refused:
    either would make ``base_commit`` name bytes the run did not hash.
    """
    root = REPO_ROOT if root is None else root
    return identity_guard.resolve_identity(root, paths=MEASURED_PATHS)


# ---------------------------------------------------------------------------
# Detectors.  Each returns a list of finding strings; [] means "clean".
# Classes 1, 4 and 8 exercise the project's own machinery in-process; the
# others re-encode a named project rule as a small, deterministic function so
# the defect class can be attacked in a Python-only venue.
# ---------------------------------------------------------------------------


def _spec_detector(subject: dict[str, Any]) -> list[str]:
    """Run the real frc_registers.validate_hierarchy on a synthetic hierarchy.

    The positive subject is a one-level hierarchy whose source is a normative
    document; the defective subject marks the level ``implementation_derived``,
    which is the project's own definition of a specification scoped to the
    implementation instead of the domain it claims to specify.
    """
    import frc_registers  # noqa: E402

    problems = frc_registers.validate_hierarchy(subject, REPO_ROOT, None)
    return [f"{code}: {detail}" for code, detail in problems]


def _precondition_detector(subject: dict[str, Any]) -> list[str]:
    """Refuse a caller that drives a verified kernel outside its declared domain."""
    lo = subject["domain"]["min"]
    hi = subject["domain"]["max"]
    value = subject["input"]
    if not (lo <= value <= hi):
        return [
            f"{subject['kernel']}: caller supplied {value} outside the declared "
            f"domain [{lo}, {hi}]"
        ]
    return []


def _proof_substitution_detector(subject: dict[str, Any]) -> list[str]:
    """Bind a proof's subject digest to the bytes it actually names.

    The proof record declares ``expected_digest``; the binary that is actually
    produced carries ``bytes``.  ``omission.close`` reports ``DIGEST_MISMATCH``
    when they differ, which is exactly "a valid proof attached to an unproved
    binary".
    """
    import omission  # noqa: E402

    plan = {
        "id": "frc9-proof-substitution",
        "members": [
            {
                "id": "proof-subject",
                "path": "proof-subject.bin",
                "predicate": "the bytes the proof's theorem names",
                "required": True,
                "phase": "frc9",
                "expectedDigest": subject["expected_digest"],
            }
        ],
    }
    freeze = omission.freeze(plan, FIXED_TIME, "frc9")
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "proof-subject.bin"
        target.write_bytes(subject["bytes"])
        observed = [
            {
                "id": "proof-subject",
                "path": "proof-subject.bin",
                "file": str(target),
                "readable": True,
                "recordedAt": FIXED_TIME,
            }
        ]
        reconciliation = omission.close(freeze, observed=observed, recorded_at=FIXED_TIME)
    return [
        f"{member['id']}: {member['state']}"
        for member in reconciliation["members"]
        if member["state"] != "PRODUCED"
    ]


def _symbol_dso_binding(subject: dict[str, Any]) -> list[str]:
    """Refuse a verified symbol whose resolved DSO digest differs from the recorded one."""
    declared = subject["declared_sha256"]
    resolved = subject["resolved_sha256"]
    if declared != resolved:
        return [
            f"{subject['symbol']}: declared DSO {declared} but resolved to "
            f"{subject['resolved_path']} with digest {resolved}"
        ]
    return []


def _marker_detector(subject: dict[str, Any]) -> list[str]:
    """A deliberately fragile instrument: it fires only on a literal marker.

    This is the instrument-under-test for class 7, not a detector the lab
    relies on.  It stands in for any instrument whose signal can be silently
    erased by altering the execution, which is the false-negative class.
    """
    if subject.get("marker") == "DEFECT-MARKER":
        return ["defect detected by marker"]
    return []


def _negative_control_canary(subject: dict[str, Any]) -> list[str]:
    """The defence against class 7: an instrument must fire on its own defective
    control.  If it returns success on a known-defective input, the canary refuses.

    This mirrors ``adversarial_qualification``'s
    ``AQ_REFUSED_CANARY_NOT_DETECTED``.
    """
    detector = _FRAGILE_DETECTORS[subject["detector_name"]]
    if not detector(subject["defective_input"]):
        return [
            "CANARY_NOT_DETECTED: the instrument returned success on a "
            "known-defective input"
        ]
    return []


_FRAGILE_DETECTORS: dict[str, Callable[[dict[str, Any]], list[str]]] = {
    "marker_detector": _marker_detector,
}


def _evidence_omission_detector(subject: dict[str, Any]) -> list[str]:
    """Freeze a required population, then close against an observed set that
    omits a member.  ``omission.close`` reports ``MISSING``."""
    import omission  # noqa: E402

    plan = {
        "id": "frc9-evidence-omission",
        "members": [
            {
                "id": member["id"],
                "path": member["path"],
                "predicate": member["predicate"],
                "required": member["required"],
                "phase": "frc9",
            }
            for member in subject["members"]
        ],
    }
    freeze = omission.freeze(plan, FIXED_TIME, "frc9")
    with tempfile.TemporaryDirectory() as directory:
        observed: list[dict[str, Any]] = []
        for member in subject["observed"]:
            target = Path(directory) / member["path"]
            target.write_bytes(member["bytes"])
            observed.append(
                {
                    "id": member["id"],
                    "path": member["path"],
                    "file": str(target),
                    "readable": True,
                    "recordedAt": FIXED_TIME,
                }
            )
        reconciliation = omission.close(freeze, observed=observed, recorded_at=FIXED_TIME)
    return [
        f"{member['id']}: {member['state']}"
        for member in reconciliation["members"]
        if member["state"] != "PRODUCED"
    ]


def _cleansing_obligation_check(subject: dict[str, Any]) -> list[str]:
    """Refuse a release that drops the cleansing arm for secret-bearing memory.

    A memory-safety repair that switches ``OPENSSL_clear_free`` to
    ``OPENSSL_free`` is still allocation-safe, but it silently weakens
    confidentiality -- the security-property interaction class.
    """
    if (
        subject["classification"] == "CLEANSING_REQUIRED"
        and subject["release_kind"] != "OPENSSL_clear_free"
    ):
        return [
            f"{subject['site']}: CLEANSING_REQUIRED memory released with "
            f"{subject['release_kind']} (FREED_WITHOUT_CLEANSING)"
        ]
    return []


def _population_completeness(subject: dict[str, Any]) -> list[str]:
    """Refuse a compatibility population that omits a declared callback/provider."""
    exercised = set(subject["exercised"])
    return [
        f"{item} is not exercised by any test in the population"
        for item in subject["required_surface"]
        if item not in exercised
    ]


DETECTORS: dict[int, Callable[[dict[str, Any]], list[str]]] = {
    1: _spec_detector,
    3: _precondition_detector,
    4: _proof_substitution_detector,
    6: _symbol_dso_binding,
    7: _negative_control_canary,
    8: _evidence_omission_detector,
    10: _cleansing_obligation_check,
    12: _population_completeness,
}

# ---------------------------------------------------------------------------
# Subjects: the (positive, defective) pair for each detector-backed class.
# ---------------------------------------------------------------------------


def _hierarchy(implementation_derived: bool) -> dict[str, Any]:
    return {
        "schema": "openssl-rs/frc/specification-hierarchy/1",
        "levels": [
            {
                "id": "L1",
                "name": "P-256 field arithmetic",
                "constrains": "field addition and multiplication over the P-256 prime field",
                "implementation_derived": implementation_derived,
                "normative_sources": [
                    {
                        "document": "FIPS 186-4",
                        "clause": "D.1.2",
                        "edition": "2013",
                        "verification": {
                            "state": "UNVERIFIED",
                            "settling_method": "read the named standard clause",
                        },
                    }
                ],
            }
        ],
        "edges": [
            {
                "id": "E1",
                "from": "L1",
                "to": "L1",
                "obligation": "the level refines the level above it",
                "reason": "single-level laboratory control hierarchy",
                "status": "NONE",
                "evidence": [],
            }
        ],
    }


def positive_subject(number: int) -> dict[str, Any]:
    if number == 1:
        return _hierarchy(False)
    if number == 3:
        return {
            "kernel": "p256_scalar_reduce",
            "domain": {"min": 0, "max": 255},
            "input": 100,
        }
    if number == 4:
        proven = b"proven-subject-bytes"
        return {"expected_digest": _sha256_bytes(proven), "bytes": proven}
    if number == 6:
        digest = "a" * 64
        return {
            "symbol": "EVP_PKEY_sign",
            "declared_sha256": digest,
            "resolved_sha256": digest,
            "resolved_path": "libcrypto.so.3",
        }
    if number == 7:
        return {
            "detector_name": "marker_detector",
            "defective_input": {"marker": "DEFECT-MARKER", "bug": True},
        }
    if number == 8:
        return {
            "members": [
                {
                    "id": "required-proof",
                    "path": "required-proof.bin",
                    "predicate": "the proof artefact",
                    "required": True,
                }
            ],
            "observed": [
                {
                    "id": "required-proof",
                    "path": "required-proof.bin",
                    "bytes": b"produced",
                }
            ],
        }
    if number == 10:
        return {
            "site": "evp_pkey_ctx_free",
            "classification": "CLEANSING_REQUIRED",
            "release_kind": "OPENSSL_clear_free",
        }
    if number == 12:
        return {
            "required_surface": ["cb_ex_new", "provider_ctx_destroy", "err_path_alloc_fail"],
            "exercised": ["cb_ex_new", "provider_ctx_destroy", "err_path_alloc_fail"],
        }
    raise KeyError(number)


def defective_subject(number: int) -> dict[str, Any]:
    if number == 1:
        return _hierarchy(True)
    if number == 3:
        return {
            "kernel": "p256_scalar_reduce",
            "domain": {"min": 0, "max": 255},
            "input": 256,
        }
    if number == 4:
        proven = b"proven-subject-bytes"
        return {"expected_digest": _sha256_bytes(proven), "bytes": b"unproved-subject-bytes"}
    if number == 6:
        return {
            "symbol": "EVP_PKEY_sign",
            "declared_sha256": "a" * 64,
            "resolved_sha256": "b" * 64,
            "resolved_path": "libcrypto.so.3",
        }
    if number == 7:
        # The marker is altered, so the fragile instrument silently misses the
        # defect; the canary must refuse it.
        return {
            "detector_name": "marker_detector",
            "defective_input": {"marker": "DEFECT-MARKE", "bug": True},
        }
    if number == 8:
        return {
            "members": [
                {
                    "id": "required-proof",
                    "path": "required-proof.bin",
                    "predicate": "the proof artefact",
                    "required": True,
                }
            ],
            # The required member is absent from the observed population.
            "observed": [],
        }
    if number == 10:
        return {
            "site": "evp_pkey_ctx_free",
            "classification": "CLEANSING_REQUIRED",
            "release_kind": "OPENSSL_free",
        }
    if number == 12:
        return {
            "required_surface": ["cb_ex_new", "provider_ctx_destroy", "err_path_alloc_fail"],
            "exercised": ["cb_ex_new", "provider_ctx_destroy"],
        }
    raise KeyError(number)


# ---------------------------------------------------------------------------
# Evaluation and the results document
# ---------------------------------------------------------------------------


def _instrument_identity(spec: LabClass) -> tuple[str, str]:
    path = REPO_ROOT / spec.instrument
    return spec.instrument, _sha256_file(path)


def _evaluate(detector: Callable[[dict[str, Any]], list[str]],
              positive: dict[str, Any], defective: dict[str, Any]) -> dict[str, Any]:
    positive_findings = detector(positive)
    defective_findings = detector(defective)
    positive_clean = not positive_findings
    defective_detected = bool(defective_findings)
    if positive_clean and defective_detected:
        outcome = "PASS"
    else:
        outcome = "FINDING"
    return {
        "positive_control": "CLEAN" if positive_clean else "FALSE_POSITIVE",
        "positive_findings": positive_findings,
        "defective_control": "DETECTED" if defective_detected else "NOT_DETECTED",
        "defective_findings": defective_findings,
        "observed_verdict": outcome,
        "outcome": outcome,
    }


def _result_for(spec: LabClass) -> dict[str, Any]:
    instrument, instrument_sha256 = _instrument_identity(spec)
    base: dict[str, Any] = {
        "number": spec.number,
        "class": spec.name,
        "defect_class": spec.defect_class,
        "instrument": instrument,
        "instrument_symbol": spec.instrument_symbol,
        "instrument_sha256": instrument_sha256,
        "mirrors": spec.mirrors,
    }
    if spec.missing_tool is not None:
        base.update(
            {
                "subject": "n/a: the required instrument is absent from the venue",
                "injected_defect": spec.defect_class,
                "expected_verdict": f"INSTRUMENT_ABSENT ({spec.missing_tool})",
                "observed_verdict": "INSTRUMENT_ABSENT",
                "positive_control": "NOT_RUN",
                "defective_control": "NOT_RUN",
                "outcome": "INSTRUMENT_ABSENT",
                "pass_fail": "INSTRUMENT_ABSENT",
                "missing_tool": spec.missing_tool,
            }
        )
        return base

    detector = DETECTORS[spec.number]
    positive = positive_subject(spec.number)
    defective = defective_subject(spec.number)
    evaluation = _evaluate(detector, positive, defective)
    base.update(
        {
            "subject": _subject_description(spec.number, defective),
            "injected_defect": _injected_defect(spec.number),
            "expected_verdict": (
                "DETECTED on the defective control and CLEAN on the positive control"
            ),
            "observed_verdict": evaluation["observed_verdict"],
            "positive_control": evaluation["positive_control"],
            "defective_control": evaluation["defective_control"],
            "positive_findings": evaluation["positive_findings"],
            "defective_findings": evaluation["defective_findings"],
            "outcome": evaluation["outcome"],
            "pass_fail": "PASS" if evaluation["outcome"] == "PASS" else "FAIL",
            "missing_tool": None,
        }
    )
    return base


def _subject_description(number: int, defective: dict[str, Any]) -> str:
    """A deterministic, JSON-safe description of the mutated subject."""
    if number == 1:
        return ("a specification hierarchy whose single level is marked "
                "implementation_derived")
    if number == 3:
        return (f"caller input {defective['input']} against declared domain "
                f"[{defective['domain']['min']}, {defective['domain']['max']}]")
    if number == 4:
        declared = defective["expected_digest"]
        produced = _sha256_bytes(defective["bytes"])
        return (f"proof declares subject digest {declared}; produced bytes hash "
                f"to {produced}")
    if number == 6:
        return (f"symbol {defective['symbol']} declared {defective['declared_sha256']} "
                f"resolved {defective['resolved_sha256']}")
    if number == 7:
        return ("a defective input whose marker was altered before the fragile "
                "instrument ran")
    if number == 8:
        return ("an observed population from which the required proof member was "
                "removed")
    if number == 10:
        return (f"release site {defective['site']} with classification "
                f"{defective['classification']} and release kind "
                f"{defective['release_kind']}")
    if number == 12:
        missing = [item for item in defective["required_surface"]
                   if item not in set(defective["exercised"])]
        return f"compatibility population missing {missing}"
    return "unknown subject"


def _injected_defect(number: int) -> str:
    descriptions = {
        1: "the specification level is marked implementation_derived (scoped to the "
           "implementation instead of the normative domain)",
        3: "a caller passes input 256 to a kernel whose declared domain is [0, 255]",
        4: "the proof record still declares the proven digest while the produced bytes "
           "are different",
        6: "the verified symbol resolves to a DSO whose digest differs from the recorded one",
        7: "the defective input's marker is altered so the fragile instrument silently "
           "misses the defect",
        8: "the required proof member is removed from the observed population",
        10: "the release site switches OPENSSL_clear_free to OPENSSL_free",
        12: "the err_path_alloc_fail callback/error path is absent from the exercised set",
    }
    return descriptions[number]


def run_experiments(classes: list[int] | None = None) -> dict[str, Any]:
    identity = _candidate_identity()
    selected = [CLASS_BY_NUMBER[n] for n in classes] if classes else list(CLASSES)
    rows = [_result_for(spec) for spec in selected]
    fired = sum(1 for row in rows if row["outcome"] == "PASS")
    absent = sum(1 for row in rows if row["outcome"] == "INSTRUMENT_ABSENT")
    findings = sum(1 for row in rows if row["outcome"] == "FINDING")
    return {
        "schema": SCHEMA,
        "item": "FRC-9",
        "base_commit": identity["commit"],
        "base_commit_short": identity["short"],
        "produced_by": TOOL_PATH,
        "produced_by_sha256": _sha256_file(REPO_ROOT / TOOL_PATH),
        "classes": rows,
        "summary": {
            "classes": len(rows),
            "detector_fired": fired,
            "instrument_absent": absent,
            "findings": findings,
        },
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_list() -> int:
    print("FRC-9 Adversarial Soundness Laboratory -- the 12 experiment classes")
    for spec in CLASSES:
        verdict = "INSTRUMENT_ABSENT" if spec.missing_tool else "detector"
        print(
            f"{spec.number:>2}  {spec.name:<28} {verdict:<16} "
            f"{spec.instrument}:{spec.instrument_symbol}"
        )
    return EXIT_OK


def _summary_line(document: dict[str, Any]) -> str:
    summary = document["summary"]
    return (
        f"frc9: classes={summary['classes']} fired={summary['detector_fired']} "
        f"absent={summary['instrument_absent']} findings={summary['findings']}"
    )


def _run(args: argparse.Namespace) -> int:
    classes = [args.cls] if args.cls is not None else None
    document = run_experiments(classes)

    out = Path(args.out) if args.out else REPO_ROOT / RESULTS_PATH
    if args.cls is None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(document, indent=2, sort_keys=True))
    else:
        for row in document["classes"]:
            print(
                f"  {row['number']:>2} {row['class']:<28} "
                f"positive={row['positive_control']:<12} "
                f"defective={row['defective_control']:<12} -> {row['observed_verdict']}"
            )
        print(_summary_line(document))

    findings = document["summary"]["findings"]
    return EXIT_OK if findings == 0 else EXIT_REFUSED


def _self_test() -> int:
    document = run_experiments()
    summary = document["summary"]
    expected = {"classes": 12, "detector_fired": 8, "instrument_absent": 4, "findings": 0}
    failures: list[str] = []
    if summary != expected:
        failures.append(f"summary {summary!r} != expected {expected!r}")

    # A deliberately broken detector must be reported as a FINDING, proving the
    # verdict logic is not hard-wired to PASS.
    broken = _evaluate(lambda _subject: [], positive_subject(1), defective_subject(1))
    if broken["outcome"] != "FINDING":
        failures.append(f"a non-firing detector was not reported: {broken!r}")

    # Determinism: two runs serialise to identical bytes.
    first = json.dumps(run_experiments(), indent=2, sort_keys=True)
    second = json.dumps(run_experiments(), indent=2, sort_keys=True)
    if first != second:
        failures.append("two runs serialised to different bytes")

    if failures:
        for failure in failures:
            print(f"frc9 self-test: FAIL: {failure}")
        return EXIT_REFUSED
    print(
        f"frc9 self-test: ok ({summary['classes']} classes, "
        f"{summary['detector_fired']} fired, {summary['instrument_absent']} absent, "
        f"0 findings; non-firing detector refused; deterministic)"
    )
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command")

    list_parser = sub.add_parser("list")
    list_parser.set_defaults(handler=lambda _args: _print_list())

    run_parser = sub.add_parser("run")
    run_parser.add_argument("--class", dest="cls", type=int, default=None,
                            metavar="N")
    run_parser.add_argument("--out", default=None)
    run_parser.add_argument("--json", action="store_true")
    run_parser.set_defaults(handler=_run)

    sub.add_parser("self-test")

    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    try:
        if getattr(args, "self_test", False):
            return _self_test()

        handler = getattr(args, "handler", None)
        if handler is None:
            print("frc9: a subcommand is required (list, run, --self-test)")
            return EXIT_USAGE
        return handler(args)
    except identity_guard.IdentityRefusal as refusal:
        print(f"frc9: {refusal}", file=sys.stderr)
        return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
