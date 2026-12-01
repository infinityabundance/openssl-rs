#!/usr/bin/env python3
"""Single-entry reproduction path for the P-256 ECDSA signing assurance chain.

This is the compact reviewer-facing path requested for release-gate item 5 and
the FRC review of 2026-11-30 (evening).  It does not reimplement an instrument.
Each stage either invokes an existing tool or checks the identity and controls
of an existing record, and every stage can be run on its own.

Run with ``--help`` for the interface.  The machine-readable form is ``--json``;
the default is a short human summary.  Unavailable instruments and deferred
executions are reported as ``NOT_RUN`` or ``UNAVAILABLE``, never as silent
success.  The output separates verified claims from outstanding obligations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]

SCHEMA = "openssl-rs.p256-signing-repro/1"
CLAIM_SCHEMA = "openssl-rs.p256-claim-index/1"

CANDIDATE = "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb"
SHORT = "2ec587d7"
SOURCE = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
SOURCE_TREE = "f6cf959b7db1307ed4af89086adff6ff6bcba14a"
BUILD_ID = "9ec9249d7f40ba2a7e6491cc8489e16964759aa0"

CANDIDATE_DIR = "court/frc4/u1d6b0/candidate"
STRIPPED = CANDIDATE_DIR + "/libcrypto.so.3.stripped"
UNSTRIPPED = CANDIDATE_DIR + "/libcrypto.so.3.unstripped"
DWARF = CANDIDATE_DIR + "/libcrypto.so.3.debug"
ARCHIVE = "court/frc4/u1d6b0-target/release/libopenssl_rs.a"
RLIB = "court/frc4/u1d6b0-target/release/libopenssl_rs.rlib"
CONTROL = "court/frc4/canon2-gate-target/debug/deps/openssl_rs-ee91ddf4ed8eb229"

RECEIPT = "evidence/frc4/CANDIDATE-2ec587d7.json"
REPRO = "evidence/frc4/REPRODUCTION-2ec587d7.json"
SEAM = "evidence/frc4/SEAM-SCAN-2ec587d7.json"
MEAS = "evidence/frc4/MEASUREMENTS-2ec587d7.json"
ALLOC = "evidence/frc3/ALLOC-FAILURE-2ec587d7.json"
CTGRIND = "evidence/frc3/dso/CTGRIND-2ec587d7.json"
RELATIONAL = "evidence/frc3/RELATIONAL-2ec587d7.md"
EFFECTIVE = "evidence/frc3/EFFECTIVE-ADDRESS-2ec587d7.md"
REPRESENTATION = "evidence/frc3/REPRESENTATION-INVARIANCE.md"
INVARIANCE_SRC = "src/bn/invariance.rs"
ADJUDICATION = "evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md"
RESIDUALS = "evidence/frc3/RESIDUALS-FINAL.md"
CLAIMS_PATH = "forensics/repro/p256-signing/CLAIMS.json"

STAGE_ORDER = [
    "input-identity",
    "candidate-build",
    "reproducibility",
    "seam-scan",
    "proofs",
    "courts",
    "allocation",
    "ctgrind",
    "relational",
    "adjudication",
]

STAGE_META: dict[str, dict[str, str]] = {
    "input-identity": {
        "title": "Input and candidate identity",
        "mode": "execute",
        "tool": "sha256 + forensics/tools/build_identity.py",
    },
    "candidate-build": {
        "title": "Candidate build receipt, build-id and .text identity",
        "mode": "execute",
        "tool": "readelf + objcopy + emitted candidate receipt",
    },
    "reproducibility": {
        "title": "Reproducibility comparison record",
        "mode": "record",
        "tool": "evidence/frc4/REPRODUCTION-2ec587d7.json",
    },
    "seam-scan": {
        "title": "Test-seam scan with positive and negative controls",
        "mode": "execute",
        "tool": "forensics/tools/frc_seam_scan.py",
    },
    "proofs": {
        "title": "P-256 specification checks and reference-model self-test",
        "mode": "execute",
        "tool": "forensics/tools/p256_spec_check.py + p256_ecdsa_model.py",
    },
    "courts": {
        "title": "Functional and representation-invariance court coverage",
        "mode": "record",
        "tool": "evidence/frc3/REPRESENTATION-INVARIANCE.md + src/bn/invariance.rs",
    },
    "allocation": {
        "title": "Allocation-failure and serialization differential",
        "mode": "record",
        "tool": "evidence/frc3/ALLOC-FAILURE-2ec587d7.json",
    },
    "ctgrind": {
        "title": "Deployment ctgrind populations and controls",
        "mode": "record",
        "tool": "evidence/frc3/dso/CTGRIND-2ec587d7.json",
    },
    "relational": {
        "title": "Machine-code relational timing and effective-address trace",
        "mode": "record",
        "tool": "evidence/frc4/MEASUREMENTS-2ec587d7.json",
    },
    "adjudication": {
        "title": "Promotion adjudication and residual obligations",
        "mode": "record",
        "tool": "evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md",
    },
}

STATUS_VOCABULARY = {
    "PASS": "the stage executed now and every check passed",
    "RECORD_VERIFIED": "the committed record or source artefact was checked; its instrument was not re-run",
    "PARTIAL": "some subchecks passed and at least one failed; the failure is an outstanding obligation",
    "FAIL": "a check executed now failed",
    "NOT_RUN": "the stage was deliberately not executed; the reason is recorded",
    "UNAVAILABLE": "the instrument is absent in this venue; the stage cannot be executed",
}


def p(rel: str) -> Path:
    return REPO / rel


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(rel: str) -> dict[str, Any]:
    return json.loads(p(rel).read_text(encoding="utf-8"))


def run(args: list[str], timeout: int = 300) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            args,
            cwd=str(REPO),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        return {"rc": None, "stdout": "", "stderr": str(exc), "missing": True}
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        return {"rc": None, "stdout": stdout, "stderr": "timeout", "timeout": True}
    return {"rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def repository_head() -> str | None:
    proc = run(["git", "rev-parse", "--short", "HEAD"], timeout=10)
    if proc["rc"] == 0:
        return proc["stdout"].strip()
    return None


def stage_result(
    stage_id: str,
    status: str,
    *,
    executed: bool,
    tool: str,
    command: str,
    evidence: list[str],
    result: dict[str, Any],
    controls: str | None = None,
    limitations: list[str] | None = None,
    reason: str | None = None,
    verified_claims: list[str] | None = None,
    outstanding: list[str] | None = None,
    subchecks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": stage_id,
        "title": STAGE_META[stage_id]["title"],
        "status": status,
        "executed": executed,
        "tool": tool,
        "command": command,
        "evidence": evidence,
        "result": result,
        "controls": controls,
        "limitations": limitations or [],
        "reason": reason,
        "verified_claims": verified_claims or [],
        "outstanding_obligations": outstanding or [],
        "subchecks": subchecks or {},
    }


# ---------------------------------------------------------------------------
# The claim index.  This is the single source of truth for CLAIMS.json.
# ---------------------------------------------------------------------------

CLAIMS: list[dict[str, Any]] = [
    {
        "id": "P256-C01",
        "stage": "input-identity",
        "verification": "VERIFIED_EXECUTED",
        "assertion": "The retained candidate artifacts are byte-identical to the artifacts recorded in the emitted candidate receipt, including the stripped DSO digest 2ec587d7... and size 12,421,144 B.",
        "subject": "Candidate 2ec587d7 stripped DSO, unstripped DSO, detached DWARF, static archive and rlib.",
        "evidence": [RECEIPT, REPRO],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run input-identity --json",
        "preconditions": [
            "The artifact paths recorded under court/frc4/u1d6b0 are present and readable.",
            "The candidate receipt is the committed evidence/frc4/CANDIDATE-2ec587d7.json.",
        ],
        "expected_control": "A changed artifact byte or size changes its SHA-256 and fails the comparison; a missing artifact is reported as a failure, not skipped.",
        "limitations": [
            "Establishes byte identity to the receipt, not semantic correctness, safety or constant-time behaviour.",
            "The receipt's release-profile build-input manifest is not present for 0.0.54; that is P256-O01.",
        ],
    },
    {
        "id": "P256-C02",
        "stage": "candidate-build",
        "verification": "VERIFIED_EXECUTED",
        "assertion": "The emitted build receipt records release profile debug=2, build-id 9ec9249d..., split VERIFIED with no non-debug section removed, and executable sections identical between unstripped and stripped forms; the stripped DSO's build-id and .text digest re-derive to the recorded values.",
        "subject": "Candidate build receipt and stripped DSO executable sections.",
        "evidence": [RECEIPT, "evidence/frc4/CANDIDATE-2ec587d7.md"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run candidate-build --json",
        "preconditions": [
            "readelf and objcopy are present in the venue.",
            "The stripped DSO is present at the recorded path.",
        ],
        "expected_control": "readelf must print the receipt's build-id and objcopy's .text dump must hash to the receipt's .text digest; either mismatch fails.",
        "limitations": [
            "The build is verified from its emitted receipt and artifacts; a fresh rebuild is not executed by this audit (P256-O11).",
            "The receipt says the split removed only debug sections; the check does not prove the absence of every debug artefact.",
        ],
    },
    {
        "id": "P256-C03",
        "stage": "reproducibility",
        "verification": "VERIFIED_RECORD",
        "assertion": "The recorded second independent build produced IDENTICAL digests on all 10 checks, with 0 mismatches, and its recorded artifact digests equal the retained first-build receipt.",
        "subject": "REPRODUCTION-2ec587d7.json and the candidate receipt.",
        "evidence": [REPRO, "evidence/frc4/REPRODUCTION-2ec587d7-NOTE.md"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run reproducibility --json",
        "preconditions": [
            "The reproduction record is present.",
            "The second-build tree may be absent; the record is then checked, not re-executed.",
        ],
        "expected_control": "Every one of the 10 checks must have match=true and the mismatch list must be empty; a mismatch fails.",
        "limitations": [
            "Record checked, not re-executed. The second-build directory court/frc4/u1d6b0c is not retained.",
            "A fresh clone alone is not a complete source tree; twelve gitignored declared inputs must be materialised (REPRODUCTION-2ec587d7-NOTE.md).",
        ],
    },
    {
        "id": "P256-C04",
        "stage": "seam-scan",
        "verification": "VERIFIED_EXECUTED",
        "assertion": "The candidate release artifacts, archive, .text and DWARF names contain no test-seam token; the positive controls fire and the preserved test binary fires as the negative control.",
        "subject": "Candidate 2ec587d7 unstripped, stripped, archive, .text and DWARF names.",
        "evidence": [SEAM, MEAS],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run seam-scan --json",
        "preconditions": [
            "nm, strings, objcopy and readelf are present.",
            "The positive-control tokens and the preserved test binary are present.",
        ],
        "expected_control": "Positive controls must count above zero; the negative control must contain seam symbols and strings; every release subject must count zero.",
        "limitations": [
            "A token scan, not a proof that no test hook exists in any form.",
            "The pattern is fixed by forensics/tools/frc_seam_scan.py.",
        ],
    },
    {
        "id": "P256-C05",
        "stage": "proofs",
        "verification": "VERIFIED_EXECUTED",
        "assertion": "The P-256 specification checks pass 19/19: p and n pass 12-base Miller-Rabin, the curve is non-singular, G is on the curve, nG is the identity, (n-1)G is -G, and the known pseudoprime is rejected.",
        "subject": "docs/P-256-SPEC.md and the arithmetic in forensics/tools/p256_spec_check.py.",
        "evidence": ["docs/P-256-SPEC.md", "forensics/tools/p256_spec_check.py"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run proofs --json",
        "preconditions": ["Python 3 standard library only; no network."],
        "expected_control": "The known pseudoprime passes all twelve bases and is still composite, so the test is shown not to certify primality at this size.",
        "limitations": [
            "Arithmetic checks of the specification, not a proof that the implementation refines it.",
            "Miller-Rabin is probabilistic; the check does not certify primality absolutely.",
        ],
    },
    {
        "id": "P256-C06",
        "stage": "proofs",
        "verification": "VERIFIED_EXECUTED",
        "assertion": "The independent P-256/ECDSA reference model passes 9/9 self-tests, including sign/verify round trip, flipped-r and flipped-s rejection, r=0 and s=n rejection, changed-message rejection, and off-curve public-key rejection.",
        "subject": "forensics/tools/p256_ecdsa_model.py.",
        "evidence": ["forensics/tools/p256_ecdsa_model.py", "docs/CRYPTOGRAPHIC-REFERENCE.md"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run proofs --json",
        "preconditions": ["Python 3 standard library only; no network."],
        "expected_control": "Each tampered or invalid case must be rejected; a changed message, r, s or public key must not verify.",
        "limitations": [
            "Reference-model behaviour, not candidate equivalence.",
            "Does not establish constant-time behaviour or side-channel resistance.",
        ],
    },
    {
        "id": "P256-C07",
        "stage": "courts",
        "verification": "VERIFIED_RECORD",
        "assertion": "A representation-invariance court exists and names the extended public BN_* surface; the test fixed_width_operands_agree_across_the_extended_public_surface is present in src/bn/invariance.rs.",
        "subject": "evidence/frc3/REPRESENTATION-INVARIANCE.md and src/bn/invariance.rs.",
        "evidence": [REPRESENTATION, INVARIANCE_SRC],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run courts --json",
        "preconditions": ["The court document and test source are present."],
        "expected_control": "The test name must appear in both the document and the source; the coverage matrix must contain operation rows.",
        "limitations": [
            "Coverage and source presence, not execution. The court itself is not re-run here (P256-O02).",
            "The document is bound to its own candidate/source and is not silently inherited by 2ec587d7.",
        ],
    },
    {
        "id": "P256-C08",
        "stage": "allocation",
        "verification": "VERIFIED_RECORD",
        "assertion": "On the 2ec587d7 stripped DSO, the two-axis allocation-failure differential reports 0 aborts across all indices, 7/7 shared seam coordinates identical to the authority, 0 definitely-lost delta on the seam axis, and a passing no-failure control at every sweep.",
        "subject": "Candidate 2ec587d7 stripped DSO and the OpenSSL authority.",
        "evidence": [ALLOC, "evidence/frc3/ALLOC-FAILURE-2ec587d7.md", "evidence/frc3/alloc-failure/2ec587d7/"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run allocation --json",
        "preconditions": [
            "The allocation-failure harness and report are present.",
            "The authority and candidate DSOs are the recorded subjects.",
        ],
        "expected_control": "The no-failure control must succeed at every sweep; a changed return value or packed-code order would fail the shared-coordinate comparison.",
        "limitations": [
            "P-256, one fixed key and digest, single-threaded, legacy EC_KEY API.",
            "The raw axis has no valgrind verdict; the EVP provider deterministic entry was not swept.",
            "The sign_setup no-failure control has no signature to verify and records verified=-1; it is counted as a successful call with an empty error queue.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
    },
    {
        "id": "P256-C09",
        "stage": "ctgrind",
        "verification": "VERIFIED_RECORD",
        "assertion": "On the 2ec587d7 stripped DSO, 28 ctgrind runs returned 0 across five taint populations; the must-not-fire cmpmm control has 0 contexts and 0 errors, and the must-fire cmpnaive control has 1 context and 4,096 errors.",
        "subject": "Candidate 2ec587d7 stripped DSO; DWARF used for the line table only.",
        "evidence": [CTGRIND, "evidence/frc3/dso/CTGRIND-2ec587d7.md"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run ctgrind --json",
        "preconditions": [
            "The ctgrind record and raw XML are present.",
            "The candidate digest is verified before and after the run in the record.",
        ],
        "expected_control": "The must-not-fire control must stay at zero and the must-fire control must fire with 4,096 errors; either inversion fails.",
        "limitations": [
            "ctgrind observes conditional jumps/moves and memory-address dependence only; it does not observe cache, branch prediction, speculation or variable-latency data flow.",
            "A context count is not a constant-time proof.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
    },
    {
        "id": "P256-C10",
        "stage": "relational",
        "verification": "VERIFIED_RECORD",
        "assertion": "The machine-code relational run reports 19 secret pairs with 0 differing instruction addresses and 0 differing branch arcs; the effective-address trace reports 19 secret pairs with 0 differing addresses, while the calibration differs at 3,541 addresses and 118 arcs.",
        "subject": "Candidate 2ec587d7 stripped DSO, fixed-nonce P-256 signing region.",
        "evidence": [MEAS, RELATIONAL, EFFECTIVE],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run relational --json",
        "preconditions": [
            "The measurement record and the two Markdown records are present.",
            "The harness digest and candidate digest are recorded.",
        ],
        "expected_control": "The must-differ calibration and the public one-limb digest control must differ; the same-key negative control and three determinism repeats must not.",
        "limitations": [
            "Fixed-nonce P-256 signing region only; not cycle-level and not a proof over all inputs.",
            "Effective-address observation is a valgrind Lackey projection, not silicon cache state or native placement.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
    },
    {
        "id": "P256-C11",
        "stage": "adjudication",
        "verification": "VERIFIED_RECORD",
        "assertion": "Promotion decision 1 (replace the committed evidence DSO with 2ec587d7) is MET for 2ec587d7 in the read-only adjudication; the mechanical replacement is not performed.",
        "subject": "evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md, decision 1.",
        "evidence": [ADJUDICATION, RECEIPT, REPRO, SEAM],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "preconditions": ["The adjudication document is present and its decision table is parseable."],
        "expected_control": "The decision table must name decision 1 MET for 2ec587d7; a missing or contradicted row fails.",
        "limitations": [
            "Read-only adjudication; no bytes, branch, release or graduation state was changed.",
            "Not a SAFE_COMPATIBLE or safety-discharge decision.",
        ],
    },
    {
        "id": "P256-C12",
        "stage": "adjudication",
        "verification": "VERIFIED_RECORD",
        "assertion": "The adjudication does not establish SAFE_COMPATIBLE for any consumer family; promotion decisions 2-5 (tracked install libraries, protected-branch integration, release publication and SAFE_COMPATIBLE graduation) are NOT MET.",
        "subject": "evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md, decisions 2-5.",
        "evidence": [ADJUDICATION, MEAS],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "preconditions": ["The adjudication document is present and its decision table is parseable."],
        "expected_control": "Decisions 2-5 must be NOT MET; a claimed graduation without the §7 closure fails.",
        "limitations": [
            "A negative result, not a safety or compatibility result.",
            "Consumer closure/L7 replay is NOT_RUN for this candidate (P256-O06).",
        ],
    },
]

OBLIGATIONS: list[dict[str, Any]] = [
    {
        "id": "P256-O01",
        "stage": "input-identity",
        "state": "NOT_RUN",
        "obligation": "The release-profile build-input manifest for 0.0.54 is absent, so build_identity.py --check --profile release refuses with BI_MANIFEST_MISSING.",
        "evidence": [
            "forensics/memory-safety/campaign/safe-c33/atlas-refresh/build-inputs-0.0.54-release.json (absent)",
            "forensics/tools/build_identity.py",
        ],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run input-identity --json",
        "why": "The release gate consumes the manifest, and this path must not invent one. The FRC-4 candidate receipt carries its own input-family roots, but the release-profile manifest required by build_identity.py is not committed.",
        "would_close": "Generate the release-profile manifest from the build that produces the candidate DSO, commit it at the path build_identity.py expects, and re-run the check (PFP-85).",
    },
    {
        "id": "P256-O02",
        "stage": "courts",
        "state": "NOT_RUN",
        "obligation": "The representation-invariance court is documented and its test source is present, but the court itself is not re-executed on this candidate by this bounded audit.",
        "evidence": [REPRESENTATION, INVARIANCE_SRC],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run courts --json",
        "why": "cargo test --lib is a BATCH gate and requires the court with the §6.1 memory cap; this audit does not compile.",
        "would_close": "Run the two named tests with CARGO_BUILD_JOBS=4 and --test-threads=4 in the court, then bind the result to the candidate source identity.",
    },
    {
        "id": "P256-O03",
        "stage": "adjudication",
        "state": "BLOCKED",
        "obligation": "The caller-supplied nonce-inverse address observation remains BLOCKED: ECDSA_do_sign_ex / ECDSA_sign_setup accept a caller-owned kinv, and the stage_magnitude address read is a SECRET_DATA observation. The release-gate branch audit yields exactly one RG_AUDIT_SECRET_ADDRESS at stage_magnitude.",
        "evidence": [RESIDUALS, "evidence/frc3/NONCE-INVERSE-RISK.md", ADJUDICATION],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "Removal needs a fixed-width API or storage (Design A), or a refused caller obligation; no experiment in this environment can clear it, and the 2^-64 argument rests on an unestablished uniformity premise.",
        "would_close": "State and implement Design A (fixed-width inverse storage), change the ABI to refuse caller-supplied kinv, or record a refused caller obligation with a compatibility note; then re-run the branch audit against the exact candidate.",
    },
    {
        "id": "P256-O04",
        "stage": "ctgrind",
        "state": "UNAVAILABLE",
        "obligation": "The ctgrind, allocation/serialization and relational/address measurements are record-verified only. The running court has no valgrind, so none of the three instruments is re-executed here.",
        "evidence": [CTGRIND, ALLOC, MEAS],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run ctgrind allocation relational --json",
        "why": "The court image is valgrind-absent; host execution is forbidden by AGENTS.md §6.1. The records name the exact candidate digest and controls, but a record is not a re-run.",
        "would_close": "Pin valgrind 3.25.1 in the court image, re-run the three harnesses against 2ec587d7 under the §6.1 cap, and compare the populations and controls.",
    },
    {
        "id": "P256-O05",
        "stage": "adjudication",
        "state": "NOT_RUN",
        "obligation": "External-host reproduction is NOT_RUN. The reproduction is two source trees on one host, not two hosts.",
        "evidence": [MEAS, REPRO],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "No second machine, kernel or toolchain exists in this environment.",
        "would_close": "Run the same input materialisation, build and artifact comparison on a second host with the pinned toolchain and record both identities.",
    },
    {
        "id": "P256-O06",
        "stage": "adjudication",
        "state": "NOT_RUN",
        "obligation": "Consumer closure and L7 replay are NOT_RUN for 2ec587d7; FRC-5 is 0 of 99 discharged; no consumer family is SAFE_COMPATIBLE.",
        "evidence": [MEAS, ADJUDICATION, "docs/CHECKPOINT.json"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "The call-site/witness census and consumer replay were bound to an earlier candidate; the §7 dependency closure is not met.",
        "would_close": "Regenerate the call-site/witness census against 2ec587d7, re-run the consumer/L7 courts, and discharge every applicable mechanism in the dependency closure.",
    },
    {
        "id": "P256-O07",
        "stage": "adjudication",
        "state": "NOT_MET",
        "obligation": "Promotion decisions 2-5 are NOT MET: tracked install libraries, protected-branch integration, release publication and SAFE_COMPATIBLE graduation.",
        "evidence": [ADJUDICATION, "docs/CHECKPOINT.json"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "Each decision has its own gate (SEAL/BOUNDARY shipped-binary gate, branch protection and Campaign D, release gate items, §7 closure) and none is met at 2ec587d7.",
        "would_close": "Take the smallest action named for each decision in the adjudication; do not treat this reproduction path as a promotion.",
    },
    {
        "id": "P256-O08",
        "stage": "adjudication",
        "state": "NOT_RUN",
        "obligation": "External package and independent review are not established; release-gate item 5 remains not supplied. This single-entry path is a prerequisite for such a package, not the package itself.",
        "evidence": [ADJUDICATION, "docs/CHECKPOINT.json", "docs/RELEASE_GATES.md"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "No party outside this project has run the path, no signature or trusted timestamp exists, and the venue still has the writable host bind-mount defect recorded as a standing infrastructure task.",
        "would_close": "Freeze the package from this entry point, ship it with provenance and digests, fix the court bind mount, and have an external party run and report it.",
    },
    {
        "id": "P256-O09",
        "stage": "adjudication",
        "state": "UNKNOWN",
        "obligation": "The FRC-10 source-to-machine-code refinement chain does not compose: 11 links are classified as 1 MECHANICALLY_CHECKED, 6 ARGUED and 4 UNKNOWN; mont_n0 has no DIE, symbol or line, and the signing mont_reduce_into copy is inlined without a DIE.",
        "evidence": ["evidence/frc/FRC10-REFINEMENT.md", "evidence/frc/FRC10-EXTENTS.json"],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "Extent resolution is not semantic refinement; the proved bytes do not exist as a named object-code extent for the inlined kernels.",
        "would_close": "Emit LLVM IR from the same source and flags and use the per-instruction !dbg inlined-at chain, or translation validation of the inlined region against the source kernel.",
    },
    {
        "id": "P256-O10",
        "stage": "adjudication",
        "state": "BLOCKED",
        "obligation": "Non-P-256 variable-length BIGNUM arithmetic is out of scope and remains BLOCKED; the guarantees here are P-256-typed and the generic path is unchanged for every other curve.",
        "evidence": [RESIDUALS],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        "why": "The typed path is unreachable for non-P-256 by construction, but the generic path has no equivalent proof; a reviewer must confirm that no downstream path relies on a fixed-width or constant-time guarantee there.",
        "would_close": "Implement the per-curve typed interior for the remaining curves, or record a documented refusal with a compatibility note and a reachability argument.",
    },
    {
        "id": "P256-O11",
        "stage": "candidate-build",
        "state": "NOT_RUN",
        "obligation": "A fresh candidate build and a fresh second-build reproduction are not re-executed by this audit. The emitted receipt, retained artifacts and the recorded reproduction are checked instead.",
        "evidence": [RECEIPT, REPRO],
        "reproduce": "python3 forensics/repro/p256-signing/reproduce.py run candidate-build reproducibility --json",
        "why": "A Rust build requires the court and the §6.1 memory cap; this audit is bounded to verification of existing evidence and files.",
        "would_close": "Run forensics/tools/frc_canonical_build.sh in the court with the §6.1 cap, emit a fresh receipt, and compare every artifact digest with REPRODUCTION-2ec587d7.json.",
    },
]


# ---------------------------------------------------------------------------
# Stage implementations.
# ---------------------------------------------------------------------------


def stage_input_identity() -> dict[str, Any]:
    receipt = load_json(RECEIPT)
    checks: list[dict[str, Any]] = []
    artifact_paths = {
        "stripped_dso": STRIPPED,
        "unstripped_dso": UNSTRIPPED,
        "detached_dwarf": DWARF,
        "archive": ARCHIVE,
        "rlib": RLIB,
    }
    for key, rel in artifact_paths.items():
        recorded = receipt["artifacts"][key]
        path = p(rel)
        if not path.is_file():
            checks.append({"name": key, "ok": False, "path": rel, "reason": "absent"})
            continue
        digest = sha256_file(path)
        size = path.stat().st_size
        checks.append(
            {
                "name": key,
                "ok": digest == recorded["sha256"] and size == recorded["size"],
                "path": rel,
                "sha256": digest,
                "size": size,
                "expected_sha256": recorded["sha256"],
                "expected_size": recorded["size"],
            }
        )

    source = receipt.get("source", {})
    source_ok = source.get("commit") == SOURCE and source.get("tree") == SOURCE_TREE
    families = receipt.get("input_families", [])
    families_ok = len(families) == 3 and all(
        re.fullmatch(r"[0-9a-f]{64}", family.get("root", "")) for family in families
    )
    artifacts_ok = all(check["ok"] for check in checks)
    identity_ok = artifacts_ok and source_ok and families_ok

    build_identity = run(
        [sys.executable, "forensics/tools/build_identity.py", "--check", "--profile", "release"],
        timeout=60,
    )
    build_identity_ok = build_identity["rc"] == 0

    if not identity_ok:
        status = "FAIL"
    elif not build_identity_ok:
        status = "PARTIAL"
    else:
        status = "PASS"

    reason = None
    if not identity_ok:
        reason = "an artifact, the source identity, or an input-family root differs from the receipt"
    elif not build_identity_ok:
        reason = first_line(build_identity["stdout"] + build_identity["stderr"])

    return stage_result(
        "input-identity",
        status,
        executed=True,
        tool="sha256 + forensics/tools/build_identity.py",
        command="python3 forensics/repro/p256-signing/reproduce.py run input-identity --json",
        evidence=[RECEIPT, REPRO],
        result={
            "artifact_checks": checks,
            "source_commit": source.get("commit"),
            "source_tree": source.get("tree"),
            "input_families": families,
            "release_manifest_check": {
                "rc": build_identity["rc"],
                "first_line": first_line(build_identity["stdout"] + build_identity["stderr"]),
            },
        },
        controls="A changed artifact byte or size changes its SHA-256 and fails; a missing release manifest is reported, not ignored.",
        limitations=[
            "Byte identity to the receipt only, not semantic correctness.",
            "The release-profile build-input manifest for 0.0.54 is absent; P256-O01.",
        ],
        reason=reason,
        verified_claims=["P256-C01"] if identity_ok else [],
        outstanding=["P256-O01"] if not build_identity_ok else [],
        subchecks={
            "artifacts": artifacts_ok,
            "source_identity": source_ok,
            "input_families": families_ok,
            "release_manifest": build_identity_ok,
        },
    )


def stage_candidate_build() -> dict[str, Any]:
    missing = [tool for tool in ("readelf", "objcopy") if shutil.which(tool) is None]
    if missing:
        return stage_result(
            "candidate-build",
            "UNAVAILABLE",
            executed=False,
            tool="readelf + objcopy",
            command="python3 forensics/repro/p256-signing/reproduce.py run candidate-build --json",
            evidence=[RECEIPT],
            result={"missing_tools": missing},
            reason="required tools are absent: " + ", ".join(missing),
            outstanding=["P256-O11"],
        )

    receipt = load_json(RECEIPT)
    split = receipt.get("split", {})
    split_ok = (
        split.get("verdict") == "VERIFIED"
        and not split.get("non_debug_removed")
        and not split.get("retained_section_mismatches")
    )
    config = receipt.get("configuration", {})
    config_ok = config.get("profile") == "release" and config.get("debug") == "2"

    readelf = run(["readelf", "-n", STRIPPED], timeout=30)
    match = re.search(r"Build ID:\s*([0-9a-f]+)", readelf["stdout"])
    build_id_ok = bool(match) and match.group(1) == receipt.get("build_id")

    text_hash = None
    text_ok = False
    with tempfile.TemporaryDirectory() as temporary:
        dump = Path(temporary) / "text.bin"
        objcopy = run(["objcopy", f"--dump-section=.text={dump}", STRIPPED], timeout=60)
        if objcopy["rc"] == 0 and dump.is_file():
            text_hash = sha256_file(dump)
            text_ok = text_hash == receipt.get("executable_sections", {}).get(".text", {}).get("sha256")

    ok = split_ok and config_ok and build_id_ok and text_ok
    failures = []
    if not split_ok:
        failures.append("split/strip verdict is not VERIFIED or a non-debug section moved")
    if not config_ok:
        failures.append("configuration is not release/debug=2")
    if not build_id_ok:
        failures.append("readelf build-id does not equal the receipt build-id")
    if not text_ok:
        failures.append(".text digest does not equal the receipt .text digest")

    return stage_result(
        "candidate-build",
        "PASS" if ok else "FAIL",
        executed=True,
        tool="readelf + objcopy + emitted candidate receipt",
        command="python3 forensics/repro/p256-signing/reproduce.py run candidate-build --json",
        evidence=[RECEIPT, "evidence/frc4/CANDIDATE-2ec587d7.md"],
        result={
            "split_verdict": split.get("verdict"),
            "non_debug_removed": split.get("non_debug_removed"),
            "profile": config.get("profile"),
            "debug": config.get("debug"),
            "build_id_recorded": receipt.get("build_id"),
            "build_id_readelf": match.group(1) if match else None,
            "text_sha256_recorded": receipt.get("executable_sections", {}).get(".text", {}).get("sha256"),
            "text_sha256_recomputed": text_hash,
            "rebuild": "NOT_RUN",
        },
        controls="readelf must print the receipt build-id and objcopy's .text dump must hash to the receipt .text digest; either mismatch fails.",
        limitations=[
            "The build is verified from its emitted receipt and artifacts; a fresh rebuild is not executed (P256-O11).",
            "The check does not prove the absence of every debug artefact.",
        ],
        reason="; ".join(failures) if failures else None,
        verified_claims=["P256-C02"] if ok else [],
        outstanding=["P256-O11"],
        subchecks={"split": split_ok, "configuration": config_ok, "build_id": build_id_ok, "text": text_ok},
    )


def stage_reproducibility() -> dict[str, Any]:
    repro = load_json(REPRO)
    checks = repro.get("checks", [])
    record_ok = (
        repro.get("verdict") == "IDENTICAL"
        and len(checks) == 10
        and all(check.get("match") is True for check in checks)
        and not repro.get("mismatches")
    )

    receipt = load_json(RECEIPT)
    cross_check = []
    for key, current in repro.get("current_artifacts", {}).items():
        expected = receipt.get("artifacts", {}).get(key, {}).get("sha256")
        cross_check.append(
            {
                "name": key,
                "recorded_sha256": current.get("sha256"),
                "receipt_sha256": expected,
                "match": current.get("sha256") == expected,
            }
        )
    cross_ok = all(item["match"] for item in cross_check)

    second_tree_paths = [
        item.get("path") for item in repro.get("current_artifacts", {}).values() if item.get("path")
    ]
    second_tree_present = any(p(rel).exists() for rel in second_tree_paths)

    ok = record_ok and cross_ok
    return stage_result(
        "reproducibility",
        "RECORD_VERIFIED" if ok else "FAIL",
        executed=False,
        tool="evidence/frc4/REPRODUCTION-2ec587d7.json",
        command="python3 forensics/repro/p256-signing/reproduce.py run reproducibility --json",
        evidence=[REPRO, "evidence/frc4/REPRODUCTION-2ec587d7-NOTE.md"],
        result={
            "verdict": repro.get("verdict"),
            "checks": len(checks),
            "all_matches": all(check.get("match") is True for check in checks),
            "mismatches": repro.get("mismatches"),
            "recorded_artifacts_cross_check": cross_check,
            "second_build_tree_present": second_tree_present,
            "re_execution": "NOT_RUN",
        },
        controls="Every one of the 10 checks must have match=true and the mismatch list must be empty; a mismatch fails.",
        limitations=[
            "Record checked, not re-executed; the second-build directory court/frc4/u1d6b0c is not retained.",
            "A fresh clone alone is not a complete source tree; twelve declared inputs must be materialised.",
        ],
        reason=None
        if ok
        else "the reproduction record is not IDENTICAL/10-of-10, or its digests disagree with the emitted receipt",
        verified_claims=["P256-C03"] if ok else [],
        outstanding=["P256-O11"],
        subchecks={"record": record_ok, "recorded_vs_receipt": cross_ok, "second_tree_present": second_tree_present},
    )


def stage_seam_scan() -> dict[str, Any]:
    missing = [tool for tool in ("nm", "strings", "objcopy", "readelf") if shutil.which(tool) is None]
    if missing:
        return stage_result(
            "seam-scan",
            "UNAVAILABLE",
            executed=False,
            tool="forensics/tools/frc_seam_scan.py",
            command="python3 forensics/repro/p256-signing/reproduce.py run seam-scan --json",
            evidence=[SEAM],
            result={"missing_tools": missing},
            reason="required tools are absent: " + ", ".join(missing),
            outstanding=["P256-O04"],
        )

    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "seam.json"
        proc = run(
            [
                sys.executable,
                "forensics/tools/frc_seam_scan.py",
                "--candidate-dir",
                CANDIDATE_DIR,
                "--archive",
                ARCHIVE,
                "--control",
                CONTROL,
                "--out",
                str(output),
            ],
            timeout=300,
        )
        if proc["rc"] != 0 or not output.is_file():
            return stage_result(
                "seam-scan",
                "FAIL",
                executed=True,
                tool="forensics/tools/frc_seam_scan.py",
                command="python3 forensics/repro/p256-signing/reproduce.py run seam-scan --json",
                evidence=[SEAM],
                result={"rc": proc["rc"], "stderr": first_line(proc["stderr"]), "stdout": first_line(proc["stdout"])},
                reason="seam scan did not produce a record",
                outstanding=["P256-O04"],
            )
        record = json.loads(output.read_text(encoding="utf-8"))

    committed = load_json(SEAM)
    subjects = record.get("subjects", {})
    release_zero = all(
        subject.get("symtab") == 0
        and subject.get("dynsym") == 0
        and subject.get("strings") == 0
        and subject.get("raw_bytes") == 0
        for name, subject in subjects.items()
        if name not in {".text (stripped)", "dwarf_names"}
    )
    text_zero = subjects.get(".text (stripped)", {}).get("raw_bytes") == 0
    dwarf_zero = subjects.get("dwarf_names", {}).get("raw_bytes") == 0
    positive_ok = all(value > 0 for value in record.get("positive_controls", {}).values())
    negative = record.get("negative_control", {})
    negative_ok = negative.get("symtab", 0) > 0 and negative.get("strings", 0) > 0
    matches_committed = (
        committed.get("verdict") == record.get("verdict")
        and committed.get("negative_control", {}).get("sha256") == negative.get("sha256")
    )

    ok = (
        record.get("verdict") == "ABSENT"
        and not record.get("failures")
        and release_zero
        and text_zero
        and dwarf_zero
        and positive_ok
        and negative_ok
        and matches_committed
    )
    return stage_result(
        "seam-scan",
        "PASS" if ok else "FAIL",
        executed=True,
        tool="forensics/tools/frc_seam_scan.py",
        command="python3 forensics/repro/p256-signing/reproduce.py run seam-scan --json",
        evidence=[SEAM, MEAS],
        result={
            "verdict": record.get("verdict"),
            "failures": record.get("failures"),
            "subjects": subjects,
            "positive_controls": record.get("positive_controls"),
            "negative_control": negative,
            "matches_committed_record": matches_committed,
        },
        controls="Positive controls must count above zero; the negative control must contain seam symbols and strings; every release subject must count zero.",
        limitations=[
            "A token scan, not a proof that no test hook exists in any form.",
            "The pattern is fixed by forensics/tools/frc_seam_scan.py.",
        ],
        reason=None
        if ok
        else "the scan did not report ABSENT with both controls firing and every release subject at zero",
        verified_claims=["P256-C04"] if ok else [],
        outstanding=["P256-O04"],
        subchecks={
            "release_subjects_zero": release_zero,
            "text_zero": text_zero,
            "dwarf_zero": dwarf_zero,
            "positive_controls": positive_ok,
            "negative_control": negative_ok,
            "matches_committed_record": matches_committed,
        },
    )


def stage_proofs() -> dict[str, Any]:
    spec = run([sys.executable, "forensics/tools/p256_spec_check.py"], timeout=60)
    model = run([sys.executable, "forensics/tools/p256_ecdsa_model.py", "--self-test"], timeout=60)

    spec_match = re.search(r"p256-spec:\s*(\d+)/(\d+) checks passed", spec["stdout"])
    model_match = re.search(r"p256-model:\s*(\d+)/(\d+) checks passed", model["stdout"])
    spec_ok = (
        spec["rc"] == 0
        and spec_match is not None
        and spec_match.group(1) == spec_match.group(2)
    )
    model_ok = (
        model["rc"] == 0
        and model_match is not None
        and model_match.group(1) == model_match.group(2)
    )
    ok = spec_ok and model_ok

    return stage_result(
        "proofs",
        "PASS" if ok else "FAIL",
        executed=True,
        tool="forensics/tools/p256_spec_check.py + p256_ecdsa_model.py",
        command="python3 forensics/repro/p256-signing/reproduce.py run proofs --json",
        evidence=["docs/P-256-SPEC.md", "forensics/tools/p256_spec_check.py", "forensics/tools/p256_ecdsa_model.py"],
        result={
            "p256_spec": {
                "rc": spec["rc"],
                "result_line": last_line(spec["stdout"]),
                "checks_passed": int(spec_match.group(1)) if spec_match else None,
                "checks_total": int(spec_match.group(2)) if spec_match else None,
            },
            "p256_model": {
                "rc": model["rc"],
                "result_line": last_line(model["stdout"]),
                "checks_passed": int(model_match.group(1)) if model_match else None,
                "checks_total": int(model_match.group(2)) if model_match else None,
            },
        },
        controls="The known pseudoprime passes all twelve bases and is still composite; tampered r, s, message and public key are rejected.",
        limitations=[
            "Arithmetic checks of the specification and a reference model, not a proof that the implementation refines either.",
            "Miller-Rabin is probabilistic; the check does not certify primality absolutely.",
            "Does not establish constant-time behaviour or side-channel resistance.",
        ],
        reason=None
        if ok
        else "p256_spec_check.py or p256_ecdsa_model.py did not report every check passing",
        verified_claims=["P256-C05", "P256-C06"] if ok else [],
        subchecks={"p256_spec": spec_ok, "p256_model": model_ok},
    )


def stage_courts() -> dict[str, Any]:
    document = p(REPRESENTATION)
    source = p(INVARIANCE_SRC)
    document_text = document.read_text(encoding="utf-8") if document.is_file() else ""
    source_text = source.read_text(encoding="utf-8") if source.is_file() else ""
    test_name = "fixed_width_operands_agree_across_the_extended_public_surface"

    document_ok = test_name in document_text and "## Coverage matrix" in document_text
    source_ok = test_name in source_text

    coverage_rows = 0
    in_matrix = False
    for line in document_text.splitlines():
        if line.startswith("## Coverage matrix"):
            in_matrix = True
            continue
        if in_matrix and line.startswith("## "):
            break
        if in_matrix and line.startswith("|") and "`" in line:
            coverage_rows += 1

    ok = document_ok and source_ok and coverage_rows > 0
    return stage_result(
        "courts",
        "RECORD_VERIFIED" if ok else "FAIL",
        executed=False,
        tool="evidence/frc3/REPRESENTATION-INVARIANCE.md + src/bn/invariance.rs",
        command="python3 forensics/repro/p256-signing/reproduce.py run courts --json",
        evidence=[REPRESENTATION, INVARIANCE_SRC],
        result={
            "document_present": document.is_file(),
            "test_source_present": source.is_file(),
            "test_named_in_document": test_name in document_text,
            "test_named_in_source": test_name in source_text,
            "coverage_rows": coverage_rows,
            "execution": "NOT_RUN",
            "execution_reason": "cargo test --lib is a BATCH gate; this bounded audit does not compile",
        },
        controls="The test name must appear in both the document and the source; the coverage matrix must contain operation rows.",
        limitations=[
            "Coverage and source presence, not execution. The court is not re-run here (P256-O02).",
            "The document is bound to its own candidate/source and is not silently inherited by 2ec587d7.",
        ],
        reason=None
        if ok
        else "the representation-invariance document or test source is absent, or the expected test is not named",
        verified_claims=["P256-C07"] if ok else [],
        outstanding=["P256-O02"],
        subchecks={"document": document_ok, "test_source": source_ok, "coverage_rows": coverage_rows},
    )


def stage_allocation() -> dict[str, Any]:
    record = load_json(ALLOC)
    candidate_ok = record.get("candidate") == CANDIDATE
    abort_ok = record.get("abort_count") == 0 and record.get("aborts") == []
    seam_ok = record.get("seam_seven_all_same") is True and len(record.get("seam_seven", [])) == 7
    leak = record.get("leak", {})
    leak_ok = leak.get("definitely_lost_delta_nonzero") == 0 and leak.get("error_kind_hits") == 0
    probe = record.get("leak_probe", {})
    probe_ok = bool(probe) and all(
        item.get("definitely_lost") == 0
        and item.get("indirectly_lost") == 0
        and item.get("returncode") == 0
        for item in probe.values()
    )
    controls = record.get("controls_no_failure", {})
    controls_ok = bool(controls) and all(
        item.get("process_status") == "ok"
        and item.get("err_count") == 0
        and item.get("verified") in (1, -1)
        for item in controls.values()
    )
    ok = all([candidate_ok, abort_ok, seam_ok, leak_ok, probe_ok, controls_ok])
    valgrind = shutil.which("valgrind")

    return stage_result(
        "allocation",
        "RECORD_VERIFIED" if ok else "FAIL",
        executed=False,
        tool="evidence/frc3/ALLOC-FAILURE-2ec587d7.json",
        command="python3 forensics/repro/p256-signing/reproduce.py run allocation --json",
        evidence=[ALLOC, "evidence/frc3/ALLOC-FAILURE-2ec587d7.md", "evidence/frc3/alloc-failure/2ec587d7/"],
        result={
            "candidate": record.get("candidate"),
            "abort_count": record.get("abort_count"),
            "seam_seven_all_same": record.get("seam_seven_all_same"),
            "seam_coordinates": len(record.get("seam_seven", [])),
            "leak": leak,
            "leak_probe": probe,
            "controls_no_failure": len(controls),
            "re_execution": "UNAVAILABLE" if valgrind is None else "NOT_RUN",
            "instrument": "valgrind" if valgrind else "valgrind-absent",
            "instrument_available": valgrind is not None,
        },
        controls="The no-failure control must succeed at every sweep; a changed return value or packed-code order would fail the shared-coordinate comparison.",
        limitations=[
            "P-256, one fixed key and digest, single-threaded, legacy EC_KEY API.",
            "The raw axis has no valgrind verdict; the EVP provider deterministic entry was not swept.",
            "The sign_setup no-failure control has no signature to verify and records verified=-1; it is counted as a successful call with an empty error queue.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
        reason=None
        if ok
        else "the allocation record is not bound to 2ec587d7, or an abort/leak/control check failed",
        verified_claims=["P256-C08"] if ok else [],
        outstanding=["P256-O04"],
        subchecks={
            "candidate": candidate_ok,
            "no_aborts": abort_ok,
            "seam_coordinates": seam_ok,
            "leak_delta": leak_ok,
            "leak_probe": probe_ok,
            "controls": controls_ok,
        },
    )


def stage_ctgrind() -> dict[str, Any]:
    record = load_json(CTGRIND)
    candidate = record.get("candidate", {})
    subject = record.get("subject", {})
    candidate_ok = candidate.get("stripped_sha256") == CANDIDATE and subject.get("sha256") == CANDIDATE
    verified_ok = subject.get("verified_before") is True and subject.get("verified_after") is True
    controls = record.get("controls", {})
    must_not = controls.get("must_not_fire", {})
    must = controls.get("must_fire", {})
    controls_ok = (
        must_not.get("contexts") == 0
        and must_not.get("errors") == 0
        and must_not.get("fired") is False
        and must.get("contexts") == 1
        and must.get("errors") == 4096
        and must.get("fired") is True
    )
    populations = record.get("populations", {})
    populations_ok = bool(populations)
    court = record.get("court", {})
    runs_ok = court.get("all_rc_zero") is True
    ok = all([candidate_ok, verified_ok, controls_ok, populations_ok, runs_ok])
    valgrind = shutil.which("valgrind")

    return stage_result(
        "ctgrind",
        "RECORD_VERIFIED" if ok else "FAIL",
        executed=False,
        tool="evidence/frc3/dso/CTGRIND-2ec587d7.json",
        command="python3 forensics/repro/p256-signing/reproduce.py run ctgrind --json",
        evidence=[CTGRIND, "evidence/frc3/dso/CTGRIND-2ec587d7.md"],
        result={
            "candidate": candidate.get("stripped_sha256"),
            "subject": subject.get("sha256"),
            "subject_verified_before": subject.get("verified_before"),
            "subject_verified_after": subject.get("verified_after"),
            "populations": list(populations),
            "controls": controls,
            "runs": court.get("runs"),
            "all_rc_zero": court.get("all_rc_zero"),
            "re_execution": "UNAVAILABLE" if valgrind is None else "NOT_RUN",
            "instrument": "valgrind" if valgrind else "valgrind-absent",
            "instrument_available": valgrind is not None,
        },
        controls="The must-not-fire control must stay at zero and the must-fire control must fire with 4,096 errors; either inversion fails.",
        limitations=[
            "ctgrind observes conditional jumps/moves and memory-address dependence only; it does not observe cache, branch prediction, speculation or variable-latency data flow.",
            "A context count is not a constant-time proof.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
        reason=None
        if ok
        else "the ctgrind record is not bound to 2ec587d7, a control is inverted, or a run did not return zero",
        verified_claims=["P256-C09"] if ok else [],
        outstanding=["P256-O04"],
        subchecks={
            "candidate": candidate_ok,
            "subject_verification": verified_ok,
            "controls": controls_ok,
            "populations": populations_ok,
            "all_rc_zero": runs_ok,
        },
    )


def stage_relational() -> dict[str, Any]:
    record = load_json(MEAS)
    rows = {row.get("measurement"): row for row in record.get("run_for_this_candidate", [])}
    timing = rows.get("machine-code relational timing", {})
    address = rows.get("effective-address trace", {})
    timing_ok = (
        timing.get("status") == "RUN"
        and CANDIDATE in timing.get("subject", "")
        and "19 secret pairs" in timing.get("result", "")
        and "ndiff=0" in timing.get("result", "")
        and "jdiff=0" in timing.get("result", "")
    )
    address_ok = (
        address.get("status") == "RUN"
        and CANDIDATE in address.get("subject", "")
        and "19 secret pairs 0 differing" in address.get("result", "")
    )
    documents_ok = p(RELATIONAL).is_file() and p(EFFECTIVE).is_file()
    ok = timing_ok and address_ok and documents_ok
    valgrind = shutil.which("valgrind")

    return stage_result(
        "relational",
        "RECORD_VERIFIED" if ok else "FAIL",
        executed=False,
        tool="evidence/frc4/MEASUREMENTS-2ec587d7.json",
        command="python3 forensics/repro/p256-signing/reproduce.py run relational --json",
        evidence=[MEAS, RELATIONAL, EFFECTIVE],
        result={
            "timing_status": timing.get("status"),
            "timing_subject": timing.get("subject"),
            "timing_result": timing.get("result"),
            "address_status": address.get("status"),
            "address_subject": address.get("subject"),
            "address_result": address.get("result"),
            "documents_present": documents_ok,
            "re_execution": "UNAVAILABLE" if valgrind is None else "NOT_RUN",
            "instrument": "valgrind" if valgrind else "valgrind-absent",
            "instrument_available": valgrind is not None,
        },
        controls="The must-differ calibration and the public one-limb digest control must differ; the same-key negative control and three determinism repeats must not.",
        limitations=[
            "Fixed-nonce P-256 signing region only; not cycle-level and not a proof over all inputs.",
            "Effective-address observation is a valgrind Lackey projection, not silicon cache state or native placement.",
            "Record checked, not re-executed; the court has no valgrind (P256-O04).",
        ],
        reason=None
        if ok
        else "the relational or effective-address row is not RUN and bound to 2ec587d7, or a document is absent",
        verified_claims=["P256-C10"] if ok else [],
        outstanding=["P256-O04"],
        subchecks={"timing": timing_ok, "effective_address": address_ok, "documents": documents_ok},
    )


def stage_adjudication() -> dict[str, Any]:
    text = p(ADJUDICATION).read_text(encoding="utf-8")
    decisions: list[dict[str, Any]] = []
    in_table = False
    for line in text.splitlines():
        if line.startswith("## 1. Decision summary"):
            in_table = True
            continue
        if in_table and line.startswith("## "):
            break
        if in_table and re.match(r"\|\s*\d+\s*\|", line):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) >= 4:
                met_cell = cells[3]
                decisions.append(
                    {
                        "index": int(cells[0]),
                        "decision": cells[1].strip("*"),
                        "gate": cells[2],
                        "met": met_cell.startswith("**MET"),
                        "evidence_cell": met_cell,
                    }
                )

    met = [decision["index"] for decision in decisions if decision["met"]]
    not_met = [decision["index"] for decision in decisions if not decision["met"]]
    table_ok = len(decisions) == 5 and 1 in met and set(not_met) >= {2, 3, 4, 5}

    residuals = p(RESIDUALS).read_text(encoding="utf-8")
    nonce_blocked = "caller-supplied `kinv`" in residuals and "BLOCKED" in residuals
    ok = table_ok and nonce_blocked

    return stage_result(
        "adjudication",
        "PASS" if ok else "FAIL",
        executed=False,
        tool="evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md",
        command="python3 forensics/repro/p256-signing/reproduce.py run adjudication --json",
        evidence=[ADJUDICATION, RESIDUALS, "docs/CHECKPOINT.json"],
        result={
            "decisions": decisions,
            "met": met,
            "not_met": not_met,
            "caller_supplied_nonce_blocked": nonce_blocked,
            "safe_compatible": False,
        },
        controls="The decision table must name decision 1 MET and decisions 2-5 NOT MET; a claimed graduation without the §7 closure fails.",
        limitations=[
            "Read-only adjudication; no bytes, branch, release or graduation state was changed.",
            "A negative result, not a safety or compatibility result.",
        ],
        reason=None
        if ok
        else "the adjudication table is not parseable as 1 MET / 2-5 NOT MET, or the nonce residual is not recorded BLOCKED",
        verified_claims=["P256-C11", "P256-C12"] if ok else [],
        outstanding=["P256-O03", "P256-O05", "P256-O06", "P256-O07", "P256-O08", "P256-O09", "P256-O10"],
        subchecks={"decision_table": table_ok, "nonce_blocked": nonce_blocked},
    )


STAGE_HANDLERS = {
    "input-identity": stage_input_identity,
    "candidate-build": stage_candidate_build,
    "reproducibility": stage_reproducibility,
    "seam-scan": stage_seam_scan,
    "proofs": stage_proofs,
    "courts": stage_courts,
    "allocation": stage_allocation,
    "ctgrind": stage_ctgrind,
    "relational": stage_relational,
    "adjudication": stage_adjudication,
}


# ---------------------------------------------------------------------------
# Output assembly.
# ---------------------------------------------------------------------------


def claims_index_document() -> dict[str, Any]:
    return {
        "schema": CLAIM_SCHEMA,
        "candidate": {
            "artifact": CANDIDATE,
            "short": SHORT,
            "source_commit": SOURCE,
            "source_tree": SOURCE_TREE,
            "build_id": BUILD_ID,
        },
        "status_vocabulary": STATUS_VOCABULARY,
        "claims": CLAIMS,
        "outstanding_obligations": OBLIGATIONS,
        "counts": {
            "claims": len(CLAIMS),
            "verified": sum(1 for claim in CLAIMS if claim["verification"].startswith("VERIFIED")),
            "outstanding_obligations": len(OBLIGATIONS),
        },
        "stage_order": STAGE_ORDER,
    }


def build_output(selected: list[str], stage_results: list[dict[str, Any]]) -> dict[str, Any]:
    claims_by_id = {claim["id"]: claim for claim in CLAIMS}
    verified_ids: list[str] = []
    assessed_obligations: set[str] = set()
    for result in stage_results:
        for claim_id in result.get("verified_claims", []):
            if claim_id not in verified_ids:
                verified_ids.append(claim_id)
        for obligation_id in result.get("outstanding_obligations", []):
            assessed_obligations.add(obligation_id)

    verified = []
    for claim_id in verified_ids:
        claim = dict(claims_by_id[claim_id])
        claim["basis"] = (
            "EXECUTED_NOW" if claim["verification"] == "VERIFIED_EXECUTED" else "RECORD_CHECKED"
        )
        verified.append(claim)

    outstanding = []
    for obligation in OBLIGATIONS:
        item = dict(obligation)
        item["assessed_by_this_run"] = obligation["id"] in assessed_obligations
        outstanding.append(item)

    not_assessed = [claim["id"] for claim in CLAIMS if claim["id"] not in verified_ids]
    statuses = [result["status"] for result in stage_results]
    summary = {
        "stages_selected": len(selected),
        "stages_pass": statuses.count("PASS"),
        "stages_record_verified": statuses.count("RECORD_VERIFIED"),
        "stages_partial": statuses.count("PARTIAL"),
        "stages_fail": statuses.count("FAIL"),
        "stages_not_run": statuses.count("NOT_RUN"),
        "stages_unavailable": statuses.count("UNAVAILABLE"),
        "verified_claims": len(verified),
        "outstanding_obligations": len(outstanding),
        "candidate_safe_compatible": False,
    }
    return {
        "schema": SCHEMA,
        "candidate": {
            "artifact": CANDIDATE,
            "short": SHORT,
            "source_commit": SOURCE,
            "source_tree": SOURCE_TREE,
            "build_id": BUILD_ID,
            "subject": "P-256 ECDSA signing chain (specification -> source -> instruction extents -> runtime measurements -> adjudication)",
        },
        "mode": "audit",
        "repository_head": repository_head(),
        "claims_index": {
            "path": CLAIMS_PATH,
            "schema": CLAIM_SCHEMA,
            "claims": len(CLAIMS),
            "obligations": len(OBLIGATIONS),
        },
        "stages": stage_results,
        "verified_claims": verified,
        "outstanding_obligations": outstanding,
        "not_assessed_claims": not_assessed,
        "summary": summary,
    }


def render_human(document: dict[str, Any]) -> str:
    lines = [
        "P-256 signing reproduction — candidate "
        + document["candidate"]["short"]
        + " (source "
        + document["candidate"]["source_commit"][:8]
        + "; repo HEAD "
        + str(document.get("repository_head"))
        + ")"
    ]
    lines.append("")
    for stage in document["stages"]:
        executed = "executed" if stage["executed"] else "record"
        note = stage.get("reason") or ""
        lines.append(f"{stage['id']:<18} {stage['status']:<16} {executed:<9} {note}".rstrip())
    lines.append("")
    lines.append(
        "verified claims: "
        + str(len(document["verified_claims"]))
        + " ["
        + ", ".join(claim["id"] for claim in document["verified_claims"])
        + "]"
    )
    lines.append(
        "outstanding obligations: "
        + str(len(document["outstanding_obligations"]))
        + " ["
        + ", ".join(obligation["id"] for obligation in document["outstanding_obligations"])
        + "]"
    )
    lines.append(
        "not assessed by this run: "
        + str(len(document["not_assessed_claims"]))
        + " ["
        + ", ".join(document["not_assessed_claims"])
        + "]"
    )
    lines.append("")
    lines.append(
        "candidate SAFE_COMPATIBLE: "
        + str(document["summary"]["candidate_safe_compatible"]).lower()
    )
    return "\n".join(lines)


def render_claims_human(document: dict[str, Any]) -> str:
    lines = [
        f"claim index: {document['counts']['claims']} claims, "
        f"{document['counts']['outstanding_obligations']} outstanding obligations"
    ]
    for claim in document["claims"]:
        lines.append(f"  {claim['id']}  {claim['verification']:<20} {claim['stage']:<16} {claim['assertion'][:96]}")
    lines.append("")
    for obligation in document["outstanding_obligations"]:
        lines.append(f"  {obligation['id']}  {obligation['state']:<10} {obligation['stage']:<16} {obligation['obligation'][:96]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="list the independently invocable stages")
    list_parser.add_argument("--json", action="store_true")

    claims_parser = subparsers.add_parser("claims", help="print or write the claim index")
    claims_parser.add_argument("--json", action="store_true")
    claims_parser.add_argument("--write", action="store_true")

    run_parser = subparsers.add_parser("run", help="run one or more stages")
    run_parser.add_argument("stages", nargs="*")
    run_parser.add_argument("--all", action="store_true", help="run every stage in order")
    run_parser.add_argument("--json", action="store_true", help="emit the machine-readable document")
    run_parser.add_argument("--out", type=Path, help="also write the machine-readable document here")

    args = parser.parse_args(argv)

    if args.command == "list":
        rows = [
            {
                "id": stage_id,
                **STAGE_META[stage_id],
                "verified_claims": [claim["id"] for claim in CLAIMS if claim["stage"] == stage_id],
                "outstanding_obligations": [
                    obligation["id"] for obligation in OBLIGATIONS if obligation["stage"] == stage_id
                ],
            }
            for stage_id in STAGE_ORDER
        ]
        if args.json:
            print(json.dumps({"schema": SCHEMA, "stages": rows}, indent=2, sort_keys=True))
        else:
            for row in rows:
                print(f"{row['id']:<18} {row['mode']:<8} {row['title']}")
        return 0

    if args.command == "claims":
        document = claims_index_document()
        if args.write:
            destination = p(CLAIMS_PATH)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            print(
                f"wrote {CLAIMS_PATH}: {len(CLAIMS)} claims, "
                f"{len(OBLIGATIONS)} outstanding obligations"
            )
        elif args.json:
            print(json.dumps(document, indent=2, sort_keys=True))
        else:
            print(render_claims_human(document))
        return 0

    unknown = [stage for stage in args.stages if stage not in STAGE_ORDER]
    if unknown:
        parser.error("unknown stage(s): " + ", ".join(unknown))
    if not args.stages and not args.all:
        parser.error("run needs at least one stage or --all")

    selected = STAGE_ORDER if args.all else list(dict.fromkeys(args.stages))
    results = [STAGE_HANDLERS[stage_id]() for stage_id in selected]
    document = build_output(selected, results)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(document, indent=2, sort_keys=True))
    else:
        print(render_human(document))

    statuses = [result["status"] for result in results]
    if "FAIL" in statuses:
        return 1
    if any(status in {"PARTIAL", "NOT_RUN", "UNAVAILABLE"} for status in statuses):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
