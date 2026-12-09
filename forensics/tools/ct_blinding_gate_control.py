#!/usr/bin/env python3
"""Negative control for the ``rsa-crt-blind`` / ``rsa-crt-dec-blind`` entries.

The release gate now runs RSA with blinding on, so the unblinding multiply is
inside the measured path.  This control proves those entries can fail: it runs
the **same driver, fixture and valgrind invocation** against a preserved
pre-fix libcrypto whose ``BN_BLINDING_invert_ex`` still reached the
variable-time ``BN_mod_mul_montgomery`` (``store`` -> ``limbs::normalise``),
and shows that:

  * ``crt_blind`` reports 5 contexts and ``crt_dec_blind`` 2 (the fixed
    candidate reports 4 and 1);
  * exactly one extra context per mode has top frame
    ``BN_mod_mul_montgomery``;
  * when every *other* pre-fix context is witnessed (control-only witnesses
    derived from this run), the gate's own classifier leaves that one context
    UNCLASSIFIED, so the entry's verdict is UNCLASSIFIED/exit 3 -- it does not
    pass silently.

This is a separate, explicitly-invoked control.  It is not part of a normal
gate run and it does not make ``ct_release_gate.py`` require a second DSO.

Usage (inside the timing-tools court)::

    python3 forensics/tools/ct_blinding_gate_control.py \
        --pre-fix-dso court/ctrsa-work/before/libcrypto.so.3 \
        --json evidence/release-0.0.59/gate-blinding/control/control.json

Exit 0 when the control fires as described; 1 when it does not; 2 on a
missing/incorrect pre-fix artefact or tooling failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import ct_release_gate as gate  # noqa: E402
import ct_witness_record as record  # noqa: E402

PRE_FIX_SHA256 = (
    "0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d"
)
# mode -> (pre-fix contexts, fixed-candidate contexts)
MODES = {"crt_blind": (5, 4), "crt_dec_blind": (2, 1)}
NORMALISE = "BN_mod_mul_montgomery"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(frames, stdout: Path, dso: Path, exe: Path):
    dso_base, exe_base = gate.load_bases(stdout)
    if dso_base is None or exe_base is None:
        raise SystemExit(f"missing load base in {stdout}")
    dso_layout = gate.image_layout(str(dso))
    exe_layout = gate.image_layout(str(exe))
    rel = gate.normalise_context(frames, dso_base, exe_base,
                                 dso_layout, exe_layout)
    if rel is None:
        raise SystemExit(f"frame outside the DSO/driver: {frames[0].text}")
    return rel


def control_witnesses(frames, stdout: Path, dso: Path, exe: Path,
                      digest: str):
    """One control-only witness per attributable pre-fix context."""
    rel = relative(frames, stdout, dso, exe)
    top = rel[0]
    if NORMALISE in top.text:
        return None
    entry = None
    for frame in rel:
        for pattern, category, attribution in gate.SYMBOL_REGISTRY["rsa_blind"]:
            if re.search(pattern, frame.text):
                entry = (category, attribution)
                break
        if entry is not None:
            break
    if entry is None:
        raise SystemExit(f"unattributable pre-fix context: {top.text}")
    category, attribution = entry
    callers = tuple(
        (record.symbol_pattern(f.text), f.image, f.addr, f.addr, f.section)
        for f in rel[1:]
    )
    return gate.Witness(digest, "rsa_blind", record.symbol_pattern(top.text),
                        category, attribution, top.addr, top.addr, callers,
                        segment=top.section)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--pre-fix-dso",
                   default="court/ctrsa-work/before/libcrypto.so.3")
    p.add_argument("--pre-fix-sha256", default=PRE_FIX_SHA256)
    p.add_argument("--include", default=str(gate.DEFAULT_INCLUDE))
    p.add_argument("--workdir", default="court/tmp/ct-blinding-control")
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--json", default=None)
    args = p.parse_args()

    dso = Path(args.pre_fix_dso).resolve()
    if not dso.is_file():
        print(f"REFUSED: pre-fix DSO not found: {dso}", file=sys.stderr)
        return 2
    if sha256_file(dso) != args.pre_fix_sha256:
        print(f"REFUSED: {dso} is not {args.pre_fix_sha256}", file=sys.stderr)
        return 2

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    libdir = workdir / "lib"
    libdir.mkdir(exist_ok=True)
    link = libdir / "libcrypto.so.3"
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(dso)
    binary = workdir / "ct_rsa"
    gate.compile_driver(gate.CT_RSA, binary, Path(args.include), libdir, [])
    gate.check_link(binary, libdir, dso)

    results = {}
    fired = True
    for mode, (expected, fixed) in MODES.items():
        log = workdir / f"{mode}.log"
        stdout = workdir / f"{mode}.stdout"
        gate.run_valgrind(binary, [mode, str(gate.RSA_FIXTURE)], libdir,
                          log, stdout, args.timeout)
        gate.expect_marker(stdout, rf"^ctrsa\.{mode}\.returned=1$", mode)
        errors, contexts = gate.parse_summary(log)
        tops = list(gate.top_frames(log))

        accepted = []
        normal = []
        for frames in gate.iter_contexts_addressed(log):
            witness = control_witnesses(frames, stdout, dso, binary,
                                        args.pre_fix_sha256)
            if witness is None:
                normal.append(frames[0].text)
            else:
                accepted.append(witness)

        dso_base, exe_base = gate.load_bases(stdout)
        row = gate.Row("entry", f"rsa-{mode.replace('_', '-')}", "ct_rsa",
                       mode, "control", profile="rsa_blind")
        row.measure(log, dso_sha256=args.pre_fix_sha256,
                    witnesses=tuple(accepted), dso_base=dso_base,
                    exe_base=exe_base, dso_path=dso, exe_path=binary)

        normalise_seen = sum(1 for t in tops if NORMALISE in t)
        if row.carrier > 0:
            verdict = "CARRIER"
        elif row.recomb > 0:
            verdict = "RECOMB"
        elif row.unclassified:
            verdict = "UNCLASSIFIED"
        else:
            verdict = "PASS"

        ok = (
            contexts == expected
            and normalise_seen == 1
            and len(accepted) == fixed
            and row.carrier == 0
            and row.recomb == 0
            and len(row.unclassified) == 1
            and NORMALISE in row.unclassified[0]
            and verdict == "UNCLASSIFIED"
        )
        fired = fired and ok
        results[mode] = {
            "contexts": contexts,
            "expected_contexts": expected,
            "fixed_candidate_contexts": fixed,
            "top_frames": tops,
            "normalise_top_contexts": normalise_seen,
            "control_witnesses": len(accepted),
            "classified": dict(row.classified),
            "unclassified": list(row.unclassified),
            "verdict": verdict,
            "fires": ok,
        }
        print(f"{mode}: contexts={contexts} (expected {expected}), "
              f"normalise_top={normalise_seen}, "
              f"control_witnesses={len(accepted)} (fixed {fixed}), "
              f"unclassified={row.unclassified}, verdict={verdict} "
              f"-> {'FIRED' if ok else 'FAIL'}")

    payload = {
        "control": "rsa-crt-blind/rsa-crt-dec-blind variable-time normalise",
        "pre_fix_dso": str(dso),
        "pre_fix_sha256": args.pre_fix_sha256,
        "fixture_sha256": sha256_file(gate.RSA_FIXTURE),
        "modes": results,
        "fired": fired,
    }
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n")
    print("control FIRED" if fired else "control DID NOT FIRE")
    return 0 if fired else 1


if __name__ == "__main__":
    raise SystemExit(main())
