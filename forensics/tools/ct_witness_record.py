#!/usr/bin/env python3
"""Record ``ct_release_gate`` witnesses from a retained, measured run.

This tool does **not** accept anything.  It reads a retained run directory
(``report.json`` plus ``logs/``), derives one `Witness` per non-carrier,
non-recombination context using the gate's symbol catalogue, and prints the
result as JSON and as a Python literal for ``WITNESSES`` in
``ct_release_gate.py``.

Acceptance remains in the gate: a witness is only used when the run's
``libcrypto`` digest equals the witness's ``dso_sha256``, the instruction's
load-image-relative offset is inside the recorded range (and its section
matches), and the recorded caller frames match.  The recorder reads the load
bases each driver printed (``*.base=`` / ``*.exe_base=``) and refuses a frame
outside the candidate DSO and the driver executable rather than guessing a
base; a missing base is refused.

When the attributed function is inlined, the top frame is an inlined marker
(``UnknownInlinedFun (…/macros.rs:407)``, ``padded_bytes (bignum.rs:1888)``, …)
with no registry symbol of its own.  Such a context is recorded as an
``inline_top`` witness: the exact marker text, the same single-instruction
extent, and the full same-address inline prefix plus outer caller chain.  The
category still comes from the first registry symbol in the chain, which must
share the top instruction address; an outer caller is refused rather than
attributed.

Usage:
    python3 forensics/tools/ct_witness_record.py \
        --run forensics/ct-release-gate/runs/<identity> [--run ...] \
        [--out witnesses.json] [--python]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import ct_release_gate as gate  # noqa: E402


def symbol_pattern(text: str) -> str:
    """A regex that matches the symbol part of a valgrind frame, not its path."""
    symbol = text.split(" (", 1)[0].strip()
    return r"\b" + re.escape(symbol) + r"\b"


def frame_pattern(text: str) -> str:
    """A path-independent regex for one frame, preserving inline provenance.

    A real frame is ``symbol (in /path/to/dso)``; its path is stripped so the
    same DSO copied elsewhere still matches.  An inlined frame is
    ``symbol (file:line)`` -- there is no ``(in ...)`` -- so the whole text is
    kept.  Keeping ``file:line`` is what makes an inlined marker a marker (it
    distinguishes ``macros.rs:315`` from ``macros.rs:407``) instead of a bare
    symbol, and exact escaping keeps generic symbols such as
    ``call_once<..., BN_bn2binpad::{closure_env#0}>`` matchable.
    """
    m = re.search(r" \(in [^)]*\)$", text)
    stem = text[:m.start()] if m else text
    return re.escape(stem)


def row_digest(row: dict, subject: str, canary: str) -> str:
    return canary if row["name"].startswith("control-canary") else subject


def row_stdout(run: Path, row: dict) -> Path:
    """The retained or scratch stdout file for one row."""
    candidates = []
    if row.get("stdout"):
        candidates.append(Path(row["stdout"]))
        candidates.append(run / row["stdout"])
    candidates.append(run / "logs" / f"{row['name']}.stdout")
    for path in candidates:
        if path.is_file():
            return path
    raise SystemExit(f"no stdout for {run.name}/{row['name']}")


def relative_frames(frames: list[gate.Frame], row: dict, dso_path: Path) -> list:
    """Convert one context to per-image offsets, refusing unknown images.

    The driver printed the DSO and executable load bases; the report records
    each image's load extent.  A frame outside both images is refused rather
    than recorded with a guessed base.
    """
    stdout = row_stdout(Path(row["_run"]), row)
    dso_base, exe_base = gate.load_bases(stdout)
    if dso_base is None or exe_base is None:
        raise SystemExit(
            f"{row['_run']}/{row['name']}: missing load base "
            f"(dso={dso_base!r}, exe={exe_base!r})"
        )
    dso = gate.image_layout(str(dso_path))
    dso_size = row.get("dso_image_size") or dso.size
    exe_size = row.get("exe_image_size") or 0
    if not dso_size or not exe_size:
        raise SystemExit(
            f"{row['_run']}/{row['name']}: missing image extent "
            f"(dso={dso_size}, exe={exe_size})"
        )
    exe_img = gate.ImageLayout("exe", exe_size, (("exe", 0, exe_size),))
    rel = gate.normalise_context(frames, dso_base, exe_base, dso, exe_img)
    if rel is None:
        raise SystemExit(
            f"{row['_run']}/{row['name']}: frame outside the DSO and the "
            f"driver image (top {frames[0].addr:#x} {frames[0].text})"
        )
    return rel


def witnesses_from_run(run: Path) -> list[gate.Witness]:
    report = json.loads((run / "report.json").read_text())
    subject = report["subject"]["libcrypto_sha256"]
    canary = report["canary"]["sha256"]
    subject_path = Path(report["subject"]["libcrypto"])
    canary_path = Path(report["canary"]["path"])
    found: dict[tuple, gate.Witness] = {}
    for row in report["rows"]:
        profile = row["profile"]
        digest = row_digest(row, subject, canary)
        dso_path = subject_path if digest == subject else canary_path
        row = dict(row)
        row["_run"] = str(run)
        log = run / "logs" / f"{row['name']}.log"
        if not log.is_file():
            log = Path(row.get("log", ""))
        if not log.is_file():
            continue
        for frames in gate.iter_contexts_addressed(log):
            rel = relative_frames(frames, row, dso_path)
            top = rel[0]
            texts = [f.text for f in rel]
            if gate.CARRIER_RE.search(top.text):
                continue
            if gate.is_recombination_context(top.text, texts):
                continue
            # Inlining can push a carrier or recombination frame below the top.
            # Refuse to record such a context even when the observed top is a
            # different function: no witness may be manufactured for it.
            if any(gate.CARRIER_RE.search(text) for text in texts):
                continue
            if (any(gate.RECOMB_TOP_RE.search(text) for text in texts)
                    and any(gate.RECOMB_SCOPE_RE.search(text)
                            for text in texts)):
                continue
            entry = None
            matched = None
            for index, frame in enumerate(rel):
                for pattern, category, attribution in gate.SYMBOL_REGISTRY.get(
                        profile, ()):
                    if re.search(pattern, frame.text):
                        entry = (pattern, category, attribution)
                        matched = index
                        break
                if entry is not None:
                    break
            if entry is None:
                raise SystemExit(
                    f"unattributed context in {run.name}/{row['name']}: {top.text}"
                )
            pattern, category, attribution = entry
            if matched == 0:
                # The observed top frame is the attributed symbol itself: the
                # existing witness shape (symbol + caller chain).
                callers = tuple(
                    (symbol_pattern(f.text), f.image, f.addr, f.addr,
                     f.section)
                    for f in rel[1:]
                )
                inline = False
            else:
                # The top is an inlined frame with no registry symbol of its
                # own.  It is observable only as the caller chain plus the
                # instruction extent, so record it as an inlined marker: the
                # exact top text (file:line preserved), the same offset, and
                # the full inline prefix + caller chain.  The attributed frame
                # must share the top offset -- otherwise it is an outer caller,
                # not the inlined region, and accepting it would be looser.
                if rel[matched].addr != top.addr:
                    raise SystemExit(
                        "attributed frame is not in the inlined region in "
                        f"{run.name}/{row['name']}: {top.text} -> "
                        f"{rel[matched].text}"
                    )
                pattern = frame_pattern(top.text)
                callers = tuple(
                    (frame_pattern(f.text), f.image, f.addr, f.addr,
                     f.section)
                    for f in rel[1:]
                )
                inline = True
            w = gate.Witness(digest, profile, pattern, category, attribution,
                             top.addr, top.addr, callers, inline,
                             segment=top.section)
            found.setdefault(w.key(), w)
    return list(found.values())


def python_literal(witnesses: list[gate.Witness]) -> str:
    lines = ["WITNESSES: tuple[Witness, ...] = ("]
    for w in witnesses:
        callers = ", ".join(
            (f"({c[0]!r}, {c[1]!r}, {c[2]:#x}, {c[3]:#x}, {c[4]!r})"
             if len(c) == 5 else f"({c[0]!r}, {c[1]:#x}, {c[2]:#x})")
            for c in w.callers
        )
        tail = ", inline_top=True" if w.inline_top else ""
        lines.append(
            f"    Witness({w.dso_sha256!r}, {w.profile!r}, {w.pattern!r},\n"
            f"            {w.category!r}, {w.attribution!r},\n"
            f"            {w.lo:#x}, {w.hi:#x}, ({callers},){tail},\n"
            f"            segment={w.segment!r}),"
        )
    lines.append(")")
    return "\n".join(lines)


def _delta(ours: list[dict], base: list[dict]) -> str:
    """Summarise what changed, so a reviewer reads the delta and not the table."""

    def key(w: dict) -> tuple:
        return (w["profile"], w["pattern"], w["category"])

    b = {key(w): w for w in base}
    o = {key(w): w for w in ours}
    added = [o[k] for k in o if k not in b]
    removed = [b[k] for k in b if k not in o]
    moved = 0
    chains: list[tuple[dict, dict]] = []
    for k in o:
        if k in b:
            if o[k]["instruction_range"] != b[k]["instruction_range"]:
                moved += 1
            if o[k]["caller_frames"] != b[k]["caller_frames"]:
                chains.append((b[k], o[k]))

    out = [
        f"witness delta: {len(ours)} now, {len(base)} in the baseline",
        f"  unchanged: {len(o.keys() & b.keys()) - len(chains)}",
        f"  added:     {len(added)}",
        f"  removed:   {len(removed)}",
        f"  chains:    {len(chains)} (caller chain changed -- review these)",
        f"  moved:     {moved} (address ranges shifted -- expected on a new build)",
    ]
    for w in added:
        out.append(
            f"  ADDED   {w['profile']}/{w['category']} {w['pattern']}"
            f" {w['instruction_range'][0]}..{w['instruction_range'][1]}"
        )
    for w in removed:
        out.append(f"  REMOVED {w['profile']}/{w['category']} {w['pattern']}")
    for old, new in chains:
        out.append(
            f"  CHAIN   {new['profile']}/{new['category']} {new['pattern']}"
        )
        out.append(
            "            was: " + " <- ".join(c["pattern"] for c in old["caller_frames"])
        )
        out.append(
            "            now: " + " <- ".join(c["pattern"] for c in new["caller_frames"])
        )
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--run", action="append", required=True,
                   help="retained run directory (repeatable)")
    p.add_argument("--out", default=None, help="write JSON here")
    p.add_argument("--baseline", default=None,
                   help="previous table (JSON from --out); print only the delta")
    p.add_argument("--python", action="store_true",
                   help="also print the Python table literal")
    args = p.parse_args()

    merged: dict[tuple, gate.Witness] = {}
    for run in args.run:
        for w in witnesses_from_run(Path(run)):
            merged.setdefault(w.key(), w)
    witnesses = sorted(merged.values(), key=lambda w: (
        w.dso_sha256, w.profile, w.pattern, w.lo, w.callers, w.inline_top))
    payload = [
        {
            "dso_sha256": w.dso_sha256,
            "profile": w.profile,
            "pattern": w.pattern,
            "category": w.category,
            "attribution": w.attribution,
            "inline_top": w.inline_top,
            "section": w.segment,
            "instruction_range": [f"0x{w.lo:x}", f"0x{w.hi:x}"],
            "caller_frames": [
                ({"pattern": c[0], "image": c[1],
                  "range": [f"0x{c[2]:x}", f"0x{c[3]:x}"], "section": c[4]}
                 if len(c) == 5 else
                 {"pattern": c[0],
                  "range": [f"0x{c[1]:x}", f"0x{c[2]:x}"]})
                for c in w.callers
            ],
        }
        for w in witnesses
    ]
    text = json.dumps(payload, indent=2) + "\n"
    if args.baseline:
        base = json.loads(Path(args.baseline).read_text())
        sys.stdout.write(_delta(payload, base))
    elif args.out:
        Path(args.out).write_text(text)
    else:
        sys.stdout.write(text)
    if args.out and args.baseline:
        Path(args.out).write_text(text)
    if args.python:
        sys.stderr.write(python_literal(witnesses) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
