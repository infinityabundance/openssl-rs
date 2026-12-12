#!/usr/bin/env python3
"""openssl-rs -- Phase 17 downstream: aggregate the per-program records into the corpus.

Pure and deterministic: it reads `courts/phase17/downstream/<program>/result.json` (the
measured records the driver writes) and emits `forensics/atlas/downstream-corpus.json`.
It does not run any harness and does not touch the network, so `evidence_determinism.py`
can re-run it on any machine. The `RT-DOWNSTREAM-CORPUS` court then validates the corpus
(required fields, `functional`, candidate freshness, and that each corpus record still
equals its per-program `result.json`).

Usage: python3 lib/build_corpus.py [--out forensics/atlas/downstream-corpus.json]
       python3 lib/build_corpus.py --candidate-prefix <install-prefix> [...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# `record.py` is a sibling module; re-using its identity resolver keeps one
# implementation of "what pair did we measure".
sys.path.insert(0, str(Path(__file__).resolve().parent))
import record as downstream_record  # noqa: E402

PROGRAMS = ["curl", "git", "haproxy", "nginx", "openssh", "python"]
SCHEMA = "openssl-rs/downstream-corpus/v1"


def repo_root() -> Path:
    return Path(__file__).resolve().parents[4]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="forensics/atlas/downstream-corpus.json")
    ap.add_argument(
        "--candidate-prefix", default=None,
        help="Record this install prefix's measured candidate identity (libcrypto "
             "digest + source commit) in the corpus. Omit for byte-identical output.")
    args = ap.parse_args(argv)

    root = repo_root()
    down = root / "courts" / "phase17" / "downstream"
    records = []
    for p in PROGRAMS:
        f = down / p / "result.json"
        if not f.is_file():
            raise SystemExit(f"build_corpus: {f} is absent; run courts/phase17/downstream/run_all.sh")
        records.append(json.loads(f.read_text(encoding="utf-8")))

    identity = (downstream_record.candidate_identity(args.candidate_prefix)
                if args.candidate_prefix else None)
    if identity:
        for r in records:
            got = r.get("candidate_libcrypto_sha256")
            if got and got != identity["candidate_libcrypto_sha256"]:
                raise SystemExit(
                    f"build_corpus: {r.get('program')} records libcrypto {got} but "
                    f"--candidate-prefix {args.candidate_prefix!r} has "
                    f"{identity['candidate_libcrypto_sha256']}")
    elif any(r.get("candidate_libcrypto_sha256") for r in records):
        raise SystemExit(
            "build_corpus: records carry a measured candidate identity; re-run with "
            "--candidate-prefix so the corpus names the pair that was measured")

    body = {"schema": SCHEMA, "programs": records}
    if identity:
        body["candidate_identity"] = {
            "prefix": identity["candidate_prefix"],
            "libcrypto_sha256": identity["candidate_libcrypto_sha256"],
            "source_commit": identity["candidate_source_commit"],
            "source": identity["candidate_identity_source"],
        }
    out = root / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[build-corpus] {len(records)} record(s) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
