#!/usr/bin/env python3
"""Bounded allocation-failure differential for candidate 8f61f271.

Re-measurement of the `allocation_serialization` population against the NEW
candidate, reusing the committed harness and driver functions from
`evidence/frc3/alloc-failure/scripts/sweep.py` (it does not modify them).

Scope of this run, stated so it is not mistaken for the full campaign row:
  * install mode only (OpenSSL allocation-hook seam), ops `sign` and `sign_buf`;
  * one process per injected failure index, indices 1..N+1 (N+1 is the
    no-failure control);
  * NO valgrind leak-check: the minimal court image (`openssl-rs-court:1`) has
    no valgrind. Leak signal here is the harness's in-process live-block delta
    (live_after - live_warm) versus the N+1 control, not valgrind's
    definitely-lost-bytes. Valgrind leak-check remains NOT_RUN with the
    tools-image court as its gate.

Runs inside the court:
  bash docker/openssl-rs-court.sh exec python3 \
    evidence/candidate/8f61f271/remeasure/alloc_diff_driver.py
"""
import importlib.util
import json
import os
import subprocess
from pathlib import Path

ROOT = "/work"
SWEEP = ROOT + "/evidence/frc3/alloc-failure/scripts/sweep.py"
spec = importlib.util.spec_from_file_location("frc3sweep", SWEEP)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

OUT = ROOT + "/evidence/candidate/8f61f271/remeasure/alloc-failure"
BUILD = ROOT + "/court/freeze-f9c7/alloc-diff/build"
AUTH = ROOT + "/forensics/authorities/prefix/openssl-3.6.4-production"
CAND = ROOT + "/artifacts/install-8f61f271-2829b9f4"
HARNESS = ROOT + "/evidence/frc3/alloc-failure/harness/alloc_failure.c"
PRELOAD = ROOT + "/evidence/frc3/alloc-failure/harness/alloc_preload.c"

mod.OUT = OUT
mod.BUILD = BUILD
mod.SUBJECTS = {
    "A": {"lib": AUTH + "/lib",
          "sha256": "611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2",
          "build_id": "5b4871ce9d78edeafc96f143d7d6697d943ad804",
          "label": "upstream OpenSSL 3.6.4 (authority)"},
    "D": {"lib": CAND + "/lib",
          "sha256": "8f61f271f14845b717dbff83a938e1d06c092022c7f139546e7e4425c881a89f",
          "build_id": "bf7e87b45867af30ce151515e88cd6b005005892",
          "label": "candidate 8f61f271 (stripped deployment DSO)"},
}
OPS = ["sign", "sign_buf"]
KEYS = ["ret_nonnull", "ret_int", "siglen", "err_count", "buf_changed",
        "r_null", "s_null", "kinv_null", "rp_null"]

os.makedirs(BUILD, exist_ok=True)
os.makedirs(OUT, exist_ok=True)

CFLAGS = ["-O2", "-g", "-fno-strict-aliasing", "-Wall", "-Wextra",
          "-Wno-deprecated-declarations"]


def cc(argv):
    subprocess.run(argv, check=True)


cc(["cc"] + CFLAGS + ["-I", AUTH + "/include", "-o", BUILD + "/alloc_failure.A",
    HARNESS, "-L", AUTH + "/lib", "-l:libcrypto.so.3", "-ldl", "-lpthread", "-lm"])
cc(["cc"] + CFLAGS + ["-I", CAND + "/include", "-o", BUILD + "/alloc_failure.D",
    HARNESS, "-L", CAND + "/lib", "-l:libcrypto.so.3", "-ldl", "-lpthread", "-lm"])
cc(["cc", "-O2", "-fPIC", "-shared", "-o", BUILD + "/alloc_preload.so",
    PRELOAD, "-ldl"])

summary = {
    "schema": "openssl-rs/candidate/alloc-failure-differential/v1",
    "candidate": "8f61f271",
    "candidate_dso_sha256": mod.SUBJECTS["D"]["sha256"],
    "mode": "install (no valgrind: minimal court image lacks it)",
    "ops": OPS,
    "subjects": {k: {kk: vv for kk, vv in v.items()} for k, v in mod.SUBJECTS.items()},
    "ops_results": {},
}

for op in OPS:
    res = {}
    for s in ("A", "D"):
        b = mod.baseline(s, op, "install")
        rows = []
        for i in range(1, b["n_allocations"] + 2):
            p, parsed = mod.run_harness(s, op, "install", fail_index=i)
            runs = mod.pick(parsed, "run")
            ids = mod.pick(parsed, "identity")
            row = dict(runs[0]) if runs else {"kind": "run"}
            rc = p.returncode
            row.update({
                "subject": s, "op": op, "mode": "install", "fail_index": i,
                "process_returncode": rc,
                "process_status": ("signal-%d" % -rc if rc < 0
                                   else ("exit-%d" % rc if rc else "ok")),
            })
            if ids:
                row["live_warm"] = ids[0].get("live_warm")
            if isinstance(row.get("live_after"), int) and isinstance(row.get("live_warm"), int):
                row["live_delta"] = row["live_after"] - row["live_warm"]
            rows.append(row)
        ctrl = next((r for r in rows if r["fail_index"] == b["n_allocations"] + 1), None)
        for r in rows:
            if ctrl and isinstance(r.get("live_after"), int) and isinstance(ctrl.get("live_after"), int):
                r["live_delta_vs_control"] = r["live_after"] - ctrl["live_after"]
            r["matches_control_outcome"] = (
                all(r.get(k) == ctrl.get(k) for k in KEYS) if ctrl else None)
        rdir = os.path.join(OUT, "raw", s)
        os.makedirs(rdir, exist_ok=True)
        with open(os.path.join(rdir, "%s.install.sweep.jsonl" % op), "w") as f:
            for r in rows:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        res[s] = {
            "n_allocations": b["n_allocations"],
            "count_stable": b["count_stable"],
            "counts": b["counts"],
            "live_warm": b["live_warm"],
            "abnormal": [r["fail_index"] for r in rows
                         if r["process_status"].startswith(("signal-", "exit-"))],
            "positive_live_delta": [r["fail_index"] for r in rows
                                    if isinstance(r.get("live_delta_vs_control"), int)
                                    and r["live_delta_vs_control"] > 0],
            "rows": rows,
        }
    # Compare the two subjects only over indices both sweeps actually cover; the
    # seam allocation counts differ (candidate's Rust interior owns most blocks),
    # so this is a semantics comparison on common indices, not a 1:1 sequence.
    n_common = min(res["A"]["n_allocations"], res["D"]["n_allocations"])
    diffs = []
    for i in range(1, n_common + 2):
        a = next((r for r in res["A"]["rows"] if r["fail_index"] == i), None)
        d = next((r for r in res["D"]["rows"] if r["fail_index"] == i), None)
        if not a or not d:
            continue
        differing = {k: [a.get(k), d.get(k)] for k in KEYS if a.get(k) != d.get(k)}
        if differing:
            diffs.append({"fail_index": i, "differing": differing})
    res["common_indices"] = n_common + 1
    res["divergences_on_common_indices"] = diffs
    summary["ops_results"][op] = res

Path(OUT + "/summary.json").write_text(json.dumps(summary, indent=1) + "\n")

for op, r in summary["ops_results"].items():
    print("%s: A n=%d counts=%s | D n=%d counts=%s | D abnormal=%s positive_live=%s"
          % (op, r["A"]["n_allocations"], r["A"]["counts"],
             r["D"]["n_allocations"], r["D"]["counts"],
             r["D"]["abnormal"], r["D"]["positive_live_delta"]))
    print("   A-vs-D divergences on %d common indices: %d"
          % (r["common_indices"], len(r["divergences_on_common_indices"])))
