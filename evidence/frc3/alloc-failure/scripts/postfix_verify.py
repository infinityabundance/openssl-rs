#!/usr/bin/env python3
"""Post-fix verification for the allocation-failure batch.

Re-runs, against the post-fix DSO only:

  * the raw `LD_PRELOAD` axis for every failure index of `sign`,
    `sign_setup` and `sign_buf` (no valgrind), symbolising each failing
    request's caller and backtrace against the matching unstripped DSO;
  * the seam axis at the seven coordinates the differential found shared with
    the authority, to show the already-matching codes/order did not move;
  * the per-call key-setup leak probe under valgrind (n = 1 and n = 3).

It does not rewrite `sweep.json`, the harness, or any existing raw row. It
writes `evidence/frc3/alloc-failure/postfix/postfix-sweep.json` and prints a
summary.

Run inside the court:

  bash docker/openssl-rs-court.sh exec python3 \
    evidence/frc3/alloc-failure/scripts/postfix_verify.py
"""
import json
import os
import re
import subprocess

ROOT = "/work"
OUT = os.path.join(ROOT, "evidence/frc3/alloc-failure")
BUILD = os.path.join(OUT, "build")
POST = os.path.join(ROOT, "court/frc4/postfix")
POST_LIB = os.path.join(POST, "lib")
POST_UNSTRIPPED = os.path.join(POST, "candidate/libcrypto.so.3")
AUTH_LIB = os.path.join(
    ROOT, "forensics/authorities/prefix/openssl-3.6.4-production/lib")
AUTH_UNSTRIPPED = os.path.join(
    ROOT, "forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3")
DEST = os.path.join(OUT, "postfix")
os.makedirs(DEST, exist_ok=True)

FAIL_RE = re.compile(r"allocprobe-fail size=(\d+) caller=0x([0-9a-f]+)")
BT_RE = re.compile(r"allocprobe-bt (\d+) 0x([0-9a-f]+)")
LOST_RE = re.compile(r"definitely lost:\s*([\d,]+)\s*bytes")
INDIRECT_RE = re.compile(r"indirectly lost:\s*([\d,]+)\s*bytes")

CACHE = {}


def sym(dso, off):
    key = (dso, off)
    if key in CACHE:
        return CACHE[key]
    proc = subprocess.run(
        ["addr2line", "-e", dso, "-f", "-C", "-i", "0x%x" % off],
        capture_output=True, text=True)
    lines = [l for l in proc.stdout.splitlines() if l.strip()]
    out = {"returncode": proc.returncode}
    if len(lines) >= 2:
        out["function"] = lines[0]
        out["location"] = lines[1]
    CACHE[key] = out
    return out


def parse(stdout):
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    ident = [r for r in rows if r.get("kind") == "identity"]
    runs = [r for r in rows if r.get("kind") == "run"]
    counts = [r for r in rows if r.get("kind") == "count"]
    return ident, runs, counts


def run(binary, lib, op, mode, fail, repeat=0, preload=True):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C.UTF-8",
        "LD_LIBRARY_PATH": lib,
    }
    if preload:
        env["LD_PRELOAD"] = os.path.join(BUILD, "alloc_preload.so")
    argv = [binary, "--op", op, "--mode", mode, "--fail", str(fail),
            "--repeat", str(repeat)]
    return subprocess.run(argv, env=env, capture_output=True, text=True,
                          timeout=900)


def raw_row(stderr, ident):
    m = FAIL_RE.search(stderr)
    row = {}
    if m is not None:
        row["failed_size"] = int(m.group(1))
        base = ident.get("lib_base")
        if isinstance(base, int):
            row["failed_caller_offset"] = int(m.group(2), 16) - base
    if isinstance(ident.get("lib_base"), int):
        offs = []
        for bm in BT_RE.finditer(stderr):
            offs.append(int(bm.group(2), 16) - ident["lib_base"])
        row["failed_backtrace_offsets"] = offs
    return row


def sweep_preload(op):
    binary = os.path.join(BUILD, "alloc_failure.C")
    p = run(binary, POST_LIB, op, "preload", 0)
    ident, runs, counts = parse(p.stdout)
    if not runs:
        raise SystemExit("baseline failed for %s: %s / %s"
                         % (op, p.stdout[-400:], p.stderr[-400:]))
    checks = [parse(run(binary, POST_LIB, op, "preload", 0).stdout)[1][0]
              ["calls"] for _ in range(3)]
    n = runs[0]["calls"]
    stable = len(set(checks)) == 1 and checks[0] == n
    rows = []
    for i in range(1, n + 2):
        p = run(binary, POST_LIB, op, "preload", i)
        ident, runs, _ = parse(p.stdout)
        if runs:
            row = dict(runs[0])
            row["process_status"] = "ok"
        else:
            row = {"fail_index": i, "process_status": "no-run-line"}
        row["fail_index"] = i
        row["process_returncode"] = p.returncode
        row.update(raw_row(p.stderr, ident[0] if ident else {}))
        if "failed_caller_offset" in row:
            row["failed_caller_symbol"] = sym(
                POST_UNSTRIPPED, row["failed_caller_offset"])
        bt = []
        for off in row.get("failed_backtrace_offsets", []):
            bt.append(sym(POST_UNSTRIPPED, off))
        row["failed_backtrace_symbols"] = bt
        rows.append(row)
    return {
        "op": op,
        "n_allocations": n,
        "count_stable": stable,
        "count_checks": checks,
        "rows": rows,
    }


def seam_check():
    """The seven shared coordinates: compare A and post-fix C codes/order."""
    a = os.path.join(BUILD, "alloc_failure.A")
    c = os.path.join(BUILD, "alloc_failure.C")
    pairs = [
        ("sign", 1, 1), ("sign", 10, 2), ("sign", 17, 3),
        ("sign", 18, 4), ("sign", 19, 5),
        ("sign_setup", 5, 1), ("sign_setup", 12, 2),
    ]
    out = []
    for op, ai, ci in pairs:
        pa = parse(run(a, AUTH_LIB, op, "install", ai, preload=False).stdout)[1]
        pc = parse(run(c, POST_LIB, op, "install", ci, preload=False).stdout)[1]
        if not pa or not pc:
            out.append({"op": op, "a_index": ai, "c_index": ci,
                        "status": "missing-run"})
            continue
        ea = [e["code"] for e in pa[0].get("errors", [])]
        ec = [e["code"] for e in pc[0].get("errors", [])]
        out.append({
            "op": op, "a_index": ai, "c_index": ci,
            "a_ret_nonnull": pa[0].get("ret_nonnull"),
            "a_ret_int": pa[0].get("ret_int"),
            "c_ret_nonnull": pc[0].get("ret_nonnull"),
            "c_ret_int": pc[0].get("ret_int"),
            "a_codes": ea, "c_codes": ec,
            "same": ea == ec and pa[0].get("ret_nonnull") == pc[0].get(
                "ret_nonnull") and pa[0].get("ret_int") == pc[0].get(
                    "ret_int"),
        })
    return out


def leak_probe():
    binary = os.path.join(BUILD, "leak_probe.C")
    vdir = os.path.join(DEST, "valgrind")
    os.makedirs(vdir, exist_ok=True)
    out = {}
    for n in (1, 3):
        log = os.path.join(vdir, "postfix.n%d.log" % n)
        # leak_probe.c takes the count as argv[1]; run() passes it as the
        # value after --leak-probe-n only in the valgrind branch, so build the
        # command directly.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LC_ALL": "C.UTF-8", "LD_LIBRARY_PATH": POST_LIB}
        argv = ["valgrind", "--leak-check=full",
                "--show-leak-kinds=definite,indirect",
                "--errors-for-leak-kinds=definite", "--num-callers=25",
                "--error-exitcode=99", "--log-file=" + log,
                binary, str(n)]
        p = subprocess.run(argv, env=env, capture_output=True, text=True,
                           timeout=900)
        text = open(log).read()
        lm = LOST_RE.search(text)
        im = INDIRECT_RE.search(text)
        out["n%d" % n] = {
            "returncode": p.returncode,
            "definitely_lost": int(lm.group(1).replace(",", "")) if lm else None,
            "indirectly_lost": int(im.group(1).replace(",", "")) if im else None,
        }
    return out


def summarize(result):
    print("== post-fix DSO ==")
    print(json.dumps(result["identity"], indent=1))
    for sw in result["preload"]:
        rows = sw["rows"]
        aborts = [r for r in rows if r["process_status"] != "ok"]
        print("\n== %s raw axis: n=%d stable=%s aborts=%d =="
              % (sw["op"], sw["n_allocations"], sw["count_stable"],
                 len(aborts)))
        for r in rows:
            errs = [e.get("code") for e in r.get("errors", [])]
            fn = (r.get("failed_caller_symbol") or {}).get("function", "?")
            loc = (r.get("failed_caller_symbol") or {}).get("location", "?")
            print("i=%-2d status=%-10s size=%-4s ret=(%d,%d) err=%s  %s %s"
                  % (r["fail_index"], r["process_status"],
                     r.get("failed_size"), r.get("ret_nonnull", -1),
                     r.get("ret_int", -9), errs, fn, loc))
    print("\n== seam regression ==")
    for s in result["seam"]:
        print(json.dumps(s))
    print("\n== leak probe (postfix) ==")
    print(json.dumps(result["leak"], indent=1))


def main():
    ident_probe = run(os.path.join(BUILD, "alloc_failure.C"), POST_LIB,
                      "sign", "preload", 0)
    ident = parse(ident_probe.stdout)[0][0]
    lib_sha = subprocess.run(["sha256sum", ident["library"]],
                             capture_output=True, text=True).stdout.split()[0]
    result = {
        "schema": "openssl-rs/frc3/alloc-failure-postfix/v1",
        "identity": {
            "library": ident["library"],
            "sha256": lib_sha,
            "unstripped": POST_UNSTRIPPED,
            "source_head": subprocess.run(
                ["git", "-C", ROOT, "rev-parse", "HEAD"],
                capture_output=True, text=True).stdout.strip(),
        },
        "preload": [sweep_preload(op) for op in
                    ("sign", "sign_setup", "sign_buf")],
        "seam": seam_check(),
        "leak": leak_probe(),
    }
    with open(os.path.join(DEST, "postfix-sweep.json"), "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    summarize(result)


if __name__ == "__main__":
    main()
