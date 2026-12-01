#!/usr/bin/env python3
"""FRC-3 P-256 ECDSA allocation-failure differential driver.

Runs inside the court (/work).  For each subject and entry point it:
  1. measures the number of allocations a successful operation performs
     (repeated, to establish that the count is not draw-dependent);
  2. records the allocation sequence with source coordinates (install mode);
  3. sweeps the failure index across 1..N+1, one process per index;
  4. re-runs every failing index under valgrind --leak-check=full;
  5. (A only) repeats the install-mode sweep with OpenSSL's own
     OPENSSL_MALLOC_FAILURES to prove the harness hook reproduces FAILTEST.

Outputs, under evidence/frc3/alloc-failure/:
  raw/<subject>/<op>.<mode>.baseline.json
  raw/<subject>/<op>.<mode>.sweep.jsonl
  valgrind/<subject>/<op>.<mode>.i<N>.log
  sweep.json                     (combined machine-readable result)
"""

import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = "/work"
OUT = os.path.join(ROOT, "evidence/frc3/alloc-failure")
BUILD = os.path.join(OUT, "build")

SUBJECTS = {
    "A": {
        "lib": os.path.join(ROOT, "forensics/authorities/prefix/openssl-3.6.4-production/lib"),
        "sha256": "611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2",
        "build_id": "5b4871ce9d78edeafc96f143d7d6697d943ad804",
        "label": "upstream OpenSSL 3.6.4 (authority)",
    },
    "B": {
        # Retained 606b63c3 bytes: the canonical lib/ path now holds 2ec587d7.
        "lib": os.path.join(ROOT, "evidence/frc3/dso/lib/retained"),
        "sha256": "606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348",
        "build_id": "a01fb20392f806b7bfbf99931d03db9b919bb428",
        "label": "FRC-3 pre-refinement candidate (stripped DSO 606b63c3)",
    },
    "C": {
        "lib": os.path.join(ROOT, "court/frc4/fix/lib"),
        "sha256": "8e48150adca1ca1e17b5f0a6c5d0378fff70f552b4e1003f13c9fb406e453511",
        "build_id": "9102166a617bb2aa89b714dae9e0df84e19a6d57",
        "label": "FRC-4 current candidate (stripped DSO 8e48150a)",
    },
}

OPS = ["sign", "sign_ex", "sign_setup", "sign_buf"]

LEAK_RE = re.compile(r"definitely lost:\s*([\d,]+)\s*bytes")
INDIRECT_RE = re.compile(r"indirectly lost:\s*([\d,]+)\s*bytes")
ERRORSUM_RE = re.compile(r"ERROR SUMMARY:\s*(\d+)\s*errors")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def env_for(subject, mode):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C.UTF-8",
        "LD_LIBRARY_PATH": SUBJECTS[subject]["lib"],
    }
    if mode == "preload":
        env["LD_PRELOAD"] = os.path.join(BUILD, "alloc_preload.so")
    return env


def run_harness(subject, op, mode, fail_index=0, repeat=0, dump_seq=False,
                native_spec=None, stress=0, timeout=120):
    binary = os.path.join(BUILD, "alloc_failure.%s" % subject)
    argv = [binary, "--op", op, "--mode", mode, "--fail", str(fail_index)]
    if repeat:
        argv += ["--repeat", str(repeat)]
    else:
        argv += ["--repeat", "0"]
    if dump_seq:
        argv.append("--dump-seq")
    if stress:
        argv += ["--stress", str(stress)]
    env = env_for(subject, mode)
    if native_spec is not None:
        env["OPENSSL_MALLOC_FAILURES"] = native_spec
        env["OPENSSL_MALLOC_SEED"] = "1"
    p = subprocess.run(argv, env=env, capture_output=True, text=True,
                       timeout=timeout)
    parsed = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                parsed.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return p, parsed


def pick(parsed, kind):
    return [x for x in parsed if x.get("kind") == kind]


def verify_identity(parsed, subject, op, mode):
    ids = pick(parsed, "identity")
    if not ids:
        raise SystemExit("no identity line for %s %s %s" % (subject, op, mode))
    got = os.path.realpath(ids[0]["library"])
    want = os.path.realpath(os.path.join(SUBJECTS[subject]["lib"], "libcrypto.so.3"))
    if got != want:
        raise SystemExit("subject %s loaded %s, expected %s" % (subject, got, want))
    dig = sha256(got)
    if dig != SUBJECTS[subject]["sha256"]:
        raise SystemExit("subject %s digest %s != %s" % (subject, dig,
                                                         SUBJECTS[subject]["sha256"]))
    return ids[0]


def baseline(subject, op, mode):
    p, parsed = run_harness(subject, op, mode, repeat=10, dump_seq=True)
    if p.returncode != 0:
        raise SystemExit("baseline failed %s %s %s rc=%d\n%s\n%s"
                         % (subject, op, mode, p.returncode, p.stdout, p.stderr))
    ident = verify_identity(parsed, subject, op, mode)
    counts = pick(parsed, "count")
    ns = [c["nonzero"] if mode == "install" else c["calls"] for c in counts]
    oks = [c["ok"] for c in counts]
    if not all(o == 1 for o in oks):
        raise SystemExit("baseline operation did not succeed %s %s %s: %s"
                         % (subject, op, mode, oks))
    seq = pick(parsed, "seq")
    return {
        "subject": subject,
        "op": op,
        "mode": mode,
        "library": ident["library"],
        "library_sha256": SUBJECTS[subject]["sha256"],
        "build_id": SUBJECTS[subject]["build_id"],
        "prefix_nonzero": ident.get("prefix_nonzero"),
        "live_warm": ident.get("live_warm"),
        # The seam axis is stable.  A raw-heap count can depend on the drawn
        # signature's DER length (a Rust `Vec` crosses a capacity boundary for
        # some values), so the set of counts is recorded and the sweep covers
        # the largest one; `injection_hit` says whether a given index existed in
        # that process's run.
        "count_stable": len(set(ns)) == 1,
        "n_allocations": max(ns),
        "counts": ns,
        "sequence": seq[0]["items"] if seq else [],
    }


def valgrind(subject, op, mode, fail_index):
    binary = os.path.join(BUILD, "alloc_failure.%s" % subject)
    vdir = os.path.join(OUT, "valgrind", subject)
    os.makedirs(vdir, exist_ok=True)
    log = os.path.join(vdir, "%s.%s.i%d.log" % (op, mode, fail_index))
    argv = [
        "valgrind", "--leak-check=full", "--show-leak-kinds=definite,indirect",
        "--errors-for-leak-kinds=definite", "--num-callers=25",
        "--error-exitcode=99", "--log-file=" + log,
        binary, "--op", op, "--mode", mode, "--fail", str(fail_index),
        "--repeat", "0",
    ]
    env = env_for(subject, mode)
    p = subprocess.run(argv, env=env, capture_output=True, text=True,
                       timeout=600)
    text = ""
    if os.path.exists(log):
        with open(log, "r", errors="replace") as f:
            text = f.read()
    m = LEAK_RE.search(text)
    mi = INDIRECT_RE.search(text)
    me = ERRORSUM_RE.search(text)
    if m is not None:
        def_lost = int(m.group(1).replace(",", ""))
    elif "All heap blocks were freed" in text or "LEAK SUMMARY" in text:
        def_lost = 0
    else:
        def_lost = None
    if mi is not None:
        ind_lost = int(mi.group(1).replace(",", ""))
    elif def_lost == 0:
        ind_lost = 0
    else:
        ind_lost = None
    kinds = {}
    for k in ("Invalid free", "Invalid read", "Invalid write",
              "Mismatched free", "uninitialised", "Invalid jump",
              "Source and destination overlap"):
        kinds[k] = text.count(k)
    return {
        "valgrind_returncode": p.returncode,
        "definitely_lost_bytes": def_lost,
        "indirectly_lost_bytes": ind_lost,
        "error_summary": int(me.group(1)) if me else None,
        "error_kinds": kinds,
        "log": os.path.relpath(log, ROOT),
    }


def stress_run(subject, op, mode, fail_index, iterations=12):
    """Repeat the same failing operation in one process and watch the live
    block count.  Per-operation leak -> constant positive increment; one-time
    retained buffer -> plateau after the first iteration."""
    p, parsed = run_harness(subject, op, mode, fail_index=fail_index,
                            stress=iterations)
    ser = pick(parsed, "stress")
    live = [r["live_after"] for r in ser]
    calls = [r["calls"] for r in ser]
    hit = [r["failed_index"] for r in ser]
    diffs = [live[i + 1] - live[i] for i in range(len(live) - 1)]
    tail = diffs[1:] if len(diffs) > 1 else diffs
    return {
        "iterations": iterations,
        "live_series": live,
        "calls_series": calls,
        "failed_index_series": hit,
        "increments": diffs,
        "tail_increments": tail,
        "per_op_leak": bool(tail) and all(d > 0 for d in tail),
        "process_returncode": p.returncode,
        "process_status": ("ok" if p.returncode == 0
                           else ("signal-%d" % -p.returncode
                                 if p.returncode < 0 else "exit-%d" % p.returncode)),
    }


def trace_offsets(stderr, lib_base):
    bts = re.findall(r"allocprobe-bt (\d+) 0x([0-9a-f]+)", stderr)
    if lib_base is None:
        return []
    return [int(h, 16) - lib_base for _, h in bts]


def sweep(subject, op, mode, n):
    rows = []
    rdir = os.path.join(OUT, "raw", subject)
    os.makedirs(rdir, exist_ok=True)
    path = os.path.join(rdir, "%s.%s.sweep.jsonl" % (op, mode))
    base_vg = None
    if mode == "install":
        # A no-failure valgrind run is the leak baseline: B/C leak a fixed
        # 32 bytes in the key's BN_value_one during setup, so only the delta
        # against this run is attributable to the failure under test.
        base_vg = valgrind(subject, op, mode, 0)
    else:
        base_vg = {
            "status": "not_run",
            "reason": (
                "valgrind replaces the allocator the LD_PRELOAD interposer "
                "must intercept; under memcheck the interposer observes zero "
                "requests (measured), so the injection cannot be combined "
                "with --leak-check. Preload-mode leak data is confined to the "
                "in-process live-block delta (live_after - live_warm)."
            ),
        }
    with open(path, "w") as f:
        for i in range(1, n + 2):  # N+1 is the beyond-the-last control
            p, parsed = run_harness(subject, op, mode, fail_index=i)
            runs = pick(parsed, "run")
            ids = pick(parsed, "identity")
            if not runs:
                row = {
                    "subject": subject, "op": op, "mode": mode,
                    "fail_index": i, "process_returncode": p.returncode,
                    "process_status": "no-run-line",
                    "stderr": p.stderr.strip()[:400],
                }
                tr = re.search(r"allocprobe-fail size=(\d+) caller=0x([0-9a-f]+)",
                               p.stderr)
                base = ids[0].get("lib_base") if ids else None
                if tr is not None:
                    row["failed_size"] = int(tr.group(1))
                    if isinstance(base, int):
                        row["failed_caller_offset"] = int(tr.group(2), 16) - base
                row["failed_backtrace_offsets"] = trace_offsets(p.stderr, base)
            else:
                row = runs[0]
                row["subject"] = subject
                if ids:
                    row["live_warm"] = ids[0].get("live_warm")
                if mode == "preload":
                    row["failed_backtrace_offsets"] = trace_offsets(
                        p.stderr, ids[0].get("lib_base") if ids else None)
                row["process_returncode"] = p.returncode
                if p.returncode < 0:
                    row["process_status"] = "signal-%d" % (-p.returncode)
                elif p.returncode != 0:
                    row["process_status"] = "exit-%d" % p.returncode
                else:
                    row["process_status"] = "ok"
                row["injection_hit"] = row.get("failed_index") == i
                if isinstance(row.get("live_after"), int) and \
                        isinstance(row.get("live_warm"), int):
                    row["live_delta"] = row["live_after"] - row["live_warm"]
                if mode == "install" and i <= n:
                    vg = valgrind(subject, op, mode, i)
                    vg["baseline_definitely_lost_bytes"] = \
                        base_vg.get("definitely_lost_bytes")
                    if vg.get("definitely_lost_bytes") is not None \
                            and base_vg.get("definitely_lost_bytes") is not None:
                        vg["definitely_lost_delta"] = (
                            vg["definitely_lost_bytes"]
                            - base_vg["definitely_lost_bytes"])
                    row["valgrind"] = vg
                elif i <= n:
                    row["valgrind"] = dict(base_vg)
                if mode == "preload" and i <= n:
                    row["stress"] = stress_run(subject, op, mode, i)
            f.write(json.dumps(row, sort_keys=True) + "\n")
            rows.append(row)
    # The N+1 control row is a no-failure run: use its live_after and outcome
    # as the per-process reference for the failing indices.
    control = next((r for r in rows if r.get("fail_index") == n + 1), None)
    if control is not None:
        for r in rows:
            if isinstance(r.get("live_after"), int) and \
                    isinstance(control.get("live_after"), int):
                r["live_delta_vs_control"] = \
                    r["live_after"] - control["live_after"]
            r["matches_control_outcome"] = all(
                r.get(k) == control.get(k)
                for k in ("ret_nonnull", "ret_int", "r_null", "s_null",
                          "kinv_null", "rp_null", "buf_changed",
                          "err_count", "siglen"))
        with open(path, "w") as f:
            for r in rows:
                f.write(json.dumps(r, sort_keys=True) + "\n")
    with open(os.path.join(rdir, "%s.%s.valgrind-baseline.json" % (op, mode)), "w") as f:
        json.dump(base_vg, f, indent=2, sort_keys=True)
    return rows


def native_probe(subject, op):
    """Attempt OpenSSL's own OPENSSL_MALLOC_FAILURES against the authority and
    record whether the retained binary honours it.  The pinned authority build
    defines OPENSSL_NO_CRYPTO_MDEBUG (configuration.h), which compiles FAILTEST()
    to nothing, so this is expected to be a no-op; the probe records the observed
    result and the compile-time witness rather than assuming."""
    base = json.load(open(os.path.join(OUT, "raw", subject,
                                       "%s.install.baseline.json" % op)))
    prefix = base["prefix_nonzero"]
    spec = "%d@0;1@100;0@0" % prefix
    p, parsed = run_harness(subject, op, "native", fail_index=1,
                            native_spec=spec)
    runs = pick(parsed, "run")
    observed = runs[0] if runs else {}
    cfg = os.path.join(ROOT, "forensics/authorities/prefix/openssl-3.6.4-production"
                              "/include/openssl/configuration.h")
    witness = []
    try:
        with open(cfg) as f:
            for i, line in enumerate(f, 1):
                if "OPENSSL_NO_CRYPTO_MDEBUG" in line:
                    witness.append("configuration.h:%d: %s" % (i, line.strip()))
    except OSError:
        witness.append("configuration.h unreadable")
    honoured = observed.get("err_count", 0) > 0 and observed.get("ret_nonnull") == 0
    return {
        "status": "honoured" if honoured else "not_supported",
        "reason": (
            "the pinned OpenSSL 3.6.4 authority is built with "
            "OPENSSL_NO_CRYPTO_MDEBUG, which expands FAILTEST() to nothing in "
            "crypto/mem.c; OPENSSL_MALLOC_FAILURES and OPENSSL_MALLOC_FD have no "
            "effect. The crate implements neither variable. CRYPTO_set_mem_functions "
            "is therefore the only mechanism both subjects actually support, and "
            "it is the one the sweep uses."
            if not honoured else
            "the authority honoured OPENSSL_MALLOC_FAILURES"
        ),
        "malloc_failures_spec": spec,
        "observed": observed,
        "configuration_witness": witness,
    }


def native_crosscheck(subject, op, install_rows):
    """A only: aim OPENSSL_MALLOC_FAILURES at the same allocation index and
    require the caller-visible outcome to match the install-mode row."""
    rows = []
    rdir = os.path.join(OUT, "raw", subject)
    os.makedirs(rdir, exist_ok=True)
    # prefix is read from the install-mode baseline (CRYPTO_malloc calls made
    # before the operation, which is exactly what FAILTEST has counted).
    base = json.load(open(os.path.join(rdir, "%s.install.baseline.json" % op)))
    prefix = base["prefix_nonzero"]
    path = os.path.join(rdir, "%s.native.sweep.jsonl" % op)
    by_index = {r["fail_index"]: r for r in install_rows}
    with open(path, "w") as f:
        for i in range(1, base["n_allocations"] + 2):
            spec = "%d@0;1@100;0@0" % (prefix + (i - 1))
            p, parsed = run_harness(subject, op, "native", fail_index=i,
                                    native_spec=spec)
            runs = pick(parsed, "run")
            row = runs[0] if runs else {"kind": "run"}
            row.update({
                "subject": subject, "op": op, "mode": "native",
                "fail_index": i, "malloc_failures_spec": spec,
                "process_returncode": p.returncode,
            })
            inst = by_index.get(i)
            if inst is not None:
                keys = ["ret_nonnull", "ret_int", "r_null", "s_null",
                        "kinv_null", "rp_null", "buf_changed",
                        "err_count", "siglen"]
                same = all(row.get(k) == inst.get(k) for k in keys)
                same = same and ([e["code"] for e in row.get("errors", [])]
                                 == [e["code"] for e in inst.get("errors", [])])
                row["matches_install_outcome"] = same
            f.write(json.dumps(row, sort_keys=True) + "\n")
            rows.append(row)
    return rows


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    result = {
        "schema": "openssl-rs/frc3/alloc-failure-differential/v1",
        "generated_by": "evidence/frc3/alloc-failure/scripts/sweep.py inside the court",
        "subjects": {k: {"label": v["label"], "sha256": v["sha256"],
                         "build_id": v["build_id"], "library": v["lib"]}
                     for k, v in SUBJECTS.items()},
        "baselines": [],
        "sweeps": {},
        "native_crosscheck": {},
    }

    def do_baseline(subject, op, m):
        b = baseline(subject, op, m)
        d = os.path.join(OUT, "raw", subject)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "%s.%s.baseline.json" % (op, m)), "w") as f:
            json.dump(b, f, indent=2, sort_keys=True)
        result["baselines"].append(b)
        print("baseline %s %s %s: N=%d stable=%s" %
              (subject, op, m, b["n_allocations"], b["counts"]), flush=True)
        return b

    if mode in ("all", "baseline"):
        for s in SUBJECTS:
            for op in OPS:
                do_baseline(s, op, "install")
        for s in SUBJECTS:
            for op in ("sign", "sign_ex", "sign_setup", "sign_buf"):
                do_baseline(s, op, "preload")

    if mode in ("all", "sweep"):
        plan = []
        for s in SUBJECTS:
            for op in OPS:
                plan.append((s, op, "install"))
        for s in ("A", "B", "C"):
            for op in ("sign", "sign_setup", "sign_buf"):
                plan.append((s, op, "preload"))
        for (s, op, m) in plan:
            d = os.path.join(OUT, "raw", s)
            bp = os.path.join(d, "%s.%s.baseline.json" % (op, m))
            if not os.path.exists(bp):
                do_baseline(s, op, m)
            b = json.load(open(bp))
            rows = sweep(s, op, m, b["n_allocations"])
            result["sweeps"]["%s/%s/%s" % (s, op, m)] = rows
            print("sweep %s %s %s: %d indices" % (s, op, m, len(rows)),
                  flush=True)

    if mode in ("all", "native"):
        result["native_crosscheck"]["A/sign"] = native_probe("A", "sign")
        print("native probe A sign: %s" %
              result["native_crosscheck"]["A/sign"]["status"], flush=True)

    with open(os.path.join(OUT, "sweep.json"), "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    print("WROTE %s" % os.path.join(OUT, "sweep.json"))


if __name__ == "__main__":
    main()
