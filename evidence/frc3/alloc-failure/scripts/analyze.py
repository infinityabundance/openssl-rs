#!/usr/bin/env python3
"""Analysis of the FRC-3 allocation-failure differential.

Reads evidence/frc3/alloc-failure/sweep.json and the per-subject baselines and
prints the tables the report is built from.  Nothing here re-runs a subject: it
is a read of the retained rows.
"""
import json
import os
import re

OUT = "/work/evidence/frc3/alloc-failure"
S = json.load(open(OUT + "/sweep.json"))

OPS = ["sign", "sign_ex", "sign_setup", "sign_buf"]


def norm(path):
    """Normalise an authority/crate source coordinate to its repo-relative tail."""
    if not path:
        return ""
    for anchor in ("crypto/", "providers/"):
        i = path.find(anchor)
        if i >= 0:
            return path[i:]
    return path


def codes(r):
    return [e["code"] for e in r.get("errors", [])]


def errlocs(r):
    return [(e["code"], norm(e.get("file")), e["line"])
            for e in r.get("errors", [])]


def seq(subject, op, mode):
    with open(os.path.join(OUT, "raw", subject,
                           "%s.%s.baseline.json" % (op, mode))) as f:
        return json.load(f)


def rows(key):
    return S["sweeps"][key]


def is_failure(r):
    return r.get("injection_hit") and not r.get("ret_nonnull") \
        and not r.get("ret_int")


def main():
    print("## counts")
    print("subject op mode N")
    for b in S["baselines"]:
        print("%s %s %s %d" % (b["subject"], b["op"], b["mode"],
                               b["n_allocations"]))

    print("\n## install sequences")
    for s in ("A", "B", "C"):
        for op in OPS:
            b = seq(s, op, "install")
            print("%s %s N=%d" % (s, op, b["n_allocations"]))
            for it in b["sequence"]:
                print("  %2d size=%-4d %s:%d" % (it["i"], it["size"],
                                                 norm(it.get("file", "")),
                                                 it.get("line", 0)))

    print("\n## mapping of B/C seam allocations onto A's sequence")
    a = seq("A", "sign", "install")["sequence"]
    for s in ("B", "C"):
        b = seq(s, "sign", "install")["sequence"]
        for it in b:
            match = [x for x in a
                     if x["size"] == it["size"]
                     and norm(x.get("file")) == norm(it.get("file"))]
            print("%s i=%d size=%d %s -> A %s" % (
                s, it["i"], it["size"], norm(it.get("file")),
                [(m["i"], m.get("line")) for m in match]))

    print("\n## sign, install: A vs B vs C outcomes at the shared sites")
    A = {r["fail_index"]: r for r in rows("A/sign/install")}
    B = {r["fail_index"]: r for r in rows("B/sign/install")}
    C = {r["fail_index"]: r for r in rows("C/sign/install")}
    amap = {1: 1, 10: 2, 17: 3, 18: 4, 19: 5}
    for ai, bi in amap.items():
        ra, rb, rc = A[ai], B[bi], C[bi]
        ea, eb, ec = errlocs(ra), errlocs(rb), errlocs(rc)
        print("A[%d] <-> B/C[%d] size=%d: ret A=%s B=%s C=%s | "
              "errs A=%s B=%s C=%s | same=%s" % (
                  ai, bi, ra.get("failed_size"),
                  (ra.get("ret_nonnull"), ra.get("ret_int")),
                  (rb.get("ret_nonnull"), rb.get("ret_int")),
                  (rc.get("ret_nonnull"), rc.get("ret_int")),
                  ea, eb, ec, (ea == eb == ec)))

    print("\n## sign, install: A-only failure coordinates")
    for i in sorted(A):
        if i == 30:
            continue
        r = A[i]
        if r.get("ret_nonnull"):
            status = "SUCCESS-with-error-queued"
        elif not r.get("ret_nonnull"):
            status = "NULL"
        print("i=%-2d size=%-4s %-34s ret=%-3s errs=%s" % (
            i, r.get("failed_size"),
            "%s:%s" % (norm(seq("A", "sign", "install")["sequence"][i - 1]
                            .get("file")),
                       seq("A", "sign", "install")["sequence"][i - 1]
                       .get("line")),
            status, codes(r)))

    print("\n## B vs C equality, all ops, install")
    for op in OPS:
        B = {r["fail_index"]: r for r in rows("B/%s/install" % op)}
        C = {r["fail_index"]: r for r in rows("C/%s/install" % op)}
        keys = ("ret_nonnull", "ret_int", "r_null", "s_null", "kinv_null",
                "rp_null", "siglen", "buf_changed", "err_count",
                "allocs_after_failure")
        diffs = []
        for i in sorted(B):
            b, c = B[i], C[i]
            if any(b.get(k) != c.get(k) for k in keys) or codes(b) != codes(c):
                diffs.append(i)
        print("%s: differing indices = %s" % (op, diffs or "none"))

    print("\n## sign_setup, install")
    for s in ("A", "B", "C"):
        rs = {r["fail_index"]: r for r in rows("%s/sign_setup/install" % s)}
        b = seq(s, "sign_setup", "install")
        for i in sorted(rs):
            r = rs[i]
            print("%s i=%-2d size=%-4s %-30s ret=%-2s errs=%s" % (
                s, i, r.get("failed_size"),
                "%s:%s" % (norm(b["sequence"][i - 1].get("file")),
                           b["sequence"][i - 1].get("line"))
                if i <= b["n_allocations"] else "-",
                r.get("ret_int"), codes(r)))

    print("\n## sign_buf, install")
    for s in ("A", "B", "C"):
        rs = {r["fail_index"]: r for r in rows("%s/sign_buf/install" % s)}
        for i in sorted(rs):
            r = rs[i]
            print("%s i=%-2d ret=%-2d siglen=%-10s buf_changed=%-3s errs=%s" % (
                s, i, r.get("ret_int"), r.get("siglen"),
                r.get("buf_changed"), codes(r)))

    print("\n## preload (raw heap): B/C sign")
    for s in ("B", "C"):
        rs = {r["fail_index"]: r for r in rows("%s/sign/preload" % s)}
        for i in sorted(rs):
            r = rs[i]
            st = r.get("stress") or {}
            print("%s i=%-2d size=%-4s status=%-8s ret=%-2s errs=%-45s "
                  "per_op_leak=%s tail=%s" % (
                      s, i, r.get("failed_size"), r.get("process_status"),
                      r.get("ret_nonnull") if i <= 21 else r.get("ret_nonnull"),
                      codes(r), st.get("per_op_leak"),
                      st.get("tail_increments")))

    print("\n## preload (raw heap): B/C sign_setup")
    for s in ("B", "C"):
        rs = {r["fail_index"]: r for r in rows("%s/sign_setup/preload" % s)}
        for i in sorted(rs):
            r = rs[i]
            st = r.get("stress") or {}
            print("%s i=%-2d size=%-4s status=%-8s ret=%-2s errs=%-45s "
                  "per_op_leak=%s tail=%s" % (
                      s, i, r.get("failed_size"), r.get("process_status"),
                      r.get("ret_int"), codes(r), st.get("per_op_leak"),
                      st.get("tail_increments")))

    print("\n## leak accounting")
    worst = 0
    nonzero = []
    for key, rs in S["sweeps"].items():
        for r in rs:
            vg = r.get("valgrind") or {}
            d = vg.get("definitely_lost_delta")
            if d:
                worst = max(worst, d)
                nonzero.append((key, r.get("fail_index"), d))
    print("install-axis valgrind nonzero definitely-lost deltas: %s" %
          (nonzero or "none"))
    for key, rs in S["sweeps"].items():
        if not key.endswith("/preload"):
            continue
        leaks = [(r.get("fail_index"), (r.get("stress") or {}).get("per_op_leak"))
                 for r in rs if (r.get("stress") or {}).get("per_op_leak")]
        print("%s per-op leaks: %s" % (key, leaks or "none"))
    print("\n## native")
    print(json.dumps(S["native_crosscheck"]["A/sign"].get("status")))
    print(S["native_crosscheck"]["A/sign"].get("configuration_witness"))


if __name__ == "__main__":
    main()
