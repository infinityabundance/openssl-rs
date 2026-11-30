#!/usr/bin/env python3
"""Inspection helper for the FRC-3 allocation-failure differential."""
import json
import sys

OUT = "/work/evidence/frc3/alloc-failure"
S = json.load(open(OUT + "/sweep.json"))


def codes(r):
    return [e["code"] for e in r.get("errors", [])]


def brief(r):
    return {
        "ret_nonnull": r.get("ret_nonnull"),
        "ret_int": r.get("ret_int"),
        "err_count": r.get("err_count"),
        "codes": codes(r),
        "r_null": r.get("r_null"),
        "s_null": r.get("s_null"),
        "kinv_null": r.get("kinv_null"),
        "rp_null": r.get("rp_null"),
        "siglen": r.get("siglen"),
        "buf_changed": r.get("buf_changed"),
    }


def show_sweep(key):
    print("=== %s ===" % key)
    for r in S["sweeps"][key]:
        vg = r.get("valgrind", {})
        print("i=%-3s hit=%-5s ret=%s/%s errs=%s %s leak_delta=%s live_delta=%s" % (
            r.get("fail_index"), r.get("injection_hit"),
            r.get("ret_nonnull"), r.get("ret_int"), r.get("err_count"),
            codes(r), vg.get("definitely_lost_delta"),
            r.get("live_delta_vs_control")))


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what in ("all", "native"):
        nat = S["native_crosscheck"]["A/sign"]["rows"]
        inst = {r["fail_index"]: r for r in S["sweeps"]["A/sign/install"]}
        print("=== native vs install, A sign ===")
        for n in nat:
            i = n["fail_index"]
            i_r = inst.get(i)
            if i_r is None:
                continue
            diffs = []
            for k in ("ret_nonnull", "ret_int", "err_count", "siglen"):
                if n.get(k) != i_r.get(k):
                    diffs.append("%s native=%r install=%r" % (k, n.get(k), i_r.get(k)))
            if codes(n) != codes(i_r):
                diffs.append("codes native=%r install=%r" % (codes(n), codes(i_r)))
            print("i=%-3d native(calls=%s hit=%s) install(calls=%s hit=%s) %s" % (
                i, n.get("calls"), n.get("failed_index"),
                i_r.get("calls"), i_r.get("failed_index"),
                "SAME" if not diffs else "DIFF: " + "; ".join(diffs)))
    if what in ("all", "b"):
        show_sweep("B/sign/install")
    if what in ("all", "a"):
        show_sweep("A/sign/install")
    if what in ("all", "cb"):
        print("=== C vs B sign install outcome equality ===")
        B = {r["fail_index"]: brief(r) for r in S["sweeps"]["B/sign/install"]}
        C = {r["fail_index"]: brief(r) for r in S["sweeps"]["C/sign/install"]}
        for i in sorted(B):
            print("i=%-3d %s" % (i, "same" if B[i] == C[i] else
                                 "DIFF B=%r C=%r" % (B[i], C[i])))
