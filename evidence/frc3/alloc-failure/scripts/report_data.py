#!/usr/bin/env python3
"""Final tables for evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md."""
import json
import os

OUT = "/work/evidence/frc3/alloc-failure"
S = json.load(open(OUT + "/sweep.json"))
OPS = ["sign", "sign_ex", "sign_setup", "sign_buf"]


def codes(r):
    return [e["code"] for e in r.get("errors", [])]


def locs(r):
    return [(e["code"], e["lib"], e["reason"], e.get("file"), e.get("line"))
            for e in r.get("errors", [])]


def rows(key):
    return S["sweeps"].get(key, [])


def main():
    print("== verification of success rows (install + preload)")
    bad = []
    ok = 0
    for key, rs in S["sweeps"].items():
        for r in rs:
            if r.get("process_status") != "ok":
                continue
            success = r.get("ret_nonnull") == 1 or r.get("ret_int") == 1
            if not success:
                continue
            if r.get("verified") == 1:
                ok += 1
            else:
                bad.append((key, r.get("fail_index"), r.get("verified"),
                            r.get("siglen")))
    print("success rows with verified==1:", ok)
    print("success rows not verified:", bad or "none")

    print("\n== success rows that leave an error queued")
    for key, rs in S["sweeps"].items():
        for r in rs:
            if r.get("process_status") != "ok":
                continue
            success = r.get("ret_nonnull") == 1 or r.get("ret_int") == 1
            if success and r.get("err_count", 0) > 0:
                print("%s i=%s ret=%s/%s verified=%s errs=%s siglen=%s" % (
                    key, r.get("fail_index"), r.get("ret_nonnull"),
                    r.get("ret_int"), r.get("verified"), codes(r),
                    r.get("siglen")))

    print("\n== B vs C equality (excluding the N+1 control row)")
    for op in OPS:
        for mode in ("install",):
            B = {r["fail_index"]: r for r in rows("B/%s/%s" % (op, mode))}
            C = {r["fail_index"]: r for r in rows("C/%s/%s" % (op, mode))}
            n = max(B)
            keys = ("ret_nonnull", "ret_int", "r_null", "s_null", "kinv_null",
                    "rp_null", "err_count", "allocs_after_failure", "verified")
            diffs = []
            for i in sorted(B):
                if i == n:
                    continue
                b, c = B[i], C[i]
                if any(b.get(k) != c.get(k) for k in keys) or codes(b) != codes(c):
                    diffs.append(i)
            print("%-10s %-8s differing indices: %s" % (op, mode, diffs or "none"))
    for op in ("sign", "sign_ex", "sign_setup", "sign_buf"):
        B = {r["fail_index"]: r for r in rows("B/%s/preload" % op)}
        C = {r["fail_index"]: r for r in rows("C/%s/preload" % op)}
        keys = ("process_status", "ret_nonnull", "ret_int", "err_count")
        diffs = []
        for i in sorted(set(B) | set(C)):
            b, c = B.get(i, {}), C.get(i, {})
            if any(b.get(k) != c.get(k) for k in keys) or codes(b) != codes(c):
                diffs.append(i)
        print("%-10s %-8s differing indices: %s" % (op, "preload", diffs or "none"))

    print("\n== install-axis valgrind leak accounting")
    base = {}
    for s in ("A", "B", "C"):
        for op in OPS:
            p = os.path.join(OUT, "raw", s, "%s.install.valgrind-baseline.json"
                             % op)
            with open(p) as f:
                v = json.load(f)
            base[(s, op)] = v.get("definitely_lost_bytes")
    print("baselines (no-failure run):",
          {"%s/%s" % k: v for k, v in base.items()})
    nz = []
    kinds = {}
    for key, rs in S["sweeps"].items():
        if not key.endswith("/install"):
            continue
        for r in rs:
            vg = r.get("valgrind") or {}
            d = vg.get("definitely_lost_delta")
            if d:
                nz.append((key, r.get("fail_index"), d))
            for k, v in (vg.get("error_kinds") or {}).items():
                kinds[k] = kinds.get(k, 0) + v
    print("nonzero definitely-lost deltas:", nz or "none")
    print("valgrind error-kind totals across install rows:", kinds)

    print("\n== preload abort / empty-error rows")
    for key, rs in S["sweeps"].items():
        if "/preload" not in key:
            continue
        for r in rs:
            st = r.get("process_status")
            if st != "ok":
                print("%s i=%s ABORT size=%s (%s)" % (
                    key, r.get("fail_index"), r.get("failed_size"), st))
            elif r.get("err_count") == 0 and not (
                    r.get("ret_nonnull") == 1 or r.get("ret_int") == 1):
                syms = [x.get("location") for x in
                        (r.get("failed_backtrace_symbols") or [])[:6]
                        if x.get("location") and x.get("location") != "??:?"]
                print("%s i=%s ret=%s/%s EMPTY-QUEUE size=%s sites=%s" % (
                    key, r.get("fail_index"), r.get("ret_nonnull"),
                    r.get("ret_int"), r.get("failed_size"), syms[:3]))

    print("\n== shared seam sites, sign (A index <-> B/C index)")
    A = {r["fail_index"]: r for r in rows("A/sign/install")}
    B = {r["fail_index"]: r for r in rows("B/sign/install")}
    C = {r["fail_index"]: r for r in rows("C/sign/install")}
    for ai, bi in ((1, 1), (10, 2), (17, 3), (18, 4), (19, 5)):
        print("A[%d] B[%d] C[%d] verified A/B/C=%s/%s/%s" % (
            ai, bi, bi, A[ai].get("verified"), B[bi].get("verified"),
            C[bi].get("verified")))
        for tag, r in (("A", A[ai]), ("B", B[bi]), ("C", C[bi])):
            print("   %s errors: %s" % (tag, locs(r)))

    print("\n== sign_setup shared sites")
    A = {r["fail_index"]: r for r in rows("A/sign_setup/install")}
    B = {r["fail_index"]: r for r in rows("B/sign_setup/install")}
    for ai, bi in ((5, 1), (12, 2)):
        print("A[%d] <-> B/C[%d]: A ret=%s errs=%s | B ret=%s errs=%s" % (
            ai, bi, A[ai].get("ret_int"), locs(A[ai]),
            B[bi].get("ret_int"), locs(B[bi])))

    print("\n== install N and count stability")
    for b in S["baselines"]:
        print("%s %-10s %-8s N=%-3d stable=%s" % (
            b["subject"], b["op"], b["mode"], b["n_allocations"],
            b.get("count_stable")))

    print("\n== native")
    n = S["native_crosscheck"]["A/sign"]
    print(n.get("status"), n.get("configuration_witness"))
    print("observed:", {k: n.get("observed", {}).get(k) for k in
                        ("ret_nonnull", "err_count", "failed_index")})


if __name__ == "__main__":
    main()
