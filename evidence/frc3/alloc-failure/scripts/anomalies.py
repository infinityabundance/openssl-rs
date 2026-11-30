#!/usr/bin/env python3
import json, os
OUT = "/work/evidence/frc3/alloc-failure"
S = json.load(open(OUT + "/sweep.json"))

def row(key, i):
    for r in S["sweeps"][key]:
        if r.get("fail_index") == i:
            return r
    return None

print("## anomalous preload rows")
for key, idxs in (("B/sign/preload", [18]),
                  ("C/sign/preload", [18]),
                  ("B/sign_setup/preload", [21]),
                  ("C/sign_setup/preload", [21]),
                  ("B/sign_setup/preload", [10, 11, 12, 15, 16, 17]),
                  ("B/sign/preload", [2, 3, 4])):
    for i in idxs:
        r = row(key, i)
        print(key, i, json.dumps({k: r.get(k) for k in
              ("process_status", "process_returncode", "stderr", "calls",
               "failed_index", "failed_size", "ret_nonnull", "ret_int",
               "err_count", "allocs_after_failure", "live_delta_vs_control")},
              sort_keys=True))
        print("   errors:", r.get("errors"))

print("\n## preload sequences (sizes only)")
for s in ("B", "C"):
    for op in ("sign", "sign_setup"):
        b = json.load(open(os.path.join(OUT, "raw", s,
                                        "%s.preload.baseline.json" % op)))
        print(s, op, "N=%d" % b["n_allocations"])
        print("  ", [(it["i"], it["size"], it["realloc"]) for it in b["sequence"]])

print("\n## control rows (N+1) for install")
for key in ("A/sign/install", "B/sign/install", "A/sign_setup/install",
            "B/sign_setup/install", "A/sign_buf/install", "B/sign_buf/install"):
    rs = S["sweeps"][key]
    r = rs[-1]
    print(key, "control i=%s ret=%s/%s errs=%s siglen=%s buf_changed=%s live_delta=%s" % (
        r.get("fail_index"), r.get("ret_nonnull"), r.get("ret_int"),
        [e["code"] for e in r.get("errors", [])], r.get("siglen"),
        r.get("buf_changed"), r.get("live_delta_vs_control")))
