#!/usr/bin/env python3
import json
S = json.load(open("/work/evidence/frc3/alloc-failure/sweep.json"))

def show(key, idx):
    for r in S["sweeps"][key]:
        if r.get("fail_index") == idx:
            print("===", key, "i=%d size=%s status=%s ret=%s/%s errs=%s" % (
                idx, r.get("failed_size"), r.get("process_status"),
                r.get("ret_nonnull"), r.get("ret_int"), r.get("err_count")))
            for s in (r.get("failed_backtrace_symbols") or []):
                print("   ", s.get("function"), " ", s.get("location"))
            return

for k, i in (("B/sign_setup/preload", 10),
             ("B/sign_setup/preload", 13),
             ("B/sign_setup/preload", 14),
             ("B/sign_setup/preload", 15),
             ("B/sign_setup/preload", 17),
             ("B/sign_setup/preload", 18),
             ("B/sign_setup/preload", 20),
             ("B/sign_setup/preload", 25),
             ("B/sign_setup/preload", 26),
             ("B/sign/preload", 2),
             ("B/sign/preload", 5),
             ("B/sign/preload", 4),
             ("B/sign/preload", 9),
             ("B/sign/preload", 12),
             ("B/sign/preload", 21)):
    show(k, i)
