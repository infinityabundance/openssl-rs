#!/usr/bin/env python3
"""Symbolise preload-axis failure sites against the matching unstripped DSO.

The LD_PRELOAD interposer records the library instruction that requested the
failing block (`caller=0x...` on stderr, or `failed_caller_offset` in a run
line).  This script subtracts the DSO load bias the harness printed, maps the
offset through `addr2line` on the DSO's unstripped form, and writes the result
back into sweep.json.  Nothing is re-executed.
"""
import json
import os
import subprocess

OUT = "/work/evidence/frc3/alloc-failure"
ROOT = "/work"
S = json.load(open(OUT + "/sweep.json"))

UNSTRIPPED = {
    "A": ROOT + "/forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3",
    "B": ROOT + "/court/frc4/canonical-candidate/libcrypto.so.3.unstripped-"
              "6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba",
    "C": ROOT + "/court/frc4/fix/candidate/libcrypto.so.3.unstripped",
}

CACHE = {}


def sym(subject, off):
    key = (subject, off)
    if key in CACHE:
        return CACHE[key]
    proc = subprocess.run(
        ["addr2line", "-e", UNSTRIPPED[subject], "-f", "-C", "-i",
         "0x%x" % off], capture_output=True, text=True)
    lines = [l for l in proc.stdout.splitlines() if l.strip()]
    out = {"addr2line_returncode": proc.returncode}
    if len(lines) >= 2:
        out["function"] = lines[0]
        out["location"] = lines[1]
    else:
        out["raw"] = proc.stdout.strip()
    CACHE[key] = out
    return out


def main():
    sites = {}
    for key, rows in S["sweeps"].items():
        if "/preload" not in key:
            continue
        subject = key.split("/")[0]
        for r in rows:
            off = r.get("failed_caller_offset")
            if off is None:
                continue
            s = sym(subject, off)
            r["failed_caller_symbol"] = s
            offs = r.get("failed_backtrace_offsets") or []
            r["failed_backtrace_symbols"] = [sym(subject, o) for o in offs]
            if "/sign/" in key or "/sign_setup/" in key or "/sign_buf/" in key:
                sk = (subject, key.split("/")[1], off)
                sites.setdefault(sk, {
                    "size": r.get("failed_size"),
                    "function": s.get("function"),
                    "location": s.get("location"),
                    "indices": [],
                })["indices"].append(r.get("fail_index"))
    with open(OUT + "/sweep.json", "w") as f:
        json.dump(S, f, indent=1, sort_keys=True)

    print("## preload failure sites (offset -> symbol)")
    for (subject, op, off), v in sorted(sites.items()):
        print("%s %-10s off=0x%-8x size=%-4s %-58s %s" % (
            subject, op, off, v["size"], v["function"], v["location"]))
        print("    indices: %s" % v["indices"])

    print("\n## caller chains for the anomalous preload rows")
    seen = set()
    for key, rows in S["sweeps"].items():
        if "/preload" not in key:
            continue
        subject = key.split("/")[0]
        for r in rows:
            i = r.get("fail_index")
            status = r.get("process_status")
            ret = (r.get("ret_nonnull"), r.get("ret_int"))
            errs = r.get("err_count")
            anomalous = (status != "ok" or errs == 0 or
                         r.get("ret_nonnull") == 0 and r.get("ret_int") == 1)
            if not anomalous:
                continue
            chain = tuple((s.get("function"), s.get("location"))
                          for s in (r.get("failed_backtrace_symbols") or [])[:8]
                          if s.get("function") and s.get("function") != "??")
            if not chain:
                continue
            k = (subject, key, chain)
            if k in seen:
                continue
            seen.add(k)
            print("%s %s i=%s status=%s ret=%s errs=%s size=%s" % (
                subject, key, i, status, ret, errs, r.get("failed_size")))
            for fn, loc in chain:
                print("    %s  %s" % (fn, loc))


if __name__ == "__main__":
    main()
