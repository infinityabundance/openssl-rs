#!/usr/bin/env python3
"""Write evidence/frc3/dso/MANIFEST.json and SUBJECTS.sha256.

Every retained file is hashed; the manifest binds the measurement to the exact
subject digests, the harness sources/binaries and the court environment.
"""
import hashlib
import json
import os
import sys
import time

ROOT = "evidence/frc3/dso"
CAND = "court/frc4/canonical-candidate"
SUBJECTS = [
    ("stripped-dso", f"{CAND}/libcrypto.so.3-606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348",
     "606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348"),
    ("unstripped-dso", f"{CAND}/libcrypto.so.3.unstripped-6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba",
     "6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba"),
    ("detached-dwarf", f"{CAND}/libcrypto.so.3.debug-2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0",
     "2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0"),
    ("static-archive", f"{CAND}/libopenssl_rs.a-29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f",
     "29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f"),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def role(rel):
    if "/harness/" in rel:
        return "harness-source"
    if "/build/" in rel:
        return "harness-binary"
    if "/scripts/" in rel:
        return "driver-script"
    if rel.endswith(".xml"):
        return "memcheck-xml"
    if rel.endswith(".csv"):
        return "dudect-raw-samples"
    if rel.endswith(".data"):
        return "callgrind-data"
    if rel.endswith(".json"):
        return "analysis-json"
    if rel.endswith(".txt") or rel.endswith(".log"):
        return "log"
    return "other"


def main():
    files = []
    for dirpath, _dirnames, names in os.walk(ROOT):
        for n in sorted(names):
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, ".")
            if rel in ("evidence/frc3/dso/MANIFEST.json",
                       "evidence/frc3/dso/SUBJECTS.sha256"):
                continue
            files.append({"path": rel, "size": os.path.getsize(p),
                          "sha256": sha256(p), "role": role(rel)})

    env = {}
    ep = os.path.join(ROOT, "logs", "environment.txt")
    if os.path.exists(ep):
        for line in open(ep):
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                env[k] = v

    man = {
        "schema": "openssl-rs.frc4.dso-measurement/v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_head_staging": "409727b0",
        "court": {"name": "openssl-rs-frc3len-tools",
                  "image": "openssl-rs-court-tools:1",
                  "memory_max": "4294967296 (4g)",
                  "memory_events_oom": 0, "memory_events_oom_kill": 0,
                  "environment": env},
        "subjects": [
            {"role": r, "path": p, "sha256": s} for r, p, s in SUBJECTS
        ],
        "gnu_build_id": "a01fb20392f806b7bfbf99931d03db9b919bb428",
        "link": {
            "soname": "libcrypto.so.3",
            "link_flag": "-Levidence/frc3/dso/lib -l:libcrypto.so.3",
            "symlink": "evidence/frc3/dso/lib/libcrypto.so.3 -> ../../../../court/frc4/canonical-candidate/libcrypto.so.3-606b63c3...",
            "runtime_env": "LD_LIBRARY_PATH=evidence/frc3/dso/lib",
            "runtime_maps_target": "court/frc4/canonical-candidate/libcrypto.so.3-606b63c3...",
        },
        "populations": {
            "P1-sign-tainted-d": "ECDSA_do_sign; d built by BN_bin2bn + EC_KEY_set_private_key; construction reporting suppressed; keys {1, 0x5a.., n-1} x digest {32,48}",
            "P1b-sign-with-setup": "same, key-construction reports counted (k1/d32)",
            "P2-ex-tainted-kinv": "ECDSA_do_sign_ex with caller-supplied tainted kinv; d defined; kinv {0x6b,0x7c,0x8d} x digest {32,48}",
            "P2b-ex-tainted-kinv-and-d": "same, with d also tainted",
            "P3-tainted-digest": "ECDSA_do_sign with the public message digest tainted; key defined",
            "qualification-probe": "taint across BN_bin2bn and EC_KEY_set_private_key, checked with VALGRIND_CHECK_MEM_IS_DEFINED",
            "control-negative-cmpcmp": "CRYPTO_memcmp on a tainted buffer, must not fire",
            "control-positive-cmpnaive": "early-exit comparison on a tainted buffer, must fire",
        },
        "tools": {
            "valgrind": env.get("valgrind"),
            "cc": env.get("cc"),
            "cpu": env.get("cpu_model"),
            "nproc": env.get("nproc"),
        },
        "files": files,
    }
    with open(os.path.join(ROOT, "MANIFEST.json"), "w") as f:
        json.dump(man, f, indent=2)
        f.write("\n")
    with open(os.path.join(ROOT, "SUBJECTS.sha256"), "w") as f:
        for _r, p, s in SUBJECTS:
            f.write(f"{s}  {p}\n")
    print(f"wrote MANIFEST.json ({len(files)} files) and SUBJECTS.sha256")


if __name__ == "__main__":
    raise SystemExit(main())
