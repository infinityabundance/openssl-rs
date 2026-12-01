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
CAND = "court/frc4/u1d6b0/candidate"
SUBJECTS = [
    ("stripped-dso", "evidence/frc3/dso/lib/libcrypto.so.3",
     "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb"),
    ("retained-stripped-606b63c3", "evidence/frc3/dso/lib/retained/libcrypto.so.3",
     "606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348"),
    ("unstripped-dso", f"{CAND}/libcrypto.so.3.unstripped",
     "4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6"),
    ("detached-dwarf", f"{CAND}/libcrypto.so.3.debug",
     "b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a"),
    ("static-archive", "court/frc4/u1d6b0-target/release/libopenssl_rs.a",
     "eea3c464ddb1ae543c7433ded81e1241f01d515de7f0a0910afd4843a4143d70"),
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
        "source_head_staging": "a21a1bc0",
        "court": {"name": "openssl-rs-frc3len-tools",
                  "image": "openssl-rs-court-tools:1",
                  "memory_max": "4294967296 (4g)",
                  "memory_events_oom": 0, "memory_events_oom_kill": 0,
                  "environment": env},
        "subjects": [
            {"role": r, "path": p, "sha256": s} for r, p, s in SUBJECTS
        ],
        "gnu_build_id": "9ec9249d7f40ba2a7e6491cc8489e16964759aa0",
        "link": {
            "soname": "libcrypto.so.3",
            "link_flag": "-Levidence/frc3/dso/lib -l:libcrypto.so.3",
            "symlink": "evidence/frc3/dso/lib/libcrypto.so.3 (regular file, canonical subject 2ec587d7; not a symlink)",
            "runtime_env": "LD_LIBRARY_PATH=evidence/frc3/dso/lib",
            "runtime_maps_target": "evidence/frc3/dso/lib/libcrypto.so.3",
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
