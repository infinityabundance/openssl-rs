#!/usr/bin/env python3
"""Run Wycheproof ECDSA-verify / ECDH vectors through two arm-linked probes.

The probe (ecprobe.c) uses the same EVP provider path OpenSSH uses for
EVP_DigestVerify / EVP_PKEY_derive.  One probe binary is built per arm and both
read the identical case stream, so candidate-vs-authority differences are
measured case by case.

Wycheproof result semantics (testvectors_v1):
  valid       -> the operation must accept and (ECDH) produce the stated secret
  invalid     -> the operation must reject
  acceptable  -> either behaviour is allowed; reported separately, never counted
                 as a pass.

Usage:
  run-wycheproof.py --vectors DIR --cand-prefix P --auth-prefix P \
      --work DIR --out FILE --commit SHA [--vectors-repo URL]
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

OID_EC_PUBLIC_KEY = bytes.fromhex("06072A8648CE3D0201")
CURVE_OID = {
    "secp256r1": bytes.fromhex("06082A8648CE3D030107"),
    "secp384r1": bytes.fromhex("06052B81040022"),
    "secp521r1": bytes.fromhex("06052B81040023"),
}
FIELD_LEN = {"secp256r1": 32, "secp384r1": 48, "secp521r1": 66}
MD_NAME = {"SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512"}

ECDSA_FILES = [
    "ecdsa_secp256r1_sha256_test.json",
    "ecdsa_secp384r1_sha384_test.json",
    "ecdsa_secp521r1_sha512_test.json",
]
ECDH_FILES = [
    "ecdh_secp256r1_test.json",
    "ecdh_secp384r1_test.json",
    "ecdh_secp521r1_test.json",
]


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def ec_pkcs8(curve, scalar_hex):
    """PrivateKeyInfo for a raw EC scalar (RFC 5915 inside RFC 5208)."""
    s = bytes.fromhex(scalar_hex)
    field = FIELD_LEN[curve]
    if len(s) > field:
        s = s[-field:]
    s = s.rjust(field, b"\x00")
    alg = tlv(0x30, OID_EC_PUBLIC_KEY + CURVE_OID[curve])
    ec = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, s) + tlv(0xA0, CURVE_OID[curve]))
    return tlv(0x30, tlv(0x02, b"\x00") + alg + tlv(0x04, ec)).hex()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_ecdsa(path, name):
    doc = json.load(open(path))
    cases = []
    for gi, g in enumerate(doc["testGroups"]):
        spki = g["publicKeyDer"]
        md = MD_NAME[g["sha"]]
        curve = g["publicKey"].get("curve", "?")
        for t in g["tests"]:
            cases.append({
                "alg": "ECDSA",
                "file": name,
                "curve": curve,
                "group": gi,
                "tcId": t["tcId"],
                "expected": t["result"],
                "comment": t["comment"],
                "flags": t.get("flags", []),
                "line": "V %s %s %s %s" % (md, spki, t["sig"], t["msg"]),
            })
    return cases


def load_ecdh(path, name, mode):
    """mode: 'provider' (EVP_PKEY_derive) or 'legacy' (ECDH_compute_key)."""
    doc = json.load(open(path))
    cases = []
    op = "D" if mode == "provider" else "L"
    for gi, g in enumerate(doc["testGroups"]):
        curve = g["curve"]
        for t in g["tests"]:
            cases.append({
                "alg": "ECDH",
                "mode": mode,
                "file": name,
                "curve": curve,
                "group": gi,
                "tcId": t["tcId"],
                "expected": t["result"],
                "comment": t["comment"],
                "flags": t.get("flags", []),
                "shared": t.get("shared", ""),
                "line": "%s %s %s" % (op, ec_pkcs8(curve, t["private"]), t["public"]),
            })
    return cases


def build_probe(src, prefix, out):
    cmd = [
        "gcc", "-O2", "-o", out, src,
        "-I%s/include" % prefix,
        "-L%s/lib" % prefix,
        "-Wl,-rpath,%s/lib" % prefix,
        "-lcrypto",
    ]
    subprocess.run(cmd, check=True)
    return cmd


def run_probe(probe, cases):
    inp = "\n".join(c["line"] for c in cases) + "\n"
    r = subprocess.run([probe], input=inp, text=True, capture_output=True)
    if r.returncode != 0:
        sys.exit("probe %s failed: %s" % (probe, r.stderr[-2000:]))
    verdicts = r.stdout.splitlines()
    if len(verdicts) != len(cases):
        sys.exit("probe %s: %d verdicts for %d cases" %
                 (probe, len(verdicts), len(cases)))
    return verdicts


def ecdh_match(expected_hex, verdict):
    if not verdict.startswith("ok:"):
        return False, None
    got = verdict[3:]
    try:
        exp_i = int(expected_hex, 16) if expected_hex else None
        got_i = int(got, 16) if got else None
    except ValueError:
        return False, None
    return (exp_i == got_i), got


def assess(case, cand_v, auth_v):
    """Return (category, detail) for one case.

    category: pass | fail | acceptable
    detail:   dict with observed outcomes and, on fail, expected vs observed
    """
    cand_ok = cand_v.startswith("ok")
    auth_ok = auth_v.startswith("ok")
    det = {
        "cand_ok": cand_ok,
        "auth_ok": auth_ok,
        "cand_verdict": cand_v if not cand_ok else "ok",
        "auth_verdict": auth_v if not auth_ok else "ok",
        "arms_agree": cand_ok == auth_ok,
    }
    if case["alg"] == "ECDSA":
        if case["expected"] == "valid":
            return ("pass" if cand_ok else "fail"), det
        if case["expected"] == "invalid":
            return ("pass" if not cand_ok else "fail"), det
        return "acceptable", det
    # ECDH
    if case["expected"] == "valid":
        match, got = ecdh_match(case["shared"], cand_v)
        det["secret_match"] = match
        if got is not None:
            det["cand_secret_len"] = len(got) // 2
        return ("pass" if (cand_ok and match) else "fail"), det
    if case["expected"] == "invalid":
        return ("pass" if not cand_ok else "fail"), det
    # acceptable: report whether accepted, and if so whether it matches the
    # stated shared secret when the vector states one.
    det["accepted"] = cand_ok
    if case["shared"]:
        match, _ = ecdh_match(case["shared"], cand_v)
        det["secret_match"] = match
    return "acceptable", det


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--cand-prefix", required=True)
    ap.add_argument("--auth-prefix", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--repo", default="https://raw.githubusercontent.com/C2SP/wycheproof")
    args = ap.parse_args()

    os.makedirs(args.work, exist_ok=True)
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ecprobe.c")
    cand_probe = os.path.join(args.work, "ecprobe-cand")
    auth_probe = os.path.join(args.work, "ecprobe-auth")
    cmd_cand = build_probe(src, args.cand_prefix, cand_probe)
    cmd_auth = build_probe(src, args.auth_prefix, auth_probe)

    files = ECDSA_FILES + ECDH_FILES
    provenance = {}
    cases = []
    for name in files:
        path = os.path.join(args.vectors, name)
        provenance[name] = {
            "url": "%s/%s/testvectors_v1/%s" % (args.repo, args.commit, name),
            "sha256": sha256_file(path),
            "bytes": os.path.getsize(path),
        }
        if name in ECDSA_FILES:
            cases.extend(load_ecdsa(path, name))
        else:
            cases.extend(load_ecdh(path, name, "provider"))
            cases.extend(load_ecdh(path, name, "legacy"))

    cand_verdicts = run_probe(cand_probe, cases)
    auth_verdicts = run_probe(auth_probe, cases)

    per_file = {}
    failures = []
    differences = []
    acceptable = {}
    totals = {"pass": 0, "fail": 0, "acceptable": 0}

    for case, cv, av in zip(cases, cand_verdicts, auth_verdicts):
        key = case["file"] if case["alg"] == "ECDSA" else \
            "%s[%s]" % (case["file"], case["mode"])
        st = per_file.setdefault(key, {
            "curve": case["curve"],
            "mode": case.get("mode", "evp_digestverify"),
            "total": 0, "valid": 0, "invalid": 0, "acceptable": 0,
            "pass": 0, "fail": 0,
        })
        st["total"] += 1
        st[case["expected"]] += 1

        category, det = assess(case, cv, av)
        if category == "pass":
            st["pass"] += 1
            totals["pass"] += 1
        elif category == "fail":
            st["fail"] += 1
            totals["fail"] += 1
            failures.append({
                "file": key, "curve": case["curve"], "tcId": case["tcId"],
                "comment": case["comment"], "flags": case["flags"],
                "expected": case["expected"],
                "cand": det["cand_verdict"], "auth": det["auth_verdict"],
                "shared_with_authority": det["arms_agree"],
                **({"secret_match": det.get("secret_match")}
                   if "secret_match" in det else {}),
            })
        else:
            st["acceptable"] += 1
            totals["acceptable"] += 1
            flags = ",".join(sorted(case["flags"])) or "(none)"
            k = "%s|%s|%s" % (case.get("mode", "ecdsa"), case["expected"], "accepted" if det.get("accepted") else "rejected") + ("|shared-match" if det.get("secret_match") else "")
            agg = acceptable.setdefault(k, {"count": 0, "flags": {}})
            agg["count"] += 1
            agg["flags"][flags] = agg["flags"].get(flags, 0) + 1

        if not det["arms_agree"] or (
                case["alg"] == "ECDH" and det["cand_ok"] and det["auth_ok"]
                and cv != av):
            differences.append({
                "file": key, "curve": case["curve"], "tcId": case["tcId"],
                "comment": case["comment"], "flags": case["flags"],
                "expected": case["expected"],
                "cand": det["cand_verdict"], "auth": det["auth_verdict"],
            })

    out = {
        "instrument": "Wycheproof ECDSA/ECDH verification vectors through EVP",
        "claim_scope": (
            "Algorithm/verification correctness on the named corpora only. "
            "ECDSA is verified through EVP_DigestVerify (OpenSSH sshkey.c's path); "
            "ECDH is run twice, through EVP_PKEY_derive and through legacy "
            "ECDH_compute_key (OpenSSH kexecdh.c's path). "
            "Not a NIST validation certificate; not a constant-time result; "
            "not safety evidence (AGENTS.md §8/§11)."),
        "corpus": {
            "project": "C2SP/wycheproof (Project Wycheproof)",
            "commit": args.commit,
            "directory": "testvectors_v1",
            "license": "Apache-2.0",
            "files": provenance,
        },
        "probes": {
            "source": "ecprobe.c",
            "source_sha256": sha256_file(src),
            "cand_build": cmd_cand,
            "auth_build": cmd_auth,
            "cand_probe_sha256": sha256_file(cand_probe),
            "auth_probe_sha256": sha256_file(auth_probe),
            "cand_libcrypto": os.path.join(args.cand_prefix, "lib/libcrypto.so.3"),
            "auth_libcrypto": os.path.join(args.auth_prefix, "lib/libcrypto.so.3"),
        },
        "totals": dict(totals, cases=len(cases)),
        "per_file": per_file,
        "failures": failures,
        "acceptable": acceptable,
        "cross_arm_differences": differences,
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps({"totals": out["totals"],
                      "failures": len(failures),
                      "cross_arm_differences": len(differences),
                      "acceptable": out["acceptable"]}, indent=1))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
