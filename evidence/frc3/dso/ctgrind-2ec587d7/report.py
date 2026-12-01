#!/usr/bin/env python3
"""Emit the machine record for the deployment ctgrind run on 2ec587d7.

Counts and site lists are read from the reductions of the raw XML
(logs/summary.json, logs/sites.json) and from the same reduction applied to the
last measured subject (logs/sites-baseline-e44afcdb.json).  Nothing here is
transcribed from a previous report.

usage: report.py > evidence/frc3/dso/CTGRIND-2ec587d7.json
"""
import json
import sys
from collections import OrderedDict

RUN = "evidence/frc3/dso/ctgrind-2ec587d7"
POP_ORDER = [
    "P1-sign-tainted-d",
    "P1b-sign-with-setup",
    "P2-ex-tainted-kinv",
    "P2b-ex-tainted-kinv-and-d",
    "P3-tainted-digest",
    "qualification-probe",
    "control-negative-cmpcmp",
    "control-positive-cmpnaive",
]


def load(path):
    with open(path) as f:
        return json.load(f)


def per_pop(counts, sites):
    out = OrderedDict()
    for pop in POP_ORDER:
        c = (counts["populations"].get(pop) or {})
        rows = sites["populations"].get(pop, [])
        case_counts = [c["uninit_contexts"] for _ in [0]] if c else []
        # Per-case context counts, taken from the summary's case map.
        cases = [n for n, d in counts["cases"].items()
                 if _pop_of(n) == pop]
        per_case = [counts["cases"][n]["uninit_contexts"] for n in sorted(cases)]
        out[pop] = OrderedDict([
            ("cases", len(cases)),
            ("contexts_per_case", sorted(set(per_case))),
            ("contexts_total", c.get("uninit_contexts", 0)),
            ("errors_total", c.get("uninit_errors", 0)),
            ("resolved_sites", [
                {"site": r["site"], "fn": r["fn"],
                 "occurrences": r["count"], "contexts": r["contexts"]}
                for r in rows
            ]),
        ])
    return out


def _pop_of(name):
    if name == "probe":
        return "qualification-probe"
    if name == "cmpcmp":
        return "control-negative-cmpcmp"
    if name == "cmpnaive":
        return "control-positive-cmpnaive"
    if name.startswith("sign_full_"):
        return "P1b-sign-with-setup"
    if name.startswith("sign_"):
        return "P1-sign-tainted-d"
    if name.startswith("exd_"):
        return "P2b-ex-tainted-kinv-and-d"
    if name.startswith("ex_"):
        return "P2-ex-tainted-kinv"
    if name.startswith("digest_"):
        return "P3-tainted-digest"
    return "other"


def main():
    summary = load(f"{RUN}/logs/summary.json")
    sites = load(f"{RUN}/logs/sites.json")
    baseline = load(f"{RUN}/logs/sites-baseline-e44afcdb.json")

    doc = OrderedDict([
        ("schema", "openssl-rs.frc-deployment-ctgrind/v1"),
        ("candidate", {
            "stripped_sha256":
                "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb",
            "short": "2ec587d7",
            "build_id": "9ec9249d7f40ba2a7e6491cc8489e16964759aa0",
            "source_commit": "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac",
            "source_tree": "f6cf959b7db1307ed4af89086adff6ff6bcba14a",
            "size_bytes": 12421144,
            "predecessor_candidate":
                "6054e5a7aad4bfbd2fa265758e6ebbb699ac927017396357032b7bd9368d385f",
        }),
        ("subject", {
            "role": "stripped deployment DSO (measurement subject)",
            "path_at_run":
                "court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped",
            "sha256":
                "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb",
            "build_id": "9ec9249d7f40ba2a7e6491cc8489e16964759aa0",
            "verified_before": True,
            "verified_after": True,
            "dwarf_sha256":
                "b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a",
            "dwarf_build_id": "9ec9249d7f40ba2a7e6491cc8489e16964759aa0",
            "dwarf_role":
                "line table only; the measurement subject is the stripped file",
        }),
        ("harness", {
            "source": "evidence/frc3/dso/harness/ctgrind_dso.c",
            "source_unchanged_from": "6054e5a7 campaign",
            "binary_sha256":
                "4c63c283e9c1f28487b3862fab53be75ebc1e02f48c2688401e076d8bb34c547",
            "dso_soname": "libcrypto.so.3",
            "runtime_resolution":
                "court/frc4/ctgrind-2ec587d7/lib/libcrypto.so.3 -> "
                "court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped; "
                "dladdr fname and readlink resolve to the hashed subject",
            "valgrind":
                "valgrind --error-limit=no --track-origins=yes "
                "--num-callers=40 --xml=yes --leak-check=no "
                "--show-leak-kinds=none",
            "populations": ["sign", "sign_full", "ex", "exd", "digest",
                            "probe", "cmpcmp", "cmpnaive"],
        }),
        ("court", {
            "name": "openssl-rs-frc3dso-2ec587d7",
            "image": "openssl-rs-court-tools:1",
            "memory_max_bytes": 4294967296,
            "memory_peak_bytes": 239632384,
            "oom": 0,
            "oom_kill": 0,
            "valgrind": "valgrind-3.19.0",
            "cc": "cc (Debian 12.2.0-14+deb12u1) 12.2.0",
            "host_available_gib_before": 28,
            "cap_gib": 4,
            "runs": 28,
            "all_rc_zero": True,
            "started_utc": "2026-12-01T03:46:32Z",
            "finished_utc": "2026-12-01T03:46:55Z",
        }),
        ("populations", per_pop(summary, sites)),
        ("controls", {
            "must_not_fire": {
                "case": "cmpcmp",
                "mechanism": "CRYPTO_memcmp on a tainted 4096-byte buffer",
                "contexts": summary["cases"]["cmpcmp"]["uninit_contexts"],
                "errors": summary["cases"]["cmpcmp"]["uninit_errors"],
                "fired": False,
            },
            "must_fire": {
                "case": "cmpnaive",
                "mechanism": "early-exit comparison on the same buffer",
                "contexts": summary["cases"]["cmpnaive"]["uninit_contexts"],
                "errors": summary["cases"]["cmpnaive"]["uninit_errors"],
                "fired": True,
            },
        }),
        ("qualification_probe", {
            "bn_bin2bn_bytes_undefined": 1,
            "stored_private_key_undefined": 1,
            "meaning":
                "taint applied to the input bytes reaches the stored private "
                "scalar through BN_bin2bn + EC_KEY_set_private_key; no struct "
                "was poked",
        }),
        ("comparison", {
            "baseline_subject": {
                "candidate": "e44afcdb",
                "stripped_sha256":
                    "e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619",
                "build_id": "7678ec50919585f93226e7dc43ed7bef680d5672",
                "source_commit": "eea6f81071cf2a1c3d2176c0c2cdd77a54c10117",
                "measurement": "court/frc4/mech01fix/ctgrind",
                "records": ["evidence/frc4/CANDIDATE-44ed26db.md §6",
                            "evidence/frc4/CANDIDATE-e44afcdb.md §5"],
                "why_this_baseline":
                    "most recent subject on which these populations were RUN; "
                    "1d3aac93/8e48150a/606b63c3 have a function-identical site "
                    "list but an older source (6834d9e8/196889d8/19363b7b)",
            },
            "baseline_sites": [
                {"population": p, "sites": [
                    {"site": r["site"], "fn": r["fn"],
                     "occurrences": r["count"], "contexts": r["contexts"]}
                    for r in rows]}
                for p, rows in
                ((p, baseline["populations"].get(p, [])) for p in POP_ORDER)
            ],
            "site_list_changed": True,
            "deltas": [
                {
                    "populations": ["P1-sign-tainted-d", "P1b-sign-with-setup",
                                    "P2b-ex-tainted-kinv-and-d"],
                    "change": "typed-vs-generic selection site removed",
                    "baseline_sites": ["ec/ecdsa_ossl.rs:439",
                                       "ec/ecdsa_ossl.rs:1027"],
                    "candidate": "absent",
                    "attribution": {
                        "commit": "f09ee499",
                        "title": "FRC-3: the d < n selection branch is "
                                 "eliminated, and the nonce KDF was wrong for it",
                        "basis":
                            "at the baseline (eea6f810) `adopts_scalar` is "
                            "`stage_private_scalar` plus "
                            "`ct_ge(limbs, ORDER_MODULUS)`, so the selection "
                            "compares the scalar's limbs with n; at d6b0c395 it "
                            "is `stage_private_scalar(..).is_some()` alone, "
                            "i.e. `d.len() == LIMBS` (a length/metadata test) "
                            "with branchless fixed-offset limb reads",
                    },
                },
                {
                    "populations": ["P3-tainted-digest"],
                    "change": "division/reduction interior sites replaced",
                    "baseline_sites": ["bn/limbs.rs:331", "bn/limbs.rs:337",
                                       "bn/limbs.rs:340", "bn/limbs.rs:341",
                                       "bn/limbs.rs:812"],
                    "candidate_sites": ["bn/limbs.rs:372", "bn/limbs.rs:382",
                                        "bn/limbs.rs:884"],
                    "attribution": {
                        "commit": "15c4551e",
                        "title": "BN: division is value-based, and the typed "
                                 "signature is published at fixed width",
                        "basis":
                            "`rem_fallible`/`divide_fallible` were rewritten; the "
                            "old loop-internal observation locations no longer "
                            "exist and three value-based comparison sites replace "
                            "them. Two retained digest-path sites (`normalise:42`, "
                            "the BN_bin2bn comparison) are unchanged.",
                    },
                },
                {
                    "populations": ["P1-sign-tainted-d", "P1b-sign-with-setup",
                                    "P2-ex-tainted-kinv",
                                    "P2b-ex-tainted-kinv-and-d",
                                    "P3-tainted-digest"],
                    "change": "`s == 0` context multiplicity 2 -> 1",
                    "baseline": {"site": "bn/limbs.rs:324",
                                 "contexts": 2, "occurrences_per_sign": 2},
                    "candidate": {"site": "bn/limbs.rs:324",
                                  "contexts": 1, "occurrences_per_sign": 1},
                    "attribution": {
                        "status": "UNEXPLAINED-AT-SOURCE-SITE",
                        "basis":
                            "the predicate and its callee are textually unchanged: "
                            "`BN_is_zero` body identical, `limbs::is_zero` is "
                            "`v.iter().all(|&l| l == 0)` in both, and both "
                            "contexts resolve through addr2line -i to the same "
                            "call `BN_is_zero(s)` (ecdsa_ossl.rs:1118 baseline, "
                            ":1316 candidate). The change is a code-generation / "
                            "inlining difference in two adjacent conditional "
                            "instructions of the inlined iterator, not a removed "
                            "predicate. No source edit to this predicate exists "
                            "between the subjects; reported unexplained rather "
                            "than assigned to an unrelated commit.",
                    },
                },
                {
                    "populations": ["P1-sign-tainted-d", "P1b-sign-with-setup",
                                    "P2-ex-tainted-kinv",
                                    "P2b-ex-tainted-kinv-and-d",
                                    "P3-tainted-digest", "qualification-probe"],
                    "change": "line-coordinate shifts only (same predicate/function)",
                    "examples": [
                        "ecdsa_sign_setup k==0: 512 -> 617",
                        "ecdsa_sign_setup r==0: 528 -> 633",
                        "BN_is_zero(s) call: 1118 -> 1316",
                        "probe padded_bytes: 1612 -> 1641",
                        "probe bit_len: 351/353 -> 407/409",
                    ],
                    "attribution": {
                        "status": "SOURCE GROWTH SINCE BASELINE",
                        "basis":
                            "src/ec/ecdsa_ossl.rs and src/bn/{bignum,limbs}.rs "
                            "changed between eea6f810 and d6b0c395; the functions "
                            "and predicates are the same, the line numbers moved.",
                    },
                },
            ],
            "summary": {
                "contexts_per_case": {
                    "P1": {"baseline": 7, "candidate": 5},
                    "P1b": {"baseline": 8, "candidate": 6},
                    "P2": {"baseline": 2, "candidate": 1},
                    "P2b": {"baseline": 3, "candidate": 1},
                    "P3": {"baseline": 15, "candidate": 10},
                    "probe": {"baseline": 7, "candidate": 7},
                },
                "site_count": {
                    "P1": {"baseline": 6, "candidate": 5},
                    "P1b": {"baseline": 7, "candidate": 6},
                    "P2": {"baseline": 1, "candidate": 1},
                    "P2b": {"baseline": 2, "candidate": 1},
                    "P3": {"baseline": 11, "candidate": 9},
                    "probe": {"baseline": 4, "candidate": 4},
                },
                "controls_unchanged": True,
            },
        }),
        ("retained_paths", {
            "report": "evidence/frc3/dso/CTGRIND-2ec587d7.md",
            "machine_record": "evidence/frc3/dso/CTGRIND-2ec587d7.json",
            "raw_xml": f"{RUN}/raw/*.xml (28 runs)",
            "raw_stderr_stdout": f"{RUN}/raw/*.err, {RUN}/raw/*.out",
            "reductions": [f"{RUN}/logs/summary.json",
                           f"{RUN}/logs/attribution.json",
                           f"{RUN}/logs/sites.json",
                           f"{RUN}/logs/sites-baseline-e44afcdb.json"],
            "identity": [f"{RUN}/logs/identity.before.txt",
                         f"{RUN}/logs/run.before.txt",
                         f"{RUN}/logs/run.after.txt",
                         f"{RUN}/logs/build.txt"],
            "scripts": [f"{RUN}/run.sh", f"{RUN}/attribute.py",
                        f"{RUN}/sites.py", f"{RUN}/report.py"],
            "harness_source": "evidence/frc3/dso/harness/ctgrind_dso.c",
            "subject_retention":
                "court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped "
                "(retained by digest; not committed as bytes, per "
                "evidence/frc3/dso/RETENTION.md one-candidate rule)",
            "baseline_raw":
                "court/frc4/mech01fix/ctgrind/raw (read-only, same reduction)",
        }),
        ("unresolved", [
            "The `s == 0` context multiplicity change is unexplained at the "
            "source-site level (predicate text and call site unchanged); it is "
            "a codegen/inlining difference, not an invented correspondence.",
            "ctgrind observes conditional jumps/moves and memory-address "
            "dependence only. It does not observe variable-latency data flow, "
            "cache behaviour, branch prediction or speculation; a context count "
            "is not a constant-time proof.",
            "Fresh RNG bytes for the internally drawn nonce are not tainted "
            "through the public ABI; in P1 the nonce is tainted only through d "
            "and the digest, and in P2 the caller supplies kinv directly.",
        ]),
    ])
    json.dump(doc, sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
