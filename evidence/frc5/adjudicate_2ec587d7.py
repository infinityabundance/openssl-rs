#!/usr/bin/env python3
"""Build the candidate-bound FRC-5 adjudication for the frozen `2ec587d7` DSO.

Reads `evidence/frc5/CALL-SITES-2ec587d7.json` (produced by
`run_callsites_2ec587d7.py`) and writes
`evidence/frc5/candidate-2ec587d7.json`.

Every object site is grouped by the kernel and dispatch class that the resolver
established, and carries the resolver's per-call-site witness plus the
documented interface that fills the slot (ELF loader relocation, compiler
materialisation, or the direct call encoding).  No site is discharged: FRC-1,
FRC-2 and FRC-4 are PARTIAL at this candidate, so a target witness is not a
discharged precondition (AGENTS.md section 7 and section 22).
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INV = ROOT / "evidence/frc5/CALL-SITES-2ec587d7.json"
DELTA = ROOT / "evidence/frc5/candidate-2ec587d7.delta.json"
OUT = ROOT / "evidence/frc5/candidate-2ec587d7.json"

GROUP_KERNEL = {
    "mont_reduce_into": "P256-MONT-REDUCE",
    "wide_mul_x86": "P256-WIDE-MUL",
    "mont_mul_fallible": "GENERIC-MONT-MUL",
    "mont_mul_ladder_into": "GENERIC-MONT-LADDER",
    "mod_exp_core_consttime_staged": "GENERIC-MODEXP-STAGED",
}

FILLED_BY = {
    "direct": ("the call instruction encodes the target entry address; "
               "no function-pointer slot is involved"),
    "register-reaching-def": ("the compiler materialises the kernel entry with a "
                              "RIP-relative `lea` into the named register in the "
                              "same basic block; there is no runtime writer and "
                              "no application-controlled interface"),
    "rip-relative-memory-slot": ("the dynamic loader applies the DSO's single "
                                 "R_X86_64_RELATIVE relocation to this slot before "
                                 "RELRO; there is no runtime store and no "
                                 "application-controlled interface"),
}

COMMON_DEPENDENCY = (
    "FRC-1 (mathematical correctness) and FRC-2 (memory correctness) are PARTIAL "
    "at this candidate, so Pre(c) => P is not established at the site; a witness "
    "that the call targets the kernel is not a discharge of the kernel's "
    "precondition (AGENTS.md section 7 / section 22). FRC-6 per-kernel EXECUTED "
    "reachability is ABSENT, so the site is on a source/dynamic-executed "
    "operation path but is not individually witnessed as executed at this DSO."
)

GROUPS = {
    "P256-MONT-REDUCE": {
        "kernel": "mont_reduce_into",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["EVP_DigestSign* (ECDSA P-256)", "ECDH_compute_key (P-256)"],
        "reachability_witness": [
            "src/ec/ecdsa_ossl.rs:619 typed_base_mul_x",
            "src/ec/p256/fixed_base.rs:1243 typed_base_mul_x -> 426 table_mul -> 482 to_affine -> 492 to_canonical",
            "src/ec/p256/fixed_base.rs:128-138 fmul/fsqr -> FieldKernel::mul/sqr",
            "src/ec/ecdh_ossl.rs:221 EC_POINT_mul (P-256 typed field kernel)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_ecdsa.counts.txt (EVP_DigestSign consumer-direct)",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp256.counts.txt (ECDH_compute_key consumer-direct, rc=0)",
        ],
        "technical_dependency": COMMON_DEPENDENCY,
    },
    "P256-WIDE-MUL": {
        "kernel": "wide_mul_x86",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["EVP_DigestSign* (ECDSA P-256)", "ECDH_compute_key (P-256)"],
        "reachability_witness": [
            "src/ec/p256/fixed_base.rs:128-138 fmul/fsqr -> FieldKernel::mul/sqr",
            "src/ec/p256 (Arch<FieldKernel,FieldDomain>::mul/sqr call wide_mul_x86)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_ecdsa.counts.txt",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp256.counts.txt",
        ],
        "technical_dependency": COMMON_DEPENDENCY,
    },
    "GENERIC-MONT-MUL": {
        "kernel": "mont_mul_fallible",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": [
            "DH_compute_key + BN_mod_exp_mont_consttime",
            "EVP_DigestSign* (ECDSA P-384/P-521, RSA)",
            "ECDH_compute_key (P-384/P-521 generic path)",
        ],
        "reachability_witness": [
            "src/dh/key.rs:248 DH_compute_key -> 129 ossl_dh_compute_key -> 189 meth.bn_mod_exp",
            "src/dh/key.rs:411 dh_bn_mod_exp -> 438 bn_mod_exp_mont_policy",
            "src/bn/mont.rs:1112 bn_mod_exp_mont_impl -> 1187/1189 core -> run_mont_ladder",
            "src/bn/mont.rs:326 mont_set, :837 BN_to_montgomery, :951 BN_mod_mul_montgomery -> mont_mul_fallible",
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged -> mont_mul_fallible",
            "evidence/safe-compatible/openssh/call-witness/kex-diffie-hellman-group14-sha256.counts.txt (DH_compute_key consumer-direct)",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp384.counts.txt (BN_mod_exp_mont_consttime in-process)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_rsa.counts.txt (BN_mod_exp_mont_consttime in-process)",
        ],
        "technical_dependency": COMMON_DEPENDENCY,
    },
    "GENERIC-MONT-LADDER": {
        "kernel": "mont_mul_ladder_into",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": [
            "DH_compute_key + BN_mod_exp_mont_consttime",
            "EVP_DigestSign* (ECDSA P-384/P-521, RSA)",
            "ECDH_compute_key (P-384/P-521 generic path)",
        ],
        "reachability_witness": [
            "src/dh/key.rs:438 bn_mod_exp_mont_policy -> src/bn/mont.rs:1112 bn_mod_exp_mont_impl",
            "src/bn/mont.rs:1187/1189 -> mod_exp_core_consttime_policy/from_parts_prepared",
            "src/bn/arith.rs:2675 run_mont_ladder -> mont_mul_ladder_into",
            "evidence/safe-compatible/openssh/call-witness/kex-diffie-hellman-group14-sha256.counts.txt",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp384.counts.txt",
        ],
        "technical_dependency": COMMON_DEPENDENCY,
    },
    "GENERIC-MODEXP-STAGED": {
        "kernel": "mod_exp_core_consttime_staged",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": [
            "DH_compute_key + BN_mod_exp_mont_consttime",
            "EVP_DigestSign* (ECDSA P-384/P-521, RSA)",
            "ECDH_compute_key (P-384/P-521 generic path)",
        ],
        "reachability_witness": [
            "src/bn/mont.rs:1238 BN_mod_exp_mont_consttime -> 1286 mod_exp_core_consttime_from_parts_prepared",
            "src/bn/mont.rs:1112 bn_mod_exp_mont_impl -> 1187 mod_exp_core_consttime_policy",
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp384.counts.txt (BN_mod_exp_mont_consttime in-process)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_rsa.counts.txt",
        ],
        "technical_dependency": COMMON_DEPENDENCY,
    },
    "BN-CTX": {
        "kernel": None,
        "adjudication": "EXCLUDED",
        "reachable_from": ["BN_CTX_*"],
        "reachability_witness": [
            "the resolver enumerated every instruction that names a kernel entry: "
            "13 direct calls, 1 address materialisation, 1 data slot; none lies in "
            "a BN_CTX_* function (the 26 object sites are listed in the inventory)",
            "BN_CTX_start/get/end are workspace allocators and perform no arithmetic",
        ],
        "technical_dependency": None,
        "exclusion_note": (
            "empty-set exclusion, not a discharge: no FRC-5 site is reachable from "
            "BN_CTX_*. The separate BN_CTX poison-transition obligation is outside "
            "FRC-5 and remains NOT_RUN (no allocation-failure injection)."
        ),
    },
    "ECDSA-SIG-ASN1": {
        "kernel": None,
        "adjudication": "EXCLUDED",
        "reachable_from": ["d2i_ECDSA_SIG", "i2d_ECDSA_SIG"],
        "reachability_witness": [
            "src/ec/asn1.rs:444 d2i_ECDSA_SIG and :500 i2d_ECDSA_SIG perform DER "
            "(de)serialisation only",
            "the resolver found no kernel-address reference in either function",
        ],
        "technical_dependency": None,
        "exclusion_note": (
            "empty-set exclusion, not a discharge: no FRC-5 site is reachable from "
            "the signature (de)serialiser. The item-7.7 serialisation divergence is "
            "a separate obligation (FIXED deliberate), not an FRC-5 kernel site."
        ),
    },
}


def witness_record(site):
    w = site.get("witness") or {}
    kind = site["kind"]
    if kind == "rip-relative-memory-slot":
        slot = w.get("slot")
        written_at = None
        written_by = w.get("slot_written_by")
        written_in = w.get("slot_written_in")
    elif kind == "register-reaching-def":
        slot = w.get("slot")
        written_at = w.get("slot_written_at")
        written_by = w.get("slot_written_by")
        written_in = w.get("slot_written_in")
    else:
        slot = None
        written_at = None
        written_by = w.get("call_instruction")
        written_in = w.get("caller")
    return {
        "call_site": site["location"],
        "caller": site["caller"],
        "callee": site["callee"],
        "class": kind,
        "function_pointer_slot": slot,
        "slot_written_at": written_at,
        "slot_written_by": written_by,
        "slot_written_in": written_in,
        "target_symbol": w.get("target_symbol"),
        "target_address": w.get("target_address"),
        "filled_by": FILLED_BY[kind],
        "disposition": site["disposition"],
        "obligation": site["obligation"],
    }


def main():
    inv = json.loads(INV.read_text())
    delta = json.loads(DELTA.read_text())

    groups = {}
    for name, meta in GROUPS.items():
        sites = [s for s in inv["sites"]
                 if s["provenance"] == "object"
                 and GROUP_KERNEL.get(s["callee"]) == name]
        record = dict(meta)
        record["object_site_count"] = len(sites)
        record["sites"] = [witness_record(s) for s in sites]
        groups[name] = record

    uncovered = [s for s in inv["sites"] if s["provenance"] == "object"
                 and s["callee"] not in GROUP_KERNEL]
    assert not uncovered, uncovered
    total_grouped = sum(g["object_site_count"] for g in groups.values())
    assert total_grouped == inv["counts"]["object"], (total_grouped, inv["counts"]["object"])

    source_blocked = [s for s in inv["sites"]
                      if s["provenance"] == "source" and s["disposition"] == "BLOCKED"]
    source_excluded = [s for s in inv["sites"]
                       if s["provenance"] == "source" and s["disposition"] == "EXCLUDED"]

    doc = {
        "schema": "openssl-rs.frc5.candidate-adjudication/v1",
        "artifact": inv["identity"],
        "inventory": "evidence/frc5/CALL-SITES-2ec587d7.json",
        "supersedes": {
            "record": "evidence/frc/closure-reeval/CALL-SITES-642d3e74.json",
            "note": ("the 642d3e74 record remains the evidence for that artifact and "
                     "is not edited; this record is the 2ec587d7-bound successor"),
        },
        "counts": inv["counts"],
        "resolution_classes": inv["resolution_classes"],
        "indirect_calls": inv["indirect_calls"],
        "kernel_slots": inv["kernel_slots"],
        "object_sites_grouped": total_grouped,
        "discharged_total": inv["counts"]["discharged"],
        "discharged_note": (
            "0 of 99. No site is discharged: FRC-1, FRC-2 and FRC-4 are PARTIAL at "
            "this candidate, and a per-call-site target witness is not a discharged "
            "precondition (AGENTS.md section 7 / section 22)."
        ),
        "groups": groups,
        "source_sites": {
            "total": inv["counts"]["source"],
            "blocked_production": len(source_blocked),
            "excluded_test_only": len(source_excluded),
            "note": ("source sites are bound to src/ of d6b0c395; the 37 production "
                     "sites are BLOCKED and the 36 test-only sites are EXCLUDED by the "
                     "tool's positive-scope witness. Source sites are not object call "
                     "sites: the inlined helpers have no named extent, so FRC-4 "
                     "source-to-binary correspondence is additionally unresolved."),
        },
        "diff_vs_642d3e74": delta["diff_vs_642d3e74"],
        "diff_vs_shipped": delta["diff_vs_shipped"],
        "reachability_axis": {
            "method": ("source-path citations to the executed entry points plus the "
                       "recorded dynamic call witnesses"),
            "frc6_executed_per_kernel": "ABSENT",
            "note": ("the dynamic witness attributes executed exported calls; it does "
                     "not trace the internal kernels. Per-kernel EXECUTED reachability "
                     "remains the FRC-6 gate."),
        },
    }
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", OUT.relative_to(ROOT))
    for name, g in groups.items():
        print(f"  {name:26s} {g['adjudication']:18s} sites={g['object_site_count']}")
    print("  discharged:", doc["discharged_total"], "/", inv["counts"]["total"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
