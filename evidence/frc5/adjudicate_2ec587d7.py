#!/usr/bin/env python3
"""Build the candidate-bound FRC-5 adjudication for the frozen `2ec587d7` DSO.

v2 (per-site): the v1 adjudicator wrote one constant dependency string
(`COMMON_DEPENDENCY`) into every blocked group and never read an FRC status
(`evidence/frc/FRC-1-2-4-DECOMPOSITION.md` section 4.1). This version derives
the dependency from each site's actual kernel (symbol, algorithm family and
deployed widths) by reading `evidence/frc/FRC-ITEM-STATUS.json`, the
machine-readable projection of the decomposition's item statuses.

Reads:
  evidence/frc5/CALL-SITES-2ec587d7.json          (the inventory)
  evidence/frc5/candidate-2ec587d7.delta.json     (reconciliation)
  evidence/frc/FRC-ITEM-STATUS.json               (per-item status)

Writes:
  evidence/frc5/candidate-2ec587d7.per-site.json  (schema /v2)

The v1 `candidate-2ec587d7.json` is not overwritten: it remains the evidence
for its own subject under its own schema. This record is its v2 successor.

Every object site is grouped by the kernel and dispatch class the resolver
established, and now also carries the per-site FRC derivation. A site whose
kernel has no FRC-1 item is `BLOCKED_NO_FRC_COVERAGE`, which is more serious
than `BLOCKED_TECHNICAL`. No site is discharged.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frc_status import (  # noqa: E402
    derive_kernel,
    dependency_text,
    load_named_records,
    load_status,
)

ROOT = Path(__file__).resolve().parents[2]
INV = ROOT / "evidence/frc5/CALL-SITES-2ec587d7.json"
DELTA = ROOT / "evidence/frc5/candidate-2ec587d7.delta.json"
V1 = ROOT / "evidence/frc5/candidate-2ec587d7.json"
OUT = ROOT / "evidence/frc5/candidate-2ec587d7.per-site.json"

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

GROUP_META = {
    "P256-MONT-REDUCE": {
        "kernel": "mont_reduce_into",
        "reachable_from": ["EVP_DigestSign* (ECDSA P-256)", "ECDH_compute_key (P-256)"],
        "reachability_witness": [
            "src/ec/ecdsa_ossl.rs:619 typed_base_mul_x",
            "src/ec/p256/fixed_base.rs:1243 typed_base_mul_x -> 426 table_mul -> 482 to_affine -> 492 to_canonical",
            "src/ec/p256/fixed_base.rs:128-138 fmul/fsqr -> FieldKernel::mul/sqr",
            "src/ec/ecdh_ossl.rs:221 EC_POINT_mul (P-256 typed field kernel)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_ecdsa.counts.txt (EVP_DigestSign consumer-direct)",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp256.counts.txt (ECDH_compute_key consumer-direct, rc=0)",
        ],
    },
    "P256-WIDE-MUL": {
        "kernel": "wide_mul_x86",
        "reachable_from": ["EVP_DigestSign* (ECDSA P-256)", "ECDH_compute_key (P-256)"],
        "reachability_witness": [
            "src/ec/p256/fixed_base.rs:128-138 fmul/fsqr -> FieldKernel::mul/sqr",
            "src/ec/p256 (Arch<FieldKernel,FieldDomain>::mul/sqr call wide_mul_x86)",
            "evidence/safe-compatible/openssh/call-witness/sign-id_ecdsa.counts.txt",
            "evidence/safe-compatible/openssh/call-witness/kex-ecdh-sha2-nistp256.counts.txt",
        ],
    },
    "GENERIC-MONT-MUL": {
        "kernel": "mont_mul_fallible",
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
    },
    "GENERIC-MONT-LADDER": {
        "kernel": "mont_mul_ladder_into",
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
    },
    "GENERIC-MODEXP-STAGED": {
        "kernel": "mod_exp_core_consttime_staged",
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
        "exclusion_note": (
            "empty-set exclusion, not a discharge: no FRC-5 site is reachable from "
            "the signature (de)serialiser. The item-7.7 serialisation divergence is "
            "a separate obligation (FIXED deliberate), not an FRC-5 kernel site."
        ),
    },
}


def witness_record(site, derived):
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
        "provenance": site["provenance"],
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
        "adjudication": derived["classification"],
        "coverage": derived["coverage"],
        "kernel_family": derived["kernel_family"],
        "deployed_widths_limbs": derived["deployed_widths_limbs"],
        "frc_dependency": derived,
    }


def source_site_record(reg, site, records):
    derived = derive_kernel(reg, site["callee"], "source", records)
    return {
        "call_site": site["location"],
        "caller": site["caller"],
        "callee": site["callee"],
        "provenance": "source",
        "disposition": site["disposition"],
        "adjudication": derived["classification"],
        "coverage": derived["coverage"],
        "kernel_family": derived["kernel_family"],
        "deployed_widths_limbs": derived["deployed_widths_limbs"],
        "frc_dependency": derived,
    }


def main():
    reg = load_status()
    records = load_named_records()
    inv = json.loads(INV.read_text())
    delta = json.loads(DELTA.read_text())

    groups = {}
    for name, meta in GROUP_META.items():
        kernel = meta.get("kernel")
        sites = [s for s in inv["sites"]
                 if s["provenance"] == "object"
                 and GROUP_KERNEL.get(s["callee"]) == name]
        record = dict(meta)
        if meta.get("adjudication") == "EXCLUDED":
            derived = None
            record["coverage"] = "EXCLUDED_EMPTY_SET"
            record["technical_dependency"] = None
            record["frc_dependency"] = None
            record["adjudication_basis"] = meta["exclusion_note"]
        else:
            derived = derive_kernel(reg, kernel, "object", records)
            record["adjudication"] = derived["classification"]
            record["coverage"] = derived["coverage"]
            record["technical_dependency"] = dependency_text(derived)
            record["frc_dependency"] = derived
            record["adjudication_basis"] = derived["reason"]
        record["object_site_count"] = len(sites)
        record["sites"] = [
            witness_record(s, derived if derived is not None
                           else derive_kernel(reg, None, "object", records))
            for s in sites
        ]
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

    source_records = [source_site_record(reg, s, records) for s in source_blocked]
    by_callee = {}
    for rec in source_records:
        key = rec["callee"]
        entry = by_callee.setdefault(key, {
            "callee": key,
            "count": 0,
            "adjudication": rec["adjudication"],
            "coverage": rec["coverage"],
            "kernel_family": rec["kernel_family"],
            "deployed_widths_limbs": rec["deployed_widths_limbs"],
            "frc1_items": [i["item"] for i in rec["frc_dependency"]["frc1"]],
            "blocking": rec["frc_dependency"]["blocking"],
        })
        entry["count"] += 1
    no_cov = [r for r in source_records if r["adjudication"] == "BLOCKED_NO_FRC_COVERAGE"]

    old = json.loads(V1.read_text()) if V1.exists() else None
    group_changes = []
    if old:
        for name, g in groups.items():
            before = old.get("groups", {}).get(name, {}).get("adjudication")
            after = g["adjudication"]
            if before != after:
                group_changes.append({
                    "kind": "group", "name": name,
                    "before": before, "after": after,
                    "object_sites": g["object_site_count"],
                })
    source_changes = []
    for rec in source_records:
        # v1 had one disposition per site; every BLOCKED production source site
        # was implicitly BLOCKED_TECHNICAL under the constant dependency.
        before = "BLOCKED_TECHNICAL"
        if before != rec["adjudication"]:
            source_changes.append({
                "kind": "source-site",
                "call_site": rec["call_site"],
                "caller": rec["caller"],
                "callee": rec["callee"],
                "before": before,
                "after": rec["adjudication"],
            })

    doc = {
        "schema": "openssl-rs.frc5.candidate-adjudication/v2",
        "supersedes_schema": "openssl-rs.frc5.candidate-adjudication/v1",
        "artifact": inv["identity"],
        "inventory": "evidence/frc5/CALL-SITES-2ec587d7.json",
        "frc_status_record": "evidence/frc/FRC-ITEM-STATUS.json",
        "supersedes": {
            "record": "evidence/frc5/candidate-2ec587d7.json",
            "note": ("the v1 record remains the evidence for this artifact under "
                     "its own schema and is not edited; this is its per-site v2 "
                     "successor, derived from the same inventory"),
        },
        "counts": inv["counts"],
        "resolution_classes": inv["resolution_classes"],
        "indirect_calls": inv["indirect_calls"],
        "kernel_slots": inv["kernel_slots"],
        "object_sites_grouped": total_grouped,
        "discharged_total": sum(
            1 for g in groups.values() for s in g["sites"]
            if s["adjudication"] == "DISCHARGED"
        ),
        "discharged_note": (
            "0 discharged. Every kernel has at least one outstanding FRC-1 item "
            "(or no FRC-1 item at all), and FRC-6 EXECUTED is ABSENT; a per-site "
            "target witness is not a discharged precondition (AGENTS.md section 7 "
            "/ section 22)."),
        "groups": groups,
        "source_sites": {
            "total": inv["counts"]["source"],
            "blocked_production": len(source_blocked),
            "excluded_test_only": len(source_excluded),
            "by_callee": by_callee,
            "sites": source_records,
            "no_frc_coverage": no_cov,
            "note": ("source sites are bound to src/ of d6b0c395; the 37 production "
                     "sites are BLOCKED and the 36 test-only sites are EXCLUDED by "
                     "the tool's positive-scope witness. Each production site now "
                     "carries the derivation for the helper it targets; "
                     "`no_frc_coverage` lists the sites whose helper has no FRC-1 "
                     "item. Source sites are not object call sites: the inlined "
                     "helpers have no named extent, so FRC-4 source-to-binary "
                     "correspondence is additionally a site blocker."),
        },
        "migration": {
            "from": "openssl-rs.frc5.candidate-adjudication/v1",
            "to": "openssl-rs.frc5.candidate-adjudication/v2",
            "group_changes": group_changes,
            "source_site_changes": source_changes,
            "counts": {
                "groups_changed": len(group_changes),
                "object_sites_changed": 0,
                "source_sites_changed": len(source_changes),
                "inventory_sites_changed": len(source_changes),
                "no_frc_coverage_sites": len(no_cov),
            },
            "note": ("the five object kernel groups keep the BLOCKED_TECHNICAL "
                     "category but their dependency strings are now per-kernel; "
                     "the two source sites targeting mont_mul_cios_into move to "
                     "BLOCKED_NO_FRC_COVERAGE. FRC-2 kernel-path is established "
                     "and is no longer printed as a blocker."),
        },
        "diff_vs_642d3e74": delta["diff_vs_642d3e74"],
        "diff_vs_shipped": delta["diff_vs_shipped"],
        "reachability_axis": {
            "method": ("source-path citations to the executed entry points plus the "
                       "recorded dynamic call witnesses"),
            "frc6_executed_per_kernel": reg["items"]["FRC-6"]["EXECUTED"]["status"],
            "note": ("the dynamic witness attributes executed exported calls; it does "
                     "not trace the internal kernels. Per-kernel EXECUTED reachability "
                     "remains the FRC-6 gate and is not met."),
        },
    }
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", OUT.relative_to(ROOT))
    for name, g in groups.items():
        print(f"  {name:26s} {g['adjudication']:25s} sites={g['object_site_count']}")
    print(f"  source blocked={len(source_blocked)} "
          f"no_frc_coverage={len(no_cov)}")
    print(f"  category changes: groups={len(group_changes)} "
          f"source_sites={len(source_changes)}")
    for c in source_changes:
        print(f"    {c['call_site']} {c['callee']} {c['before']} -> {c['after']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
