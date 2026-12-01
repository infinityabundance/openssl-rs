#!/usr/bin/env python3
"""Build the libssl `adc238f3` FRC-5 adjudication for curl's witnessed HTTPS GET.

v2 (per-site): the v1 adjudicator wrote one constant `KERNEL_DEPENDENCY` into
every kernel group and a hand-written "no FRC evidence names this code" prose
into the four non-kernel groups, without reading an FRC status
(`evidence/frc/FRC-1-2-4-DECOMPOSITION.md` section 4.1). This version derives
each group's and each site's dependency from the kernel or mechanism it names,
by reading `evidence/frc/FRC-ITEM-STATUS.json`.

Reads:
  evidence/frc5/CALL-SITES-libssl-adc238f3.json          (the libssl inventory)
  evidence/frc5/candidate-libssl-adc238f3.delta.json     (reconciliation)
  evidence/frc/FRC-ITEM-STATUS.json                      (per-item status)

Writes:
  evidence/frc5/candidate-libssl-adc238f3.per-site.json  (schema /v2)

The v1 `candidate-libssl-adc238f3.json` is not overwritten.

Adjudication vocabulary (AGENTS.md sections 7, 17, 22):
  DISCHARGED                   -- never assigned here (no item is complete and
                                  FRC-6 EXECUTED is ABSENT).
  EXCLUDED (witness)           -- the mechanism is not on curl's witnessed path,
                                  with a written witness; not a discharge.
  BLOCKED_TECHNICAL            -- the kernel has FRC-1 items, at least one is
                                  outstanding.
  BLOCKED_NO_FRC_COVERAGE      -- no FRC-1 item names the kernel/mechanism at
                                  all; more serious than a partial FRC.

Every object site carries the resolver's per-call-site witness plus the
per-kernel FRC derivation. No contract class is widened.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frc_status import (  # noqa: E402
    derive_kernel,
    derive_mechanism,
    dependency_text,
    load_named_records,
    load_status,
)

ROOT = Path(__file__).resolve().parents[2]
INV = ROOT / "evidence/frc5/CALL-SITES-libssl-adc238f3.json"
DELTA = ROOT / "evidence/frc5/candidate-libssl-adc238f3.delta.json"
V1 = ROOT / "evidence/frc5/candidate-libssl-adc238f3.json"
OUT = ROOT / "evidence/frc5/candidate-libssl-adc238f3.per-site.json"

KERNEL_GROUP = {
    "mont_reduce_into": "P256-MONT-REDUCE",
    "wide_mul_x86": "P256-WIDE-MUL",
    "mont_mul_fallible": "GENERIC-MONT-MUL",
    "mont_mul_ladder_into": "GENERIC-MONT-LADDER",
    "mod_exp_core_consttime_staged": "GENERIC-MODEXP-STAGED",
}

FILLED_BY = {
    "direct": ("the call instruction encodes the target entry address; no "
               "function-pointer slot is involved"),
    "register-reaching-def": ("the compiler materialises the kernel entry with a "
                              "RIP-relative `lea` into the named register in the "
                              "same basic block; no runtime writer, no "
                              "application-controlled interface"),
    "rip-relative-memory-slot": ("the dynamic loader applies the DSO's single "
                                 "R_X86_64_RELATIVE relocation to this slot before "
                                 "RELRO; no runtime store, no application-controlled "
                                 "interface"),
}

CURL_GET = ("curl 8.22.0 verified HTTPS GET: TLS 1.3 / TLS_AES_256_GCM_SHA384, "
            "RSA-2048 sha256WithRSAEncryption leaf+issuer, ssl_verify_result=0, "
            "http_code=200; negative control unrelated CA -> exit 60 / verify 20 "
            "(evidence/safe-compatible/curl/run-witness.txt)")

GROUP_META = {
    # ---- curl-level mechanisms (execute the embedded copy, no FRC-5 kernel) ----
    "TLS-HANDSHAKE": {
        "subject": "TLS 1.3 handshake: ECDHE key exchange and the HKDF key schedule "
                   "(HKDF-Expand/Extract over SHA-384; Finished MAC)",
        "reachable_from": ["SSL_connect / SSL_do_handshake on the verified GET"],
        "reachability_witness": [
            CURL_GET,
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_connect, SSL_new, SSL_set_connect_state, TLS_client_method bound)",
            "evidence/safe-compatible/curl/dynamic-reachability.md (libssl->libcrypto "
            "= 5 non-primitive symbols; ECDHE/HKDF do not cross into libcrypto)",
        ],
    },
    "TLS-RECORD": {
        "subject": "TLS 1.3 record layer: AES-256-GCM content protection and "
                   "SHA-384 HMAC",
        "reachable_from": ["SSL_read / SSL_write on the verified GET"],
        "reachability_witness": [
            CURL_GET,
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_read, SSL_write bound)",
        ],
    },
    "CERT-CHAIN-VERIFY": {
        "subject": "certificate-chain verification of RSA-2048 / sha256WithRSAEncryption "
                   "leaf+issuer against the configured CA store",
        "reachable_from": ["SSL_connect -> built-in chain verification (verify result 0)"],
        "reachability_witness": [
            CURL_GET,
            "negative control: unrelated CA rejected (curl_exit=60, "
            "ssl_verify_result=20) -- a real verification execution",
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_CTX_set_verify, SSL_get_verify_result bound); the strict verify "
            "callback is not set, so no application verify callback is on the path",
        ],
    },
    "X509-PARSE": {
        "subject": "X.509 / ASN.1 parsing of the presented chain inside libssl's copy",
        "reachable_from": ["SSL_connect handshake certificate message parsing"],
        "reachability_witness": [
            CURL_GET,
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_get1_peer_certificate, SSL_get_peer_cert_chain bound after the "
            "handshake parsed the chain)",
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libcrypto.txt "
            "(62 X509_/ASN1_/PEM_ calls are curl's *display* surface against the "
            "libcrypto DSO; they are a different surface from the embedded parse)",
        ],
    },
    # ---- the five FRC-5 kernel groups (the crypto the copy actually runs) ----
    "P256-MONT-REDUCE": {
        "kernel": "mont_reduce_into",
        "reachable_from": ["ECDSA P-256 / ECDH P-256 -- NOT witnessed on this GET"],
        "reachability_witness": [
            CURL_GET,
            "the leaf/issuer certificates are RSA-2048 (witnessed), so P-256 is not "
            "on the certificate path; the TLS 1.3 key-exchange group is not recorded, "
            "so P-256 ECDHE execution is neither witnessed nor excluded",
        ],
    },
    "P256-WIDE-MUL": {
        "kernel": "wide_mul_x86",
        "reachable_from": ["ECDSA P-256 / ECDH P-256 -- NOT witnessed on this GET"],
        "reachability_witness": [
            CURL_GET,
            "RSA-2048 certificate (witnessed); TLS 1.3 group not recorded",
        ],
    },
    "GENERIC-MONT-MUL": {
        "kernel": "mont_mul_fallible",
        "reachable_from": ["RSA-2048 signature verification (BN modexp) on the GET"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged -> mont_mul_fallible",
            "src/bn/mont.rs:326 mont_set, :837 BN_to_montgomery, :951 "
            "BN_mod_mul_montgomery -> mont_mul_fallible",
            "source paths are the same commit d6b0c395 as candidate-2ec587d7.json; the "
            "RSA verify entry is reached from SSL_connect's built-in verification",
        ],
    },
    "GENERIC-MONT-LADDER": {
        "kernel": "mont_mul_ladder_into",
        "reachable_from": ["RSA-2048 signature verification (BN_mod_exp_mont_consttime)"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/mont.rs:1238 BN_mod_exp_mont_consttime -> 1286; "
            "src/bn/arith.rs:2675 run_mont_ladder -> mont_mul_ladder_into",
        ],
    },
    "GENERIC-MODEXP-STAGED": {
        "kernel": "mod_exp_core_consttime_staged",
        "reachable_from": ["RSA-2048 signature verification (BN_mod_exp_mont_consttime)"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/mont.rs:1238 BN_mod_exp_mont_consttime -> 1286 "
            "mod_exp_core_consttime_from_parts_prepared; "
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged",
        ],
    },
}


def witness_record(site, derived):
    w = site.get("witness") or {}
    kind = site["kind"]
    slot = w.get("slot")
    return {
        "call_site": site["location"],
        "caller": site["caller"],
        "callee": site["callee"],
        "provenance": site["provenance"],
        "class": kind,
        "function_pointer_slot": slot,
        "slot_written_at": w.get("slot_written_at"),
        "slot_written_by": w.get("slot_written_by"),
        "slot_written_in": w.get("slot_written_in"),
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
        if kernel:
            sites = [s for s in inv["sites"]
                     if s["provenance"] == "object" and s["callee"] == kernel]
            derived = derive_kernel(reg, kernel, "object", records)
            record = dict(meta)
            record["adjudication"] = derived["classification"]
            record["coverage"] = derived["coverage"]
            record["technical_dependency"] = dependency_text(derived)
            record["frc_dependency"] = derived
            record["adjudication_basis"] = derived["reason"]
            record["object_site_count"] = len(sites)
            record["sites"] = [witness_record(s, derived) for s in sites]
        else:
            sites = []
            derived = derive_mechanism(reg, name)
            record = dict(meta)
            record["adjudication"] = derived["classification"]
            record["coverage"] = derived["coverage"]
            record["technical_dependency"] = dependency_text(derived)
            record["frc_dependency"] = derived
            record["adjudication_basis"] = derived["reason"]
            record["object_site_count"] = 0
            record["sites"] = []
        groups[name] = record

    kernel_sites = sum(g["object_site_count"] for g in groups.values())
    assert kernel_sites == inv["counts"]["object"], (kernel_sites, inv["counts"]["object"])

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

    rec_delta = delta["reconciliation"]
    doc = {
        "schema": "openssl-rs.frc5.libssl-adjudication/v2",
        "supersedes_schema": "openssl-rs.frc5.libssl-adjudication/v1",
        "artifact": inv["identity"],
        "inventory": "evidence/frc5/CALL-SITES-libssl-adc238f3.json",
        "reconciliation": "evidence/frc5/candidate-libssl-adc238f3.delta.json",
        "frc_status_record": "evidence/frc/FRC-ITEM-STATUS.json",
        "supersedes": {
            "record": "evidence/frc5/candidate-libssl-adc238f3.json",
            "note": ("the v1 record remains the evidence for this artifact under "
                     "its own schema and is not edited; this is its per-site v2 "
                     "successor, derived from the same inventory"),
        },
        "counts": inv["counts"],
        "resolution_classes": inv["resolution_classes"],
        "indirect_calls": inv["indirect_calls"],
        "kernel_slots": inv["kernel_slots"],
        "object_sites_grouped": kernel_sites,
        "discharged_total": sum(
            1 for g in groups.values() for s in g["sites"]
            if s["adjudication"] == "DISCHARGED"
        ),
        "discharged_note": (
            "0 discharged. Every kernel group has at least one outstanding FRC-1 "
            "item, the four non-kernel mechanisms have no FRC coverage at all, and "
            "FRC-6 EXECUTED is ABSENT; a per-call-site target witness is not a "
            "discharged precondition (AGENTS.md section 7 / section 22)."),
        "groups": groups,
        "source_sites": {
            "total": inv["counts"]["source"],
            "blocked_production": len(source_blocked),
            "excluded_test_only": len(source_excluded),
            "by_callee": by_callee,
            "sites": source_records,
            "no_frc_coverage": no_cov,
            "note": ("source sites are bound to src/ of d6b0c395; identical to the "
                     "libcrypto inventory because the source is identical. They are "
                     "not object call sites. The two mont_mul_cios_into production "
                     "sites have no FRC-1 item and are BLOCKED_NO_FRC_COVERAGE."),
        },
        "migration": {
            "from": "openssl-rs.frc5.libssl-adjudication/v1",
            "to": "openssl-rs.frc5.libssl-adjudication/v2",
            "group_changes": group_changes,
            "source_site_changes": source_changes,
            "counts": {
                "groups_changed": len(group_changes),
                "object_sites_changed": 0,
                "source_sites_changed": len(source_changes),
                "inventory_sites_changed": len(source_changes),
                "no_frc_coverage_sites": len(no_cov),
            },
            "note": ("the four non-kernel mechanisms (TLS-HANDSHAKE, TLS-RECORD, "
                     "CERT-CHAIN-VERIFY, X509-PARSE) move from BLOCKED_TECHNICAL to "
                     "BLOCKED_NO_FRC_COVERAGE: no FRC-1/2/4 item names their code. "
                     "The five kernel groups keep BLOCKED_TECHNICAL with per-kernel "
                     "dependencies. The two mont_mul_cios_into source sites move to "
                     "BLOCKED_NO_FRC_COVERAGE."),
        },
        "reconciliation_summary": {
            "common_same_code_object_sites": rec_delta["common_same_code_sites"],
            "only_in_libssl": rec_delta["only_in_libssl"],
            "only_in_libcrypto": rec_delta["only_in_libcrypto"],
            "crate_disambiguator": rec_delta["crate_disambiguator"],
            "llvm_module_hashes": rec_delta["llvm_module_hashes"],
            "object_callers_identical": rec_delta["object_callers_identical"],
            "kernel_symbol_sizes_identical": all(
                v["size_identical"] for v in rec_delta["kernel_symbols"].values()),
            "note": ("all 26 object sites are the same code (same 22 distinct "
                     "(caller, callee, class) keys, matching multiplicity, same "
                     "crate disambiguator and identical .llvm. module hash, same "
                     "kernel sizes) at shifted addresses; the object caller set is "
                     "identical; the kernel instruction streams are identical after "
                     "address normalisation (evidence/frc5/kernel_identical_check.py)."),
        },
        "reachability_axis": {
            "method": ("source-path citations to the executed curl entry points plus "
                       "the recorded dynamic call witnesses in "
                       "evidence/safe-compatible/curl/"),
            "frc6_executed_per_kernel": reg["items"]["FRC-6"]["EXECUTED"]["status"],
            "frc6_libssl": ("evidence/frc6/WITNESSES-libssl-adc238f3.json: 33 curl->"
                            "libssl imports, all NO_PATH in a direct-call graph; "
                            "EXECUTED remains ABSENT"),
            "note": ("the dynamic witness attributes executed exported calls; it does "
                     "not trace the internal kernels. Per-kernel EXECUTED reachability "
                     "is the FRC-6 gate and is not met."),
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
    for c in group_changes:
        print(f"    {c['name']} {c['before']} -> {c['after']} (sites={c['object_sites']})")
    for c in source_changes:
        print(f"    {c['call_site']} {c['callee']} {c['before']} -> {c['after']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
