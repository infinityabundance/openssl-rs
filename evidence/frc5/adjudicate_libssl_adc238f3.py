#!/usr/bin/env python3
"""Build the libssl `adc238f3` FRC-5 adjudication for curl's witnessed HTTPS GET.

Reads:
  evidence/frc5/CALL-SITES-libssl-adc238f3.json        (the libssl inventory)
  evidence/frc5/candidate-libssl-adc238f3.delta.json   (reconciliation vs libcrypto)

Writes:
  evidence/frc5/candidate-libssl-adc238f3.json

Adjudication vocabulary, exactly three labels (AGENTS.md sections 7, 17, 22):
  DISCHARGED        -- never assigned: FRC-1/FRC-2/FRC-4 are PARTIAL, so a
                       per-call-site target witness is not a discharged
                       precondition.
  EXCLUDED (witness)-- the mechanism is not on curl's witnessed path, with a
                       written witness; an empty-set exclusion, not a discharge.
  BLOCKED_TECHNICAL -- the mechanism is on the path but a named technical
                       dependency is unmet.

Every object site carries the resolver's per-call-site witness.  No contract
class is widened to absorb an application callback: the three resolved classes
(direct, register-reaching-def, rip-relative-memory-slot) are compiler/loader
materialisations of the kernel's own entry address, never an application-written
function pointer.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INV = ROOT / "evidence/frc5/CALL-SITES-libssl-adc238f3.json"
DELTA = ROOT / "evidence/frc5/candidate-libssl-adc238f3.delta.json"
OUT = ROOT / "evidence/frc5/candidate-libssl-adc238f3.json"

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

# The dependency that blocks every kernel group at this DSO.
KERNEL_DEPENDENCY = (
    "FRC-1 (mathematical correctness) and FRC-2 (memory correctness) are PARTIAL "
    "at this source commit, so Pre(c) => P is not established at the site; a "
    "per-call-site witness that the call targets the kernel is not a discharge of "
    "the kernel's precondition (AGENTS.md section 7 / section 22). FRC-4 "
    "source-to-binary correspondence is PARTIAL for the inlined helpers. FRC-6 "
    "per-kernel EXECUTED reachability at this DSO is ABSENT (all 33 curl->libssl "
    "imports are NO_PATH in a direct-call graph). The kernel object code IS "
    "instruction-identical to the libcrypto `2ec587d7` copy (same crate "
    "disambiguator, same size, normalised instruction stream equal), so the "
    "kernel-level FRC-5 evidence describes the bytes -- but the obligation itself "
    "is still not discharged."
)

CURL_GET = ("curl 8.22.0 verified HTTPS GET: TLS 1.3 / TLS_AES_256_GCM_SHA384, "
            "RSA-2048 sha256WithRSAEncryption leaf+issuer, ssl_verify_result=0, "
            "http_code=200; negative control unrelated CA -> exit 60 / verify 20 "
            "(evidence/safe-compatible/curl/run-witness.txt)")

GROUPS = {
    # ---- curl-level mechanisms (execute the embedded copy, no FRC-5 kernel) ----
    "TLS-HANDSHAKE": {
        "subject": "TLS 1.3 handshake: ECDHE key exchange and the HKDF key schedule "
                   "(HKDF-Expand/Extract over SHA-384; Finished MAC)",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["SSL_connect / SSL_do_handshake on the verified GET"],
        "reachability_witness": [
            CURL_GET,
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_connect, SSL_new, SSL_set_connect_state, TLS_client_method bound)",
            "evidence/safe-compatible/curl/dynamic-reachability.md (libssl->libcrypto "
            "= 5 non-primitive symbols; ECDHE/HKDF do not cross into libcrypto)",
        ],
        "technical_dependency": (
            "The ECDHE and HKDF primitives execute libssl `adc238f3`'s embedded "
            "static crypto copy, not the libcrypto `2ec587d7` DSO under which the "
            "safety evidence was generated. Those primitives are NOT among the five "
            "FRC-5 kernels, so the new libssl FRC-5 inventory does not cover them, "
            "and no FRC-1/2/4 evidence names this code. The negotiated TLS 1.3 group "
            "is not recorded (the trace group field is blank), so even P-256-vs-X25519 "
            "is unwitnessed."),
    },
    "TLS-RECORD": {
        "subject": "TLS 1.3 record layer: AES-256-GCM content protection and "
                   "SHA-384 HMAC",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["SSL_read / SSL_write on the verified GET"],
        "reachability_witness": [
            CURL_GET,
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_read, SSL_write bound)",
        ],
        "technical_dependency": (
            "AES-256-GCM/GHASH/HMAC-SHA384 execute the embedded copy in libssl "
            "`adc238f3`; they are not FRC-5 kernels, so no FRC-5 inventory (libcrypto "
            "or libssl) covers them, and no FRC-1/2/4 evidence names this code."),
    },
    "CERT-CHAIN-VERIFY": {
        "subject": "certificate-chain verification of RSA-2048 / sha256WithRSAEncryption "
                   "leaf+issuer against the configured CA store",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["SSL_connect -> built-in chain verification (verify result 0)"],
        "reachability_witness": [
            CURL_GET,
            "negative control: unrelated CA rejected (curl_exit=60, "
            "ssl_verify_result=20) -- a real verification execution",
            "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt "
            "(SSL_CTX_set_verify, SSL_get_verify_result bound); the strict verify "
            "callback is not set, so no application verify callback is on the path",
        ],
        "technical_dependency": (
            "RSA PKCS#1 v1.5 verify executes the embedded copy and reaches the "
            "generic Montgomery kernels (GENERIC-MONT-MUL / -LADDER / -MODEXP-STAGED). "
            "Those kernel sites are now inventoried against libssl `adc238f3` and are "
            "instruction-identical to the libcrypto `2ec587d7` copy, but the "
            "obligation is 0 discharged: FRC-1/FRC-2/FRC-4 PARTIAL. The RSA/BIGNUM "
            "surrounding code is not an FRC-5 kernel."),
    },
    "X509-PARSE": {
        "subject": "X.509 / ASN.1 parsing of the presented chain inside libssl's copy",
        "adjudication": "BLOCKED_TECHNICAL",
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
        "technical_dependency": (
            "The handshake's chain parse executes the embedded copy in libssl "
            "`adc238f3`; ASN.1/X.509 decoding is not an FRC-5 kernel, so no FRC-5 "
            "inventory covers it, and no FRC-1/2/4 evidence names this code. curl's "
            "direct libcrypto X509_* calls (CA load, display) are a separate surface "
            "bound to the 2ec587d7 DSO and are not a safety result for this copy."),
    },
    # ---- the five FRC-5 kernel groups (the crypto the copy actually runs) ----
    "P256-MONT-REDUCE": {
        "kernel": "mont_reduce_into",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["ECDSA P-256 / ECDH P-256 -- NOT witnessed on this GET"],
        "reachability_witness": [
            CURL_GET,
            "the leaf/issuer certificates are RSA-2048 (witnessed), so P-256 is not "
            "on the certificate path; the TLS 1.3 key-exchange group is not recorded, "
            "so P-256 ECDHE execution is neither witnessed nor excluded",
        ],
        "technical_dependency": KERNEL_DEPENDENCY + (
            " Reachability from curl's GET is additionally unwitnessed: the "
            "negotiated group is not recorded, so this group is not EXCLUDED (an "
            "exclusion needs a witness), merely not shown to run."),
    },
    "P256-WIDE-MUL": {
        "kernel": "wide_mul_x86",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["ECDSA P-256 / ECDH P-256 -- NOT witnessed on this GET"],
        "reachability_witness": [
            CURL_GET,
            "RSA-2048 certificate (witnessed); TLS 1.3 group not recorded",
        ],
        "technical_dependency": KERNEL_DEPENDENCY + (
            " Reachability from curl's GET is additionally unwitnessed (group not "
            "recorded), so this group is not EXCLUDED."),
    },
    "GENERIC-MONT-MUL": {
        "kernel": "mont_mul_fallible",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["RSA-2048 signature verification (BN modexp) on the GET"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged -> mont_mul_fallible",
            "src/bn/mont.rs:326 mont_set, :837 BN_to_montgomery, :951 "
            "BN_mod_mul_montgomery -> mont_mul_fallible",
            "source paths are the same commit d6b0c395 as candidate-2ec587d7.json; the "
            "RSA verify entry is reached from SSL_connect's built-in verification",
        ],
        "technical_dependency": KERNEL_DEPENDENCY,
    },
    "GENERIC-MONT-LADDER": {
        "kernel": "mont_mul_ladder_into",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["RSA-2048 signature verification (BN_mod_exp_mont_consttime)"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/mont.rs:1238 BN_mod_exp_mont_consttime -> 1286; "
            "src/bn/arith.rs:2675 run_mont_ladder -> mont_mul_ladder_into",
        ],
        "technical_dependency": KERNEL_DEPENDENCY,
    },
    "GENERIC-MODEXP-STAGED": {
        "kernel": "mod_exp_core_consttime_staged",
        "adjudication": "BLOCKED_TECHNICAL",
        "reachable_from": ["RSA-2048 signature verification (BN_mod_exp_mont_consttime)"],
        "reachability_witness": [
            CURL_GET,
            "src/bn/mont.rs:1238 BN_mod_exp_mont_consttime -> 1286 "
            "mod_exp_core_consttime_from_parts_prepared; "
            "src/bn/arith.rs:2551 mod_exp_core_consttime_staged",
        ],
        "technical_dependency": KERNEL_DEPENDENCY,
    },
}


def witness_record(site):
    w = site.get("witness") or {}
    kind = site["kind"]
    slot = w.get("slot")
    return {
        "call_site": site["location"],
        "caller": site["caller"],
        "callee": site["callee"],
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
    }


def main():
    inv = json.loads(INV.read_text())
    delta = json.loads(DELTA.read_text())

    groups = {}
    for name, meta in GROUPS.items():
        kernel = meta.get("kernel")
        if kernel:
            sites = [s for s in inv["sites"]
                     if s["provenance"] == "object" and s["callee"] == kernel]
        else:
            sites = []
        record = dict(meta)
        record["object_site_count"] = len(sites)
        record["sites"] = [witness_record(s) for s in sites]
        groups[name] = record

    kernel_sites = sum(g["object_site_count"] for g in groups.values())
    assert kernel_sites == inv["counts"]["object"], (kernel_sites, inv["counts"]["object"])

    source_blocked = [s for s in inv["sites"]
                      if s["provenance"] == "source" and s["disposition"] == "BLOCKED"]
    source_excluded = [s for s in inv["sites"]
                       if s["provenance"] == "source" and s["disposition"] == "EXCLUDED"]

    rec = delta["reconciliation"]
    doc = {
        "schema": "openssl-rs.frc5.libssl-adjudication/v1",
        "artifact": inv["identity"],
        "inventory": "evidence/frc5/CALL-SITES-libssl-adc238f3.json",
        "reconciliation": "evidence/frc5/candidate-libssl-adc238f3.delta.json",
        "counts": inv["counts"],
        "resolution_classes": inv["resolution_classes"],
        "indirect_calls": inv["indirect_calls"],
        "kernel_slots": inv["kernel_slots"],
        "object_sites_grouped": kernel_sites,
        "discharged_total": inv["counts"]["discharged"],
        "discharged_note": (
            "0 of 99. No site is discharged: FRC-1, FRC-2 and FRC-4 are PARTIAL at "
            "this source commit, and a per-call-site target witness is not a "
            "discharged precondition (AGENTS.md section 7 / section 22)."),
        "groups": groups,
        "source_sites": {
            "total": inv["counts"]["source"],
            "blocked_production": len(source_blocked),
            "excluded_test_only": len(source_excluded),
            "note": ("source sites are bound to src/ of d6b0c395; identical to the "
                     "libcrypto inventory because the source is identical. They are "
                     "not object call sites."),
        },
        "reconciliation_summary": {
            "common_same_code_object_sites": rec["common_same_code_sites"],
            "only_in_libssl": rec["only_in_libssl"],
            "only_in_libcrypto": rec["only_in_libcrypto"],
            "crate_disambiguator": rec["crate_disambiguator"],
            "llvm_module_hashes": rec["llvm_module_hashes"],
            "object_callers_identical": rec["object_callers_identical"],
            "kernel_symbol_sizes_identical": all(
                v["size_identical"] for v in rec["kernel_symbols"].values()),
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
            "frc6_executed_per_kernel": "ABSENT",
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
        print(f"  {name:26s} {g['adjudication']:18s} sites={g['object_site_count']}")
    print("  discharged:", doc["discharged_total"], "/", inv["counts"]["total"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
