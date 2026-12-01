#!/usr/bin/env python3
"""Inventory the non-kernel indirect-call surface curl's HTTPS GET dominates.

The FRC-5 kernel inventory (`run_callsites_libssl_adc238f3.py`) covers the five
arithmetic kernels.  This runner covers the *four mechanism groups* that
`candidate-libssl-adc238f3.per-site.json` records as `BLOCKED_NO_FRC_COVERAGE`:
TLS-HANDSHAKE (ECDHE + HKDF), TLS-RECORD (AES-GCM/GHASH + HMAC), CERT-CHAIN-VERIFY
(RSA verify + chain building + name constraints) and X509-PARSE (ASN.1/BER + X.509).

It uses the *same* resolver (`forensics/tools/frc_callsites.py`) and the same
reaching-definition / relocation-witness discipline as the kernel inventory.  The
subject DSO and the module filter are parameters; only the mechanism modules
change.  A function outside the filter is not inventoried.

Every site is classified from its own witness, never from the group name:

  compiler-materialised   the call encodes its target, a same-block `lea` loads it,
                          or the transfer is a computed jump table
  loader-relocation       the target is read from a RIP-relative slot that only a
                          loader relocation writes (RELATIVE / GLOB_DAT / JUMP_SLOT)
  field-dispatch          the target is read from an object field; not excludable
  unresolved              the reaching definition is outside the basic block or is
                          an incoming argument; a limit of the method, not safety

The runner additionally names the interface behind each `field-dispatch` site,
from the frozen source `d6b0c395` (the DSO's build source), and records whether
an application can fill that interface.

Writes `evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json`.

SUPERSEDED (2026-12-01): the `interface_of` caller-prefix rule in this runner
is a classification, not a witness — it conflated structs that share a
displacement (e.g. `ASN1_TEMPLATE.item` and `ASN1_ITEM.funcs` at `0x20`).  Do
not reuse it to regenerate interface counts.  The corrected runner is
`run_nonkernel_basetype_libssl_adc238f3.py`; this script's output is retained
only as the record of the earlier, weaker classification.
"""
import hashlib
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_callsites.py"
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3"
SOURCE_COMMIT = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
OUT = ROOT / "evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json"

PINNED_SHA256 = "adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac"
PINNED_BUILD_ID = "9d99245edb5d200b3e9224b4dc03a04e677bc673"

# (caller path prefix, interface, application_fillable, filling API / provenance).
# Ordered: the first prefix that matches owns the site.  These are read off the
# frozen source d6b0c395; see the module docstrings cited in the MD.
INTERFACE_RULES = (
    ("openssl_rs::x509::v3_asid::asid_validate_path_internal",
     "X509_STORE_CTX.verify_cb", True,
     "X509_STORE_CTX_set_verify_cb (application verify callback)"),
    ("openssl_rs::evp::pkey_ctx",
     "EVP_PKEY_METHOD", True,
     "EVP_PKEY_meth_add0 / ENGINE-registered method; the application table is "
     "searched before standard_methods"),
    ("openssl_rs::asn1::a_i2d_fp",
     "BIO_METHOD", True,
     "BIO_meth_new / a caller-supplied BIO writes the DER (BIO->method->bwrite)"),
    ("openssl_rs::asn1::a_mbstr::traverse_string",
     "FnMut closure (rfunc)", False,
     "a compiler-generated Rust closure parameter inside ASN1_mbstring_ncopy; "
     "not an application interface"),
    ("openssl_rs::asn1::",
     "ASN1_ITEM.funcs", True,
     "ASN1_ITEM.funcs at offset 0x20, read as ASN1_AUX (asn1_cb/asn1_const_cb), "
     "ASN1_EXTERN_FUNCS (asn1_ex_*) or ASN1_PRIMITIVE_FUNCS (prim_*); a caller "
     "may build an ASN1_ITEM and hand it to the ASN1_item_* entry points"),
    ("openssl_rs::provider::cipher",
     "PROV_CIPHER_HW", False,
     "built-in provider per-cipher implementation table (hw->cipher / "
     "hw->cipherupdate / hw->cipherfinal)"),
    ("openssl_rs::evp::e_aes",
     "EvpAesKey.block", False,
     "AES block-function selector set by aes_*_init_key "
     "(aes_encrypt_block / aes_encrypt_ni)"),
    ("openssl_rs::ec::smpl2",
     "EC_METHOD", False,
     "EC_GF2m_simple_method group method table ((*group).meth)"),
    ("openssl_rs::digest::sha1",
     "Md32 trait object", False,
     "compiler-generated Rust trait vtable"),
)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def interface_of(site):
    """Name the interface behind an indirect dispatch site, or ``None``."""
    if site.get("class") != "interface-dispatch":
        return None
    symbol = site.get("global_symbol") or ""
    if site.get("mechanism") == "mutable-global" or symbol:
        if any(hook in symbol for hook in ("MALLOC_FN", "REALLOC_FN", "FREE_FN")):
            return {
                "interface": "CRYPTO_set_mem_functions allocation hooks",
                "application_fillable": True,
                "filled_by": ("CRYPTO_set_mem_functions "
                              "(runtime::mem::MALLOC_FN / REALLOC_FN / FREE_FN)"),
            }
        return {
            "interface": f"mutable global function pointer ({symbol or 'unknown'})",
            "application_fillable": True,
            "filled_by": "a runtime writer of the writable global (not the loader)",
        }
    caller = (site.get("caller") or "").lstrip("<")
    for prefix, interface, fillable, filling in INTERFACE_RULES:
        if caller.startswith(prefix):
            return {"interface": interface,
                    "application_fillable": fillable,
                    "filled_by": filling}
    return {"interface": "unidentified object field",
            "application_fillable": True,
            "filled_by": "no rule names this field; treated as not excludable"}


def main():
    digest = hashlib.sha256(DSO.read_bytes()).hexdigest()
    if digest != PINNED_SHA256:
        print(f"REFUSAL: libssl sha256 {digest} != pinned {PINNED_SHA256}")
        return 1
    fr = load("frc_callsites", TOOL)
    build_id = fr.build_id(DSO)
    if build_id != PINNED_BUILD_ID:
        print(f"REFUSAL: libssl build-id {build_id} != pinned {PINNED_BUILD_ID}")
        return 1

    rel = str(DSO.relative_to(ROOT))
    objdump_text = fr._run(["objdump", "-d", "--no-show-raw-insn", str(DSO)])
    nm_text = fr._run(["nm", "-C", "--print-size", "--defined-only", str(DSO)])
    relocations = fr.parse_relocations_full(fr._run(["readelf", "-rW", str(DSO)]))

    doc = fr.derive_module_inventory(
        objdump_text, nm_text, relocations, fr.NON_KERNEL_GROUPS,
        dso_path=DSO, expected_sha256=digest,
        artifact_path=rel, artifact_desc="libssl DSO")
    doc["tools"] = {
        "objdump": fr.tool_version("objdump"),
        "nm": fr.tool_version("nm"),
        "readelf": fr.tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    doc["identity"] = {
        "artifact": rel,
        "artifact_sha256": digest,
        "artifact_build_id": build_id,
        "source_commit": SOURCE_COMMIT,
        "source_binding": "module/interface rules read from this commit, not the "
                          "working tree",
        "runner": "evidence/frc5/run_nonkernel_libssl_adc238f3.py",
        "subject": ("libssl's embedded static crypto copy; the frozen pair's "
                    "libssl executes this copy, not the libcrypto DSO"),
    }

    interface_summary = defaultdict(lambda: {"sites": 0, "sites_application": 0,
                                             "groups": Counter(),
                                             "callers": Counter()})
    for site in doc["sites"]:
        info = interface_of(site)
        site["interface"] = info
        if info is not None:
            if info["application_fillable"]:
                site["class"] = "application-callback"
            key = info["interface"]
            interface_summary[key]["sites"] += 1
            if info["application_fillable"]:
                interface_summary[key]["sites_application"] += 1
            interface_summary[key]["groups"][site["group"]] += 1
            interface_summary[key]["callers"][site["caller"]] += 1

    # Recompute the group summary after the interface reclassification.
    group_classes: dict[str, Counter] = {group: Counter() for group in doc["groups"]}
    for site in doc["sites"]:
        group_classes[site["group"]][site["class"]] += 1
    doc["summary"] = {
        group: {"total": sum(counter.values()),
                "by_class": dict(sorted(counter.items()))}
        for group, counter in group_classes.items()
    }
    doc["interfaces"] = {
        name: {
            "sites": data["sites"],
            "sites_application_fillable": data["sites_application"],
            "groups": dict(sorted(data["groups"].items())),
            "callers": dict(sorted(data["callers"].items())),
        }
        for name, data in sorted(interface_summary.items())
    }

    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")

    print("artifact:", rel)
    print("dso sha256:", digest)
    print("dso build_id:", build_id)
    print("source commit:", SOURCE_COMMIT)
    print("total indirect sites:", len(doc["sites"]))
    for group, summary in doc["summary"].items():
        print(f"\n{group}: total {summary['total']}")
        for cls, count in summary["by_class"].items():
            print(f"  {cls:26s} {count}")
    print("\nfield-dispatch interfaces:")
    for name, data in doc["interfaces"].items():
        print(f"  {name:26s} sites={data['sites']:3d} "
              f"application_fillable={data['sites_application_fillable']}")
    print("\nwrote", OUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
