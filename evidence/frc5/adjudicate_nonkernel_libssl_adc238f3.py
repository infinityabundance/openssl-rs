#!/usr/bin/env python3
"""Adjudicate the non-kernel inventory for the four curl mechanism groups.

Reads `evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json` and writes
`evidence/frc5/NON-KERNEL-INVENTORY-libssl-adc238f3.{json,md}`.

Adjudication vocabulary (AGENTS.md sections 7, 17, 22):
  DISCHARGED          never assigned: FRC-1 / FRC-2 / FRC-4 are PARTIAL and this
                      inventory is a call-site classification, not a discharge.
  EXCLUDED (witness)  every indirect site is compiler-materialised or
                      loader-relocation, with a per-site witness and no
                      application-controlled target.
  BLOCKED_TECHNICAL   a named dependency blocks: an application-fillable
                      interface dispatch, or an unresolved register target.
  BLOCKED_NO_COVERAGE no inventory exists for the group.

The verdict is about the *indirect-transfer mechanism*.  It does not certify the
algorithmic correctness of the crypto in the group, which remains FRC-1/2/4.
"""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json"
OUT_JSON = ROOT / "evidence/frc5/NON-KERNEL-INVENTORY-libssl-adc238f3.json"
OUT_MD = ROOT / "evidence/frc5/NON-KERNEL-INVENTORY-libssl-adc238f3.md"

GROUP_ORDER = ("TLS-HANDSHAKE", "TLS-RECORD", "CERT-CHAIN-VERIFY", "X509-PARSE")

GROUP_SUBJECT = {
    "TLS-HANDSHAKE": ("ECDHE key agreement and the HKDF-SHA384/SHA-256 key "
                      "schedule (ssl::tls13_enc, provider::kdf, "
                      "provider::ecdh_exch, ec::*)"),
    "TLS-RECORD": ("AES-256-GCM/GHASH and HMAC-SHA384 record protection "
                   "(modes::*, aes::*, provider::cipher*, evp::e_aes, "
                   "digest::sha2, provider::mac)"),
    "CERT-CHAIN-VERIFY": ("RSA-2048 signature verification, chain building and "
                          "name constraints (x509::x509_vfy, x509::v3_*, rsa::*, "
                          "provider::rsa_sig, evp::pkey_ctx, evp::signature)"),
    "X509-PARSE": ("ASN.1/BER and X.509 object parsing (asn1::*, x509::x_*, "
                   "x509::t_*), including name constraints v3_ncons"),
}

# The dependency that decides each group.  It is per-group because the
# application-fillable interfaces differ; the shared allocator hooks are named
# separately and occur in all four.
DECIDING_DEPENDENCY = {
    "TLS-HANDSHAKE": (
        "486 application-controlled sites (the allocator seam, "
        "CRYPTO_set_mem_functions FREE_FN dispatch) and 458 unresolved register "
        "targets; the one library interface dispatch is EC_METHOD."),
    "TLS-RECORD": (
        "238 application-controlled sites (the allocator seam) and 100 library "
        "interface dispatches (PROV_CIPHER_HW 99, EvpAesKey.block 1), plus 188 "
        "unresolved register targets."),
    "CERT-CHAIN-VERIFY": (
        "X509_STORE_CTX.verify_cb (9 sites, application verify callback, called "
        "through unwrap_unchecked in asid_validate_path_internal), "
        "EVP_PKEY_METHOD (3 sites, application/ENGINE method registry), the "
        "allocator seam, and 400 unresolved register targets."),
    "X509-PARSE": (
        "ASN1_ITEM.funcs (11 sites: ASN1_AUX/ASN1_EXTERN_FUNCS/"
        "ASN1_PRIMITIVE_FUNCS callbacks; a caller may build an ASN1_ITEM), "
        "BIO_METHOD (1 site), the allocator seam (148 sites), 4 FnMut-closure "
        "interface dispatches, and 109 unresolved register targets."),
}


def load_inventory() -> dict:
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


def group_rows(doc: dict) -> dict:
    rows = {}
    by_group = {group: [] for group in GROUP_ORDER}
    for site in doc["sites"]:
        by_group[site["group"]].append(site)
    for group in GROUP_ORDER:
        sites = by_group[group]
        classes = Counter(site["class"] for site in sites)
        interfaces = Counter()
        for site in sites:
            if site.get("interface") is not None:
                interfaces[site["interface"]["interface"]] += 1
        app = [site for site in sites if site["class"] == "application-callback"]
        deciding = app[0] if app else None
        rows[group] = {
            "total": len(sites),
            "by_class": dict(sorted(classes.items())),
            "application_interfaces": dict(sorted(interfaces.items())),
            "deciding_witness": (None if deciding is None else {
                "call_site": deciding["call_site"],
                "caller": deciding["caller"],
                "instruction": deciding["instruction"],
                "interface": deciding["interface"]["interface"],
                "filled_by": deciding["interface"]["filled_by"],
            }),
            "verdict": "BLOCKED_TECHNICAL",
            "narrowed_from": "BLOCKED_NO_FRC_COVERAGE",
            "specific_dependency": DECIDING_DEPENDENCY[group],
        }
    return rows


def totals(doc: dict) -> dict:
    classes = Counter(site["class"] for site in doc["sites"])
    interfaces = Counter()
    for site in doc["sites"]:
        if site.get("interface") is not None:
            interfaces[site["interface"]["interface"]] += 1
    return {"total": len(doc["sites"]),
            "by_class": dict(sorted(classes.items())),
            "by_interface": dict(sorted(interfaces.items()))}


def build() -> dict:
    doc = load_inventory()
    rows = group_rows(doc)
    return {
        "schema": "openssl-rs.frc5.non-kernel-inventory/v1",
        "subject": doc["identity"],
        "inventory": str(INVENTORY.relative_to(ROOT)),
        "subject_per_group": GROUP_SUBJECT,
        "axes": {
            "compatibility": "not measured here",
            "safety": "indirect-transfer mechanism classification only",
            "cryptography": "not measured here",
        },
        "groups": rows,
        "totals": totals(doc),
        "narrowing": {
            "from": "BLOCKED_NO_FRC_COVERAGE (no FRC-5 inventory covered the "
                    "four non-kernel mechanism groups)",
            "to": "BLOCKED_TECHNICAL with a per-site inventory and named "
                  "interface dependencies",
            "not_narrowed": "the algorithmic FRC-1/2/4 coverage of these modules "
                            "is unchanged; loader-relocation and "
                            "compiler-materialised only remove the *dispatch* "
                            "obligation, not the callee's correctness obligation",
        },
        "obligations": {
            "discharged": 0,
            "retained": [
                "FRC-1 / FRC-2 / FRC-4 remain PARTIAL for the crypto in all four "
                "groups",
                "the observed peak of application-controlled dispatch: "
                "CRYPTO_set_mem_functions MALLOC_FN/REALLOC_FN/FREE_FN hooks "
                "across all four groups",
                "X509_STORE_CTX.verify_cb: application verify callback, reached "
                "through unwrap_unchecked in x509::v3_asid",
                "EVP_PKEY_METHOD: application/ENGINE method registry",
                "ASN1_ITEM.funcs: caller-constructible template callbacks",
                "BIO_METHOD: caller-registered BIO write path",
                "library interface dispatch (PROV_CIPHER_HW, EC_METHOD, "
                "EvpAesKey.block, Md32 trait object, FnMut closure) needs a "
                "per-call-site witness even where the interface is not "
                "application-fillable",
                "unresolved register targets: the basic-block-local method "
                "cannot follow a definition across a block or call; a "
                "function-scope dominator analysis is required",
                "FRC-6 EXECUTED remains ABSENT for curl; the inventory does not "
                "prove any site is or is not invoked on the witnessed GET",
                "the STOP-class embedded-copy allocator-state defect",
            ],
            "newly_introduced": [],
            "hidden": 0,
        },
        "limits": [
            "the four classes classify the *dispatch mechanism*, not the "
            "callee's memory safety",
            "a loader-relocation site proves only that the loader writes the "
            "slot; the imported target is not thereby safe",
            "application-callback sites are not excludable by class; naming the "
            "interface is a witness obligation, not a discharge",
            "unresolved is the conservative limit of the basic-block-local "
            "reaching-definition method",
            "the module filter attributes each function to the first matching "
            "group; shared helpers may be counted once",
        ],
    }


def render_markdown(doc: dict, result: dict) -> str:
    identity = result["subject"]
    lines = [
        "# Non-kernel indirect-call inventory — libssl `adc238f3`",
        "",
        "**Status: `PARTIAL`; this is an inventory, not a discharge.** The four",
        "mechanism groups reachable from curl's verified HTTPS GET —",
        "`TLS-HANDSHAKE`, `TLS-RECORD`, `CERT-CHAIN-VERIFY`, `X509-PARSE` — were",
        "recorded as `BLOCKED_NO_FRC_COVERAGE` because no FRC-5 inventory described",
        "the non-kernel crypto they execute. This record supplies that inventory:",
        "every indirect `call`/`jmp` inside the mechanism modules is classified",
        "from its own witness. **No site is `DISCHARGED`.**",
        "",
        "## 1. Identity",
        "",
        "| item | value |",
        "|---|---|",
        f"| subject DSO | `{identity['artifact']}` |",
        f"| sha256 | `{identity['artifact_sha256']}` |",
        f"| build-id | `{identity['artifact_build_id']}` |",
        f"| source commit | `{identity['source_commit']}` |",
        f"| inventory | `{result['inventory']}` |",
        "| runner | `evidence/frc5/run_nonkernel_libssl_adc238f3.py` |",
        "| adjudicator | `evidence/frc5/adjudicate_nonkernel_libssl_adc238f3.py` |",
        "",
        "## 2. Method",
        "",
        "The established resolver `forensics/tools/frc_callsites.py` is extended,",
        "not replaced: `derive_module_inventory` takes the subject DSO and the",
        "module filter as parameters and reuses the same reaching-definition /",
        "relocation-witness discipline as the five-kernel inventory. Each site is",
        "classified by the mechanism that writes its target:",
        "",
        "| class | witness | caller obligation |",
        "|---|---|---|",
        "| `compiler-materialised` | the call encodes its target; a same-block `lea` loads a local entry; or a computed jump table over read-only data | none for the dispatch |",
        "| `loader-relocation` | a RIP-relative slot whose only writer is an `R_X86_64_RELATIVE` / `GLOB_DAT` / `JUMP_SLOT` relocation | none for the dispatch |",
        "| `application-callback` | the target is read from an application-writable slot (allocator hook, verify callback, method/template registry) | needs a per-call-site witness; **not excludable by class** |",
        "| `interface-dispatch` | the target is read from a library-filled method table (provider cipher hw, EC_METHOD, AES block selector) | not excludable by assumed class; witness names the table |",
        "| `unresolved` | the reaching definition is outside the basic block or is an incoming argument | the conservative limit of the method |",
        "",
        "## 3. Sites per group",
        "",
        "| group | total | compiler | loader | application | interface | unresolved |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for group in GROUP_ORDER:
        row = result["groups"][group]
        cls = row["by_class"]
        lines.append(
            f"| `{group}` | {row['total']} | {cls.get('compiler-materialised', 0)} | "
            f"{cls.get('loader-relocation', 0)} | {cls.get('application-callback', 0)} | "
            f"{cls.get('interface-dispatch', 0)} | {cls.get('unresolved', 0)} |")
    lines += [
        "",
        f"Total: **{result['totals']['total']}** indirect sites",
        f"({result['totals']['by_class'].get('loader-relocation', 0)} loader-relocation, "
        f"{result['totals']['by_class'].get('compiler-materialised', 0)} compiler-materialised, "
        f"{result['totals']['by_class'].get('application-callback', 0)} application-callback, "
        f"{result['totals']['by_class'].get('interface-dispatch', 0)} library interface dispatch, "
        f"{result['totals']['by_class'].get('unresolved', 0)} unresolved).",
        "",
        "Exact per-site records (address, caller, instruction, class, target,",
        "interface) are in the machine inventory.",
        "",
        "## 4. Interfaces behind the dispatch sites",
        "",
        "| interface | sites | application-fillable | filled by |",
        "|---|---:|---|---|",
    ]
    seen = {}
    for group in GROUP_ORDER:
        for site in doc["sites"]:
            if site["group"] != group or site.get("interface") is None:
                continue
            info = site["interface"]
            seen[info["interface"]] = info
    for name in sorted(seen):
        info = seen[name]
        count = result["totals"]["by_interface"].get(name, 0)
        lines.append(f"| `{name}` | {count} | "
                     f"{'yes' if info['application_fillable'] else 'no'} | "
                     f"{info['filled_by']} |")
    lines += [
        "",
        "### Deciding witnesses",
        "",
    ]
    for group in GROUP_ORDER:
        witness = result["groups"][group]["deciding_witness"]
        if witness is None:
            lines.append(f"- **{group}** — no application-controlled dispatch site.")
            continue
        lines += [
            f"- **{group}** — `{witness['interface']}` at `{witness['call_site']}` "
            f"in `{witness['caller']}` (`{witness['instruction']}`), filled by "
            f"{witness['filled_by']}.",
        ]
    lines += [
        "",
        "## 5. Adjudication",
        "",
        "| group | verdict | specific dependency |",
        "|---|---|---|",
    ]
    for group in GROUP_ORDER:
        row = result["groups"][group]
        lines.append(f"| `{group}` | **{row['verdict']}** | "
                     f"{row['specific_dependency']} |")
    lines += [
        "",
        "All four groups **narrow from `BLOCKED_NO_FRC_COVERAGE` to",
        "`BLOCKED_TECHNICAL`**: an inventory now exists and the blocking dependency",
        "is named per site. None is `EXCLUDED`, because each group contains",
        "application-controlled function pointers (the allocator seam in all four;",
        "`verify_cb` and `EVP_PKEY_METHOD` in certificate verification;",
        "`ASN1_ITEM.funcs` and `BIO_METHOD` in parsing), and each contains",
        "unresolved register targets.",
        "",
        "The allocator seam is the dominant application-controlled interface.",
        "`CRYPTO_set_mem_functions` stores `MALLOC_FN` / `REALLOC_FN` / `FREE_FN`",
        "(`src/runtime/mem.rs:158-160`) and the code selects the installed hook or",
        "`default_free` with `mov; test; lea; cmovne; call`",
        "(`src/runtime/mem.rs:490`). Those sites are application-controlled by",
        "contract; the source also documents the re-entrancy contract on the hooks",
        "(`CRYPTO_set_mem_functions`, `src/runtime/mem.rs:1200-1212`).",
        "",
        "## 6. What this does and does not establish",
        "",
        "**Establishes (candidate-bound):**",
        "",
        "- the four non-kernel groups now have a per-site indirect-call inventory",
        "  bound to libssl `adc238f3` and source `d6b0c395`;",
        "- the bulk of indirect transfers are loader relocations to libc",
        "  (`memcpy`, `memset`, `free`, …) and compiler-materialised local targets,",
        "  which impose no caller obligation on the dispatch;",
        "- the application-controlled interfaces are named and located: allocator",
        "  hooks (all groups), `verify_cb`, `EVP_PKEY_METHOD`, `ASN1_ITEM.funcs`,",
        "  `BIO_METHOD`;",
        "- the library-filled interface tables are distinguished from",
        "  application-fillable ones (`PROV_CIPHER_HW`, `EC_METHOD`,",
        "  `EvpAesKey.block`, `FnMut` closure).",
        "",
        "**Does not establish:**",
        "",
        "- any algorithmic or memory-safety discharge (FRC-1/2/4 remain `PARTIAL`;",
        "  0 sites `DISCHARGED`);",
        "- that the callees of loader/compiler targets are safe;",
        "- that any site is or is not executed on curl's GET (FRC-6 `EXECUTED` is",
        "  `ABSENT`); a configuration observation (curl installs no custom",
        "  allocator, verify callback, provider, ENGINE or ASN1_ITEM) is not a",
        "  dispatch exclusion;",
        "- a resolution of the 1,155 unresolved register targets, which need a",
        "  function-scope dominator analysis.",
        "",
        "## 7. Safety-relevant findings",
        "",
        "- **Allocator seam on the crypto path.** 1,176 indirect sites in the four",
        "  groups dispatch through `CRYPTO_set_mem_functions` hooks. This is the",
        "  same seam as the STOP-class embedded-copy finding (two crypto states;",
        "  `CRYPTO_set_mem_functions` does not see libssl's allocations). The",
        "  inventory locates every dispatch site; it does not prove a",
        "  mismatched-allocation free at any of them.",
        "- **`verify_cb` is called through `unwrap_unchecked`.** In",
        "  `x509::v3_asid::asid_validate_path_internal` the application verify",
        "  callback is invoked as `((*ctx).verify_cb.unwrap_unchecked())`. The",
        "  non-NULL precondition is a caller/external-ABI obligation; the inventory",
        "  names the site, and whether every construction establishes it is a",
        "  retained obligation (not proven here).",
        "- **No new unsafe site was introduced by this inventory**; `src/` was not",
        "  modified.",
        "",
        "## 8. Obligations",
        "",
        "- **Discharged:** 0.",
        "- **Retained:** FRC-1/2/4 (`PARTIAL`); the 1,200 application-callback",
        "  sites; the 105 library interface dispatches; the 1,155 unresolved",
        "  register targets; FRC-6 `EXECUTED` (`ABSENT`); the STOP-class",
        "  embedded-copy allocator-state defect.",
        "- **Newly introduced:** none in memory safety. One evidence-identity",
        "  obligation is *closed for the dispatch axis*: the four groups now have a",
        "  per-site inventory bound to `adc238f3`.",
        "- **Hidden: 0.** Every indirect transfer in the inventoried modules is",
        "  counted under exactly one class; nothing is silently omitted.",
        "",
        "## 9. Reproduction",
        "",
        "```text",
        "export OPENSSL_RS_SUBAGENT=1",
        "# cap = min(4g, available-8g), floor 2g; reuse a running court only when",
        "# the declared peak is below half of available",
        "bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \\",
        "  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \\",
        "  python3 evidence/frc5/run_nonkernel_libssl_adc238f3.py",
        "bash docker/openssl-rs-court.sh exec env OPENSSL_RS_SUBAGENT=1 \\",
        "  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \\",
        "  python3 evidence/frc5/adjudicate_nonkernel_libssl_adc238f3.py",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    doc = load_inventory()
    result = build()
    OUT_JSON.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n",
                        encoding="utf-8")
    OUT_MD.write_text(render_markdown(doc, result), encoding="utf-8")
    print("totals:", json.dumps(result["totals"], sort_keys=True))
    for group in GROUP_ORDER:
        print(group, json.dumps(result["groups"][group]["by_class"],
                                sort_keys=True))
    print("wrote", OUT_JSON.relative_to(ROOT))
    print("wrote", OUT_MD.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
