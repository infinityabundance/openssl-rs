#!/usr/bin/env python3
"""FRC-3 context classification: deduplicate ctgrind/memcheck XML by
function-stack signature and attribute each context to a source mechanism.

Inputs are the three committed XML reports under evidence/frc3/raw/.
Valgrind's internal <unique> ids are deliberately not used as identity:
they are assigned per run and are not stable across runs.  A context's
identity here is the ordered tuple of <frame><fn> strings (the full stack,
and also the first 12 frames for comparison with the T12 receipt).

The A-E attribution model is reused from the PFP-2 apparatus
(evidence/performance-frontier/campaigns/PFP-2/ctgrind/repro-2026-11-26/
attribute.py): B = src/ec/p256 engine, C = src/bn generic bignum,
D = pre-existing generic EC/ECDSA driver, A = test harness,
E = allocator/runtime/libc.  engine_on_path / bn_on_path mean a frame from
that layer occurs anywhere in the stack.

Usage:
  python3 frc3_classify.py --dump          # analysis to stdout
  python3 frc3_classify.py --write         # write classification.json

Optional overrides (defaults are the committed T12 run):
  --raw-dir DIR          directory holding the XML inputs
  --sign FILE --control FILE --ex FILE
  --binary PATH          the exact test binary for `nm` symbolisation
  --subject-sha SHA256   the binary identity recorded in the output
  --pie-bias 0xNNN       PIE load bias (default 0x108000)
  --out PATH             output path for --write
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
FRS3 = os.path.dirname(HERE)          # evidence/frc3
RAW = os.path.join(FRS3, "raw")
REPO = os.path.dirname(os.path.dirname(FRS3))
BIN_REL = "target/debug/deps/openssl_rs-15836397857dcb1e"
BIN = os.path.join(REPO, BIN_REL)
BIN_SHA = "96ed8327c491e2df2bf683361db64337ce380aa2719e5caa16f208ab5dbc1899"
# The subject is a PIE executable.  `nm` addresses are link-time; the XML
# `<ip>` values are relocated.  The load bias is the page-aligned difference
# between a known runtime IP and the link-time symbol of the same frame.
PIE_BIAS = 0x108000

RUNS = OrderedDict([
    ("sign", "t12_sign.xml"),
    ("control", "t12_control.xml"),
    ("ex", "t12_ex.xml"),
])

# Kinds that are timing/secret-flow diagnostics.  Leak records are harness
# noise and are counted separately, never classified as timing contexts.
UNINIT_KINDS = {"UninitCondition", "UninitValue"}
LEAK_PREFIX = "Leak_"


def _text(elem, tag):
    node = elem.find(tag)
    return node.text if node is not None and node.text is not None else ""


def parse(path):
    """Return (records, errorcounts).

    records: one dict per <error> element (memcheck context or leak).
    errorcounts: {unique-id: occurrence count} from <errorcounts>.
    """
    root = ET.parse(path).getroot()
    counts = {}
    ec = root.find("errorcounts")
    if ec is not None:
        for pair in ec.findall("pair"):
            counts[_text(pair, "unique")] = int(_text(pair, "count"))

    recs = []
    for e in root.findall("error"):
        kind = _text(e, "kind")
        frames = []
        stack = e.find("stack")
        if stack is not None:
            for f in stack.findall("frame"):
                frames.append({
                    "fn": _text(f, "fn"),
                    "ip": _text(f, "ip"),
                    "obj": os.path.basename(_text(f, "obj")),
                    "file": _text(f, "file"),
                    "line": _text(f, "line"),
                })
        recs.append({
            "unique": _text(e, "unique"),
            "kind": kind,
            "what": _text(e, "what"),
            "auxwhat": _text(e, "auxwhat"),
            "frames": frames,
        })
    return recs, counts


def signature(frames, n=None):
    fns = [f["fn"] for f in frames]
    if n is not None:
        fns = fns[:n]
    return tuple(fns)


def sig_id(sig):
    return hashlib.sha256("\x1f".join(sig).encode("utf-8")).hexdigest()[:16]


def layer(fn):
    """PFP-2 A-E layer for one frame name."""
    if "::ec::p256::" in fn or "p256_ladder_run" in fn:
        return "B"
    if "::bn::" in fn:
        return "C"
    if any(x in fn for x in ("::ec::mult::", "::ec::ecdsa_ossl::",
                             "::ec::smpl::", "::ec::field::",
                             "::ec::curve::", "::ec::lib::")):
        return "D"
    if "::tests::" in fn or "test::" in fn or "libtest" in fn:
        return "A"
    return "E"


def mechanism_hint(fn, stack_text):
    """Coarse, source-derived mechanism key used to bucket contexts before
    the per-mechanism records are written.  Order matters: the first match
    describes the faulting operation, not a caller."""
    f = fn
    if "rposition" in f and "bit_len" in stack_text:
        return "M-varint-bitlen"
    if "bn::limbs::bit_len" in f:
        return "M-varint-bitlen"
    if "padded_bytes" in f or "BN_bn2binpad" in f:
        return "M-padded-bytes"
    if "bn_correct_top" in f:
        return "M-correct-top"
    if "BN_num_bits" in f or "BN_num_bits_word" in f:
        return "M-varint-bitlen"
    if "BN_is_zero" in f or "BN_is_one" in f or "BN_is_odd" in f:
        return "M-value-predicate"
    if "BN_ucmp" in f or "BN_cmp" in f or "bn_cmp" in f:
        return "M-compare"
    if "BN_nnmod" in f or "BN_mod_" in f or "::bn::div" in f:
        return "M-mod-reduce"
    if "mont" in f.lower() and "p256" not in f:
        return "M-bn-montgomery"
    if "BN_div" in f:
        return "M-mod-reduce"
    if "BN_mod_inverse" in f or "mod_inverse" in f or "inverse" in f:
        return "M-inversion"
    if "nonce" in f.lower() or "priv_rand" in f:
        return "M-nonce-draw"
    if "::ec::p256::" in f or "p256_ladder_run" in f:
        return "M-p256-kernel"
    if "::ec::" in f:
        return "M-ec-generic"
    if "::bn::" in f:
        return "M-bn-generic"
    return "M-runtime-other"


def analyse():
    per_run = OrderedDict()
    for run, name in RUNS.items():
        recs, counts = parse(os.path.join(RAW, name))
        uninit = [r for r in recs if r["kind"] in UNINIT_KINDS]
        leaks = [r for r in recs if r["kind"].startswith(LEAK_PREFIX)]
        per_run[run] = {
            "file": name,
            "errors_total": sum(counts.values()) + len(leaks),
            "memcheck_core_errors": sum(counts.values()),
            "contexts_total": len(recs),
            "uninit_contexts": len(uninit),
            "uninit_errors": sum(counts.get(r["unique"], 1) for r in uninit),
            "leak_contexts": len(leaks),
            "kinds": dict(Counter(r["kind"] for r in recs)),
            "signatures_full": len({signature(r["frames"]) for r in uninit}),
            "signatures_12": len({signature(r["frames"], 12) for r in uninit}),
            "records": uninit,
            "counts": counts,
        }

    # Deduplicate across runs by full function-stack signature.  A context is
    # retained if it appears in any run; per-run occurrence weight comes from
    # <errorcounts>.
    merged = OrderedDict()
    for run, data in per_run.items():
        for r in data["records"]:
            sig = signature(r["frames"])
            sid = sig_id(sig)
            m = merged.setdefault(sid, {
                "id": sid,
                "signature": sig,
                "kind_set": set(),
                "ip_by_run": {},
                "runs": {},
                "top_fn": sig[0] if sig else "",
                "layers": [layer(fn) for fn in sig],
            })
            m["kind_set"].add(r["kind"])
            m["runs"].setdefault(run, {"contexts": 0, "errors": 0})
            m["runs"][run]["contexts"] += 1
            m["runs"][run]["errors"] += int(data["counts"].get(r["unique"], 1))
            top_ip = r["frames"][0]["ip"] if r["frames"] else ""
            m["ip_by_run"].setdefault(run, set()).add(top_ip)

    # control-only / sign-only signature sets (full stack)
    # (already implicit in m["runs"])

    return per_run, merged


def sig_detail(merged, sid):
    m = merged.get(sid)
    if not m:
        print(f"no such signature id: {sid}")
        return
    print(f"id={m['id']} runs={m['runs']} kinds={sorted(m['kind_set'])}")
    print(f"layers={''.join(m['layers'])}")
    for i, (fn, lay) in enumerate(zip(m['signature'], m['layers'])):
        print(f"  {i:2d} [{lay}] {fn}")


def uninit_values():
    _, merged = analyse()
    for m in merged.values():
        if "UninitValue" in m["kind_set"]:
            runs = ",".join(f"{k}:{v['errors']}" for k, v in m["runs"].items())
            print(f"{m['id']}\t{runs}\t{m['top_fn']}\t{' <- '.join(m['signature'][:4])}")


def find(sub):
    _, merged = analyse()
    for m in merged.values():
        if any(sub in fn for fn in m["signature"]):
            runs = ",".join(f"{k}:{v['errors']}" for k, v in m["runs"].items())
            print(f"{m['id']}\t{runs}\t{m['top_fn']}")
            for i, fn in enumerate(m["signature"]):
                print(f"   {i:2d} {fn}")
            print()


def ips():
    _, merged = analyse()
    for m in merged.values():
        runs = ",".join(f"{k}:{v['errors']}" for k, v in m["runs"].items())
        nearest = next((fn for fn in m["signature"][1:]
                        if "openssl_rs::" in fn or "<openssl_rs::" in fn), "")
        all_ips = ";".join(sorted({ip for s in m["ip_by_run"].values() for ip in s}))
        print(f"{m['id']}\t{runs}\t{m['top_fn']}\t{all_ips}\t{nearest}")


MECHANISMS = OrderedDict([
    ("MECH-01", {
        "name": "variable-length BIGNUM storage (secret-derived top/len)",
        "route": "generic",
        "route_evidence": [
            "src/bn/limbs.rs:41-45 (normalise: while v.last()==0 pop)",
            "src/bn/limbs.rs:63-77 (normalise_branchless: value-derived length installed by set_len)",
            "src/bn/bignum.rs:277-295 (try_assign_limbs: reserve/copy sized by src.len())",
            "src/bn/bignum.rs:310-315 (parts_fallible: clone sized by b.d.len())",
            "src/bn/bignum.rs:409-421 (store: normalise then assign)",
            "src/ec/smpl.rs:2643-2659 (store_coordinate -> normalise_branchless)",
            "src/ec/p256/fixed_base.rs:654-656,714 (typed kernel output written back into a generic BIGNUM)",
        ],
        "root_cause": "A BIGNUM's d: Vec<Limb> records its significant limb count as len(). That count is computed from limb values (normalise's trim, normalise_branchless's keep, or a value-derived intermediate), so a secret magnitude acquires a secret-derived length. Every later clone, pad, allocation, deallocation, copy and loop that uses len() then varies with the secret: this is the source of the allocator/memmove/precondition contexts as well as the normalise contexts.",
        "observation": "conditional branch (trim) and memory length/address (alloc/copy/dealloc sized by the tainted length)",
        "repair": "Keep the ECDSA secret interior in the fixed-width typed domain (P256Scalar/Canonical4, [u64;4]) and construct a normalised BIGNUM only at the public output boundary (r,s). Where a BIGNUM must be written, give it a fixed-top representation whose len is public geometry (cf. BN_FLG_FIXED_TOP) instead of trimming on the value. normalise_branchless does not fix this: it removes the branch but still installs a value-derived len, and [profile.release] overflow-checks=true makes its multiplications conditional.",
        "control": "The existing ctgrind sign/ex tests already fire here; after the repair they must report zero contexts in the signing interior. Add a must-fire case that calls BN_num_bits or reads d.len() on a tainted scalar, and a release-profile probe, because the debug set_len check and the release overflow check are different detectors.",
    }),
    ("MECH-02", {
        "name": "generic variable-length division / reduction",
        "route": "generic",
        "route_evidence": [
            "src/bn/limbs.rs:810-900 (divide_fallible: cmp trim, qhat correction while, add-back if t<0)",
            "src/bn/arith.rs:545-591 (BN_nnmod: rem_fallible then store -> normalise)",
            "src/ec/ecdsa_ossl.rs:479-483 (r = x mod order uses BN_nnmod)",
        ],
        "root_cause": "Division/reduction is Knuth D over variable-length limbs. Its comparison trims trailing zero limbs, its quotient estimate is corrected by a value-dependent while loop, and its remainder is stored through normalise. Both the loop trip count and the operand lengths depend on the secret dividend (x(R) from the nonce).",
        "observation": "conditional branch, loop bound, and memory length (scratch allocations sized by operand lengths)",
        "repair": "For P-256, reduce in the typed order domain (P256Scalar::from_canonical_reduced / invert) rather than BN_nnmod. The typed path already exists at src/ec/p256/fixed_base.rs:711-713; the sign setup should use it for r and for field reductions. Keep generic BN_nnmod only for the public digest reduction at src/ec/ecdsa_ossl.rs:701.",
        "control": "Differential reduction against the authority plus the ctgrind sign test; reintroduce a tainted BN_nnmod canary and confirm the instrument still fires.",
    }),
    ("MECH-03", {
        "name": "generic Montgomery scalar arithmetic and fixed-top padding",
        "route": "generic",
        "route_evidence": [
            "src/bn/mont.rs:784-835 (BN_to_montgomery: length dispatch, pad_to, store)",
            "src/bn/mont.rs:888-949 (BN_mod_mul_montgomery: operand clones, pad_to, store)",
            "src/bn/arith.rs:1604-1609 (pad_to: copy length = min(secret len, public width))",
            "src/bn/bignum.rs:443-475 (store_consttime / normalise_consttime)",
            "src/bn/arith.rs:717-744 (mod_add_reduced_ct: width guard then store_consttime)",
            "src/ec/ecdsa_ossl.rs:751-777 (the signing sequence itself)",
        ],
        "root_cause": "The final scalar arithmetic is implemented with the generic BIGNUM Montgomery API. Operands are cloned at their normalised length, padded with a secret-dependent copy length, the reduction dispatch tests operand length, and every result is stored through normalise (or normalise_consttime, whose debug set_len check still branches on the secret width). This is the dominant sign-final mechanism and the whole _ex population.",
        "observation": "conditional branch (length dispatch), memory length/address (clone/pad copy), loop bound",
        "repair": "Implement ossl_ecdsa_simple_sign_sig's s = k^-1(m + r*d) over the fixed-width P256Scalar type already used by the order kernels, with fixed-pattern add and Montgomery multiplication inside the typed domain. Keep the public digest reduction generic. This is the single highest-consequence repair: it covers the final secret arithmetic and removes the length oracle from both the complete-sign and _ex paths.",
        "control": "The committed ctgrind_ecdsa_sign_ex_taints_nonce_inverse test directly taints kinv and d and must go to zero contexts in the typed implementation; the complete-sign test covers the nonce-derived arm. Add a negative control that branches on a tainted scalar and must still fire.",
    }),
    ("MECH-04", {
        "name": "generic variable-length multiplication (verification only in this population)",
        "route": "generic",
        "route_evidence": [
            "src/bn/limbs.rs:589-615 (mul_fallible: if x==0, while carry!=0, normalise)",
            "src/bn/arith.rs:393-... (BN_mul)",
        ],
        "root_cause": "Schoolbook multiplication skips zero limbs, loops until carry is exhausted and normalises the product; all three depend on operand values. Every such context in these three files is under ossl_ecdsa_simple_verify_sig.",
        "observation": "loop bound and conditional branch",
        "repair": "No product repair required for the signing interior: verification processes public data. Optionally declassify the public key Q in the test so these contexts disappear and the harness stops over-tainting.",
        "control": "Mark Q public after EC_KEY_generate_key and require ECDSA_do_verify to produce no contexts; the current test does not, so this population is not a signing-interior result.",
    }),
    ("MECH-05", {
        "name": "variable-time comparison and value predicates",
        "route": "generic",
        "route_evidence": [
            "src/bn/limbs.rs:323-325 (is_zero: Iterator::all short-circuits)",
            "src/bn/limbs.rs:328-347 (cmp: trims trailing zeros, early return)",
            "src/bn/bignum.rs:900-940 (BN_is_zero / BN_is_one / BN_is_word)",
            "src/bn/bignum.rs:2234-2249 (ossl_bn_is_word_fixed_top: is_empty branch, try_from on the CT result)",
            "src/ec/ecdsa_ossl.rs:461,484,779 (nonce/r/s rejection predicates)",
        ],
        "root_cause": "Predicates are variable-time in their operand values: is_zero stops at the first non-zero limb, cmp trims zero limbs and returns early, BN_is_one tests length and limb 0, and ossl_bn_is_word_fixed_top branches on is_empty before its constant-time limb scan. The reject/accept boolean may be a permitted condition, but the timing reveals magnitude/top information, not only the boolean.",
        "observation": "conditional branch and loop bound (early exit)",
        "repair": "For secret operands, use constant-time equality/zero tests on fixed-width typed values. Keep the rejection decision as a mask until the authorised decision point; a negligible-probability rejection (k==0, r==0, s==0) may branch on the final mask, but must not use a magnitude-dependent predicate. Predicates on already-public values (verify, published r/s) need no change.",
        "control": "A negative-control branch on a tainted limb must fire; the repaired path must report zero. Include a paired-input test whose operands have the same length but different leading-zero structure so an early-exit predicate is observable.",
    }),
    ("MECH-06", {
        "name": "nonce derivation: private-scalar serialisation and candidate rejection",
        "route": "typed (admitted P-256); generic elsewhere",
        "route_evidence": [
            "src/bn/rand.rs:1191-1204 (be32_lt: branchless big-endian less-than, no early exit)",
            "src/bn/rand.rs:1345-1351 (typed KDF candidate: be32_lt at :1345, accept/redraw branch at :1346)",
            "src/bn/rand.rs:1252-1256 (typed KDF: fixed-width private_bytes[64..96], no BN_bn2binpad)",
            "src/ec/p256/fixed_base.rs:1282-1339 (draw_typed_nonce: fixed-width candidate under CleanseOnDrop)",
            "src/bn/rand.rs:905-972 (retained generic BN_bn2binpad path; non-admitted curves only)",
        ],
        "root_cause": "On the admitted P-256 path the nonce KDF no longer serialises d through BN_bn2binpad: the fixed-width 32-byte scalar is written at src/bn/rand.rs:1256 and the candidate is compared by the branchless be32_lt (src/bn/rand.rs:1191-1204, called at :1345). The single surviving MECH-06 context is valgrind's UninitCondition at the authority's own accept/redraw branch on that comparison result (src/bn/rand.rs:1346); because the predicate is branchless, the branch reveals only the accept/redraw boolean, not magnitude or top-bit position. The old BN_bn2binpad/padded_bytes/BN_ucmp account describes the generic path (src/bn/rand.rs:905-972), which is retained for non-admitted curves and is not in this P-256 population.",
        "observation": "conditional branch (the accept/redraw decision on a secret-derived candidate); no length or loop bound derived from d on the admitted path",
        "repair": "Applied on the admitted path: fixed-width d serialisation (src/bn/rand.rs:1256), branchless be32_lt (:1191-1204) and a fixed-width candidate. The retained accept/redraw branch is the authority's own rejection condition and is not removed; only a magnitude-dependent predicate would require repair. The generic path for non-admitted curves still carries the earlier repair.",
        "control": "Taint d and vary its top-bit position (1, 2^64, 2^255). The admitted population must report exactly one MECH-06 context per sign attempt, at src/bn/rand.rs:1346 (weight 4 on a four-limb key), and no bit_len/padded_bytes/BN_ucmp context. The CTGRIND_CONTROL canary must still fire exactly once.",
    }),
    ("MECH-07", {
        "name": "affine coordinate special case (Z == 1 / infinity predicate)",
        "route": "mixed: kG is typed; the affine conversion is generic",
        "route_evidence": [
            "src/ec/mult.rs:787-789 (EC_POINT_mul generator arm -> p256 fixed-base comb)",
            "src/ec/p256/fixed_base.rs:598-666 (typed comb and affine write-back)",
            "src/ec/smpl.rs:850-853 (EC_POINT_is_at_infinity -> BN_is_zero on Z)",
            "src/ec/smpl.rs:891-917 (BN_is_one(Z) chooses the copy vs inversion arm)",
        ],
        "root_cause": "Affine conversion branches on whether Z is zero (infinity) and whether Z is one. The typed fixed-base path writes Z as 1 & !infinity, so for a finite result the value is the constant 1 but valgrind still tracks it as tainted through the masked select. The branch outcome is therefore likely constant; the timing of the predicate itself (BN_is_one/BN_is_zero on a generic BIGNUM) is still value-shaped if the value were secret.",
        "observation": "conditional branch (special-case selection)",
        "repair": "At the typed write-back, represent Z as public constant geometry (the fixed-base comb already knows the point is finite) and avoid constructing a tainted BIGNUM for it; or always take the inversion arm under a mask. For non-P-256 groups the generic affine conversion remains variable-time and needs its own treatment.",
        "control": "Prove the boundary value is constant with a value trace (canary: taint Z and require no context). This is currently undetermined from the XML alone.",
    }),
    ("MECH-08", {
        "name": "typed P-256 kernel internals (no T12 top frame; release status unestablished)",
        "route": "typed",
        "route_evidence": [
            "src/ec/p256.rs:709-752 (current mont_reduce_into; sub_borrow at :473-478 uses u128 wrapping arithmetic)",
            "src/ec/p256/fixed_base.rs:598-666 (fixed-base comb)",
            "src/ec/mult.rs:465-477,558-567 (ladder kernel selection from public modulus identity)",
        ],
        "root_cause": "No T12 context has a p256 frame at the faulting instruction, so this population does not establish the typed kernel as clean or dirty. PFP-2's release-DSO measurement (source identity d2d93c7d1) faulted inside mont_reduce_into at its p256.rs:690 via overflowing_sub, with [profile.release] overflow-checks = true (Cargo.toml). The current tree no longer contains that overflowing_sub: mont_reduce_into uses sub_borrow (u128 wrapping) instead. Whether the current code is branch-free in a release build has NOT been measured; T12's debug build cannot see it.",
        "observation": "not observed at top frame in T12; the PFP-2 conditional overflow check belongs to an older source identity",
        "repair": "Re-measure the current typed kernel in release before claiming cleanliness. Audit the current sub_borrow/carry sequence and any remaining checked arithmetic for value-dependent branches on secret limbs; use wrapping operations where the bound is proved.",
        "control": "Re-run the PFP-2 minimal MONT probe against the current release DSO. The PFP-2 C harness's BigNum limb-pointer offset is stale, so it must be re-derived (preferably offset_of!) first; a mismatch aborts with exit 13 rather than tainting the wrong bytes.",
    }),
    ("MECH-09", {
        "name": "test harness control and declassification",
        "route": "test-only",
        "route_evidence": [
            "src/ec/ecdsa_ossl.rs:1270-1279 (CTGRIND_CONTROL deliberate branch)",
            "src/ec/ecdsa_ossl.rs:1163-1175 (declare_signature_public)",
        ],
        "root_cause": "Two test-only sites: the deliberate control branch proves the detector fires; declare_signature_public reads the two components to mark them defined. Neither is a product signing operation.",
        "observation": "conditional branch (control) and harness declassification",
        "repair": "None in product code. The control must be retained; declare_signature_public should be understood as the declassification boundary and not counted as a signing leak.",
        "control": "The control-only context is the negative control; it must remain exactly one context in the control run.",
    }),
    ("MECH-10", {
        "name": "unattributed uninitialised-value use (truncated stack)",
        "route": "unknown",
        "route_evidence": ["src/bn/limbs.rs:328-347 (cmp; caller frame absent in the XML)"],
        "root_cause": "One signature has limbs::cmp directly below an empty <fn> frame and libtest, with no crate caller. The caller chain was lost, so neither the operation nor its provenance can be established from this XML.",
        "observation": "uninitialised-value use",
        "repair": "Not classifiable from the current evidence. Re-run only if a classification question genuinely requires it, with the same valgrind flags, and retain the XML; otherwise record as an unresolved residual.",
        "control": "n/a until the stack is recovered.",
    }),
])


SHORT = {
    "MECH-01": ("keep secrets in fixed-width typed storage; construct a normalised BIGNUM only at the public boundary; do not derive len from limb values",
                "must-fire d.len()/BN_num_bits-on-tainted-scalar canary; secret-interior ctgrind must go to zero"),
    "MECH-02": ("reduce P-256 order/field values in P256Scalar rather than BN_nnmod; keep generic reduction for public digest only",
                "tainted BN_nnmod must-fire canary plus differential reduction vs the authority"),
    "MECH-03": ("implement s = k^-1(m + r*d) over fixed-width P256Scalar with the typed constant-time add and Montgomery kernel",
                "the committed tainted-kinv/_ex ctgrind case must go to zero; retain a tainted-branch must-fire control"),
    "MECH-04": ("no product repair; verification is public-data processing",
                "declassify Q after keygen; verification must then report no contexts"),
    "MECH-05": ("use constant-time zero/equality tests on fixed-width values for secret operands; branch only on the final mask",
                "paired equal-length operands with different leading-zero structure; tainted-branch must-fire control"),
    "MECH-06": ("serialise d at fixed width and compare branchlessly (done on admitted P-256); the authority's accept/redraw boolean is retained",
                "vary d's top-bit position; one MECH-06 context per sign at src/bn/rand.rs:1346 and no bit_len/padded_bytes/BN_ucmp context"),
    "MECH-07": ("represent Z at the typed boundary as public constant geometry, or take the inversion arm under a mask",
                "taint Z at the write-back and require no context; value-trace the masked constant"),
    "MECH-08": ("re-measure the current typed kernel in release; audit sub_borrow and remaining checked arithmetic",
                "re-run the PFP-2 minimal MONT release probe with a corrected BigNum offset"),
    "MECH-09": ("no product repair; retain the control and treat declare_signature_public as the declassification boundary",
                "the control-only context must remain exactly one, weight 4"),
    "MECH-10": ("not classifiable until the caller chain is recovered",
                "n/a until the stack is recovered"),
}


def phase_of(sig_text, top, runs):
    if runs == {"control"}:
        return "control-canary"
    if "ossl_ecdsa_simple_verify_sig" in sig_text or "ECDSA_do_verify" in sig_text:
        return "verify"
    if "declare_signature_public" in sig_text:
        return "test-harness"
    if "ECDSA_SIG_free" in sig_text and "ossl_ecdsa_simple_sign_sig" not in sig_text:
        return "test-teardown"
    if "try_inverse_order" in sig_text:
        return "sign-setup-inverse"
    if "try_fixed_base_mul" in sig_text:
        return "sign-setup-kG"
    if "ossl_bn_gen_dsa_nonce_fixed_top" in sig_text or "ossl_bn_mask_bits_fixed_top" in sig_text:
        return "sign-setup-nonce"
    if "ecdsa_sign_setup" in sig_text:
        return "sign-setup"
    if "ossl_ecdsa_simple_sign_sig" in sig_text:
        return "sign-final"
    return "unknown/truncated"


def mechanism_of(m):
    runs = set(m["runs"])
    text = " <- ".join(m["signature"])
    top = m["top_fn"]
    if runs == {"control"}:
        return "MECH-09"
    if "declare_signature_public" in text:
        return "MECH-09"
    if any(fn == "" for fn in m["signature"]) and "test::run_test" in text:
        return "MECH-10"
    if "ossl_bn_gen_dsa_nonce_fixed_top" in text or "ossl_bn_mask_bits_fixed_top" in text:
        return "MECH-06"
    if (top == "openssl_rs::ec::smpl::ossl_ec_GFp_simple_point_get_affine_coordinates"
            or ("BN_is_one" in text and "ossl_ec_GFp_simple_point_get_affine_coordinates" in text)
            or ("is_zero" in text and "ossl_ec_GFp_simple_is_at_infinity" in text)):
        return "MECH-07"
    if "normalise_branchless" in text:
        return "MECH-01"
    if "divide_fallible" in text or "rem_fallible" in text or "BN_nnmod" in text:
        return "MECH-02"
    if ("BN_to_montgomery" in text or "BN_mod_mul_montgomery" in text
            or "pad_to" in text or "mod_add_reduced_ct" in text
            or "normalise_consttime" in text):
        return "MECH-03"
    if "BN_mul" in text or "BN_mod_mul" in text or "mul_fallible" in text:
        return "MECH-04"
    if ("limbs::cmp" in text or "BN_ucmp" in text or "is_zero" in text
            or "BN_is_one" in text or "BN_is_zero" in text
            or "ossl_bn_is_word_fixed_top" in text or top.endswith("ecdsa_sign_setup")):
        return "MECH-05"
    if ("limbs::normalise" in text or "bignum::store" in text or "try_assign_limbs" in text
            or "parts_fallible" in text or "try_clone_slice" in text
            or "cleanse_storage" in text or "BN_copy" in text):
        return "MECH-01"
    if "limbs::cmp" in text and "test::run_test" in text and top.endswith("limbs::cmp"):
        return "MECH-10"
    return "MECH-10"


def observation_of(top, kinds):
    t = top
    if "precondition_check" in t or "assert_unchecked" in t or "offset_from_unsigned" in t \
            or "from_raw_parts" in t or "maybe_is_nonoverlapping" in t \
            or "unchecked_sub" in t:
        return "uninitialised-value use (debug UB-check on a secret-derived length/pointer)"
    if "memmove" in t or "malloc" in t or "deallocate" in t or "RawVec" in t \
            or "finish_grow" in t or "grow_exact" in t or "try_reserve" in t \
            or "append_elements" in t or "extend_with" in t or "resize" in t \
            or "reserve" in t or "try_clone_slice" in t or "try_assign_limbs" in t \
            or "parts_fallible" in t or "try_zeroed" in t:
        return "memory length/address (allocation or copy sized by a secret-derived length)"
    if "normalise_branchless" in t:
        return "conditional branch and length store (value-derived keep)"
    if t.endswith("limbs::normalise") or "::limbs::normalise" in t:
        return "conditional branch (leading-zero trim loop)"
    if "::limbs::cmp" in t or "Ord>::cmp" in t or "PartialEq>::eq" in t \
            or "::last" in t or "spec_next_back" in t:
        return "conditional branch / loop bound (variable-time comparison with zero trimming)"
    if "is_zero" in t:
        return "conditional branch (short-circuit zero test)"
    if "BN_is_one" in t:
        return "conditional branch (length and value predicate)"
    if "divide_fallible" in t:
        return "conditional branch / loop bound (quotient-estimate correction)"
    if "pad_to" in t:
        return "memory length (copy length = min(secret len, public width))"
    if "mul_fallible" in t:
        return "loop bound / conditional branch (zero-skip and carry loop)"
    if "cleanse_storage" in t:
        return "loop bound (capacity)"
    if "bit_len" in t or "padded_bytes" in t or "div_ceil" in t:
        return "loop bound / length (bit length) and error path"
    if "point_get_affine" in t:
        return "conditional branch (Z == 1 / infinity special case)"
    if "BN_to_montgomery" in t or "BN_mod_mul_montgomery" in t or "ecdsa_sign_setup" in t:
        return "conditional branch (length dispatch / rejection)"
    if "ossl_bn_is_word_fixed_top" in t or "TryFrom" in t:
        return "conditional branch (rejection predicate / length)"
    if "mod_add_reduced_ct" in t or "normalise_consttime" in t:
        return "error path (width guard) / debug length check"
    if "declare_signature_public" in t:
        return "uninitialised-value use (harness declassification)"
    if "limbs::cmp" in t:
        return "uninitialised-value use (caller frame lost)"
    return "conditional branch"


_NM = None


def nm_symbols():
    global _NM
    if _NM is not None:
        return _NM
    out = subprocess.check_output(["nm", "-C", "--defined-only", BIN], text=True)
    syms = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        addr, typ, name = parts
        if typ not in ("t", "T", "w", "W"):
            continue
        try:
            a = int(addr, 16)
        except ValueError:
            continue
        syms.append((a, name))
    syms.sort()
    _NM = syms
    return syms


def resolve_symbol(ip_hex, obj):
    if not ip_hex or not obj.endswith(os.path.basename(BIN)):
        return None, None, False
    link = int(ip_hex, 16) - PIE_BIAS
    syms = nm_symbols()
    best = None
    for a, name in syms:
        if a <= link:
            best = (a, name)
        else:
            break
    if best is None:
        return None, None, False
    addr, name = best
    off = link - addr
    if off >= 0x10000:
        return name, None, False
    return name, off, True


def provenance_of(phase, mech, text, top):
    if phase == "control-canary":
        return "d limbs, deliberate test control branch"
    if phase == "test-teardown":
        return ("r and s at ECDSA_SIG_free; their Vec capacity may retain a pre-reduction "
                "secret-derived width even though the published len was declassified")
    if phase == "sign-final" and mech == "MECH-05":
        return ("s (the final published signature component) for the s==0 rejection; the boolean "
                "is a permitted rejection but the early-exit predicate leaks s's magnitude, which is public")
    if phase == "sign-setup" and mech == "MECH-05":
        if "ossl_bn_is_word_fixed_top" in text:
            return "k (nonce) for the k==0 rejection"
        return ("either k (nonce) for k==0 or r (published) for r==0; the XML has no line/offset "
                "to distinguish the two inlined branches")
    if phase == "verify":
        return ("public key Q = d*G (derived from d but published) and the public signature r,s; "
                "the harness over-taints because Q was not declassified")
    if phase == "test-harness":
        return "r and s at the declassification boundary"
    if mech == "MECH-09":
        return "d limbs, deliberate test control branch"
    if phase == "sign-setup-nonce":
        return "d (private scalar) serialised into the SHA-512 nonce derivation; k inherits the taint"
    if phase == "sign-setup-inverse":
        return "k^-1 mod q (derived from the nonce k, hence from d in the complete-sign arm)"
    if phase == "sign-setup-kG":
        return "k (nonce) and the x,y,z coordinates of R = k*G (nonce-derived)"
    if phase == "sign-setup":
        if mech == "MECH-02":
            return "x(R) (nonce-derived) reduced modulo the order; r=0 rejection afterward"
        if "BN_copy" in text or "point_get_affine" in text:
            return "coordinates of R = k*G copied out of the projective point (nonce-derived)"
        if mech == "MECH-05":
            return "k (nonce) for the k==0 rejection, or r (published output) for the r==0 rejection"
        return "k / x(R) / r (nonce-derived from d)"
    if phase == "sign-final":
        return ("r (nonce-derived), d (private scalar), k^-1 (nonce-derived; directly tainted in the _ex arm), "
                "and the s intermediate")
    return "unknown"


def prohibited_of(phase, mech, text, top):
    if phase in ("verify", "test-harness", "control-canary"):
        return "no"
    if mech == "MECH-09":
        return "no"
    if mech in ("MECH-07", "MECH-10"):
        return "undetermined"
    if mech == "MECH-05":
        if phase == "sign-final":
            return "no"  # s==0 is a permitted rejection on the published output
        if top.endswith("ecdsa_sign_setup"):
            return "undetermined"  # r==0 (published) vs k==0 (secret) not separable
        return "yes"
    if mech == "MECH-01" and "try_fixed_base_mul" in text:
        return "undetermined"
    if mech == "MECH-01" and ("BN_copy" in text or "point_get_affine" in text):
        return "undetermined"
    return "yes"


def build_output():
    per_run, merged = analyse()
    contexts = []
    mismatches = []
    for m in merged.values():
        text = " <- ".join(m["signature"])
        phase = phase_of(text, m["top_fn"], set(m["runs"]))
        mech = mechanism_of(m)
        top_ip = sorted({ip for s in m["ip_by_run"].values() for ip in s})
        resolved, off, ok = resolve_symbol(top_ip[0] if top_ip else "", "")
        # obj is not stored in merged; re-read from the first raw record for this id
        obj = ""
        for run, data in per_run.items():
            for r in data["records"]:
                if sig_id(signature(r["frames"])) == m["id"]:
                    obj = r["frames"][0]["obj"] if r["frames"] else ""
                    break
            if obj:
                break
        resolved, off, ok = resolve_symbol(top_ip[0] if top_ip else "", obj)
        if resolved and m["top_fn"] not in resolved and resolved not in m["top_fn"]:
            mismatches.append((m["id"], m["top_fn"], resolved))
        nearest = next((fn for fn in m["signature"][1:]
                        if fn.startswith("openssl_rs::") or fn.startswith("<openssl_rs::")), "")
        ctx = {
            "id": m["id"],
            "top": {
                "function": m["top_fn"],
                "ip": top_ip[0] if top_ip else "",
                "ips": top_ip,
                "obj": obj,
                "function_offset": (f"0x{off:x}" if off is not None else None),
                "resolved_symbol": resolved,
                "source_line": None,
                "line_info_unavailable": True,
            },
            "kinds": sorted(m["kind_set"]),
            "runs": {k: dict(v) for k, v in m["runs"].items()},
            "function_stack": list(m["signature"]),
            "layers": m["layers"],
            "engine_on_path": "B" in m["layers"],
            "bn_on_path": "C" in m["layers"],
            "nearest_crate_frame": nearest,
            "phase": phase,
            "mechanism": mech,
            "mechanism_name": MECHANISMS[mech]["name"],
            "provenance": provenance_of(phase, mech, text, m["top_fn"]),
            "observation_type": observation_of(m["top_fn"], m["kind_set"]),
            "prohibited": prohibited_of(phase, mech, text, m["top_fn"]),
            "repair": SHORT[mech][0],
            "regression_control": SHORT[mech][1],
            "debug_only_observation": any(x in m["top_fn"] for x in (
                "precondition_check", "assert_unchecked", "offset_from_unsigned",
                "from_raw_parts", "maybe_is_nonoverlapping", "unchecked_sub")),
        }
        contexts.append(ctx)

    contexts.sort(key=lambda c: (c["mechanism"], c["id"]))
    mechs = []
    for mid, meta in MECHANISMS.items():
        cs = [c for c in contexts if c["mechanism"] == mid]
        if not cs and mid not in ("MECH-08",):
            continue
        errs = {run: 0 for run in RUNS}
        for c in cs:
            for run, r in c["runs"].items():
                errs[run] += r["errors"]
        rec = dict(meta)
        rec.update({
            "id": mid,
            "contexts": [c["id"] for c in cs],
            "context_count": len(cs),
            "weighted_errors_by_run": errs,
            "weighted_errors_sign_plus_ex": errs.get("sign", 0) + errs.get("ex", 0),
            "prohibited": sorted({c["prohibited"] for c in cs}) if cs else ["not observed"],
            "provenance": sorted({c["provenance"] for c in cs}) if cs else [],
            "observation_types": sorted({c["observation_type"] for c in cs}) if cs else [],
            "source_refs": meta["route_evidence"],
        })
        mechs.append(rec)

    import hashlib as _h
    inputs = {}
    for name in RUNS.values():
        p = os.path.join(RAW, name)
        inputs[name] = _h.sha256(open(p, "rb").read()).hexdigest()
    out = {
        "schema": "openssl-rs.frc3.context-classification/v1",
        "subject": {
            "path": BIN_REL,
            "sha256": BIN_SHA,
            "scope": "debug test binary; NOT the shipped DSO 6188dbdc...",
            "debug_info": "no .debug_info/.debug_line sections; function names from .symtab only",
        },
        "inputs_sha256": inputs,
        "method": {
            "dedup_key": "ordered tuple of <stack><frame><fn> strings (full stack); valgrind <unique> ids deliberately not used",
            "weighting": "per-context <errorcounts> occurrence count; control run repeats the sign population and is excluded from sign_plus_ex",
            "symbolisation": f"nm -C --defined-only against the exact binary; PIE load bias 0x{PIE_BIAS:x}; function-relative offsets only",
            "leaks_excluded": True,
            "uninit_kinds": sorted(UNINIT_KINDS),
        },
        "runs": {
            run: {k: v for k, v in d.items() if k not in ("records", "counts")}
            for run, d in per_run.items()
        },
        "dedup": {
            "merged_signatures": len(merged),
            "sign_signatures": per_run["sign"]["signatures_full"],
            "control_signatures": per_run["control"]["signatures_full"],
            "ex_signatures": per_run["ex"]["signatures_full"],
            "control_only": sorted(c["id"] for c in contexts
                                   if c["runs"].keys() == {"control"}),
        },
        "symbol_resolution_mismatches": mismatches,
        "contexts": contexts,
        "mechanisms": mechs,
    }
    return out


def list_contexts():
    out = build_output()
    for c in out["contexts"]:
        print(f"{c['mechanism']}\t{c['id']}\t{c['phase']:20s}\t{c['prohibited']:12s}\t"
              f"{'+'.join(c['kinds']):24s}\t{c['top']['function']}")


def summary():
    out = build_output()
    print(f"contexts={len(out['contexts'])} merged={out['dedup']['merged_signatures']} "
          f"mismatches={len(out['symbol_resolution_mismatches'])}")
    for m in out["mechanisms"]:
        print(f"{m['id']} ctx={m['context_count']:3d} errs={m['weighted_errors_by_run']} "
              f"prohibited={m['prohibited']} route={m['route']}")
    for c in out["contexts"]:
        if c["mechanism"] in ("MECH-07", "MECH-10") and c["prohibited"] == "undetermined":
            print(f"  undetermined: {c['id']} {c['top']['function']}")


def dump():
    per_run, merged = analyse()
    print("== per-run ==")
    for run, d in per_run.items():
        print(f"{run:8s} ctx={d['contexts_total']:4d} uninit_ctx={d['uninit_contexts']:4d} "
              f"uninit_err={d['uninit_errors']:4d} leak_ctx={d['leak_contexts']:3d} "
              f"sig_full={d['signatures_full']:3d} sig12={d['signatures_12']:3d} "
              f"kinds={d['kinds']}")
    print()
    print("== merged signatures ==")
    print(f"total unique full-stack signatures: {len(merged)}")
    buckets = {}
    for m in merged.values():
        stack_text = " <- ".join(m["signature"])
        hint = mechanism_hint(m["top_fn"], stack_text)
        buckets.setdefault(hint, []).append(m)
    for hint in sorted(buckets, key=lambda k: -sum(sum(r['errors'] for r in m['runs'].values()) for m in buckets[k])):
        ms = buckets[hint]
        nerr = sum(sum(r['errors'] for r in m['runs'].values()) for m in ms)
        print(f"\n-- {hint}: {len(ms)} signatures, {nerr} weighted errors --")
        for m in sorted(ms, key=lambda m: -sum(r['errors'] for r in m['runs'].values())):
            runs = ",".join(f"{k}:{v['errors']}" for k, v in m["runs"].items())
            top = m["top_fn"]
            ips = ";".join(sorted({ip for s in m["ip_by_run"].values() for ip in s}))
            print(f"  {m['id']} [{runs}] {top}  ips={ips}")
            # nearest open ssl_rs frame below the faulting frame
            nl = next((fn for fn in m["signature"][1:] if "openssl_rs::" in fn or "<openssl_rs::" in fn), "")
            if nl:
                print(f"        nearest: {nl}")


def _option(flag, default=None):
    """Return the value following `flag`, or `default` when absent."""
    if flag not in sys.argv:
        return default
    i = sys.argv.index(flag)
    if i + 1 >= len(sys.argv):
        return default
    return sys.argv[i + 1]


def main():
    # Optional overrides so a post-change run can be classified without
    # disturbing the committed defaults. With no options the behaviour is
    # exactly the committed one (the three `t12_*.xml` files against the
    # recorded debug test binary).
    global RAW, BIN, BIN_REL, BIN_SHA, PIE_BIAS, _NM
    raw_dir = _option("--raw-dir")
    if raw_dir:
        RAW = raw_dir
    for run in RUNS:
        value = _option(f"--{run}")
        if value:
            RUNS[run] = value
    binary = _option("--binary")
    if binary:
        BIN = binary
        BIN_REL = os.path.relpath(binary, REPO)
        _NM = None
    subject_sha = _option("--subject-sha")
    if subject_sha:
        BIN_SHA = subject_sha
    pie_bias = _option("--pie-bias")
    if pie_bias:
        PIE_BIAS = int(pie_bias, 0)

    if "--dump" in sys.argv:
        dump()
    elif "--ips" in sys.argv:
        ips()
    elif "--summary" in sys.argv:
        summary()
    elif "--list" in sys.argv:
        list_contexts()
    elif "--write" in sys.argv:
        out = build_output()
        path = _option("--out", os.path.join(FRS3, "classification.json"))
        with open(path, "w") as f:
            json.dump(out, f, indent=2, sort_keys=False)
            f.write("\n")
        print(f"wrote {path}")
    elif "--uninitvalue" in sys.argv:
        uninit_values()
    elif "--find" in sys.argv:
        for sub in sys.argv[sys.argv.index("--find") + 1:]:
            print(f"== {sub} ==")
            find(sub)
    elif "--sig" in sys.argv:
        _, merged = analyse()
        for sid in sys.argv[sys.argv.index("--sig") + 1:]:
            sig_detail(merged, sid)
            print()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
