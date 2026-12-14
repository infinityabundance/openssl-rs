#!/usr/bin/env python3
"""ct_release_gate.py -- a fail-closed ctgrind release gate for a built pair.

Why this gate exists
--------------------
On 2026-12-03 a DSO-bound ctgrind run found a secret-dependent conditional
transfer in ``run_mont_ladder`` (``cmp %rcx,%rbx; jne`` at ``+0x1076``) that
existed only after optimisation.  A source test cannot cover that class: the
branch is manufactured by the compiler.  This gate makes the artefact-level
measurement a release step instead of a one-off finding.

What it does
------------
It takes an **already-built** ``libcrypto.so.3``/``libssl.so.3`` pair and the
SHA-256 digests it was told to expect.  It refuses to run against a path whose
digest it was not given; there is no implicit "current build".

It reuses the project's ctgrind drivers, adding one for AES-GCM:

  * ``courts/phase18/timing/ct_bn.c``        -- ``modexp`` (and the existing
    ``modexp_len`` / ``cmpcmp`` / ``cmpnaive`` controls);
  * ``courts/phase18/timing/ct_rsa.c``       -- the required ``crt``,
    ``crt_exp``, ``crt_primes``, ``crt_dec``, ``crt_blind``, ``crt_dec_blind``
    and ``noncrt`` modes; the two ``*_blind`` modes keep the built-in RSA
    blinding on, so the unblinding multiply is inside the measured path;
  * ``evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c`` --
    ML-KEM decapsulation at **all three parameter sets** (512/768/1024);
  * ``courts/phase18/timing/ecdsa_ct.c``     -- ECDSA signing (``ecdsa``),
    plus the P-256 fused-CIOS subject (``ecdsa-fused`` / ``ecdsa-generic``);
  * ``courts/phase18/timing/aesgcm_ct.c``    -- AES-256-GCM encryption through
    the EVP API (``gcm``), plus a forced ``gcm-portable`` fallback run that
    clears the AES-NI bit through ``OPENSSL_ia32cap`` so the portable AES arm
    is measured even on a host that has the hardware path.  The fallback row is
    accepted only when the driver proves the *selected* arm through the
    library's own ``has_aes()`` observable; a hardware selection is refused,
    never counted as a portable pass.

It also runs the **memory-borne canary** (``--canary-dso``, the ``memory``
build from ``forensics/mlkem-ct/build_canary.sh``).  A run in which the canary
does not fire is a failure, not a pass: without it a zero on the candidate
establishes nothing.

Required matrix (mandatory, not optional)
-----------------------------------------
``REQUIRED_ENTRIES`` below names every measurement that must be present.  A run
that omits one fails with ``RG_CT_MATRIX_INCOMPLETE``; the matrix cannot shrink
silently.  The three ML-KEM parameter sets, RSA ``crt_dec``, the two
blinding-on RSA measurements (``crt_blind`` / ``crt_dec_blind``), the two
AES-256-GCM rows (``aes-gcm`` and its forced-off ``aes-gcm-portable`` fallback)
and the two P-256 fused-CIOS rows (``p256-fused-mul`` and its forced-off
``p256-fused-mul-generic`` fallback) are part of it.

A required row may be recorded as ``SKIP`` only when the *instrument* cannot
supply the capability the row needs, only for a row named in
``JUSTIFIED_SKIPS``, and only with that row's exact machine reason from the
driver.  The driver reports this on exit 77 with a named marker; the gate
verifies the marker and records ``SKIP`` -- never ``PASS``, and never a
substitute for the row's CT result.  The gate then reports ``PASS_WITH_SKIP``
(exit 0) and names the skip in the table, the summary and the JSON.

The P-256 fused row (``p256-fused-mul``) is re-pointed to ECDSA **verification**
(the double-scalar ``u1*G + u2*Q`` path): under the interim operand-class policy
the fused CIOS kernel is selected only for public operands, so signing, ECDH and
keygen are generic.  The row is therefore a *selection* proof with no tainted
secret -- no constant-time requirement attaches to it while that policy holds --
and its skip reason records both facts: ``public_operands_only`` (the policy) and
``instrument_cpu_lacks_bmi2_adx`` (valgrind 3.19's virtual CPU never exposes
BMI2 or ADX, so the arm cannot be selected or executed).  The forced-off
``p256-fused-mul-generic`` row remains the secret signing workload and is still
required; it cannot be skipped.

Context classification (the default is refusal)
-----------------------------------------------
Every memcheck context in every row is classified as exactly one of:

  * ``carrier``                     -- the BN ladder / masked-select class
    (``run_mont_ladder``, ``select_window_digit``, ``mont_mul_*``) or the
    ML-KEM implicit-rejection carrier (``ml_kem::key::decap``); fatal;
  * ``recombination``               -- a variable-time ``BN_sub``/``BN_mul``
    (and its limb helpers) reached through the RSA CRT recombination path;
    fatal (this is the F-CT-RSA-CRT-RECOMB regression class);
  * ``authorised-boundary``         -- an explicitly authorised declassification
    or fixed-width export boundary;
  * ``inherent-fault-decision``     -- a one-bit decision inherent to fault
    handling that the authority also performs;
  * ``known-and-attributed-residue``-- a recorded, attributed non-carrier class;
  * ``UNCLASSIFIED``                -- anything else, including a context that
    matches an accepted symbol but sits outside that symbol's recorded
    load-image-relative offset range or caller frames.  **This is a failure**
    with the distinct exit code 3, so a newly appearing secret-bearing context
    cannot pass silently.

The classification registry is deliberately per measurement profile **and per
measured artefact**.  It is a table of `Witness` records, not a list of
symbol patterns: each accepted context must match the recorded top-frame text,
fall inside the recorded **load-image-relative** offset range (the valgrind
client address minus the containing image's load base), and carry the recorded
caller frames *on the same DSO digest*.  Relative offsets are invariant under
ASLR and mmap-layout changes, so a witness recorded in one environment matches
a run of the same DSO digest in another.  A context that matches the top text
but not the witness is `UNCLASSIFIED`.  When the symboliser inlines the
attributed function, the recorded top text is the exact inlined marker
(``UnknownInlinedFun (library/core/src/slice/iter/macros.rs:407)``,
``padded_bytes (bignum.rs:1888)``, ...) and the same-address inline prefix plus
outer callers are recorded; ``inline_top`` names that shape.  It uses the same
single-instruction extent, so a new branch in the region is still a different
address and stays `UNCLASSIFIED`.  A different build has a different digest and
therefore no witnesses; it cannot silently reuse this candidate's verdict.
See ``Witness`` and ``witness_for`` below for the exact key.

Exit codes
----------
  0  PASS          every required entry point ran; no carrier, recombination
                   or unclassified context; every required control behaved
                   (canary fired, positive control fired, negative control
                   silent, length control fired without a carrier,
                   recombination control silent).  ``PASS_WITH_SKIP`` is the
                   same result when a declared, instrument-limited row was
                   skipped; the skip is named and is NOT a CT pass.
  1  FAIL          a carrier/recombination context appeared, the canary did not
                   fire, a control misbehaved, a driver did not complete, or
                   the required matrix was incomplete.
  2  REFUSED       identity/tooling/retention failure: a missing path, a digest
                   not supplied or not matching, no valgrind/cc, not in the
                   court, a fixture whose identity changed, or an existing
                   retained identity (records are never overwritten).
  3  UNCLASSIFIED  a context appeared that no classification covers.  Refusal
                   is not a pass and an unclassified context is not residue.

Raw-output retention
--------------------
By default the complete raw output -- every per-entry memcheck log and stdout,
the summary table and the JSON report -- is copied to
``forensics/ct-release-gate/runs/<identity>/`` together with an ``IDENTITY.txt``
naming the source commit, the ``src`` fingerprint, both DSO digests and the
canary digest.  If that identity directory already exists the gate refuses
(exit 2) rather than overwrite it.  ``--no-retain`` opts out for ad-hoc runs;
``--retain-root`` selects a different durable root.

This script does not build anything and does not choose a candidate.  Supply
the release pair and its digests; the release record keeps the table and the
logs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[2]

# The fixture the RSA driver has always used.  Pinned because the measurement
# is only meaningful on the same key.
RSA_FIXTURE = REPO_ROOT / "courts/phase18/timing/fixtures/rsa2048.der"
RSA_FIXTURE_SHA256 = (
    "e21dc60477d01d7524cbeb840f15f6d03abf043adebff811d0ad2a9d8fa4e4f1"
)

CT_BN = REPO_ROOT / "courts/phase18/timing/ct_bn.c"
CT_RSA = REPO_ROOT / "courts/phase18/timing/ct_rsa.c"
CT_ECDSA = REPO_ROOT / "courts/phase18/timing/ecdsa_ct.c"
CT_AESGCM = REPO_ROOT / "courts/phase18/timing/aesgcm_ct.c"
MLKEM_HARNESS = (
    REPO_ROOT / "evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c"
)
DEFAULT_INCLUDE = REPO_ROOT / "artifacts/phase2/install/include"
DEFAULT_RETAIN_ROOT = REPO_ROOT / "forensics/ct-release-gate/runs"

# The mandatory matrix.  Missing any of these fails the gate; it cannot shrink
# by editing the call graph in run_subject().
REQUIRED_ENTRIES = (
    "bn-modexp",
    "rsa-crt",
    "rsa-crt-exp",
    "rsa-crt-primes",
    "rsa-crt-dec",
    "rsa-crt-blind",
    "rsa-crt-dec-blind",
    "rsa-noncrt",
    "rsa-noncrt-blind",
    "ecdsa-sign",
    "p256-fused-mul",
    "p256-fused-mul-generic",
    "aes-gcm",
    "aes-gcm-portable",
    "mlkem-decap-512",
    "mlkem-decap-768",
    "mlkem-decap-1024",
)
MLKEM_PARAMS = (512, 768, 1024)

# The forced portable-AES fallback: clear logical-vector-0 bit 57, the
# ``OPENSSL_ia32cap`` AES-NI bit (`CPUID.(EAX=1).ECX` bit 25).  `src/runtime/cpu.rs`
# reads this mask; clearing it makes `has_aes()` false, which also disables the
# VAES dispatch (that arm is gated on `has_aes()` too), so the per-block portable
# AES arm runs.  The driver checks the same bit and fails closed if it is still set.
#
# The literal is necessary but not sufficient: it proves only that the *string*
# clears the bit, not that the shipped DSO honoured it.  The driver therefore also
# asks the library's own predicate through `EVP_aes_128_cbc_hmac_sha1()` (NULL
# exactly when `has_aes()` is false), prints `path=portable` on success, and exits
# 2 with `portable_path_not_proven` if the hardware arm is still selectable.
AESGCM_PORTABLE_IA32CAP = "~0x0200000000000000"

# The gcm-portable transcript contract.  Acceptance requires the *selected-path*
# marker, not merely the shared `returned=1` line: the default row's success line
# does not cover the portable row, and an explicit refusal is never a pass.
AESGCM_PORTABLE_PATH_MARKER = re.compile(
    r"^aesgcm_ct\.gcm-portable\.returned=1 path=portable\b", re.MULTILINE)
AESGCM_PORTABLE_REFUSAL_MARKER = re.compile(
    r"^aesgcm_ct\.gcm-portable\.portable_path_not_proven\b", re.MULTILINE)


def aesgcm_portable_path_proven(text: str) -> tuple[bool, str]:
    """Whether a ``gcm-portable`` transcript proves the portable arm ran.

    Silence is not proof: the shipped portable arm is a constant-pattern
    fixed-slice circuit, so a genuine portable run and a hardware run are both
    expected to be memcheck-silent.  The driver must therefore name the selected
    path.  A refusal marker is refused; so is a transcript that never printed the
    portable-selection marker (including the default row's own success line).
    """
    if AESGCM_PORTABLE_REFUSAL_MARKER.search(text):
        return False, "portable_path_not_proven"
    if AESGCM_PORTABLE_PATH_MARKER.search(text):
        return True, ""
    return False, "portable_path_marker_missing"


# The fused P-256 row is a *selection* proof, not a secret-dependence
# measurement: under the interim operand-class policy the fused CIOS kernel is
# selected only for public operands (ECDSA verification's double-scalar
# multiply).  Acceptance requires the verification-workload line naming both the
# fused selection and the public-operand policy.  A signing-driven line is the
# superseded shape -- signing is Secret and takes the generic arm -- so it is
# refused rather than silently attesting the wrong workload.
P256_FUSED_SUCCESS_MARKER = re.compile(
    r"^ecdsa_ct\.ecdsa-fused\.returned=1 cios=1 public_operands_only=1 "
    r"workload=verify$", re.MULTILINE)
P256_FUSED_SIGNING_MARKER = re.compile(
    r"^ecdsa_ct\.ecdsa-fused\.returned=\d+ cios=1$", re.MULTILINE)
P256_FUSED_REFUSAL_MARKER = re.compile(
    r"^ecdsa_ct\.ecdsa-fused\.(?:override_clears_capability|cios_unavailable)\b",
    re.MULTILINE)


def p256_fused_selection_proven(text: str) -> tuple[bool, str]:
    """Whether a ``p256-fused-mul`` transcript proves the public/fused arm.

    Silence is not proof and neither is the capability literal: the superseded
    signing driver printed the same ``cios=1`` shape.  Acceptance requires the
    verification-workload line, which names the public-operand policy.  A
    signing-driven line is refused; so is an explicit refusal/skip marker.
    """
    if P256_FUSED_SIGNING_MARKER.search(text):
        return False, "signing_workload_refused"
    if P256_FUSED_REFUSAL_MARKER.search(text):
        return False, "fused_selection_not_proven"
    if P256_FUSED_SUCCESS_MARKER.search(text):
        return True, ""
    return False, "fused_selection_marker_missing"


# The forced-off P-256 fused-CIOS fallback: clear logical-vector-1 bits 8 and 19,
# the ``OPENSSL_ia32cap`` BMI2 and ADX bits (`CPUID.(EAX=7,ECX=0).EBX` bits 8 and
# 19).  `src/runtime/cpu.rs` reads this mask through `has_bmi2()` / `has_adx()`,
# so `cios::supported()` is false and `Mont<FieldDomain>` takes the generic
# Montgomery schedule.  The leading `:` defers LV0 to the CPU; the empty LV2..4
# fields leave those vectors unchanged.  The driver checks the same mask and
# fails closed if the override is not in force.
P256_CIOS_GENERIC_IA32CAP = ":~0x80100:::"

# The driver's named-skip sentinel: a capability the *instrument* cannot supply.
# It is distinct from 0/1 (a measured result) and 99 (memcheck errors), so it
# cannot be confused with a CT outcome.  A skip is recorded as SKIP, never as
# PASS, and it never covers the skipped row's CT result.
CT_SKIP_EXIT = 77

# The only required rows permitted to skip, with the exact machine reason the
# driver must print.  The reason encodes both facts for the fused row: the
# subject is public-only by policy (no secret-dependence result is possible),
# and valgrind 3.19's virtual CPU exposes neither BMI2 nor ADX, so the arm
# cannot be selected or executed under the instrument.  Fixing the reason
# string without fixing the driver does not widen this; the forced-off generic
# row is not listed and therefore cannot be skipped.
JUSTIFIED_SKIPS = {
    "p256-fused-mul": "public_operands_only+instrument_cpu_lacks_bmi2_adx",
}

# A memcheck error block's first frame.  Only the classes named here are fatal
# before classification.
CARRIER_RE = re.compile(
    r"(?:run_mont_ladder"
    r"|select_window_digit"
    r"|mont_mul(?:_[A-Za-z0-9_]+)?"
    r"|ml_kem::key::decap)"
)

# The variable-time arithmetic that F-CT-RSA-CRT-RECOMB was made of.  It is
# fatal only when the stack shows it was reached through the recombination.
RECOMB_TOP_RE = re.compile(
    r"^(?:BN_sub|BN_mul|BN_nnmod|BN_add|BN_mod_sub|BN_mod_add"
    r"|BN_mod_mul|BN_mod_mul_montgomery|BN_div|BN_mod)\b"
    r"|^openssl_rs::bn::limbs::(?:sub|mul|add|div)_fallible\b"
)
RECOMB_SCOPE_RE = re.compile(
    r"(?:rsa_crt_recombine_smooth|rsa_ossl_mod_exp)"
)

SUMMARY_RE = re.compile(
    r"ERROR SUMMARY: (\d+) errors from (\d+) contexts"
)
MSG_RE = re.compile(
    r"^==\d+== (?:Conditional jump|Use of uninitialised|Jump to|"
    r"Syscall param|Invalid (?:read|write|free|jump))"
)
STACK_FRAME_RE = re.compile(
    r"^==\d+==\s+(?:at|by) 0x[0-9A-Fa-f]+: (.*)$"
)
# The same frame line, with the instruction address kept.  This is the
# valgrind client address of the executing instruction.  It is converted to a
# per-image relative offset (address minus the DSO or driver load base) before
# any comparison; the absolute value is never accepted on its own.  See
# ``Witness``.
STACK_FRAME_ADDR_RE = re.compile(
    r"^==\d+==\s+(?:at|by) (0x[0-9A-Fa-f]+): (.*)$"
)
DECAP_RE = re.compile(r"ml_kem::key::decap")

# Each driver prints the load base of the DSO it measured and of the executable
# itself.  A frame's portable offset is its valgrind client address minus the
# base of the image that contains it; the digest still binds the DSO.
DSO_BASE_RE = re.compile(
    r"^[^\n]*\b(?:ctgrind|ctrsa|ecdsa_ct|aesgcm_ct|pfp31)\.base=(0x[0-9A-Fa-f]+)\b",
    re.MULTILINE,
)
EXE_BASE_RE = re.compile(
    r"^[^\n]*\b(?:ctgrind|ctrsa|ecdsa_ct|aesgcm_ct|pfp31)\.exe_base=(0x[0-9A-Fa-f]+)\b",
    re.MULTILINE,
)

# --- classification registry -------------------------------------------------
AUTHORISED_BOUNDARY = "authorised-boundary"
INHERENT_FAULT = "inherent-fault-decision"
KNOWN_RESIDUE = "known-and-attributed-residue"
UNCLASSIFIED = "unclassified"

CATEGORIES = (
    AUTHORISED_BOUNDARY,
    INHERENT_FAULT,
    KNOWN_RESIDUE,
)

# profile -> [(top-frame symbol regex, category, attribution)]
#
# This is the symbol/taxonomy catalogue, NOT an acceptance decision.  It names
# the classes a context may belong to; whether a particular context is accepted
# is decided only by ``Witness`` records below.  Adding a pattern here is an
# attribution claim: it must name where the context comes from and why it is
# authorised or already recorded.
SYMBOL_REGISTRY: dict[str, list[tuple[str, str, str]]] = {
    "bn": [],
    "rsa": [
        (r"\bBN_bn2binpad\b", AUTHORISED_BOUNDARY,
         "public-signature export: fixed-width result encoding"),
        (r"rsa_ossl::rsa_ossl_mod_exp\b|rsa_ossl_mod_exp\b", INHERENT_FAULT,
         "fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision"),
    ],
    "rsa_blind": [
        (r"\bBN_bn2binpad\b", AUTHORISED_BOUNDARY,
         "public-signature export: fixed-width result encoding"),
        (r"rsa_ossl::rsa_ossl_mod_exp\b|rsa_ossl_mod_exp\b", INHERENT_FAULT,
         "fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision"),
    ],
    "rsa_noncrt": [
        (r"\bBN_bn2binpad\b", AUTHORISED_BOUNDARY,
         "public-signature export: fixed-width result encoding"),
    ],
    # The AES-GCM rows are deliberately empty until the first measured execution.
    # Both arms are expected silent: the AES-NI/VAES kernels are branch- and
    # address-independent of the key, and the shipped portable arm is the
    # constant-pattern fixed-slice circuit (`src/aes/portable.rs`), not a
    # secret-indexed S-box/T-table.  Silence therefore cannot distinguish the
    # arms; the `gcm-portable` row's selected-path marker proves which arm ran.
    # Any context these rows do surface is attributed (and witnessed) only after
    # that first execution via `forensics/tools/ct_witness_record.py`; no witness
    # or attribution is fabricated here.
    "aesgcm": [],
    "aesgcm_portable": [],
    "ecdsa": [
        (r"ecdsa_sign_setup\b", KNOWN_RESIDUE,
         "ECDSA nonce setup (recorded PFP-7 baseline)"),
        (r"fixed_base::typed_base_mul_x\b", KNOWN_RESIDUE,
         "ECDSA fixed-base multiplication (recorded residue)"),
        (r"sign_sig_impl\b", KNOWN_RESIDUE,
         "ECDSA signature assembly (recorded residue)"),
        (r"ossl_bn_gen_dsa_nonce_fixed_top_be32\b", KNOWN_RESIDUE,
         "ECDSA nonce derivation (recorded residue)"),
        (r"bignum::from_bytes\b", KNOWN_RESIDUE,
         "ECDSA nonce import (recorded residue)"),
    ],
    # The fused row now drives ECDSA verification with public operands, so no
    # secret is tainted and no context is expected.  The superseded signing
    # attributions are removed: a signing context under this profile must be
    # unclassified (it would mean the wrong workload ran), not absorbed.  Any
    # context that does surface is witnessed only after a measured run.
    "p256_fused": [],
    "p256_generic": [
        (r"ecdsa_sign_setup\b", KNOWN_RESIDUE,
         "ECDSA nonce setup (same recorded residue as the ecdsa profile)"),
        (r"fixed_base::typed_base_mul_x\b", KNOWN_RESIDUE,
         "ECDSA fixed-base multiplication (same recorded residue)"),
        (r"sign_sig_impl\b", KNOWN_RESIDUE,
         "ECDSA signature assembly (same recorded residue)"),
        (r"ossl_bn_gen_dsa_nonce_fixed_top_be32\b", KNOWN_RESIDUE,
         "ECDSA nonce derivation (same recorded residue)"),
        (r"bignum::from_bytes\b", KNOWN_RESIDUE,
         "ECDSA nonce import (same recorded residue)"),
    ],
    "mlkem": [
        (r"matrix_expand\b", KNOWN_RESIDUE,
         "ML-KEM matrix expansion from the imported seed (recorded residue)"),
        (r"ml_kem_pairwise_test\b", INHERENT_FAULT,
         "ML-KEM pairwise consistency decision (inherent fault check)"),
    ],
    "length": [
        (r"mod_exp_core_consttime_from_parts_prepared\b", AUTHORISED_BOUNDARY,
         "fixed-width staging copy of the exponent length"),
    ],
    "control_cmpnaive": [
        (r"do_cmpnaive\b", AUTHORISED_BOUNDARY,
         "deliberate leaky comparator: the control's own sink"),
    ],
}


@dataclass(frozen=True)
class Frame:
    """One memcheck stack frame: its absolute client address and symbolisation."""

    addr: int
    text: str


@dataclass(frozen=True)
class RelFrame:
    """A frame expressed as an offset within the image that contains it.

    ``image`` is ``"dso"`` (the measured candidate/canary) or ``"exe"`` (the
    driver executable).  ``section`` is the containing ELF section, or the
    ``PT_LOAD#n`` segment when the image has no usable section headers.
    """

    addr: int
    text: str
    image: str = ""
    section: str = ""


@dataclass(frozen=True)
class ImageLayout:
    """Load-image geometry of one ELF file, in load-image virtual addresses."""

    path: str
    size: int
    ranges: tuple[tuple[str, int, int], ...]


@lru_cache(maxsize=64)
def image_layout(path: str) -> ImageLayout:
    """Parse the allocatable sections and PT_LOAD segments of an ELF image.

    The offsets in a witness are load-image virtual addresses, so an ELF
    section header's ``sh_addr`` is directly comparable -- no file-offset
    translation through ``p_offset``/``p_vaddr`` is needed.  Section names are
    preferred because they identify the containing code (``.text``); a
    ``PT_LOAD#n`` segment is the fallback when a stripped image has no section
    headers.  Only little-endian ELF64 is parsed; any other file yields an
    empty layout, which fails closed (no frame can be attributed).
    """
    p = Path(path)

    def at(f, off: int, n: int) -> bytes:
        f.seek(off)
        return f.read(n)

    try:
        with open(p, "rb") as f:
            ident = at(f, 0, 16)
            if (len(ident) < 16 or ident[:4] != b"\x7fELF"
                    or ident[4] != 2 or ident[5] != 1):
                return ImageLayout(str(p), 0, ())
            (e_phoff,) = struct.unpack_from("<Q", at(f, 0x20, 8))
            (e_shoff,) = struct.unpack_from("<Q", at(f, 0x28, 8))
            (e_phentsize,) = struct.unpack_from("<H", at(f, 0x36, 2))
            (e_phnum,) = struct.unpack_from("<H", at(f, 0x38, 2))
            (e_shentsize,) = struct.unpack_from("<H", at(f, 0x3A, 2))
            (e_shnum,) = struct.unpack_from("<H", at(f, 0x3C, 2))
            (e_shstrndx,) = struct.unpack_from("<H", at(f, 0x3E, 2))

            size = 0
            segments: list[tuple[str, int, int]] = []
            for i in range(e_phnum):
                raw = at(f, e_phoff + i * e_phentsize, e_phentsize)
                if len(raw) < 56:
                    break
                (p_type,) = struct.unpack_from("<I", raw, 0)
                if p_type != 1:  # PT_LOAD
                    continue
                (p_vaddr,) = struct.unpack_from("<Q", raw, 16)
                (p_memsz,) = struct.unpack_from("<Q", raw, 40)
                if p_memsz:
                    segments.append((f"PT_LOAD#{i}", p_vaddr, p_vaddr + p_memsz))
                    size = max(size, p_vaddr + p_memsz)

            shdrs = []
            for i in range(e_shnum):
                raw = at(f, e_shoff + i * e_shentsize, e_shentsize)
                if len(raw) < 64:
                    break
                shdrs.append(raw)
            names = b""
            if e_shstrndx < len(shdrs):
                (sh_offset,) = struct.unpack_from("<Q", shdrs[e_shstrndx], 24)
                (sh_size,) = struct.unpack_from("<Q", shdrs[e_shstrndx], 32)
                names = at(f, sh_offset, sh_size)

            sections: list[tuple[str, int, int]] = []
            for i, raw in enumerate(shdrs):
                (sh_name,) = struct.unpack_from("<I", raw, 0)
                (sh_type,) = struct.unpack_from("<I", raw, 4)
                (sh_flags,) = struct.unpack_from("<Q", raw, 8)
                (sh_addr,) = struct.unpack_from("<Q", raw, 16)
                (sh_size,) = struct.unpack_from("<Q", raw, 32)
                # Allocated, address-bearing sections only (SHF_ALLOC).
                if (sh_type == 0 or not (sh_flags & 0x2)
                        or sh_addr == 0 or sh_size == 0):
                    continue
                end = names.find(b"\0", sh_name) if names else -1
                name = (names[sh_name:end].decode("ascii", "replace")
                        if end >= 0 else "")
                sections.append((name or f"section#{i}", sh_addr,
                                sh_addr + sh_size))
            return ImageLayout(str(p), size, tuple(sections) + tuple(segments))
    except OSError:
        return ImageLayout(str(p), 0, ())


def classify_offset(image: Optional[ImageLayout], off: int) -> str:
    """Name the section or load segment that contains a load-image offset."""
    if image is None or off < 0 or off >= image.size:
        return ""
    for name, lo, hi in image.ranges:
        if lo <= off < hi:
            return name
    return ""


def load_bases(stdout: Path) -> tuple[Optional[int], Optional[int]]:
    """Read the DSO and executable load bases a driver printed."""
    text = stdout.read_text(errors="replace")
    dso = DSO_BASE_RE.search(text)
    exe = EXE_BASE_RE.search(text)
    return (int(dso.group(1), 16) if dso else None,
            int(exe.group(1), 16) if exe else None)


def normalise_context(frames: list[Frame], dso_base: Optional[int],
                      exe_base: Optional[int], dso: Optional[ImageLayout],
                      exe: Optional[ImageLayout]
                      ) -> Optional[list[RelFrame]]:
    """Convert absolute client addresses to per-image relative offsets.

    A frame is attributed to the candidate DSO or the driver executable by
    testing it against the load base each image reported; a frame outside both
    images is refused (``None``) rather than guessed at.  When no bases are
    supplied the addresses are already relative (the unit-test shape).
    """
    if dso_base is None and exe_base is None:
        return [RelFrame(f.addr, f.text) for f in frames]
    out: list[RelFrame] = []
    for f in frames:
        if dso_base is not None and dso is not None:
            rel = f.addr - dso_base
            if 0 <= rel < dso.size:
                out.append(RelFrame(rel, f.text, "dso",
                                    classify_offset(dso, rel)))
                continue
        if exe_base is not None and exe is not None:
            rel = f.addr - exe_base
            if 0 <= rel < exe.size:
                out.append(RelFrame(rel, f.text, "exe",
                                    classify_offset(exe, rel)))
                continue
        return None
    return out


@dataclass(frozen=True)
class Witness:
    """One recorded, accepted context, bound to the artefact it was measured on.

    The acceptance key is the tuple

        (dso_sha256, profile, pattern, offset range, caller frames, section)

    and every element is required.  ``dso_sha256`` is the identity of the exact
    measured DSO; a witness is never reused across builds.  ``pattern`` matches
    the top-frame text -- either the top-frame symbol or, when
    ``inline_top`` is set, the exact inlined marker the symboliser produced
    (``UnknownInlinedFun (library/core/src/slice/iter/macros.rs:407)``,
    ``padded_bytes (bignum.rs:1888)``, ...).

    ``lo``/``hi`` are **load-image-relative** offsets, not runtime addresses:
    the valgrind client address minus the load base of the image that contains
    the frame (the candidate DSO, or the driver executable for driver frames).
    That offset is invariant under ASLR and mmap-layout changes, so a witness
    recorded in one environment matches a run of the same DSO digest in
    another.  ``segment`` names the ELF section (or ``PT_LOAD#n`` segment) that
    contains the top instruction, and each caller entry is
    ``(frame regex, image, lo, hi, section)``.  An inlined-marker witness keeps
    the same single-instruction extent and records the full inline prefix and
    caller chain, so a new branch in the accepted region is a different
    offset and is UNCLASSIFIED.  A context that matches the top text but falls
    outside the offset range, or whose callers differ, is not this witness.
    """

    dso_sha256: str
    profile: str
    pattern: str
    category: str
    attribution: str
    lo: int
    hi: int
    callers: tuple[tuple, ...] = ()
    inline_top: bool = False
    segment: str = ""

    def covers(self, addr: int) -> bool:
        return self.lo <= addr <= self.hi

    def key(self) -> tuple:
        return (self.dso_sha256, self.profile, self.pattern, self.lo, self.hi,
                self.callers, self.inline_top, self.segment)


# The acceptance table.  It is generated from a measured, retained run by
# ``forensics/tools/ct_witness_record.py``; every entry names its DSO digest.
# Every instruction and caller offset is load-image-relative (runtime client
# address minus the containing image's load base), so it survives ASLR and
# mmap-layout changes; the digest, not the address, binds the artefact.
# It is deliberately not a symbol list: see ``Witness``.
# Latest measurement: GitHub run 49053671283, source 5819ad05b (0.0.66), DSO
# sha256 ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8,
# canary sha256 eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a;
# the derived blocks are near the end of the tuple.
WITNESSES: tuple[Witness, ...] = (
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 6984, 6984, 'exe'),),
            segment='exe'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162346, 0x162346, (('\\bBN_bin2bn\\b', 'dso', 1505851, 1505851, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 5911108, 5911108, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5a3dc9, 0x5a3dc9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 5911407, 5911407, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5a3e30, 0x5a3e30, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 5911407, 5911407, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x31ca3a, 0x31ca3a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 5914079, 5914079, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 5911407, 5911407, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x5a108b, 0x5a108b, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 3262504, 3262504, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 5913976, 5913976, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 5911407, 5911407, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x5a373e, 0x5a373e, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 6015267, 6015267, '.text'), ('\\bdo_ecdsa\\b', 'exe', 5592, 5592, 'exe'), ('\\bmain\\b', 'exe', 5592, 5592, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a8f7c, 0x2a8f7c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 2761937, 2761937, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 2681286, 2681286, '.text'), ('\\bdo_modexp\\b', 'exe', 5339, 5339, 'exe'), ('\\bmain\\b', 'exe', 6199, 6199, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a90a2, 0x2a90a2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 2761937, 2761937, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 2681286, 2681286, '.text'), ('\\bdo_modexp\\b', 'exe', 5339, 5339, 'exe'), ('\\bmain\\b', 'exe', 6199, 6199, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a90b2, 0x2a90b2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 2761937, 2761937, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 2681286, 2681286, '.text'), ('\\bdo_modexp\\b', 'exe', 5339, 5339, 'exe'), ('\\bmain\\b', 'exe', 6199, 6199, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a90e6, 0x2a90e6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 2761937, 2761937, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 2681286, 2681286, '.text'), ('\\bdo_modexp\\b', 'exe', 5339, 5339, 'exe'), ('\\bmain\\b', 'exe', 6199, 6199, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a90f7, 0x2a90f7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 2761937, 2761937, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 2681286, 2681286, '.text'), ('\\bdo_modexp\\b', 'exe', 5339, 5339, 'exe'), ('\\bmain\\b', 'exe', 6199, 6199, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1f2fa9, 0x1f2fa9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 2370904, 2370904, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 2419958, 2419958, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 3311814, 3311814, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1f2fd4, 0x1f2fd4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 2370904, 2370904, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 2419958, 2419958, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 3311814, 3311814, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x250023, 0x250023, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 2420062, 2420062, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 3311814, 3311814, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15245, 15245, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15350, 15350, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15383, 15383, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15245, 15245, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15350, 15350, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15383, 15383, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15245, 15245, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15350, 15350, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15383, 15383, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 4024837, 4024837, '.text'), ('\\brun_crt\\b', 'exe', 11346, 11346, 'exe'), ('\\bmain\\b', 'exe', 15455, 15455, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027087, 4027087, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15245, 15245, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027087, 4027087, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15350, 15350, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027087, 4027087, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15383, 15383, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15599, 15599, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15746, 15746, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15599, 15599, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15746, 15746, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15599, 15599, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15746, 15746, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 4024837, 4024837, '.text'), ('\\brun_crt\\b', 'exe', 11346, 11346, 'exe'), ('\\bmain\\b', 'exe', 15671, 15671, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d4274, 0x3d4274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027087, 4027087, '.text'), ('\\brun_crt\\b', 'exe', 11825, 11825, 'exe'), ('\\bmain\\b', 'exe', 15599, 15599, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff59, 0x16ff59, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15696, 15696, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ff86, 0x16ff86, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15696, 15696, 'exe')),
            segment='.text'),
    Witness('cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16ffa4, 0x16ffa4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 4027207, 4027207, '.text'), ('\\brun_noncrt\\b', 'exe', 12730, 12730, 'exe'), ('\\bmain\\b', 'exe', 15696, 15696, 'exe')),
            segment='.text'),
    Witness('e0faf078dc2dd7cd15ccd0eda371eb0b081590810eb8baf822417a1b4de98cc6', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2fe699, 0x2fe699, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 3259320, 3259320, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 3306470, 3306470, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 5294630, 5294630, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('e0faf078dc2dd7cd15ccd0eda371eb0b081590810eb8baf822417a1b4de98cc6', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2fe6c4, 0x2fe6c4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 3259320, 3259320, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 3306470, 3306470, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 5294630, 5294630, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('e0faf078dc2dd7cd15ccd0eda371eb0b081590810eb8baf822417a1b4de98cc6', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x328713, 0x328713, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 3306574, 3306574, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 5294630, 5294630, '.text'), ('\\bkey_from_seed\\b', 'exe', 5572, 5572, 'exe'), ('\\bmain\\b', 'exe', 7932, 7932, 'exe')),
            segment='.text'),
    Witness('1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b1419, 0x5b1419, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x471b8a, 0x471b8a, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x479bf6, 0x479bf6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20423b, 0x20423b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b1444, 0x5b1444, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x471b8a, 0x471b8a, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x479bf6, 0x479bf6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20423b, 0x20423b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('1d919706cc42cddd2dcd8688271caaf57bc78607d594f3435f06fc29f8a63e86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x47b367, 0x47b367, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x479c5e, 0x479c5e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20423b, 0x20423b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1626d6, 0x1626d6, (('\\bBN_bin2bn\\b', 'dso', 0x2467cb, 0x2467cb, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1dae0e, 0x1dae0e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1db9f9, 0x1db9f9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1daf2a, 0x1daf2a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1dba60, 0x1dba60, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1daf2a, 0x1daf2a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x3f5a47, 0x3f5a47, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1dba0f, 0x1dba0f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1daf2a, 0x1daf2a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x1d9826, 0x1d9826, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x3f577f, 0x3f577f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1db9a8, 0x1db9a8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1daf2a, 0x1daf2a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1db319, 0x1db319, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f4ba3, 0x1f4ba3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a4da1, 0x2a4da1, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x29e38f, 0x29e38f, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x285dc6, 0x285dc6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a4ecb, 0x2a4ecb, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x29e38f, 0x29e38f, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x285dc6, 0x285dc6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a4edc, 0x2a4edc, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x29e38f, 0x29e38f, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x285dc6, 0x285dc6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a4f10, 0x2a4f10, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x29e38f, 0x29e38f, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x285dc6, 0x285dc6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2a4f21, 0x2a4f21, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x29e38f, 0x29e38f, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x285dc6, 0x285dc6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x36c579, 0x36c579, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x53ded7, 0x53ded7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4a6e4a, 0x4a6e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x33e87b, 0x33e87b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x36c5a4, 0x36c5a4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x53ded7, 0x53ded7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4a6e4a, 0x4a6e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x33e87b, 0x33e87b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x4a80bf, 0x4a80bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4a6eb2, 0x4a6eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x33e87b, 0x33e87b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246ce9, 0x246ce9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246ce9, 0x246ce9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246ce9, 0x246ce9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d16, 0x246d16, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d16, 0x246d16, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d16, 0x246d16, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d34, 0x246d34, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d34, 0x246d34, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d34, 0x246d34, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d70ab, 0x3d70ab, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x3d9655, 0x3d9655, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d70ab, 0x3d70ab, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9e17, 0x3d9e17, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d70ab, 0x3d70ab, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9e17, 0x3d9e17, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d70ab, 0x3d70ab, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9e17, 0x3d9e17, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246cd3, 0x246cd3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246ce0, 0x246ce0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246ce9, 0x246ce9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246cef, 0x246cef, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246cfb, 0x246cfb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d16, 0x246d16, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246d34, 0x246d34, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246dac, 0x246dac, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('380eddc0b886601c57e72936f6191a5e03a0a7bc767d5604fe02208728d937ae', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x246dea, 0x246dea, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d9f49, 0x3d9f49, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1648e6, 0x1648e6, (('\\bBN_bin2bn\\b', 'dso', 0x54b4fb, 0x54b4fb, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x193f2e, 0x193f2e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x194b19, 0x194b19, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x19404a, 0x19404a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x194b80, 0x194b80, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x19404a, 0x19404a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x1ff267, 0x1ff267, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x194b2f, 0x194b2f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x19404a, 0x19404a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x192b36, 0x192b36, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x1fef9f, 0x1fef9f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x194ac8, 0x194ac8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x19404a, 0x19404a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x194439, 0x194439, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1ab7b3, 0x1ab7b3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2cae8c, 0x2cae8c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x2c4501, 0x2c4501, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2a9f86, 0x2a9f86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2cafb2, 0x2cafb2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x2c4501, 0x2c4501, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2a9f86, 0x2a9f86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2cafc2, 0x2cafc2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x2c4501, 0x2c4501, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2a9f86, 0x2a9f86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2caff6, 0x2caff6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x2c4501, 0x2c4501, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2a9f86, 0x2a9f86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2cb007, 0x2cb007, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x2c4501, 0x2c4501, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2a9f86, 0x2a9f86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3d06c9, 0x3d06c9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x5ac047, 0x5ac047, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4d47da, 0x4d47da, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b180b, 0x1b180b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3d06f4, 0x3d06f4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x5ac047, 0x5ac047, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4d47da, 0x4d47da, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b180b, 0x1b180b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x4d5fc5, 0x4d5fc5, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4d4842, 0x4d4842, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b180b, 0x1b180b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba19, 0x54ba19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba19, 0x54ba19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba19, 0x54ba19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba46, 0x54ba46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba46, 0x54ba46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba46, 0x54ba46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba64, 0x54ba64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba64, 0x54ba64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba64, 0x54ba64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1de538, 0x1de538, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1e0ac5, 0x1e0ac5, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1de538, 0x1de538, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e1287, 0x1e1287, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1de538, 0x1de538, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e1287, 0x1e1287, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1de538, 0x1de538, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e1287, 0x1e1287, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba03, 0x54ba03, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba10, 0x54ba10, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba19, 0x54ba19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba1f, 0x54ba1f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba2b, 0x54ba2b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba46, 0x54ba46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54ba64, 0x54ba64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54badc, 0x54badc, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('65675e7dbad94ee53d937b00f897121af7a16d5e596375fde77f3a6d36ce17e9', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x54bb1a, 0x54bb1a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e13b9, 0x1e13b9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162f06, 0x162f06, (('\\bBN_bin2bn\\b', 'dso', 0x2d841b, 0x2d841b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x598432, 0x598432, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x598e29, 0x598e29, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x598533, 0x598533, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x598e90, 0x598e90, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x598533, 0x598533, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x29cb6a, 0x29cb6a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x598e3f, 0x598e3f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x598533, 0x598533, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x523aeb, 0x523aeb, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x29c958, 0x29c958, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x598dd8, 0x598dd8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x598533, 0x598533, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x59880a, 0x59880a, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5b96a3, 0x5b96a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52b05c, 0x52b05c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x520cf1, 0x520cf1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5040a6, 0x5040a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52b182, 0x52b182, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x520cf1, 0x520cf1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5040a6, 0x5040a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52b192, 0x52b192, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x520cf1, 0x520cf1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5040a6, 0x5040a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52b1c6, 0x52b1c6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x520cf1, 0x520cf1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5040a6, 0x5040a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52b1d7, 0x52b1d7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x520cf1, 0x520cf1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5040a6, 0x5040a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x574c59, 0x574c59, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x417b57, 0x417b57, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x190e7a, 0x190e7a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1704eb, 0x1704eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x574c84, 0x574c84, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x417b57, 0x417b57, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x190e7a, 0x190e7a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1704eb, 0x1704eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x19221f, 0x19221f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x190ee2, 0x190ee2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1704eb, 0x1704eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8939, 0x2d8939, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8939, 0x2d8939, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8939, 0x2d8939, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8966, 0x2d8966, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8966, 0x2d8966, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8966, 0x2d8966, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8984, 0x2d8984, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8984, 0x2d8984, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8984, 0x2d8984, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8923, 0x2d8923, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8930, 0x2d8930, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8939, 0x2d8939, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d893f, 0x2d893f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d894b, 0x2d894b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8966, 0x2d8966, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8984, 0x2d8984, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d89fc, 0x2d89fc, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x2d8a3a, 0x2d8a3a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x184ad9, 0x184ad9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1639d6, 0x1639d6, (('\\bBN_bin2bn\\b', 'dso', 0x5414bb, 0x5414bb, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x2e7e9e, 0x2e7e9e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x2e8a89, 0x2e8a89, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x2e7fba, 0x2e7fba, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x2e8af0, 0x2e8af0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x2e7fba, 0x2e7fba, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x1f5017, 0x1f5017, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x2e8a9f, 0x2e8a9f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x2e7fba, 0x2e7fba, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x2e6926, 0x2e6926, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x1f4d4f, 0x1f4d4f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x2e8a38, 0x2e8a38, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x2e7fba, 0x2e7fba, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x2e83a9, 0x2e83a9, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x301913, 0x301913, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x329531, 0x329531, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x322bad, 0x322bad, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x30a446, 0x30a446, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x329652, 0x329652, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x322bad, 0x322bad, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x30a446, 0x30a446, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x329663, 0x329663, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x322bad, 0x322bad, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x30a446, 0x30a446, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x329697, 0x329697, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x322bad, 0x322bad, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x30a446, 0x30a446, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3296a8, 0x3296a8, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x322bad, 0x322bad, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x30a446, 0x30a446, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b5b19, 0x5b5b19, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x4d27e7, 0x4d27e7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a08ea, 0x3a08ea, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x58699b, 0x58699b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b5b44, 0x5b5b44, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x4d27e7, 0x4d27e7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a08ea, 0x3a08ea, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x58699b, 0x58699b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x3a1b5f, 0x3a1b5f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a0952, 0x3a0952, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x58699b, 0x58699b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419d9, 0x5419d9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419d9, 0x5419d9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419d9, 0x5419d9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a06, 0x541a06, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a06, 0x541a06, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a06, 0x541a06, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a24, 0x541a24, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a24, 0x541a24, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a24, 0x541a24, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1d54eb, 0x1d54eb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1d7a95, 0x1d7a95, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1d54eb, 0x1d54eb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8257, 0x1d8257, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1d54eb, 0x1d54eb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8257, 0x1d8257, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1d54eb, 0x1d54eb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8257, 0x1d8257, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419c3, 0x5419c3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419d0, 0x5419d0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419d9, 0x5419d9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419df, 0x5419df, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5419eb, 0x5419eb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a06, 0x541a06, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a24, 0x541a24, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541a9c, 0x541a9c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x541ada, 0x541ada, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1d8389, 0x1d8389, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bf89, 0x47bf89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bfb4, 0x47bfb4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5890bf, 0x5890bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587eb2, 0x587eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162386, 0x162386, (('\\bBN_bin2bn\\b', 'dso', 0x22e25b, 0x22e25b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x540712, 0x540712, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x541109, 0x541109, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x540813, 0x540813, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x541170, 0x541170, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x540813, 0x540813, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x3c2b8a, 0x3c2b8a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x54111f, 0x54111f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x540813, 0x540813, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x34731b, 0x34731b, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x3c2978, 0x3c2978, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5410b8, 0x5410b8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x540813, 0x540813, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x540aea, 0x540aea, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x563113, 0x563113, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x34e95c, 0x34e95c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x344521, 0x344521, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x330306, 0x330306, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x34ea82, 0x34ea82, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x344521, 0x344521, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x330306, 0x330306, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x34ea92, 0x34ea92, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x344521, 0x344521, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x330306, 0x330306, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x34eac6, 0x34eac6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x344521, 0x344521, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x330306, 0x330306, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x34ead7, 0x34ead7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x344521, 0x344521, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x330306, 0x330306, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x35c2d9, 0x35c2d9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x50b6f7, 0x50b6f7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x58477a, 0x58477a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3dfbde, 0x3dfbde, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x35c304, 0x35c304, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x50b6f7, 0x50b6f7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x58477a, 0x58477a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3dfbde, 0x3dfbde, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x585a2f, 0x585a2f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x5847e2, 0x5847e2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3dfbde, 0x3dfbde, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e779, 0x22e779, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e779, 0x22e779, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e779, 0x22e779, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7a6, 0x22e7a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7a6, 0x22e7a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7a6, 0x22e7a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7c4, 0x22e7c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7c4, 0x22e7c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7c4, 0x22e7c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x57539b, 0x57539b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x577925, 0x577925, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x57539b, 0x57539b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5780e7, 0x5780e7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x57539b, 0x57539b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5780e7, 0x5780e7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x57539b, 0x57539b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5780e7, 0x5780e7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e763, 0x22e763, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e770, 0x22e770, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e779, 0x22e779, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e77f, 0x22e77f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e78b, 0x22e78b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7a6, 0x22e7a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e7c4, 0x22e7c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e83c, 0x22e83c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x22e87a, 0x22e87a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x578219, 0x578219, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:315\\)',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1dda69, 0x1dda69, (('UnknownInlinedFun\\ \\(limbs\\.rs:324\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(bignum\\.rs:1234\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(mod\\.rs:78\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('UnknownInlinedFun\\ \\(bignum\\.rs:1231\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1371\\)', 'dso', 0x1dda69, 0x1dda69, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', '\\{closure\\#0\\}\\ \\(rand\\.rs:1429\\)',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x1dc0b6, 0x1dc0b6, (('openssl_rs::bn::rand::ossl_bn_gen_dsa_nonce_fixed_top_be32\\ \\(rand\\.rs:1344\\)', 'dso', 0x1dc0b6, 0x1dc0b6, '.text'), ('openssl_rs::ec::p256::fixed_base::draw_typed_nonce\\ \\(fixed_base\\.rs:1421\\)', 'dso', 0x4275cf, 0x4275cf, '.text'), ('openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\ \\(ecdsa_ossl\\.rs:603\\)', 'dso', 0x1de0f9, 0x1de0f9, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1103\\)', 'dso', 0x1dd67a, 0x1dd67a, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1de14a, 0x1de14a, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1dd67a, 0x1dd67a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1de1b1, 0x1de1b1, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1dd67a, 0x1dd67a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', 'eq\\ \\(library/core/src/cmp\\.rs:1878\\)',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1643b6, 0x1643b6, (('eq<u64,\\ u64>\\ \\(library/core/src/cmp\\.rs:2123\\)', 'dso', 0x1643b6, 0x1643b6, '.text'), ('eq<\\&u64>\\ \\(library/core/src/option\\.rs:2443\\)', 'dso', 0x1643b6, 0x1643b6, '.text'), ('normalise\\ \\(limbs\\.rs:42\\)', 'dso', 0x1643b6, 0x1643b6, '.text'), ('store\\ \\(bignum\\.rs:678\\)', 'dso', 0x1643b6, 0x1643b6, '.text'), ('openssl_rs::bn::bignum::from_bytes\\ \\(bignum\\.rs:1649\\)', 'dso', 0x1643b6, 0x1643b6, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1731\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('call_once<\\*mut\\ openssl_rs::bn::bignum::BigNum,\\ openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>,\\ \\*mut\\ openssl_rs::bn::bignum::BigNum>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('catch_unwind<\\*mut\\ openssl_rs::bn::bignum::BigNum,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>,\\ \\*mut\\ openssl_rs::bn::bignum::BigNum>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('guard_ffi<\\*mut\\ openssl_rs::bn::bignum::BigNum,\\ openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('BN_bin2bn\\ \\(bignum\\.rs:1712\\)', 'dso', 0x4ad4bb, 0x4ad4bb, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1044\\)', 'dso', 0x1dd55e, 0x1dd55e, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x4278ab, 0x4278ab, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1de160, 0x1de160, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1dd67a, 0x1dd67a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1f5d63, 0x1f5d63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x21f2c3, 0x21f2c3, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x21f2c3, 0x21f2c3, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:1898\\)', 'dso', 0x21f2c3, 0x21f2c3, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:1907\\)', 'dso', 0x21f2c3, 0x21f2c3, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2733\\)', 'dso', 0x21f2c3, 0x21f2c3, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:1766\\)', 'dso', 0x218817, 0x218817, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x218817, 0x218817, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x218817, 0x218817, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x218817, 0x218817, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1694\\)', 'dso', 0x218817, 0x218817, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1644\\)', 'dso', 0x1ff136, 0x1ff136, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x21f2d4, 0x21f2d4, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x21f2d4, 0x21f2d4, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:1898\\)', 'dso', 0x21f2d4, 0x21f2d4, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:1907\\)', 'dso', 0x21f2d4, 0x21f2d4, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2733\\)', 'dso', 0x21f2d4, 0x21f2d4, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:1766\\)', 'dso', 0x218817, 0x218817, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x218817, 0x218817, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x218817, 0x218817, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x218817, 0x218817, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1694\\)', 'dso', 0x218817, 0x218817, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1644\\)', 'dso', 0x1ff136, 0x1ff136, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x21f307, 0x21f307, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x21f307, 0x21f307, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:1898\\)', 'dso', 0x21f307, 0x21f307, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:1907\\)', 'dso', 0x21f307, 0x21f307, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2733\\)', 'dso', 0x21f307, 0x21f307, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:1766\\)', 'dso', 0x218817, 0x218817, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x218817, 0x218817, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x218817, 0x218817, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x218817, 0x218817, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1694\\)', 'dso', 0x218817, 0x218817, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1644\\)', 'dso', 0x1ff136, 0x1ff136, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x21f318, 0x21f318, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x21f318, 0x21f318, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:1898\\)', 'dso', 0x21f318, 0x21f318, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:1907\\)', 'dso', 0x21f318, 0x21f318, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2733\\)', 'dso', 0x21f318, 0x21f318, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:1766\\)', 'dso', 0x218817, 0x218817, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x218817, 0x218817, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x218817, 0x218817, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x218817, 0x218817, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1694\\)', 'dso', 0x218817, 0x218817, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1644\\)', 'dso', 0x1ff136, 0x1ff136, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'length', 'ladder_geometry\\ \\(arith\\.rs:2597\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x21f1a2, 0x21f1a2, (('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2725\\)', 'dso', 0x21f1a2, 0x21f1a2, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:1766\\)', 'dso', 0x218817, 0x218817, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x218817, 0x218817, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x218817, 0x218817, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x218817, 0x218817, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x218817, 0x218817, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1694\\)', 'dso', 0x218817, 0x218817, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1644\\)', 'dso', 0x1ff136, 0x1ff136, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x50cb6f, 0x50cb6f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x50b962, 0x50b962, '.text'), ('\\bUnknownInlinedFun\\b', 'dso', 0x16f94b, 0x16f94b, '.text'), ('\\bUnknownInlinedFun\\b', 'dso', 0x16f94b, 0x16f94b, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x16f94b, 0x16f94b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'mlkem', 'sample_scalar\\ \\(arith\\.rs:302\\)',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5affe9, 0x5affe9, (('openssl_rs::ml_kem::arith::matrix_expand\\ \\(arith\\.rs:988\\)', 'dso', 0x5affe9, 0x5affe9, '.text'), ('genkey\\ \\(key\\.rs:478\\)', 'dso', 0x3bed67, 0x3bed67, '.text'), ('openssl_rs::ml_kem::key::ossl_ml_kem_genkey\\ \\(key\\.rs:1200\\)', 'dso', 0x3bed67, 0x3bed67, '.text'), ('ml_kem_key_fromdata\\ \\(ml_kem_kmgmt\\.rs:1085\\)', 'dso', 0x50b8fa, 0x50b8fa, '.text'), ('openssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\ \\(ml_kem_kmgmt\\.rs:1119\\)', 'dso', 0x50b8fa, 0x50b8fa, '.text'), ('UnknownInlinedFun\\ \\(keymgmt\\.rs:1398\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('UnknownInlinedFun\\ \\(keymgmt_lib\\.rs:772\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('EVP_PKEY_fromdata\\ \\(pmeth_gn\\.rs:662\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('key_from_seed\\ \\(pfp31_mlkem\\.c:227\\)', 'exe', 0x15c4, 0x15c4, 'exe'), ('main\\ \\(pfp31_mlkem\\.c:457\\)', 'exe', 0x1efc, 0x1efc, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'mlkem', 'sample_scalar\\ \\(arith\\.rs:310\\)',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b0014, 0x5b0014, (('openssl_rs::ml_kem::arith::matrix_expand\\ \\(arith\\.rs:988\\)', 'dso', 0x5b0014, 0x5b0014, '.text'), ('genkey\\ \\(key\\.rs:478\\)', 'dso', 0x3bed67, 0x3bed67, '.text'), ('openssl_rs::ml_kem::key::ossl_ml_kem_genkey\\ \\(key\\.rs:1200\\)', 'dso', 0x3bed67, 0x3bed67, '.text'), ('ml_kem_key_fromdata\\ \\(ml_kem_kmgmt\\.rs:1085\\)', 'dso', 0x50b8fa, 0x50b8fa, '.text'), ('openssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\ \\(ml_kem_kmgmt\\.rs:1119\\)', 'dso', 0x50b8fa, 0x50b8fa, '.text'), ('UnknownInlinedFun\\ \\(keymgmt\\.rs:1398\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('UnknownInlinedFun\\ \\(keymgmt_lib\\.rs:772\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('EVP_PKEY_fromdata\\ \\(pmeth_gn\\.rs:662\\)', 'dso', 0x16f94b, 0x16f94b, '.text'), ('key_from_seed\\ \\(pfp31_mlkem\\.c:227\\)', 'exe', 0x15c4, 0x15c4, 'exe'), ('main\\ \\(pfp31_mlkem\\.c:457\\)', 'exe', 0x1efc, 0x1efc, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9d9, 0x4ad9d9, (('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:289\\)', 'exe', 0x1e76, 0x1e76, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9d9, 0x4ad9d9, (('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:291\\)', 'exe', 0x1ebd, 0x1ebd, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9d9, 0x4ad9d9, (('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:293\\)', 'exe', 0x1ed8, 0x1ed8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:409\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada06, 0x4ada06, (('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:289\\)', 'exe', 0x1e76, 0x1e76, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:409\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada06, 0x4ada06, (('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:291\\)', 'exe', 0x1ebd, 0x1ebd, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:409\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada06, 0x4ada06, (('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:293\\)', 'exe', 0x1ed8, 0x1ed8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:1888\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada24, 0x4ada24, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:289\\)', 'exe', 0x1e76, 0x1e76, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:1888\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada24, 0x4ada24, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:291\\)', 'exe', 0x1ebd, 0x1ebd, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:1888\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada24, 0x4ada24, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_crt\\ \\(ct_rsa\\.c:181\\)', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('main\\ \\(ct_rsa\\.c:293\\)', 'exe', 0x1ed8, 0x1ed8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4ff1a7, 0x4ff1a7, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x501733, 0x501733, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4ff1a7, 0x4ff1a7, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x501ef7, 0x501ef7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4ff1a7, 0x4ff1a7, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x501ef7, 0x501ef7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4ff1a7, 0x4ff1a7, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x501ef7, 0x501ef7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(library/core/src/num/uint_macros\\.rs:154\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9eb, 0x4ad9eb, (('UnknownInlinedFun\\ \\(limbs\\.rs:409\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9eb, 0x4ad9eb, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:25\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9c3, 0x4ad9c3, (('UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:405\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9c3, 0x4ad9c3, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9d0, 0x4ad9d0, (('UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9d0, 0x4ad9d0, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9d9, 0x4ad9d9, (('UnknownInlinedFun\\ \\(limbs\\.rs:407\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9d9, 0x4ad9d9, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(limbs\\.rs:409\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ad9df, 0x4ad9df, (('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ad9df, 0x4ad9df, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(limbs\\.rs:409\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada06, 0x4ada06, (('padded_bytes\\ \\(bignum\\.rs:1888\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada06, 0x4ada06, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada9c, 0x4ada9c, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('to_bytes\\ \\(bignum\\.rs:1679\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1897\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada9c, 0x4ada9c, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4adada, 0x4adada, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('to_bytes\\ \\(bignum\\.rs:1679\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('padded_bytes\\ \\(bignum\\.rs:1897\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4adada, 0x4adada, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a', 'rsa_noncrt', 'padded_bytes\\ \\(bignum\\.rs:1888\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ada24, 0x4ada24, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:1912\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(mod\\.rs:78\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:1910\\)', 'dso', 0x4ada24, 0x4ada24, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1149\\)', 'dso', 0x502029, 0x502029, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:253\\)', 'exe', 0x1790, 0x1790, 'exe'), ('main\\ \\(ct_rsa\\.c:305\\)', 'exe', 0x1f7c, 0x1f7c, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162876, 0x162876, (('\\bBN_bin2bn\\b', 'dso', 0x34679b, 0x34679b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5a16ae, 0x5a16ae, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5a2299, 0x5a2299, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5a17ca, 0x5a17ca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5a2300, 0x5a2300, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5a17ca, 0x5a17ca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x2ec107, 0x2ec107, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5a22af, 0x5a22af, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5a17ca, 0x5a17ca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x59fd16, 0x59fd16, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x2ebe3f, 0x2ebe3f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5a2248, 0x5a2248, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5a17ca, 0x5a17ca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x5a1bb9, 0x5a1bb9, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5bb263, 0x5bb263, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4e3181, 0x4e3181, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4dc7fd, 0x4dc7fd, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4c5f16, 0x4c5f16, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4e32a2, 0x4e32a2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4dc7fd, 0x4dc7fd, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4c5f16, 0x4c5f16, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4e32b3, 0x4e32b3, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4dc7fd, 0x4dc7fd, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4c5f16, 0x4c5f16, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4e32e7, 0x4e32e7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4dc7fd, 0x4dc7fd, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4c5f16, 0x4c5f16, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4e32f8, 0x4e32f8, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4dc7fd, 0x4dc7fd, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4c5f16, 0x4c5f16, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x574959, 0x574959, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x31cf67, 0x31cf67, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x45a2ba, 0x45a2ba, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x546cdb, 0x546cdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x574984, 0x574984, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x31cf67, 0x31cf67, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x45a2ba, 0x45a2ba, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x546cdb, 0x546cdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x45b52f, 0x45b52f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x45a322, 0x45a322, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x546cdb, 0x546cdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cb9, 0x346cb9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cb9, 0x346cb9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cb9, 0x346cb9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ce6, 0x346ce6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ce6, 0x346ce6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ce6, 0x346ce6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346d04, 0x346d04, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346d04, 0x346d04, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346d04, 0x346d04, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2cd9cb, 0x2cd9cb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2cff75, 0x2cff75, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2cd9cb, 0x2cd9cb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0737, 0x2d0737, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2cd9cb, 0x2cd9cb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0737, 0x2d0737, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2cd9cb, 0x2cd9cb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0737, 0x2d0737, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ca3, 0x346ca3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cb0, 0x346cb0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cb9, 0x346cb9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346cbf, 0x346cbf, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ccb, 0x346ccb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346ce6, 0x346ce6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346d04, 0x346d04, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346d7c, 0x346d7c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x346dba, 0x346dba, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d0869, 0x2d0869, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1648d6, 0x1648d6, (('\\bBN_bin2bn\\b', 'dso', 0x4a31ab, 0x4a31ab, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48701e, 0x48701e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x487c09, 0x487c09, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48713a, 0x48713a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x487c70, 0x487c70, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48713a, 0x48713a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x1bf1b7, 0x1bf1b7, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x487c1f, 0x487c1f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48713a, 0x48713a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x485c26, 0x485c26, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x1beeef, 0x1beeef, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x487bb8, 0x487bb8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48713a, 0x48713a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x487529, 0x487529, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x49e9d3, 0x49e9d3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x332d4c, 0x332d4c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x32c3c1, 0x32c3c1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x312226, 0x312226, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x332e72, 0x332e72, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x32c3c1, 0x32c3c1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x312226, 0x312226, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x332e82, 0x332e82, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x32c3c1, 0x32c3c1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x312226, 0x312226, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x332eb6, 0x332eb6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x32c3c1, 0x32c3c1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x312226, 0x312226, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x332ec7, 0x332ec7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x32c3c1, 0x32c3c1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x312226, 0x312226, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x459b19, 0x459b19, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2a1047, 0x2a1047, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x53dbba, 0x53dbba, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17224b, 0x17224b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x459b44, 0x459b44, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2a1047, 0x2a1047, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x53dbba, 0x53dbba, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17224b, 0x17224b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x53f3a5, 0x53f3a5, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x53dc22, 0x53dc22, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17224b, 0x17224b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36c9, 0x4a36c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36c9, 0x4a36c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36c9, 0x4a36c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36f6, 0x4a36f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36f6, 0x4a36f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36f6, 0x4a36f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a3714, 0x4a3714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a3714, 0x4a3714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a3714, 0x4a3714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x19e968, 0x19e968, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1a0ef5, 0x1a0ef5, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x19e968, 0x19e968, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a16b7, 0x1a16b7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x19e968, 0x19e968, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a16b7, 0x1a16b7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x19e968, 0x19e968, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a16b7, 0x1a16b7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36b3, 0x4a36b3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36c0, 0x4a36c0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36c9, 0x4a36c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36cf, 0x4a36cf, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36db, 0x4a36db, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a36f6, 0x4a36f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a3714, 0x4a3714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a378c, 0x4a378c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('445b08a41caec31529440131f7e6456de2ae9ac39dc9fa005adacb51afbf4cef', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4a37ca, 0x4a37ca, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1a17e9, 0x1a17e9, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bf89, 0x47bf89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bfb4, 0x47bfb4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5890bf, 0x5890bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587eb2, 0x587eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1624e6, 0x1624e6, (('\\bBN_bin2bn\\b', 'dso', 0x21991b, 0x21991b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x190481, 0x190481, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x190f79, 0x190f79, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x190588, 0x190588, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x190fe0, 0x190fe0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x190588, 0x190588, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x20c247, 0x20c247, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x190f8f, 0x190f8f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x190588, 0x190588, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x18f096, 0x18f096, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x20bf7f, 0x20bf7f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x190f28, 0x190f28, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x190588, 0x190588, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x19096c, 0x19096c, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b6a13, 0x1b6a13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2849ac, 0x2849ac, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x27e021, 0x27e021, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2629b6, 0x2629b6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x284ad2, 0x284ad2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x27e021, 0x27e021, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2629b6, 0x2629b6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x284ae2, 0x284ae2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x27e021, 0x27e021, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2629b6, 0x2629b6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x284b16, 0x284b16, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x27e021, 0x27e021, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2629b6, 0x2629b6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x284b27, 0x284b27, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x27e021, 0x27e021, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x2629b6, 0x2629b6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x34e009, 0x34e009, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x4cc4a7, 0x4cc4a7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3aafca, 0x3aafca, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x594fbb, 0x594fbb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x34e034, 0x34e034, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x4cc4a7, 0x4cc4a7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3aafca, 0x3aafca, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x594fbb, 0x594fbb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x3ac23f, 0x3ac23f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3ab032, 0x3ab032, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x594fbb, 0x594fbb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e39, 0x219e39, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e39, 0x219e39, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e39, 0x219e39, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e66, 0x219e66, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e66, 0x219e66, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e66, 0x219e66, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e84, 0x219e84, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e84, 0x219e84, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e84, 0x219e84, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1edcee, 0x1edcee, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1f02a5, 0x1f02a5, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1edcee, 0x1edcee, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0a67, 0x1f0a67, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1edcee, 0x1edcee, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0a67, 0x1f0a67, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1edcee, 0x1edcee, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0a67, 0x1f0a67, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e23, 0x219e23, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e30, 0x219e30, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e39, 0x219e39, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e3f, 0x219e3f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e4b, 0x219e4b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e66, 0x219e66, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219e84, 0x219e84, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219efc, 0x219efc, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('7f26c4d8f0a0edaddc0de751e811c1266a7410085291a4c148e2522258ccaa7c', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x219f3a, 0x219f3a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1f0b99, 0x1f0b99, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bf89, 0x47bf89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bfb4, 0x47bfb4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5890bf, 0x5890bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587eb2, 0x587eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x163246, 0x163246, (('\\bBN_bin2bn\\b', 'dso', 0x325abb, 0x325abb, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48667e, 0x48667e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x487209, 0x487209, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48679a, 0x48679a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x487270, 0x487270, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48679a, 0x48679a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x2ce647, 0x2ce647, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x48721f, 0x48721f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48679a, 0x48679a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x48504d, 0x48504d, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x2ce37f, 0x2ce37f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x4871b8, 0x4871b8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x48679a, 0x48679a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x486b89, 0x486b89, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4a9b83, 0x4a9b83, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x1d296c, 0x1d296c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x1cbfe1, 0x1cbfe1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x1b1696, 0x1b1696, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x1d2a92, 0x1d2a92, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x1cbfe1, 0x1cbfe1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x1b1696, 0x1b1696, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x1d2aa2, 0x1d2aa2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x1cbfe1, 0x1cbfe1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x1b1696, 0x1b1696, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x1d2ad6, 0x1d2ad6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x1cbfe1, 0x1cbfe1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x1b1696, 0x1b1696, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x1d2ae7, 0x1d2ae7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x1cbfe1, 0x1cbfe1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x1b1696, 0x1b1696, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b6619, 0x5b6619, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x38c131, 0x38c131, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x24beea, 0x24beea, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x506f2b, 0x506f2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5b6644, 0x5b6644, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x38c131, 0x38c131, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x24beea, 0x24beea, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x506f2b, 0x506f2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x24d15f, 0x24d15f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x24bf52, 0x24bf52, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x506f2b, 0x506f2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fd9, 0x325fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fd9, 0x325fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fd9, 0x325fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326006, 0x326006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326006, 0x326006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326006, 0x326006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326024, 0x326024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326024, 0x326024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326024, 0x326024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2ae78f, 0x2ae78f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2b0f41, 0x2b0f41, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2ae78f, 0x2ae78f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b179f, 0x2b179f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2ae78f, 0x2ae78f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b179f, 0x2b179f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2ae78f, 0x2ae78f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b179f, 0x2b179f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fc3, 0x325fc3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fd0, 0x325fd0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fd9, 0x325fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325fdf, 0x325fdf, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x325feb, 0x325feb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326006, 0x326006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x326024, 0x326024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x32609c, 0x32609c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('4bf16cde382d3f569f9d8dff413182cd0ec190520c91d8bc14bc998b613859c4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3260da, 0x3260da, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2b1817, 0x2b1817, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bf89, 0x47bf89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bfb4, 0x47bfb4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5890bf, 0x5890bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587eb2, 0x587eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('045bd8055f5345a04cba22b5422511508af5823c672d99b8899cffa85f8c9bbb', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x42cd09, 0x42cd09, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2abde7, 0x2abde7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37bd7a, 0x37bd7a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1ef6ab, 0x1ef6ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('045bd8055f5345a04cba22b5422511508af5823c672d99b8899cffa85f8c9bbb', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x42cd34, 0x42cd34, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2abde7, 0x2abde7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37bd7a, 0x37bd7a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1ef6ab, 0x1ef6ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('045bd8055f5345a04cba22b5422511508af5823c672d99b8899cffa85f8c9bbb', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x37cfef, 0x37cfef, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37bde2, 0x37bde2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1ef6ab, 0x1ef6ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162ba6, 0x162ba6, (('\\bBN_bin2bn\\b', 'dso', 0x1b18eb, 0x1b18eb, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x42625e, 0x42625e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x426de9, 0x426de9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x42637a, 0x42637a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x426e50, 0x426e50, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x42637a, 0x42637a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x3f5e07, 0x3f5e07, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x426dff, 0x426dff, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x42637a, 0x42637a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x424c2d, 0x424c2d, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x3f5b3f, 0x3f5b3f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x426d98, 0x426d98, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x42637a, 0x42637a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x426769, 0x426769, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4497f3, 0x4497f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x19551c, 0x19551c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18eb91, 0x18eb91, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x174396, 0x174396, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x195642, 0x195642, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18eb91, 0x18eb91, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x174396, 0x174396, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x195652, 0x195652, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18eb91, 0x18eb91, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x174396, 0x174396, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x195686, 0x195686, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18eb91, 0x18eb91, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x174396, 0x174396, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x195697, 0x195697, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18eb91, 0x18eb91, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x174396, 0x174396, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x319529, 0x319529, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x345701, 0x345701, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x21024a, 0x21024a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x585c4b, 0x585c4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x319554, 0x319554, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x345701, 0x345701, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x21024a, 0x21024a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x585c4b, 0x585c4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x2114ff, 0x2114ff, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2102b2, 0x2102b2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x585c4b, 0x585c4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e09, 0x1b1e09, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e09, 0x1b1e09, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e09, 0x1b1e09, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e36, 0x1b1e36, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e36, 0x1b1e36, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e36, 0x1b1e36, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e54, 0x1b1e54, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e54, 0x1b1e54, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e54, 0x1b1e54, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d5e3f, 0x3d5e3f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x3d85f1, 0x3d85f1, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d5e3f, 0x3d5e3f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8e4f, 0x3d8e4f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d5e3f, 0x3d5e3f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8e4f, 0x3d8e4f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x3d5e3f, 0x3d5e3f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8e4f, 0x3d8e4f, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1df3, 0x1b1df3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e00, 0x1b1e00, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e09, 0x1b1e09, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e0f, 0x1b1e0f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e1b, 0x1b1e1b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e36, 0x1b1e36, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1e54, 0x1b1e54, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1ecc, 0x1b1ecc, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b1f0a, 0x1b1f0a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3d8ec7, 0x3d8ec7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x164946, 0x164946, (('\\bBN_bin2bn\\b', 'dso', 0x552e5b, 0x552e5b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c675e, 0x1c675e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1c72b4, 0x1c72b4, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c686c, 0x1c686c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1c731b, 0x1c731b, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c686c, 0x1c686c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x463791, 0x463791, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1c72ca, 0x1c72ca, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c686c, 0x1c686c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x1c5356, 0x1c5356, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x46326f, 0x46326f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1c7263, 0x1c7263, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c686c, 0x1c686c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1c6c4b, 0x1c6c4b, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1efbe3, 0x1efbe3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x535c2c, 0x535c2c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x52f2a1, 0x52f2a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x518c86, 0x518c86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x535d52, 0x535d52, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x52f2a1, 0x52f2a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x518c86, 0x518c86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x535d62, 0x535d62, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x52f2a1, 0x52f2a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x518c86, 0x518c86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x535d96, 0x535d96, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x52f2a1, 0x52f2a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x518c86, 0x518c86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x535da7, 0x535da7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x52f2a1, 0x52f2a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x518c86, 0x518c86, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2a8439, 0x2a8439, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x343938, 0x343938, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x34ef66, 0x34ef66, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4c5897, 0x4c5897, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2a8464, 0x2a8464, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x343938, 0x343938, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x34ef66, 0x34ef66, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4c5897, 0x4c5897, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x350293, 0x350293, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x34efce, 0x34efce, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4c5897, 0x4c5897, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553379, 0x553379, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553379, 0x553379, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553379, 0x553379, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533a6, 0x5533a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533a6, 0x5533a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533a6, 0x5533a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533c4, 0x5533c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533c4, 0x5533c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533c4, 0x5533c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x43b41f, 0x43b41f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x43db81, 0x43db81, '.text'), ('\\brun_crt\\b', 'exe', 0x1a47, 0x1a47, 'exe'), ('\\bmain\\b', 'exe', 0x1f0e, 0x1f0e, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x43b41f, 0x43b41f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e3df, 0x43e3df, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1e76, 0x1e76, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x43b41f, 0x43b41f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e3df, 0x43e3df, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ebd, 0x1ebd, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x43b41f, 0x43b41f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e3df, 0x43e3df, '.text'), ('\\brun_crt\\b', 'exe', 0x1c1d, 0x1c1d, 'exe'), ('\\bmain\\b', 'exe', 0x1ed8, 0x1ed8, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553363, 0x553363, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553370, 0x553370, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x553379, 0x553379, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x55337f, 0x55337f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x55338b, 0x55338b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533a6, 0x5533a6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x5533c4, 0x5533c4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x55343c, 0x55343c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x55347a, 0x55347a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x43e457, 0x43e457, '.text'), ('\\brun_noncrt\\b', 'exe', 0x1790, 0x1790, 'exe'), ('\\bmain\\b', 'exe', 0x1f7c, 0x1f7c, 'exe'),),
            segment='.text'),
    Witness('176f8b3e4682530d99d29b1710ac8105e48898268c686c23e59231bfb4d789a6', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5ca4c9, 0x5ca4c9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x407418, 0x407418, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x412a16, 0x412a16, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x541c67, 0x541c67, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('176f8b3e4682530d99d29b1710ac8105e48898268c686c23e59231bfb4d789a6', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5ca4f4, 0x5ca4f4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x407418, 0x407418, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x412a16, 0x412a16, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x541c67, 0x541c67, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('176f8b3e4682530d99d29b1710ac8105e48898268c686c23e59231bfb4d789a6', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x413d43, 0x413d43, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x412a7e, 0x412a7e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x541c67, 0x541c67, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3aaaf9, 0x3aaaf9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2110f8, 0x2110f8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x21f4e6, 0x21f4e6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3fca0b, 0x3fca0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3aab24, 0x3aab24, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2110f8, 0x2110f8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x21f4e6, 0x21f4e6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3fca0b, 0x3fca0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x220853, 0x220853, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x21f54e, 0x21f54e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3fca0b, 0x3fca0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x164926, 0x164926, (('\\bBN_bin2bn\\b', 'dso', 0x4f282b, 0x4f282b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x192bfe, 0x192bfe, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1937ca, 0x1937ca, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x192d0c, 0x192d0c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x193831, 0x193831, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x192d0c, 0x192d0c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x3783e5, 0x3783e5, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1937e0, 0x1937e0, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x192d0c, 0x192d0c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x18fd26, 0x18fd26, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x377eaf, 0x377eaf, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x193779, 0x193779, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x192d0c, 0x192d0c, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1930eb, 0x1930eb, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0003, 0x1b0003, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x401bf1, 0x401bf1, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3fb26d, 0x3fb26d, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3e0f56, 0x3e0f56, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x401d12, 0x401d12, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3fb26d, 0x3fb26d, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3e0f56, 0x3e0f56, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x401d23, 0x401d23, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3fb26d, 0x3fb26d, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3e0f56, 0x3e0f56, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x401d57, 0x401d57, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3fb26d, 0x3fb26d, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3e0f56, 0x3e0f56, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x401d68, 0x401d68, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3fb26d, 0x3fb26d, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3e0f56, 0x3e0f56, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x451d89, 0x451d89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x395d18, 0x395d18, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a2d06, 0x3a2d06, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ba22b, 0x2ba22b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x451db4, 0x451db4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x395d18, 0x395d18, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a2d06, 0x3a2d06, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ba22b, 0x2ba22b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x3a4033, 0x3a4033, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3a2d6e, 0x3a2d6e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ba22b, 0x2ba22b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d49, 0x4f2d49, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x245f, 0x245f, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d49, 0x4f2d49, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24ac, 0x24ac, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d49, 0x4f2d49, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24cd, 0x24cd, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d76, 0x4f2d76, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x245f, 0x245f, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d76, 0x4f2d76, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24ac, 0x24ac, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d76, 0x4f2d76, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24cd, 0x24cd, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d94, 0x4f2d94, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x245f, 0x245f, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d94, 0x4f2d94, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24ac, 0x24ac, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d94, 0x4f2d94, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24cd, 0x24cd, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x3539f1, 0x3539f1, '.text'), ('\\brun_crt\\b', 'exe', 0x1fa8, 0x1fa8, 'exe'), ('\\bmain\\b', 'exe', 0x2512, 0x2512, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x35424f, 0x35424f, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x245f, 0x245f, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x35424f, 0x35424f, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24ac, 0x24ac, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x35424f, 0x35424f, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x24cd, 0x24cd, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d33, 0x4f2d33, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d40, 0x4f2d40, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d49, 0x4f2d49, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d4f, 0x4f2d4f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d5b, 0x4f2d5b, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d76, 0x4f2d76, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d94, 0x4f2d94, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2e0c, 0x4f2e0c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2e4a, 0x4f2e4a, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x17ca, 0x17ca, 'exe'), ('\\bmain\\b', 'exe', 0x2603, 0x2603, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x35424f, 0x35424f, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x25a2, 0x25a2, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d49, 0x4f2d49, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x25a2, 0x25a2, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d76, 0x4f2d76, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x25a2, 0x25a2, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f2d94, 0x4f2d94, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x3542c7, 0x3542c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2192, 0x2192, 'exe'), ('\\bmain\\b', 'exe', 0x25a2, 0x25a2, 'exe'),),
            segment='.text'),
    Witness('a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x35128f, 0x35128f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x3539f1, 0x3539f1, '.text'), ('\\brun_crt\\b', 'exe', 0x1fa8, 0x1fa8, 'exe'), ('\\bmain\\b', 'exe', 0x25ea, 0x25ea, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162506, 0x162506, (('\\bBN_bin2bn\\b', 'dso', 0x20ad9b, 0x20ad9b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x426dce, 0x426dce, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x427944, 0x427944, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x426eea, 0x426eea, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x4279ab, 0x4279ab, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x426eea, 0x426eea, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x33fcda, 0x33fcda, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x42795a, 0x42795a, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x426eea, 0x426eea, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x36b5bb, 0x36b5bb, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x33fac8, 0x33fac8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x4278f3, 0x4278f3, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x426eea, 0x426eea, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x4272d9, 0x4272d9, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x4437c3, 0x4437c3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x37354c, 0x37354c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3688e1, 0x3688e1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x34faa6, 0x34faa6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x373672, 0x373672, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3688e1, 0x3688e1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x34faa6, 0x34faa6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x373682, 0x373682, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3688e1, 0x3688e1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x34faa6, 0x34faa6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3736b6, 0x3736b6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3688e1, 0x3688e1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x34faa6, 0x34faa6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3736c7, 0x3736c7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3688e1, 0x3688e1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x34faa6, 0x34faa6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2889d9, 0x2889d9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2a3a98, 0x2a3a98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2b2f66, 0x2b2f66, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x41150b, 0x41150b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x288a04, 0x288a04, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2a3a98, 0x2a3a98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2b2f66, 0x2b2f66, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x41150b, 0x41150b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x2b43c3, 0x2b43c3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2b2fce, 0x2b2fce, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x41150b, 0x41150b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b9, 0x20b2b9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b9, 0x20b2b9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b9, 0x20b2b9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2e6, 0x20b2e6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2e6, 0x20b2e6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2e6, 0x20b2e6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b304, 0x20b304, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b304, 0x20b304, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b304, 0x20b304, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1e1d61, 0x1e1d61, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e25bf, 0x1e25bf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e25bf, 0x1e25bf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e25bf, 0x1e25bf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b9, 0x20b2b9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2e6, 0x20b2e6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b304, 0x20b304, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x1e1d61, 0x1e1d61, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x1df624, 0x1df624, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e25bf, 0x1e25bf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2a3, 0x20b2a3, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b0, 0x20b2b0, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2b9, 0x20b2b9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2bf, 0x20b2bf, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2cb, 0x20b2cb, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b2e6, 0x20b2e6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b304, 0x20b304, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b37c, 0x20b37c, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x20b3ba, 0x20b3ba, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x1e2637, 0x1e2637, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('6071fb634a1e515f82943a40e9f5bc9adc2e449a8e2a1ecb01d7d84a1599482b', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2c59a9, 0x2c59a9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x36eb08, 0x36eb08, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37dba6, 0x37dba6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4def7b, 0x4def7b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6071fb634a1e515f82943a40e9f5bc9adc2e449a8e2a1ecb01d7d84a1599482b', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2c59d4, 0x2c59d4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x36eb08, 0x36eb08, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37dba6, 0x37dba6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4def7b, 0x4def7b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6071fb634a1e515f82943a40e9f5bc9adc2e449a8e2a1ecb01d7d84a1599482b', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x37f003, 0x37f003, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x37dc0e, 0x37dc0e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4def7b, 0x4def7b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x162dd6, 0x162dd6, (('\\bBN_bin2bn\\b', 'dso', 0x3651ab, 0x3651ab, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c5754, 0x1c5754, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1c62d9, 0x1c62d9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c587f, 0x1c587f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x1c6340, 0x1c6340, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c587f, 0x1c587f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x56074a, 0x56074a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1c62ef, 0x1c62ef, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c587f, 0x1c587f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x1c359b, 0x1c359b, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x560538, 0x560538, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x1c6288, 0x1c6288, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1c587f, 0x1c587f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1c5c4e, 0x1c5c4e, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1def63, 0x1def63, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4ece4c, 0x4ece4c, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4e63a1, 0x4e63a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4d1fe6, 0x4d1fe6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4ecf72, 0x4ecf72, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4e63a1, 0x4e63a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4d1fe6, 0x4d1fe6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4ecf82, 0x4ecf82, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4e63a1, 0x4e63a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4d1fe6, 0x4d1fe6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4ecfb6, 0x4ecfb6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4e63a1, 0x4e63a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4d1fe6, 0x4d1fe6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4ecfc7, 0x4ecfc7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4e63a1, 0x4e63a1, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x4d1fe6, 0x4d1fe6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3e85a9, 0x3e85a9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x57da18, 0x57da18, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x589a76, 0x589a76, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1a9556, 0x1a9556, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3e85d4, 0x3e85d4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x57da18, 0x57da18, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x589a76, 0x589a76, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1a9556, 0x1a9556, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x58ada3, 0x58ada3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x589ade, 0x589ade, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1a9556, 0x1a9556, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x41caa5, 0x41caa5, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d36f, 0x41d36f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d36f, 0x41d36f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d36f, 0x41d36f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x41caa5, 0x41caa5, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x41a314, 0x41a314, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d36f, 0x41d36f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656c9, 0x3656c9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3656f6, 0x3656f6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x365714, 0x365714, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x41d3e7, 0x41d3e7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x163cf6, 0x163cf6, (('\\bBN_bin2bn\\b', 'dso', 0x393f0b, 0x393f0b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x31d074, 0x31d074, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x31dbf9, 0x31dbf9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x31d19f, 0x31d19f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x31dc60, 0x31dc60, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x31d19f, 0x31d19f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x53e65a, 0x53e65a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x31dc0f, 0x31dc0f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x31d19f, 0x31d19f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x3acdbb, 0x3acdbb, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x53e448, 0x53e448, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x31dba8, 0x31dba8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x31d19f, 0x31d19f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x31d56e, 0x31d56e, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x339063, 0x339063, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3f75ac, 0x3f75ac, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3f0a11, 0x3f0a11, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3db7c6, 0x3db7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3f76d2, 0x3f76d2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3f0a11, 0x3f0a11, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3db7c6, 0x3db7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3f76e2, 0x3f76e2, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3f0a11, 0x3f0a11, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3db7c6, 0x3db7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3f7716, 0x3f7716, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3f0a11, 0x3f0a11, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3db7c6, 0x3db7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3f7727, 0x3f7727, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x3f0a11, 0x3f0a11, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x3db7c6, 0x3db7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ae2a9, 0x1ae2a9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x350a98, 0x350a98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x35c186, 0x35c186, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4181ab, 0x4181ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ae2d4, 0x1ae2d4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x350a98, 0x350a98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x35c186, 0x35c186, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4181ab, 0x4181ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x35d5e3, 0x35d5e3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x35c1ee, 0x35c1ee, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4181ab, 0x4181ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2d5e85, 0x2d5e85, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d674f, 0x2d674f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d674f, 0x2d674f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d674f, 0x2d674f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2d5e85, 0x2d5e85, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2d3724, 0x2d3724, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d674f, 0x2d674f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394429, 0x394429, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394456, 0x394456, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x394474, 0x394474, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2d67c7, 0x2d67c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('a5c4096d6ec440e4c1dffdda327cb7a4851bf3377ea63de5693bc36f8c59feef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x26e209, 0x26e209, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2fc1e8, 0x2fc1e8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x307876, 0x307876, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1763eb, 0x1763eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a5c4096d6ec440e4c1dffdda327cb7a4851bf3377ea63de5693bc36f8c59feef', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x26e234, 0x26e234, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2fc1e8, 0x2fc1e8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x307876, 0x307876, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1763eb, 0x1763eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('a5c4096d6ec440e4c1dffdda327cb7a4851bf3377ea63de5693bc36f8c59feef', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x308cd3, 0x308cd3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3078de, 0x3078de, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1763eb, 0x1763eb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x1d0076, 0x1d0076, (('\\bBN_bin2bn\\b', 'dso', 0x1b4c88, 0x1b4c88, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b5414, 0x5b5414, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5b5f99, 0x5b5f99, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b553f, 0x5b553f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5b6000, 0x5b6000, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b553f, 0x5b553f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x44575a, 0x44575a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5b5faf, 0x5b5faf, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b553f, 0x5b553f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x298beb, 0x298beb, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x445548, 0x445548, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5b5f48, 0x5b5f48, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b553f, 0x5b553f, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x5b590e, 0x5b590e, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5d2c33, 0x5d2c33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4be12b, 0x4be12b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4b6e75, 0x4b6e75, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x49f7c6, 0x49f7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4be1fc, 0x4be1fc, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4b6e75, 0x4b6e75, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x49f7c6, 0x49f7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4be20d, 0x4be20d, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4b6e75, 0x4b6e75, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x49f7c6, 0x49f7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4be24d, 0x4be24d, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4b6e75, 0x4b6e75, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x49f7c6, 0x49f7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4be25e, 0x4be25e, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x4b6e75, 0x4b6e75, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x49f7c6, 0x49f7c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x55a8c9, 0x55a8c9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x320fc7, 0x320fc7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x394d6a, 0x394d6a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x202827, 0x202827, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x55a8f4, 0x55a8f4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x320fc7, 0x320fc7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x394d6a, 0x394d6a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x202827, 0x202827, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x395fdf, 0x395fdf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x394dd2, 0x394dd2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x202827, 0x202827, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x47496e, 0x47496e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x47523f, 0x47523f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x47523f, 0x47523f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x47523f, 0x47523f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x47496e, 0x47496e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x472334, 0x472334, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x47523f, 0x47523f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51a9, 0x1b51a9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51d6, 0x1b51d6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x1b51f4, 0x1b51f4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4752b7, 0x4752b7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('83c9d750097ca837902f7c8ca27b92d595f1e103751934ee41630ec49a21b51d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3d2c69, 0x3d2c69, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x303dc7, 0x303dc7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3fdaca, 0x3fdaca, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17c297, 0x17c297, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('83c9d750097ca837902f7c8ca27b92d595f1e103751934ee41630ec49a21b51d', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3d2c94, 0x3d2c94, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x303dc7, 0x303dc7, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3fdaca, 0x3fdaca, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17c297, 0x17c297, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('83c9d750097ca837902f7c8ca27b92d595f1e103751934ee41630ec49a21b51d', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x3fed3f, 0x3fed3f, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3fdb32, 0x3fdb32, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17c297, 0x17c297, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('10bf1d1ba473fc7bbadea29faa505c2b7e97c1075acd1a276b5493177c0076b1', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ae309, 0x1ae309, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3b1a37, 0x3b1a37, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x52995a, 0x52995a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x22096b, 0x22096b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('10bf1d1ba473fc7bbadea29faa505c2b7e97c1075acd1a276b5493177c0076b1', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ae334, 0x1ae334, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3b1a37, 0x3b1a37, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x52995a, 0x52995a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x22096b, 0x22096b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('10bf1d1ba473fc7bbadea29faa505c2b7e97c1075acd1a276b5493177c0076b1', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x52abcf, 0x52abcf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x5299c2, 0x5299c2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x22096b, 0x22096b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x36d606, 0x36d606, (('\\bBN_bin2bn\\b', 'dso', 0x356878, 0x356878, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x3725bb, 0x3725bb, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x3731f5, 0x3731f5, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x3726e0, 0x3726e0, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x37325c, 0x37325c, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x3726e0, 0x3726e0, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x4c230a, 0x4c230a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x37320b, 0x37320b, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x3726e0, 0x3726e0, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x55f60c, 0x55f60c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x4c20f8, 0x4c20f8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x3731a4, 0x3731a4, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x3726e0, 0x3726e0, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x372aa5, 0x372aa5, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3949f3, 0x3949f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5242db, 0x5242db, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x51d025, 0x51d025, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5039e6, 0x5039e6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5243ac, 0x5243ac, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x51d025, 0x51d025, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5039e6, 0x5039e6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5243bd, 0x5243bd, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x51d025, 0x51d025, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5039e6, 0x5039e6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5243fd, 0x5243fd, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x51d025, 0x51d025, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5039e6, 0x5039e6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x52440e, 0x52440e, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x51d025, 0x51d025, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5039e6, 0x5039e6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2c1779, 0x2c1779, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3b1127, 0x3b1127, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x5a688a, 0x5a688a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20758b, 0x20758b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2c17a4, 0x2c17a4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3b1127, 0x3b1127, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x5a688a, 0x5a688a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20758b, 0x20758b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5a7aff, 0x5a7aff, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x5a68f2, 0x5a68f2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20758b, 0x20758b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2f554e, 0x2f554e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e1f, 0x2f5e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e1f, 0x2f5e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e1f, 0x2f5e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2f554e, 0x2f554e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2f2f14, 0x2f2f14, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e1f, 0x2f5e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356d99, 0x356d99, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356dc6, 0x356dc6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('6efce37e2ac94e1d16c9e3244dfe4bc0d67b0808158341bffe523288d8d7f061', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x356de4, 0x356de4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2f5e97, 0x2f5e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    # Candidate 0.0.65 libcrypto 012ffd77cffa... (source b36977a69), recorded by
    # ct_witness_record.py from court/tmp/ctgate-build65 on 2026-12-06.
    # Every entry below is catalogue-attributed at the same instruction address;
    # residue entries are recorded, not certified clean, and the gate's PASS
    # message says so. Retained run: court/tmp/build65-retain-final/723cc85363039d79.
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:315\\)',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x1943be, 0x1943be, (('UnknownInlinedFun\\ \\(limbs\\.rs:338\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(bignum\\.rs:1359\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('UnknownInlinedFun\\ \\(bignum\\.rs:1356\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1371\\)', 'dso', 0x1943be, 0x1943be, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1b0243, 0x1b0243, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', '\\{closure\\#0\\}\\ \\(rand\\.rs:1429\\)',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x4108bb, 0x4108bb, (('openssl_rs::bn::rand::ossl_bn_gen_dsa_nonce_fixed_top_be32\\ \\(rand\\.rs:1344\\)', 'dso', 0x4108bb, 0x4108bb, '.text'), ('openssl_rs::ec::p256::fixed_base::draw_typed_nonce\\ \\(fixed_base\\.rs:1421\\)', 'dso', 0x5330c8, 0x5330c8, '.text'), ('openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\ \\(ecdsa_ossl\\.rs:603\\)', 'dso', 0x1949f8, 0x1949f8, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1103\\)', 'dso', 0x193fef, 0x193fef, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1b0243, 0x1b0243, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x194a49, 0x194a49, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x193fef, 0x193fef, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0243, 0x1b0243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x194ab0, 0x194ab0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x193fef, 0x193fef, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0243, 0x1b0243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', 'eq\\ \\(library/core/src/cmp\\.rs:1878\\)',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x4123f6, 0x4123f6, (('eq<u64,\\ u64>\\ \\(library/core/src/cmp\\.rs:2123\\)', 'dso', 0x4123f6, 0x4123f6, '.text'), ('eq<\\&u64>\\ \\(library/core/src/option\\.rs:2443\\)', 'dso', 0x4123f6, 0x4123f6, '.text'), ('normalise\\ \\(limbs\\.rs:46\\)', 'dso', 0x4123f6, 0x4123f6, '.text'), ('store\\ \\(bignum\\.rs:757\\)', 'dso', 0x4123f6, 0x4123f6, '.text'), ('openssl_rs::bn::bignum::from_bytes\\ \\(bignum\\.rs:1774\\)', 'dso', 0x4123f6, 0x4123f6, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:1856\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('call_once<\\*mut\\ openssl_rs::evp_leaf::BigNum,\\ openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>,\\ \\*mut\\ openssl_rs::evp_leaf::BigNum>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('catch_unwind<\\*mut\\ openssl_rs::evp_leaf::BigNum,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>,\\ \\*mut\\ openssl_rs::evp_leaf::BigNum>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('guard_ffi<\\*mut\\ openssl_rs::evp_leaf::BigNum,\\ openssl_rs::bn::bignum::BN_bin2bn::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('BN_bin2bn\\ \\(bignum\\.rs:1837\\)', 'dso', 0x3f5df8, 0x3f5df8, '.text'), ('openssl_rs::ec::ecdsa_ossl::sign_sig_impl\\ \\(ecdsa_ossl\\.rs:1044\\)', 'dso', 0x193ec4, 0x193ec4, '.text'), ('ossl_ecdsa_simple_sign_sig\\ \\(ecdsa_ossl\\.rs:927\\)', 'dso', 0x1b0243, 0x1b0243, '.text'), ('do_ecdsa\\ \\(ecdsa_ct\\.c:97\\)', 'exe', 0x15d8, 0x15d8, 'exe'), ('main\\ \\(ecdsa_ct\\.c:176\\)', 'exe', 0x15d8, 0x15d8, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x5332da, 0x5332da, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x194a5f, 0x194a5f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x193fef, 0x193fef, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1b0243, 0x1b0243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3204c1, 0x3204c1, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x3204c1, 0x3204c1, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:2043\\)', 'dso', 0x3204c1, 0x3204c1, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:2052\\)', 'dso', 0x3204c1, 0x3204c1, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2878\\)', 'dso', 0x3204c1, 0x3204c1, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:2024\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1952\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1902\\)', 'dso', 0x3019b6, 0x3019b6, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3204d2, 0x3204d2, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x3204d2, 0x3204d2, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:2043\\)', 'dso', 0x3204d2, 0x3204d2, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:2052\\)', 'dso', 0x3204d2, 0x3204d2, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2878\\)', 'dso', 0x3204d2, 0x3204d2, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:2024\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1952\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1902\\)', 'dso', 0x3019b6, 0x3019b6, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x320511, 0x320511, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x320511, 0x320511, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:2043\\)', 'dso', 0x320511, 0x320511, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:2052\\)', 'dso', 0x320511, 0x320511, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2878\\)', 'dso', 0x320511, 0x320511, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:2024\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1952\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1902\\)', 'dso', 0x3019b6, 0x3019b6, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'length', 'get<u64>\\ \\(library/core/src/slice/index\\.rs:184\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x320522, 0x320522, (('get<u64,\\ usize>\\ \\(library/core/src/slice/mod\\.rs:576\\)', 'dso', 0x320522, 0x320522, '.text'), ('stage_fixed_width_exponent\\ \\(arith\\.rs:2043\\)', 'dso', 0x320522, 0x320522, '.text'), ('fixed_width_exponent\\ \\(arith\\.rs:2052\\)', 'dso', 0x320522, 0x320522, '.text'), ('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2878\\)', 'dso', 0x320522, 0x320522, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:2024\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1952\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1902\\)', 'dso', 0x3019b6, 0x3019b6, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'length', 'ladder_geometry\\ \\(arith\\.rs:2742\\)',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x3203f7, 0x3203f7, (('openssl_rs::bn::arith::mod_exp_core_consttime_from_parts_prepared\\ \\(arith\\.rs:2870\\)', 'dso', 0x3203f7, 0x3203f7, '.text'), ('\\{closure\\#0\\}\\ \\(mont\\.rs:2024\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('call_once<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('openssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\ \\(mont\\.rs:1952\\)', 'dso', 0x3190ba, 0x3190ba, '.text'), ('BN_mod_exp_mont_consttime\\ \\(mont\\.rs:1902\\)', 'dso', 0x3019b6, 0x3019b6, '.text'), ('do_modexp\\ \\(ct_bn\\.c:100\\)', 'exe', 0x14db, 0x14db, 'exe'), ('main\\ \\(ct_bn\\.c:216\\)', 'exe', 0x1837, 0x1837, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x45e823, 0x45e823, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x45d24e, 0x45d24e, '.text'), ('\\bUnknownInlinedFun\\b', 'dso', 0x581176, 0x581176, '.text'), ('\\bevp_keymgmt_util_fromdata\\b', 'dso', 0x581176, 0x581176, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x581176, 0x581176, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'mlkem', 'sample_scalar\\ \\(arith\\.rs:302\\)',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x4cf139, 0x4cf139, (('openssl_rs::ml_kem::arith::matrix_expand\\ \\(arith\\.rs:988\\)', 'dso', 0x4cf139, 0x4cf139, '.text'), ('genkey\\ \\(key\\.rs:478\\)', 'dso', 0x44ede8, 0x44ede8, '.text'), ('openssl_rs::ml_kem::key::ossl_ml_kem_genkey\\ \\(key\\.rs:1200\\)', 'dso', 0x44ede8, 0x44ede8, '.text'), ('ml_kem_key_fromdata\\ \\(ml_kem_kmgmt\\.rs:1084\\)', 'dso', 0x45d1e6, 0x45d1e6, '.text'), ('openssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\ \\(ml_kem_kmgmt\\.rs:1118\\)', 'dso', 0x45d1e6, 0x45d1e6, '.text'), ('UnknownInlinedFun\\ \\(keymgmt\\.rs:1398\\)', 'dso', 0x581176, 0x581176, '.text'), ('evp_keymgmt_util_fromdata\\ \\(keymgmt_lib\\.rs:772\\)', 'dso', 0x581176, 0x581176, '.text'), ('EVP_PKEY_fromdata\\ \\(pmeth_gn\\.rs:662\\)', 'dso', 0x581176, 0x581176, '.text'), ('key_from_seed\\ \\(pfp31_mlkem\\.c:227\\)', 'exe', 0x15c4, 0x15c4, 'exe'), ('main\\ \\(pfp31_mlkem\\.c:457\\)', 'exe', 0x1efc, 0x1efc, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'mlkem', 'sample_scalar\\ \\(arith\\.rs:310\\)',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x4cf164, 0x4cf164, (('openssl_rs::ml_kem::arith::matrix_expand\\ \\(arith\\.rs:988\\)', 'dso', 0x4cf164, 0x4cf164, '.text'), ('genkey\\ \\(key\\.rs:478\\)', 'dso', 0x44ede8, 0x44ede8, '.text'), ('openssl_rs::ml_kem::key::ossl_ml_kem_genkey\\ \\(key\\.rs:1200\\)', 'dso', 0x44ede8, 0x44ede8, '.text'), ('ml_kem_key_fromdata\\ \\(ml_kem_kmgmt\\.rs:1084\\)', 'dso', 0x45d1e6, 0x45d1e6, '.text'), ('openssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\ \\(ml_kem_kmgmt\\.rs:1118\\)', 'dso', 0x45d1e6, 0x45d1e6, '.text'), ('UnknownInlinedFun\\ \\(keymgmt\\.rs:1398\\)', 'dso', 0x581176, 0x581176, '.text'), ('evp_keymgmt_util_fromdata\\ \\(keymgmt_lib\\.rs:772\\)', 'dso', 0x581176, 0x581176, '.text'), ('EVP_PKEY_fromdata\\ \\(pmeth_gn\\.rs:662\\)', 'dso', 0x581176, 0x581176, '.text'), ('key_from_seed\\ \\(pfp31_mlkem\\.c:227\\)', 'exe', 0x15c4, 0x15c4, 'exe'), ('main\\ \\(pfp31_mlkem\\.c:457\\)', 'exe', 0x1efc, 0x1efc, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:629\\)', 'exe', 0x3b8d, 0x3b8d, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:631\\)', 'exe', 0x3bf6, 0x3bf6, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:633\\)', 'exe', 0x3c17, 0x3c17, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:629\\)', 'exe', 0x3b8d, 0x3b8d, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:631\\)', 'exe', 0x3bf6, 0x3bf6, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:633\\)', 'exe', 0x3c17, 0x3c17, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:629\\)', 'exe', 0x3b8d, 0x3b8d, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:631\\)', 'exe', 0x3bf6, 0x3bf6, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:633\\)', 'exe', 0x3c17, 0x3c17, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x4c76fe, 0x4c76fe, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4c7fbf, 0x4c7fbf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4c7fbf, 0x4c7fbf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4c7fbf, 0x4c7fbf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:645\\)', 'exe', 0x3cef, 0x3cef, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:655\\)', 'exe', 0x3d82, 0x3d82, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:645\\)', 'exe', 0x3cef, 0x3cef, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:655\\)', 'exe', 0x3d82, 0x3d82, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_crt\\ \\(ct_rsa\\.c:379\\)', 'exe', 0x2e31, 0x2e31, 'exe'), ('main\\ \\(ct_rsa\\.c:645\\)', 'exe', 0x3cef, 0x3cef, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:655\\)', 'exe', 0x3d82, 0x3d82, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x4c76fe, 0x4c76fe, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4c52a8, 0x4c52a8, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4c7fbf, 0x4c7fbf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(library/core/src/slice/iter/macros\\.rs:407\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6319, 0x3f6319, (('UnknownInlinedFun\\ \\(limbs\\.rs:421\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6319, 0x3f6319, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:651\\)', 'exe', 0x3d50, 0x3d50, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_noncrt', 'UnknownInlinedFun\\ \\(limbs\\.rs:423\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6346, 0x3f6346, (('padded_bytes\\ \\(bignum\\.rs:2013\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6346, 0x3f6346, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:651\\)', 'exe', 0x3d50, 0x3d50, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250', 'rsa_noncrt', 'padded_bytes\\ \\(bignum\\.rs:2013\\)',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x3f6364, 0x3f6364, (('\\{closure\\#0\\}\\ \\(bignum\\.rs:2037\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('call_once<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(library/core/src/panic/unwind_safe\\.rs:275\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('do_call<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panicking\\.rs:576\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<i32,\\ core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>>\\ \\(library/std/src/panicking\\.rs:544\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('catch_unwind<core::panic::unwind_safe::AssertUnwindSafe<openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>,\\ i32>\\ \\(library/std/src/panic\\.rs:359\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('guard_ffi<i32,\\ openssl_rs::bn::bignum::BN_bn2binpad::\\{closure_env\\#0\\}>\\ \\(ffi_guard\\.rs:84\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('BN_bn2binpad\\ \\(bignum\\.rs:2035\\)', 'dso', 0x3f6364, 0x3f6364, '.text'), ('openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\ \\(ossl\\.rs:1237\\)', 'dso', 0x4c8037, 0x4c8037, '.text'), ('run_noncrt\\ \\(ct_rsa\\.c:535\\)', 'exe', 0x31ba, 0x31ba, 'exe'), ('main\\ \\(ct_rsa\\.c:651\\)', 'exe', 0x3d50, 0x3d50, 'exe'),), inline_top=True,
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x2b0096, 0x2b0096, (('\\bBN_bin2bn\\b', 'dso', 0x29a8f8, 0x29a8f8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b664e, 0x5b664e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5b71a9, 0x5b71a9, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b6766, 0x5b6766, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x5b7210, 0x5b7210, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b6766, 0x5b6766, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x292fba, 0x292fba, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5b71bf, 0x5b71bf, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b6766, 0x5b6766, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x38f7ec, 0x38f7ec, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x292da8, 0x292da8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x5b7158, 0x5b7158, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x5b6766, 0x5b6766, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x5b6b28, 0x5b6b28, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x5cee33, 0x5cee33, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5b5a3b, 0x5b5a3b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x5ae445, 0x5ae445, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5926c6, 0x5926c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5b5b05, 0x5b5b05, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x5ae445, 0x5ae445, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5926c6, 0x5926c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5b5b16, 0x5b5b16, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x5ae445, 0x5ae445, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5926c6, 0x5926c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5b5b56, 0x5b5b56, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x5ae445, 0x5ae445, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5926c6, 0x5926c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x5b5b67, 0x5b5b67, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x5ae445, 0x5ae445, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x5926c6, 0x5926c6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x5853f9, 0x5853f9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x317a08, 0x317a08, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x324896, 0x324896, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4fc52b, 0x4fc52b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x585424, 0x585424, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x317a08, 0x317a08, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x324896, 0x324896, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4fc52b, 0x4fc52b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x325e93, 0x325e93, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3248fe, 0x3248fe, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4fc52b, 0x4fc52b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x4d954c, 0x4d954c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e1f, 0x4d9e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e1f, 0x4d9e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e1f, 0x4d9e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x4d954c, 0x4d954c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4d6eff, 0x4d6eff, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e1f, 0x4d9e1f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae19, 0x29ae19, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae46, 0x29ae46, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x29ae64, 0x29ae64, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x4d9e97, 0x4d9e97, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bf89, 0x47bf89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x47bfb4, 0x47bfb4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x2c9e97, 0x2c9e97, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587e4a, 0x587e4a, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5890bf, 0x5890bf, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x587eb2, 0x587eb2, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2ea787, 0x2ea787, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4314c3ae1d01f11437386b490b5fb92355343a987ea7cd76e077a11247ef3fa3', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3749e9, 0x3749e9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x53d898, 0x53d898, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x54aa36, 0x54aa36, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2a6b2b, 0x2a6b2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4314c3ae1d01f11437386b490b5fb92355343a987ea7cd76e077a11247ef3fa3', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x374a14, 0x374a14, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x53d898, 0x53d898, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x54aa36, 0x54aa36, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2a6b2b, 0x2a6b2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('4314c3ae1d01f11437386b490b5fb92355343a987ea7cd76e077a11247ef3fa3', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x54c033, 0x54c033, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x54aa9e, 0x54aa9e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2a6b2b, 0x2a6b2b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x182746, 0x182746, (('\\bBN_bin2bn\\b', 'dso', 0x16d378, 0x16d378, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x462e3e, 0x462e3e, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x463999, 0x463999, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x462f56, 0x462f56, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x463a00, 0x463a00, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x462f56, 0x462f56, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x4d188a, 0x4d188a, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x4639af, 0x4639af, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x462f56, 0x462f56, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x40fcbc, 0x40fcbc, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x4d1678, 0x4d1678, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x463948, 0x463948, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x462f56, 0x462f56, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x463318, 0x463318, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x47b8a3, 0x47b8a3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x46222b, 0x46222b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x45ac35, 0x45ac35, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x43e766, 0x43e766, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x4622f5, 0x4622f5, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x45ac35, 0x45ac35, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x43e766, 0x43e766, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x462306, 0x462306, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x45ac35, 0x45ac35, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x43e766, 0x43e766, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x462346, 0x462346, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x45ac35, 0x45ac35, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x43e766, 0x43e766, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x462357, 0x462357, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x45ac35, 0x45ac35, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x43e766, 0x43e766, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x363cf9, 0x363cf9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x281aa8, 0x281aa8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x28eac6, 0x28eac6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2dae4b, 0x2dae4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x363d24, 0x363d24, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x281aa8, 0x281aa8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x28eac6, 0x28eac6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2dae4b, 0x2dae4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x2900c3, 0x2900c3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x28eb2e, 0x28eb2e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2dae4b, 0x2dae4b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x214b7c, 0x214b7c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x21544f, 0x21544f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x21544f, 0x21544f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x21544f, 0x21544f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x214b7c, 0x214b7c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x21252f, 0x21252f, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x21544f, 0x21544f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d899, 0x16d899, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8c6, 0x16d8c6, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x16d8e4, 0x16d8e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2154c7, 0x2154c7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('d86a70b8c3c5a172587b20d7b8706d332e625244f364f3737b718e7d911d9d37', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2b2d89, 0x2b2d89, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3d91b8, 0x3d91b8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3e7206, 0x3e7206, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b20ab, 0x1b20ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('d86a70b8c3c5a172587b20d7b8706d332e625244f364f3737b718e7d911d9d37', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x2b2db4, 0x2b2db4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3d91b8, 0x3d91b8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3e7206, 0x3e7206, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b20ab, 0x1b20ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('d86a70b8c3c5a172587b20d7b8706d332e625244f364f3737b718e7d911d9d37', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x3e8803, 0x3e8803, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3e726e, 0x3e726e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x1b20ab, 0x1b20ab, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3e9e286831bbdaf309ee04b39da34147894128f6107cbde0135f41fb1e88abaa', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x465af9, 0x465af9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x31fde8, 0x31fde8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x32c7d6, 0x32c7d6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3b19bb, 0x3b19bb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3e9e286831bbdaf309ee04b39da34147894128f6107cbde0135f41fb1e88abaa', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x465b24, 0x465b24, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x31fde8, 0x31fde8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x32c7d6, 0x32c7d6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3b19bb, 0x3b19bb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3e9e286831bbdaf309ee04b39da34147894128f6107cbde0135f41fb1e88abaa', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x32df03, 0x32df03, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x32c83e, 0x32c83e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3b19bb, 0x3b19bb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x50c296, 0x50c296, (('\\bBN_bin2bn\\b', 'dso', 0x4f7d08, 0x4f7d08, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x39d2e4, 0x39d2e4, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x39de69, 0x39de69, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x39d40a, 0x39d40a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x39ded0, 0x39ded0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x39d40a, 0x39d40a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x2a35aa, 0x2a35aa, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x39de7f, 0x39de7f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x39d40a, 0x39d40a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x4d441b, 0x4d441b, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x2a3398, 0x2a3398, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x39de18, 0x39de18, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x39d40a, 0x39d40a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x39d7d6, 0x39d7d6, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x3b7243, 0x3b7243, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x15d8, 0x15d8, 'exe'), ('\\bmain\\b', 'exe', 0x15d8, 0x15d8, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x39af9b, 0x39af9b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x393ae5, 0x393ae5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x37b4a6, 0x37b4a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x39b065, 0x39b065, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x393ae5, 0x393ae5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x37b4a6, 0x37b4a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x39b076, 0x39b076, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x393ae5, 0x393ae5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x37b4a6, 0x37b4a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x39b0b6, 0x39b0b6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x393ae5, 0x393ae5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x37b4a6, 0x37b4a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x39b0c7, 0x39b0c7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x393ae5, 0x393ae5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x37b4a6, 0x37b4a6, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x36b939, 0x36b939, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x5851b8, 0x5851b8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x592b56, 0x592b56, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2f747b, 0x2f747b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x36b964, 0x36b964, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x5851b8, 0x5851b8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x592b56, 0x592b56, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2f747b, 0x2f747b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x594153, 0x594153, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x592bbe, 0x592bbe, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2f747b, 0x2f747b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x49169c, 0x49169c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491f6f, 0x491f6f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491f6f, 0x491f6f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491f6f, 0x491f6f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x49169c, 0x49169c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x48f044, 0x48f044, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491f6f, 0x491f6f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8229, 0x4f8229, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8256, 0x4f8256, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4f8274, 0x4f8274, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x491fe7, 0x491fe7, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    # Candidate 0.0.66 libcrypto 824b053846c9... (source 902b65999), recorded by
    # forensics/tools/ct_witness_record.py from the retained run
    # court/tmp/ct-release-gate/runs/65a3cc63b95d70f3 (GitHub run 48984166365).
    # DSO sha256 824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440;
    # canary sha256 5030e64af5e1655b2d45f30fcce43e1d1a11ac9b2b5d6c250a280925191f3669.
    # 45 witnesses bind the DSO digest and 3 bind the canary digest. p256_fused
    # is absent: the fused row SKIPped for lack of BMI2/ADX and contributed no
    # witness; the p256_generic profile is recorded separately. Each witness is
    # a single-instruction extent with its measured caller chain; residue is
    # recorded, not certified clean.
    Witness('5030e64af5e1655b2d45f30fcce43e1d1a11ac9b2b5d6c250a280925191f3669', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x363be9, 0x363be9, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3854e8, 0x3854e8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x392486, 0x392486, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3d0e0b, 0x3d0e0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('5030e64af5e1655b2d45f30fcce43e1d1a11ac9b2b5d6c250a280925191f3669', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x363c14, 0x363c14, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x3854e8, 0x3854e8, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x392486, 0x392486, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3d0e0b, 0x3d0e0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('5030e64af5e1655b2d45f30fcce43e1d1a11ac9b2b5d6c250a280925191f3669', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x393bb3, 0x393bb3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x3924ee, 0x3924ee, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x3d0e0b, 0x3d0e0b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x4930a6, 0x4930a6, (('\\bBN_bin2bn\\b', 'dso', 0x480ab8, 0x480ab8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x195fca, 0x195fca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x196b1a, 0x196b1a, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x196b81, 0x196b81, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x46f831, 0x46f831, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x196b30, 0x196b30, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x2d026c, 0x2d026c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x46f00f, 0x46f00f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x196ac9, 0x196ac9, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x19647a, 0x19647a, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x193c8b, 0x193c8b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18c7d5, 0x18c7d5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x173956, 0x173956, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x193d55, 0x193d55, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18c7d5, 0x18c7d5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x173956, 0x173956, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x193d66, 0x193d66, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18c7d5, 0x18c7d5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x173956, 0x173956, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x193da6, 0x193da6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18c7d5, 0x18c7d5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x173956, 0x173956, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x193db7, 0x193db7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x18c7d5, 0x18c7d5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x173956, 0x173956, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x370099, 0x370099, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x591b98, 0x591b98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x59eb86, 0x59eb86, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4cec5b, 0x4cec5b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x3700c4, 0x3700c4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x591b98, 0x591b98, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x59eb86, 0x59eb86, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4cec5b, 0x4cec5b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x5a02b3, 0x5a02b3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x59ebee, 0x59ebee, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x4cec5b, 0x4cec5b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (same recorded residue)',
            0x4930a6, 0x4930a6, (('\\bBN_bin2bn\\b', 'dso', 0x480ab8, 0x480ab8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x195fca, 0x195fca, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x196b1a, 0x196b1a, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x196b81, 0x196b81, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (same recorded residue)',
            0x46f831, 0x46f831, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x196b30, 0x196b30, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (same recorded residue)',
            0x2d026c, 0x2d026c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x46f00f, 0x46f00f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x196ac9, 0x196ac9, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x1960e1, 0x1960e1, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'p256_generic', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (same recorded residue)',
            0x19647a, 0x19647a, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x1aab13, 0x1aab13, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x45370e, 0x45370e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x453fdf, 0x453fdf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x453fdf, 0x453fdf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x453fdf, 0x453fdf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x45370e, 0x45370e, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x4510e4, 0x4510e4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x453fdf, 0x453fdf, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x480fd9, 0x480fd9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481006, 0x481006, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('824b053846c952ffb8163f197c620f10849124a3bee199111eb1bd41b8481440', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x481024, 0x481024, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x454057, 0x454057, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    # Candidate 0.0.66, frozen source 5f9ddf3c3 (libcrypto 3ebd9303615b...),
    # recorded by forensics/tools/ct_witness_record.py from the retained run
    # court/tmp/ct-release-gate/runs/9bb2e1209cc093ef (GitHub run 48985688257).
    # DSO sha256 3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc;
    # canary sha256 ab7e7fb5b1e5d846dde427b8cf1a146f4e282c6e9df074a12cff07a754c72997.
    # 45 witnesses bind the DSO digest and 3 bind the canary digest. p256_fused
    # is absent: the fused row SKIPped for lack of BMI2/ADX and contributed no
    # witness; the p256_generic profile is recorded separately. Each witness is
    # a single-instruction extent with its measured caller chain; residue is
    # recorded, not certified clean.
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x4cf5a6, 0x4cf5a6, (('\\bBN_bin2bn\\b', 'dso', 0x4ba0c8, 0x4ba0c8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x27794a, 0x27794a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x27849a, 0x27849a, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x278501, 0x278501, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x2e1411, 0x2e1411, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x2784b0, 0x2784b0, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x51af7c, 0x51af7c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x2e0bef, 0x2e0bef, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x278449, 0x278449, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x277dfa, 0x277dfa, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x29bc, 0x29bc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x27560b, 0x27560b, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x26e155, 0x26e155, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x254106, 0x254106, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2756d5, 0x2756d5, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x26e155, 0x26e155, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x254106, 0x254106, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2756e6, 0x2756e6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x26e155, 0x26e155, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x254106, 0x254106, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x275726, 0x275726, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x26e155, 0x26e155, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x254106, 0x254106, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x275737, 0x275737, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x26e155, 0x26e155, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x254106, 0x254106, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1b3439, 0x1b3439, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x55b608, 0x55b608, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x56a916, 0x56a916, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2fcfdb, 0x2fcfdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1b3464, 0x1b3464, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x55b608, 0x55b608, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x56a916, 0x56a916, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2fcfdb, 0x2fcfdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x56c487, 0x56c487, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x56a97e, 0x56a97e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x2fcfdb, 0x2fcfdb, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (same recorded residue)',
            0x4cf5a6, 0x4cf5a6, (('\\bBN_bin2bn\\b', 'dso', 0x4ba0c8, 0x4ba0c8, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x27794a, 0x27794a, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x27849a, 0x27849a, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x278501, 0x278501, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (same recorded residue)',
            0x2e1411, 0x2e1411, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x2784b0, 0x2784b0, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (same recorded residue)',
            0x51af7c, 0x51af7c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x2e0bef, 0x2e0bef, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x278449, 0x278449, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x277a61, 0x277a61, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'p256_generic', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (same recorded residue)',
            0x277dfa, 0x277dfa, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x28f4f3, 0x28f4f3, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x27e9, 0x27e9, 'exe'), ('\\bmain\\b', 'exe', 0x2c3c, 0x2c3c, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2c8cce, 0x2c8cce, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c959f, 0x2c959f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c959f, 0x2c959f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c959f, 0x2c959f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x2c8cce, 0x2c8cce, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x2c66af, 0x2c66af, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c959f, 0x2c959f, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba5e9, 0x4ba5e9, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba616, 0x4ba616, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x4ba634, 0x4ba634, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x2c9617, 0x2c9617, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('ab7e7fb5b1e5d846dde427b8cf1a146f4e282c6e9df074a12cff07a754c72997', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ef309, 0x1ef309, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x464398, 0x464398, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x474846, 0x474846, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17827b, 0x17827b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ab7e7fb5b1e5d846dde427b8cf1a146f4e282c6e9df074a12cff07a754c72997', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x1ef334, 0x1ef334, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x464398, 0x464398, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x474846, 0x474846, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17827b, 0x17827b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ab7e7fb5b1e5d846dde427b8cf1a146f4e282c6e9df074a12cff07a754c72997', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x475f73, 0x475f73, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x4748ae, 0x4748ae, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x17827b, 0x17827b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    # Candidate 0.0.66, frozen source 5819ad05b (libcrypto ecc96ff17fbe...),
    # recorded by forensics/tools/ct_witness_record.py from the retained run
    # court/tmp/ct-release-gate/runs/dd893bdf08d0433d (GitHub run 49053671283).
    # DSO sha256 ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8;
    # canary sha256 eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a.
    # 45 witnesses bind the DSO digest and 3 bind the canary digest. p256_fused
    # is absent: the re-pointed verify-workload row SKIPped
    # (public_operands_only+instrument_cpu_lacks_bmi2_adx) and contributed no
    # witness; the p256_generic profile is recorded separately. Each witness is
    # a single-instruction extent with its measured caller chain; residue is
    # recorded, not certified clean.
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'control_cmpnaive', 'do_cmpnaive\\b',
            'authorised-boundary', "deliberate leaky comparator: the control's own sink",
            0x1b48, 0x1b48, (('\\bmain\\b', 'exe', 0x1b48, 0x1b48, 'exe'),),
            segment='exe'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (recorded residue)',
            0x445846, 0x445846, (('\\bBN_bin2bn\\b', 'dso', 0x431018, 0x431018, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270bd4, 0x270bd4, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x271759, 0x271759, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (recorded PFP-7 baseline)',
            0x2717c0, 0x2717c0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (recorded residue)',
            0x1cd79d, 0x1cd79d, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x27176f, 0x27176f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (recorded residue)',
            0x3c7f2c, 0x3c7f2c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x1cd578, 0x1cd578, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x271708, 0x271708, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'ecdsa', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (recorded residue)',
            0x2710c6, 0x2710c6, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x29c1, 0x29c1, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2701ab, 0x2701ab, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x268cf5, 0x268cf5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x250716, 0x250716, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x270275, 0x270275, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x268cf5, 0x268cf5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x250716, 0x250716, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x270286, 0x270286, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x268cf5, 0x268cf5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x250716, 0x250716, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2702c6, 0x2702c6, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x268cf5, 0x268cf5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x250716, 0x250716, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'length', 'mod_exp_core_consttime_from_parts_prepared\\b',
            'authorised-boundary', 'fixed-width staging copy of the exponent length',
            0x2702d7, 0x2702d7, (('\\bopenssl_rs::bn::mont::bn_mod_exp_mont_consttime_stored\\b', 'dso', 0x268cf5, 0x268cf5, '.text'), ('\\bBN_mod_exp_mont_consttime\\b', 'dso', 0x250716, 0x250716, '.text'), ('\\bdo_modexp\\b', 'exe', 0x14db, 0x14db, 'exe'), ('\\bmain\\b', 'exe', 0x1837, 0x1837, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x39d599, 0x39d599, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x29d958, 0x29d958, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2abfb6, 0x2abfb6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x32fa76, 0x32fa76, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x39d5c4, 0x39d5c4, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x29d958, 0x29d958, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2abfb6, 0x2abfb6, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x32fa76, 0x32fa76, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x2ad6e3, 0x2ad6e3, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x2ac01e, 0x2ac01e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x32fa76, 0x32fa76, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'bignum::from_bytes\\b',
            'known-and-attributed-residue', 'ECDSA nonce import (same recorded residue)',
            0x445846, 0x445846, (('\\bBN_bin2bn\\b', 'dso', 0x431018, 0x431018, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270bd4, 0x270bd4, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x271759, 0x271759, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'ecdsa_sign_setup\\b',
            'known-and-attributed-residue', 'ECDSA nonce setup (same recorded residue as the ecdsa profile)',
            0x2717c0, 0x2717c0, (('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'fixed_base::typed_base_mul_x\\b',
            'known-and-attributed-residue', 'ECDSA fixed-base multiplication (same recorded residue)',
            0x1cd79d, 0x1cd79d, (('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x27176f, 0x27176f, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'ossl_bn_gen_dsa_nonce_fixed_top_be32\\b',
            'known-and-attributed-residue', 'ECDSA nonce derivation (same recorded residue)',
            0x3c7f2c, 0x3c7f2c, (('\\bopenssl_rs::ec::p256::fixed_base::draw_typed_nonce\\b', 'dso', 0x1cd578, 0x1cd578, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup\\b', 'dso', 0x271708, 0x271708, '.text'), ('\\bopenssl_rs::ec::ecdsa_ossl::sign_sig_impl\\b', 'dso', 0x270cfa, 0x270cfa, '.text'), ('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'p256_generic', 'sign_sig_impl\\b',
            'known-and-attributed-residue', 'ECDSA signature assembly (same recorded residue)',
            0x2710c6, 0x2710c6, (('\\bossl_ecdsa_simple_sign_sig\\b', 'dso', 0x289273, 0x289273, '.text'), ('\\bdo_ecdsa\\b', 'exe', 0x256d, 0x256d, 'exe'), ('\\bmain\\b', 'exe', 0x2ca2, 0x2ca2, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x517d0c, 0x517d0c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3c5f, 0x3c5f, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5185df, 0x5185df, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3b8d, 0x3b8d, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5185df, 0x5185df, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3bf6, 0x3bf6, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5185df, 0x5185df, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3c17, 0x3c17, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d82, 0x3d82, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_decrypt\\b', 'dso', 0x517d0c, 0x517d0c, '.text'), ('\\brun_crt\\b', 'exe', 0x2c52, 0x2c52, 'exe'), ('\\bmain\\b', 'exe', 0x3d37, 0x3d37, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_blind', 'rsa_ossl::rsa_ossl_mod_exp\\b|rsa_ossl_mod_exp\\b',
            'inherent-fault-decision', 'fixed-width (vrfy - I) mod n OR-fold: congruent/fallback fault decision',
            0x5156b4, 0x5156b4, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x5185df, 0x5185df, '.text'), ('\\brun_crt\\b', 'exe', 0x2e31, 0x2e31, 'exe'), ('\\bmain\\b', 'exe', 0x3cef, 0x3cef, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431539, 0x431539, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431566, 0x431566, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8', 'rsa_noncrt', '\\bBN_bn2binpad\\b',
            'authorised-boundary', 'public-signature export: fixed-width result encoding',
            0x431584, 0x431584, (('\\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\\b', 'dso', 0x518657, 0x518657, '.text'), ('\\brun_noncrt\\b', 'exe', 0x31ba, 0x31ba, 'exe'), ('\\bmain\\b', 'exe', 0x3d50, 0x3d50, 'exe'),),
            segment='.text'),
    Witness('eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x560839, 0x560839, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x406f68, 0x406f68, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x416f26, 0x416f26, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20d69b, 0x20d69b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a', 'mlkem', 'matrix_expand\\b',
            'known-and-attributed-residue', 'ML-KEM matrix expansion from the imported seed (recorded residue)',
            0x560864, 0x560864, (('\\bopenssl_rs::ml_kem::key::ossl_ml_kem_genkey\\b', 'dso', 0x406f68, 0x406f68, '.text'), ('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x416f26, 0x416f26, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20d69b, 0x20d69b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
    Witness('eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a', 'mlkem', 'ml_kem_pairwise_test\\b',
            'inherent-fault-decision', 'ML-KEM pairwise consistency decision (inherent fault check)',
            0x418523, 0x418523, (('\\bopenssl_rs::provider::ml_kem_kmgmt::ml_kem_import\\b', 'dso', 0x416f8e, 0x416f8e, '.text'), ('\\bEVP_PKEY_fromdata\\b', 'dso', 0x20d69b, 0x20d69b, '.text'), ('\\bkey_from_seed\\b', 'exe', 0x15c4, 0x15c4, 'exe'), ('\\bmain\\b', 'exe', 0x1efc, 0x1efc, 'exe'),),
            segment='.text'),
)


class Refusal(Exception):
    """An identity or tooling refusal: exit 2, never a pass."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class Failure(Exception):
    """A gate failure: exit 1.

    ``exit_code`` carries the driver/valgrind exit status when the failure was
    raised because a subject exited abnormally, so the partial report can still
    record what the process returned.
    """

    def __init__(self, code: str, detail: str,
                 exit_code: Optional[int] = None):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.exit_code = exit_code


@dataclass
class Row:
    kind: str           # "entry" or "control"
    name: str
    driver: str
    mode: str
    tainted: str
    profile: str = "bn"
    param: str = ""
    errors: int = 0
    contexts: int = 0
    carrier: int = 0
    recomb: int = 0
    decap: int = 0
    classified: dict = field(default_factory=dict)
    unclassified: list = field(default_factory=list)
    unclassified_reasons: list = field(default_factory=list)
    dso_sha256: str = ""
    dso_image_size: int = 0
    exe_image_size: int = 0
    witness_hits: list = field(default_factory=list)
    exit_code: Optional[int] = None
    verdict: str = "NOT_RUN"
    skip_reason: str = ""
    reason: str = ""
    log: str = ""
    stdout: str = ""

    @property
    def residue(self) -> int:
        # Accounted (classified) non-carrier, non-recombination contexts.  Keep
        # carrier + recomb + unclassified + residue equal to the context count.
        return sum(self.classified.values())

    def measure(self, log: Path, dso_sha256: Optional[str] = None,
                witnesses: Optional[tuple[Witness, ...]] = None,
                dso_base: Optional[int] = None,
                exe_base: Optional[int] = None,
                dso_path: Optional[Path] = None,
                exe_path: Optional[Path] = None) -> None:
        """Classify every context in one memcheck log by exact witness.

        Carrier and recombination contexts are fatal classes and are counted
        before acceptance; every other context must be covered by a ``Witness``
        measured on the same DSO digest.  Absolute client addresses are first
        converted to per-image relative offsets using the load bases the driver
        printed; a frame outside the candidate DSO and the driver executable is
        unclassified rather than guessed at.  A symbol match without a matching
        offset range and caller chain is recorded as unclassified.
        """
        if dso_sha256 is not None:
            self.dso_sha256 = dso_sha256
        dso = image_layout(str(dso_path)) if dso_path is not None else None
        exe = image_layout(str(exe_path)) if exe_path is not None else None
        if dso is not None:
            self.dso_image_size = dso.size
        if exe is not None:
            self.exe_image_size = exe.size
        for frames in iter_contexts_addressed(log):
            top = frames[0]
            if DECAP_RE.search(top.text):
                self.decap += 1
            if CARRIER_RE.search(top.text):
                self.carrier += 1
                continue
            if is_recombination_context(top.text, [f.text for f in frames]):
                self.recomb += 1
                continue
            rel = normalise_context(frames, dso_base, exe_base, dso, exe)
            if rel is None:
                self.unclassified.append(f"0x{top.addr:x}: {top.text}")
                self.unclassified_reasons.append("frame-outside-known-images")
                continue
            witness, reason = witness_for(self.profile, rel,
                                          self.dso_sha256, witnesses)
            if witness is None:
                self.unclassified.append(f"0x{rel[0].addr:x}: {top.text}")
                self.unclassified_reasons.append(reason or "unclassified")
            else:
                self.classified[witness.category] = (
                    self.classified.get(witness.category, 0) + 1)
                if witness.key() not in self.witness_hits:
                    self.witness_hits.append(witness.key())

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "name": self.name,
            "driver": self.driver,
            "mode": self.mode,
            "profile": self.profile,
            "param": self.param,
            "tainted": self.tainted,
            "errors": self.errors,
            "contexts": self.contexts,
            "carrier_contexts": self.carrier,
            "recombination_contexts": self.recomb,
            "decap_contexts": self.decap,
            "residue_contexts": self.residue,
            "classified_contexts": dict(self.classified),
            "unclassified_contexts": list(self.unclassified),
            "unclassified_reasons": list(self.unclassified_reasons),
            "dso_sha256": self.dso_sha256,
            "dso_image_size": self.dso_image_size,
            "exe_image_size": self.exe_image_size,
            "witness_hits": [list(k) for k in self.witness_hits],
            "exit": self.exit_code,
            "valgrind_exit": self.exit_code,
            "verdict": self.verdict,
            "skip_reason": self.skip_reason,
            "reason": self.reason,
            "log": self.log,
            "stdout": self.stdout,
        }


@dataclass
class Report:
    subject: dict = field(default_factory=dict)
    canary: dict = field(default_factory=dict)
    identity: dict = field(default_factory=dict)
    rows: list = field(default_factory=list)
    verdict: str = "NOT_RUN"
    exit_code: Optional[int] = None
    refusal: Optional[dict] = None
    failure: Optional[dict] = None
    started: str = ""
    finished: str = ""
    carrier_class: list = field(default_factory=lambda: [
        "run_mont_ladder",
        "select_window_digit",
        "mont_mul_*",
        "ml_kem::key::decap",
    ])
    recombination_class: list = field(default_factory=lambda: [
        "BN_sub/BN_mul (and limb helpers) reached through "
        "rsa_crt_recombine_smooth / rsa_ossl_mod_exp",
    ])

    def as_dict(self) -> dict:
        return {
            "gate": "ct-release-gate",
            "subject": self.subject,
            "canary": self.canary,
            "identity": self.identity,
            "carrier_class": self.carrier_class,
            "recombination_class": self.recombination_class,
            "required_entries": list(REQUIRED_ENTRIES),
            "classification_registry": {
                profile: [
                    {"pattern": pattern, "category": category,
                     "attribution": attribution}
                    for pattern, category, attribution in entries
                ]
                for profile, entries in SYMBOL_REGISTRY.items()
            },
            "witness_key": (
                "(dso_sha256, profile, top-frame text or exact inlined "
                "marker, load-image-relative offset range, run-time section, "
                "caller frames (image + relative offset + section), "
                "inline_top); acceptance also requires the run's libcrypto "
                "digest to equal dso_sha256"
            ),
            "witness_registry": [
                {
                    "dso_sha256": w.dso_sha256,
                    "profile": w.profile,
                    "pattern": w.pattern,
                    "category": w.category,
                    "attribution": w.attribution,
                    "inline_top": w.inline_top,
                    "section": w.segment,
                    "instruction_range": [f"0x{w.lo:x}", f"0x{w.hi:x}"],
                    "caller_frames": [
                        ({"pattern": c[0], "image": c[1],
                          "range": [f"0x{c[2]:x}", f"0x{c[3]:x}"],
                          "section": c[4]}
                         if len(c) == 5 else
                         {"pattern": c[0],
                          "range": [f"0x{c[1]:x}", f"0x{c[2]:x}"]})
                        for c in w.callers
                    ],
                }
                for w in WITNESSES
            ],
            "rows": [r.as_dict() for r in self.rows],
            "skipped": [
                {"name": r.name, "reason": r.skip_reason,
                 "valgrind_exit": r.exit_code, "stdout": r.stdout}
                for r in self.rows if r.verdict == "SKIP"
            ],
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "refusal": self.refusal,
            "failure": self.failure,
            "started": self.started,
            "finished": self.finished,
        }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def normalise_digest(raw: str) -> str:
    d = raw.strip().lower()
    if d.startswith("sha256:"):
        d = d[len("sha256:"):]
    if not re.fullmatch(r"[0-9a-f]{64}", d):
        raise Refusal("RG_CT_DIGEST_MALFORMED", f"not a SHA-256 hex digest: {raw!r}")
    return d


def require_file(path: Path, code: str, what: str) -> Path:
    if not path.is_file():
        raise Refusal(code, f"{what} not found: {path}")
    return path


def check_digest(path: Path, expected: str, code: str, what: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise Refusal(
            code,
            f"{what} digest mismatch: given {expected}, file is {actual} ({path})",
        )
    return actual


def git_rev(rev: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", rev],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
    except OSError:
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    return proc.stdout.strip()


def source_fingerprint() -> str:
    """The project's ``src`` fingerprint: sha256 over the sorted per-file hashes.

    Matches ``build_candidate.sh``:
      find src -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
      sha256sum <that output>
    """
    src = REPO_ROOT / "src"
    if not src.is_dir():
        return "unknown"
    files = sorted(
        (p for p in src.rglob("*.rs")),
        key=lambda p: os.fsencode(str(p.relative_to(REPO_ROOT))),
    )
    h = hashlib.sha256()
    for path in files:
        rel = path.relative_to(REPO_ROOT).as_posix()
        h.update(f"{sha256_file(path)}  {rel}\n".encode())
    return h.hexdigest()


def check_tools() -> None:
    if not Path("/.dockerenv").exists():
        raise Refusal(
            "RG_CT_NOT_IN_COURT",
            "run this gate inside the court (docker/openssl-rs-court.sh); "
            "nothing executes on the host",
        )
    for tool, code in (
        ("valgrind", "RG_CT_VALGRIND_MISSING"),
        ("cc", "RG_CT_CC_MISSING"),
        ("ldd", "RG_CT_LDD_MISSING"),
    ):
        if shutil.which(tool) is None:
            raise Refusal(code, f"{tool} is not installed in this court")


def compile_driver(src: Path, out: Path, include: Path, libdir: Path,
                   extra: list[str]) -> None:
    cmd = [
        "cc", "-D_GNU_SOURCE", "-O1", "-g",
        "-Wno-deprecated-declarations",
        *extra,
        f"-I{include}",
        str(src),
        f"-L{libdir}",
        f"-Wl,-rpath,{libdir}",
        "-l:libcrypto.so.3",
        "-ldl",
        "-o", str(out),
    ]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        raise Failure(
            "RG_CT_COMPILE_FAILED",
            f"cc failed for {src.name}:\n{proc.stdout[-4000:]}",
        )


def stage_subject(name: str, libcrypto: Path, libssl: Path,
                  workdir: Path) -> Path:
    libdir = workdir / name / "lib"
    libdir.mkdir(parents=True, exist_ok=True)
    for link, target in (("libcrypto.so.3", libcrypto), ("libssl.so.3", libssl)):
        dest = libdir / link
        if dest.is_symlink() or dest.exists():
            dest.unlink()
        dest.symlink_to(Path(target).resolve())
    return libdir


def check_link(binary: Path, libdir: Path, libcrypto: Path) -> None:
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(libdir)
    proc = subprocess.run(["ldd", str(binary)], env=env, cwd=REPO_ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True)
    mapped = None
    for line in proc.stdout.splitlines():
        if "libcrypto.so.3" in line and "=>" in line:
            mapped = line.split("=>", 1)[1].strip().split(" ")[0]
            break
    if mapped is None:
        raise Failure("RG_CT_LINK_UNBOUND", f"ldd shows no libcrypto.so.3 for {binary}")
    if Path(mapped).resolve() != Path(libcrypto).resolve():
        raise Failure(
            "RG_CT_LINK_UNBOUND",
            f"{binary.name} maps {mapped}, not the supplied {libcrypto}",
        )


def parse_summary(log: Path) -> tuple[int, int]:
    text = log.read_text(errors="replace")
    matches = SUMMARY_RE.findall(text)
    if not matches:
        raise Failure("RG_CT_VALGRIND_NO_SUMMARY", f"no ERROR SUMMARY in {log}")
    errors, contexts = matches[-1]
    return int(errors), int(contexts)


def iter_contexts_addressed(log: Path):
    """Yield each memcheck error's frames (address + symbol), top frame first."""
    frames: list[Frame] = []
    with open(log, errors="replace") as f:
        for line in f:
            if MSG_RE.match(line):
                if frames:
                    yield frames
                frames = []
                continue
            m = STACK_FRAME_ADDR_RE.match(line)
            if m:
                frames.append(Frame(int(m.group(1), 16), m.group(2)))
    if frames:
        yield frames


def iter_contexts(log: Path):
    """Yield each memcheck error's frame list, top frame first."""
    for frames in iter_contexts_addressed(log):
        yield [frame.text for frame in frames]


def top_frames(log: Path):
    for frames in iter_contexts(log):
        yield frames[0]


def callers_match(expected: tuple[tuple, ...], actual: list) -> bool:
    """The recorded caller chain must be present, in order, with the same
    image, relative offsets, section and symbols.  A shorter stack or a moved
    caller is a mismatch, never a silent acceptance.  A legacy 3-tuple
    ``(pattern, lo, hi)`` is accepted for address and symbol only."""
    if not expected:
        return True
    if len(actual) < len(expected):
        return False
    for entry, frame in zip(expected, actual):
        if len(entry) == 5:
            pattern, image, lo, hi, section = entry
            if getattr(frame, "image", "") != image:
                return False
            if (section and image == "dso"
                    and getattr(frame, "section", "") != section):
                return False
        else:
            pattern, lo, hi = entry
        if not (lo <= frame.addr <= hi):
            return False
        if not re.search(pattern, frame.text):
            return False
    return True


def witness_for(profile: str, frames: list, dso_sha256: str,
                witnesses: Optional[tuple[Witness, ...]] = None
                ) -> tuple[Optional[Witness], Optional[str]]:
    """Decide whether one context is covered by an exact witness.

    ``frames`` are load-image-relative: the top and caller offsets are compared
    with the witness, never the runtime addresses.  Acceptance requires *all*
    of: the top symbol matches a recorded pattern, the DSO digest equals the
    one the witness was measured on, the relative offset falls in the recorded
    range (and, when both are known, the same section contains it), and the
    recorded caller frames match.  Anything else returns ``None`` and a
    human-readable reason; the caller turns that into UNCLASSIFIED (exit 3).
    """
    if witnesses is None:
        witnesses = WITNESSES
    top = frames[0]
    top_section = getattr(top, "section", "")
    by_symbol = [w for w in witnesses
                 if w.profile == profile and re.search(w.pattern, top.text)]
    if not by_symbol:
        return None, "no-witness-symbol"
    same_dso = [w for w in by_symbol if w.dso_sha256 == dso_sha256]
    if not same_dso:
        recorded = ",".join(sorted({w.dso_sha256[:12] for w in by_symbol}))
        return None, f"unwitnessed-dso-{dso_sha256[:12]}-recorded-{recorded}"
    in_range = [w for w in same_dso if w.covers(top.addr)]
    if not in_range:
        ranges = ",".join(f"0x{w.lo:x}-0x{w.hi:x}" for w in same_dso)
        return None, f"address-0x{top.addr:x}-outside-witness[{ranges}]"
    if top_section and getattr(top, "image", "dso") == "dso":
        sectioned = [w for w in in_range
                     if not w.segment or w.segment == top_section]
        if not sectioned:
            return None, "section-does-not-match-witness"
        in_range = sectioned
    for w in in_range:
        if callers_match(w.callers, frames[1:]):
            return w, None
    return None, "caller-frames-do-not-match-witness"


def is_recombination_context(top: str, frames: list[str]) -> bool:
    """The variable-time BN_sub/BN_mul class, scoped to the recombination.

    The scope check is what keeps a bare ``BN_sub`` elsewhere from being
    called a recombination defect, and what keeps the fixed-width fault
    decision (top frame ``rsa_ossl_mod_exp``) from being called one.
    """
    if not RECOMB_TOP_RE.search(top):
        return False
    return any(RECOMB_SCOPE_RE.search(frame) for frame in frames)


def count_carriers(log: Path) -> int:
    return sum(1 for frame in top_frames(log) if CARRIER_RE.search(frame))


def count_decap(log: Path) -> int:
    return sum(1 for frame in top_frames(log) if DECAP_RE.search(frame))


def check_loaded(stdout: Path, expected: Path, what: str) -> None:
    """Require the dlopen harness to have mapped exactly the supplied library."""
    loaded = None
    foreign = None
    for line in stdout.read_text(errors="replace").splitlines():
        if line.startswith("LOADED realpath="):
            loaded = line.split("=", 1)[1].split(" ", 1)[0]
        elif line.startswith("FOREIGN libcrypto="):
            foreign = line.split("=", 1)[1].strip()
    if loaded is None or Path(loaded).resolve() != Path(expected).resolve():
        raise Failure(
            "RG_CT_NOT_MAPPED",
            f"{what}: mapped {loaded!r}, not {expected}",
        )
    if foreign != "0":
        raise Failure(
            "RG_CT_FOREIGN_LIBCRYPTO",
            f"{what}: FOREIGN libcrypto={foreign}",
        )


def layout_preload() -> str:
    """Optional preloaded DSO that changes the client mmap layout.

    ``CT_GATE_LD_PRELOAD`` names a harmless shared object.  Preloading it moves
    the candidate DSO's load base while leaving the measured code path
    unchanged, so it is a portability control for the relative-offset
    witnesses, not a measurement bypass.
    """
    return os.environ.get("CT_GATE_LD_PRELOAD", "").strip()


def run_valgrind(binary: Path, args: list[str], libdir: Optional[Path],
                 log: Path, stdout: Path, timeout: int,
                 env_extra: Optional[dict[str, str]] = None,
                 skip_exit: Optional[int] = None) -> int:
    cmd = [
        "valgrind", "--tool=memcheck", "--error-exitcode=99",
        "--leak-check=no", "--error-limit=no", "--num-callers=8",
        f"--log-file={log}", str(binary), *args,
    ]
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    preload = layout_preload()
    if preload:
        existing = env.get("LD_PRELOAD", "")
        env["LD_PRELOAD"] = preload + (":" + existing if existing else "")
    if libdir is not None:
        env["LD_LIBRARY_PATH"] = str(libdir)
    started = time.time()
    with open(stdout, "wb") as f:
        try:
            proc = subprocess.run(cmd, cwd=REPO_ROOT, env=env, stdout=f,
                                  stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Failure(
                "RG_CT_TIMEOUT",
                f"{binary.name} exceeded {timeout}s (log {log})",
            )
    elapsed = time.time() - started
    print(
        f"  ran {binary.name} {' '.join(args)} -> exit {proc.returncode} "
        f"in {elapsed:.1f}s",
        file=sys.stderr,
    )
    if skip_exit is not None and proc.returncode == skip_exit:
        # A declared capability skip.  The caller must still verify the
        # named marker; an unmarked sentinel is caught as an incomplete driver.
        return proc.returncode
    if proc.returncode not in (0, 99):
        raise Failure(
            "RG_CT_VALGRIND_EXIT",
            f"{binary.name} {' '.join(args)} exited {proc.returncode} "
            f"(expected 0 or 99); see {stdout}",
            exit_code=proc.returncode,
        )
    return proc.returncode


def expect_marker(stdout: Path, pattern: str, what: str) -> None:
    text = stdout.read_text(errors="replace")
    if not re.search(pattern, text, re.MULTILINE):
        raise Failure(
            "RG_CT_DRIVER_INCOMPLETE",
            f"{what}: expected {pattern!r} in {stdout}",
        )


def subject_rows(workdir: Path, libdir: Path,
                 include: Path) -> dict[str, Path]:
    """Compile the drivers against one subject and return their paths."""
    out = workdir / "bin"
    out.mkdir(parents=True, exist_ok=True)
    bins = {
        "ct_bn": out / "ct_bn",
        "ct_rsa": out / "ct_rsa",
        "ecdsa_ct": out / "ecdsa_ct",
        "aesgcm_ct": out / "aesgcm_ct",
    }
    compile_driver(CT_BN, bins["ct_bn"], include, libdir, [])
    compile_driver(CT_RSA, bins["ct_rsa"], include, libdir, [])
    compile_driver(CT_ECDSA, bins["ecdsa_ct"], include, libdir, [])
    compile_driver(CT_AESGCM, bins["aesgcm_ct"], include, libdir, [])
    for b in bins.values():
        check_link(b, libdir, Path(libdir / "libcrypto.so.3").resolve())
    return bins


def mark_attempt_failed(row: Row, exc: BaseException) -> None:
    """Record an attempted-but-aborted subject in its row.

    A matrix abort must not lose diagnostics: the row keeps the driver's exit
    code (when the failure carried one) and a path-free machine ``reason`` so
    ``retain_records`` can persist the partial report and its raw output.
    """
    if row.exit_code is None:
        exit_code = getattr(exc, "exit_code", None)
        if isinstance(exit_code, int):
            row.exit_code = exit_code
    row.verdict = "FAIL" if isinstance(exc, Failure) else "ERROR"
    row.reason = getattr(exc, "code", None) or type(exc).__name__


def run_subject(name: str, libcrypto: Path, libssl: Path, include: Path,
                canary: Path, rsa_key: Path, workdir: Path,
                timeout: int, subject_digest: str,
                canary_digest: str, rows: list[Row]) -> list[Row]:
    """Run the mandatory matrix, appending every attempt to ``rows``.

    ``rows`` is the caller's report accumulator.  Each row is appended *before*
    its subject runs, so an abort retains the rows and raw output produced so
    far rather than discarding them with the exception.  The same list is
    returned for convenience.
    """
    logs = workdir / name
    try:
        libdir = stage_subject(name, libcrypto, libssl, workdir)
        bins = subject_rows(workdir, libdir, include)
        # The ML-KEM harness dlopen()s the library explicitly; compile it once.
        mlkem = workdir / "bin" / "pfp31_mlkem"
        compile_driver(MLKEM_HARNESS, mlkem, include, libdir, [])
        logs.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        # Setup failed before any subject ran, but its diagnostics still need a
        # retained row; otherwise retention is gated on a measurement that never
        # happened.
        setup = Row("entry", "matrix-setup", "setup", "setup",
                    "matrix setup (staging/compilation)")
        mark_attempt_failed(setup, e)
        rows.append(setup)
        raise

    def entry(row: Row, args: list[str], use_libdir: Optional[Path],
              marker: str,
              env_extra: Optional[dict[str, str]] = None,
              skip_marker: Optional[str] = None,
              skip_reason: str = "") -> Row:
        log = logs / f"{row.name}.log"
        stdout = logs / f"{row.name}.stdout"
        binary = bins[row.driver] if row.driver in bins else mlkem
        row.log = str(log)
        row.stdout = str(stdout)
        # Record the attempt before it can fail.  If the driver exits
        # abnormally, the row (and its stdout/valgrind log) is already in the
        # accumulator that the run's finally clause retains.
        rows.append(row)
        try:
            try:
                row.exit_code = run_valgrind(
                    binary, args, use_libdir, log, stdout, timeout,
                    env_extra=env_extra,
                    skip_exit=CT_SKIP_EXIT if skip_marker is not None else None,
                )
            except Failure as e:
                # A portable-path refusal is an identity/capability refusal, not
                # a generic measurement failure: surface it as REFUSED (exit 2)
                # under its own code, never as a row that could be read as a
                # pass.  The driver exits 2 with this exact marker when its own
                # AES-NI predicate is still true.
                if (row.name == "aes-gcm-portable"
                        and stdout.exists()
                        and AESGCM_PORTABLE_REFUSAL_MARKER.search(
                            stdout.read_text(errors="replace"))):
                    raise Refusal(
                        "RG_CT_AESGCM_PORTABLE_PATH_NOT_PROVEN",
                        f"{row.name}: the driver refused the portable "
                        f"selection (exit {e.exit_code}); the hardware AES "
                        "path was not proven off",
                    ) from e
                raise
            if skip_marker is not None and row.exit_code == CT_SKIP_EXIT:
                # The driver declared a capability skip.  Verify the named
                # reason; record SKIP (never PASS), and do not treat it as a
                # measurement.
                expect_marker(stdout, skip_marker, row.name)
                row.skip_reason = skip_reason
                row.reason = skip_reason
                row.verdict = "SKIP"
                return row
            if row.name == "aes-gcm-portable":
                # The OPENSSL_ia32cap literal is not proof of the selected arm.
                # Require the driver's portable-path marker; refuse an explicit
                # refusal marker or a transcript that never named the path.
                proven, why = aesgcm_portable_path_proven(
                    stdout.read_text(errors="replace"))
                if not proven:
                    raise Refusal(
                        "RG_CT_AESGCM_PORTABLE_PATH_NOT_PROVEN",
                        f"{row.name}: {why}; refusing to record a portable CT "
                        "row for a measurement that may have selected the "
                        "hardware AES arm",
                    )
            if row.name == "p256-fused-mul":
                # The capability literal and the fused predicate are not proof
                # of the *workload*: the superseded signing driver printed the
                # same ``cios=1`` shape.  Require the verification-workload
                # selection marker; refuse a signing-driven line or an explicit
                # refusal.  The row proves selection for public operands, not
                # secret-dependence.
                proven, why = p256_fused_selection_proven(
                    stdout.read_text(errors="replace"))
                if not proven:
                    raise Refusal(
                        "RG_CT_P256_FUSED_SELECTION_NOT_PROVEN",
                        f"{row.name}: {why}; refusing to record a fused-arm "
                        "selection proof for a transcript that did not prove "
                        "the public verification workload selected the fused "
                        "CIOS arm",
                    )
            expect_marker(stdout, marker, row.name)
            row.errors, row.contexts = parse_summary(log)
            dso_base, exe_base = load_bases(stdout)
            if dso_base is None or exe_base is None:
                raise Failure(
                    "RG_CT_LOAD_BASE_MISSING",
                    f"{row.name}: driver did not report both load bases "
                    f"(dso={dso_base!r}, exe={exe_base!r}); a witness cannot be "
                    "tested against absolute addresses",
                )
            row.measure(log, dso_sha256=subject_digest,
                        dso_base=dso_base, exe_base=exe_base,
                        dso_path=libcrypto, exe_path=binary)
            row.verdict = "PASS"
            return row
        except Exception as e:
            mark_attempt_failed(row, e)
            raise

    # --- secret entry points (the mandatory matrix) --------------------------
    entry(Row("entry", "bn-modexp", "ct_bn", "modexp",
              "BN_mod_exp_mont_consttime, exponent contents", profile="bn"),
          ["modexp"], libdir,
          r"^ctgrind\.modexp\.returned=1$")
    entry(Row("entry", "rsa-crt", "ct_rsa", "crt",
              "RSA_private_encrypt CRT, p,q,d,dmp1,dmq1", profile="rsa"),
          ["crt", str(rsa_key)], libdir,
          r"^ctrsa\.crt\.returned=1$")
    entry(Row("entry", "rsa-crt-exp", "ct_rsa", "crt_exp",
              "RSA CRT, d,dmp1,dmq1", profile="rsa"),
          ["crt_exp", str(rsa_key)], libdir,
          r"^ctrsa\.crt_exp\.returned=1$")
    entry(Row("entry", "rsa-crt-primes", "ct_rsa", "crt_primes",
              "RSA CRT, p,q", profile="rsa"),
          ["crt_primes", str(rsa_key)], libdir,
          r"^ctrsa\.crt_primes\.returned=1$")
    entry(Row("entry", "rsa-crt-dec", "ct_rsa", "crt_dec",
              "RSA_private_decrypt CRT, p,q,d,dmp1,dmq1", profile="rsa"),
          ["crt_dec", str(rsa_key)], libdir,
          r"^ctrsa\.crt_dec\.returned=1$")
    # The blinding-on measurements.  Same operands and fixture as ``crt`` /
    # ``crt_dec``, but the built-in blinding is left on, so the unblinding
    # multiply is measured.  They are a distinct profile because the fixed
    # unblinding site (BN_BLINDING_invert_ex) exists only on this path.
    entry(Row("entry", "rsa-crt-blind", "ct_rsa", "crt_blind",
              "RSA_private_encrypt CRT with blinding, p,q,d,dmp1,dmq1",
              profile="rsa_blind"),
          ["crt_blind", str(rsa_key)], libdir,
          r"^ctrsa\.crt_blind\.returned=1$")
    entry(Row("entry", "rsa-crt-dec-blind", "ct_rsa", "crt_dec_blind",
              "RSA_private_decrypt CRT with blinding, p,q,d,dmp1,dmq1",
              profile="rsa_blind"),
          ["crt_dec_blind", str(rsa_key)], libdir,
          r"^ctrsa\.crt_dec_blind\.returned=1$")
    entry(Row("entry", "rsa-noncrt", "ct_rsa", "noncrt",
              "RSA non-CRT, d", profile="rsa_noncrt"),
          ["noncrt", str(rsa_key)], libdir,
          r"^ctrsa\.noncrt\.returned=1$")
    entry(Row("entry", "rsa-noncrt-blind", "ct_rsa", "noncrt_blind",
              "RSA non-CRT with blinding, d", profile="rsa_blind"),
          ["noncrt_blind", str(rsa_key)], libdir,
          r"^ctrsa\.noncrt_blind\.returned=1$")
    entry(Row("entry", "ecdsa-sign", "ecdsa_ct", "ecdsa",
              "ECDSA_do_sign, message digest", profile="ecdsa"),
          ["ecdsa"], libdir,
          r"^ecdsa_ct\.ecdsa\.returned=1$")

    # P-256 field multiply through the fused CIOS kernel -- verification only.
    # Under the interim operand-class policy the fused arm is selected only for
    # public operands, i.e. ECDSA verification's double-scalar multiply
    # (try_double_scalar_mul).  The row proves that selection; it carries no
    # secret to taint, so no constant-time requirement attaches to it while the
    # policy holds.  On an instrument that exposes BMI2/ADX it must print the
    # verification-workload selection line; under valgrind 3.19 it exits 77 with
    # a reason naming both the policy and the missing capability.  The
    # forced-off generic row below is the secret signing workload and cannot be
    # skipped.
    entry(Row("entry", "p256-fused-mul", "ecdsa_ct", "ecdsa-fused",
              "ECDSA P-256 verify through the fused CIOS multiply "
              "(public operands only; selection proof, not a CT taint)",
              profile="p256_fused"),
          ["ecdsa-fused"], libdir,
          r"^ecdsa_ct\.ecdsa-fused\.returned=1 cios=1 "
          r"public_operands_only=1 workload=verify$",
          skip_marker=(r"^ecdsa_ct\.ecdsa-fused\.cios_unavailable "
                       r"reason=public_operands_only[+]"
                       r"instrument_cpu_lacks_bmi2_adx\b"),
          skip_reason="public_operands_only+instrument_cpu_lacks_bmi2_adx")
    entry(Row("entry", "p256-fused-mul-generic", "ecdsa_ct", "ecdsa-generic",
              "ECDSA P-256 sign (secret), fused CIOS forced off "
              "(BMI2/ADX cleared)",
              profile="p256_generic"),
          ["ecdsa-generic"], libdir,
          r"^ecdsa_ct\.ecdsa-generic\.returned=1 cios=0$",
          env_extra={"OPENSSL_ia32cap": P256_CIOS_GENERIC_IA32CAP})

    # AES-256-GCM through the EVP API: the key is the tainted secret and the
    # plaintext/IV are fixed and public.  The default row measures whichever arm
    # the host selects; the forced-off row clears the AES-NI bit so the portable
    # arm is always measured, and the driver fails closed if the override is not
    # in force.  Both rows are required: the matrix cannot silently drop the
    # fallback measurement on a host that has the hardware path.
    entry(Row("entry", "aes-gcm", "aesgcm_ct", "gcm",
              "AES-256-GCM encryption, 256-bit key", profile="aesgcm"),
          ["gcm"], libdir,
          r"^aesgcm_ct\.gcm\.returned=1$")
    entry(Row("entry", "aes-gcm-portable", "aesgcm_ct", "gcm-portable",
              "AES-256-GCM, portable AES arm (AES-NI/VAES cleared)",
              profile="aesgcm_portable"),
          ["gcm-portable"], libdir,
          r"^aesgcm_ct\.gcm-portable\.returned=1\b",
          env_extra={"OPENSSL_ia32cap": AESGCM_PORTABLE_IA32CAP})

    # All three FIPS 203 parameter sets are required.  The driver already
    # accepts --param; no new instrument is introduced.
    for bits in MLKEM_PARAMS:
        row = entry(
            Row("entry", f"mlkem-decap-{bits}", "pfp31_mlkem", "taint",
                "ML-KEM decapsulation, FIPS 203 seed",
                profile="mlkem", param=str(bits)),
            ["--lib", str(libcrypto), "--mode", "taint", "--param", str(bits)],
            None,
            rf"^RESULT mode=taint param={bits} ok=1(?: |$)",
        )
        try:
            check_loaded(Path(row.stdout), libcrypto, row.name)
        except Exception as e:
            mark_attempt_failed(row, e)
            raise

    # --- controls ------------------------------------------------------------
    entry(Row("control", "control-bn-cmpcmp", "ct_bn", "cmpcmp",
              "negative control: CRYPTO_memcmp", profile="bn"),
          ["cmpcmp"], libdir,
          r"^ctgrind\.cmpcmp\.returned=1$")
    entry(Row("control", "control-bn-cmpnaive", "ct_bn", "cmpnaive",
              "positive control: deliberately leaky comparator",
              profile="control_cmpnaive"),
          ["cmpnaive"], libdir,
          r"^ctgrind\.cmpnaive\.returned=1$")
    entry(Row("control", "control-length-taint", "ct_bn", "modexp_len",
              "length-taint sensitivity: exponent length", profile="length"),
          ["modexp_len"], libdir,
          r"^ctgrind\.modexp_len\.returned=1$")
    # Recombination-specific sensitivity control: the same taint modes that
    # carry p,q,d,dmp1,dmq1 through RSA_private_decrypt.  It is silent on a
    # fixed-width recombination and fires when BN_sub/BN_mul reappear on that
    # path (F-CT-RSA-CRT-RECOMB).
    entry(Row("control", "control-recomb", "ct_rsa", "crt_dec",
              "recombination sensitivity: BN_sub/BN_mul must be absent",
              profile="rsa"),
          ["crt_dec", str(rsa_key)], libdir,
          r"^ctrsa\.crt_dec\.returned=1$")

    canary_row = Row("control", "control-canary-B", "pfp31_mlkem", "taint",
                     "memory-borne canary (must fire)", profile="mlkem")
    canary_log = logs / "control-canary-B.log"
    canary_stdout = logs / "control-canary-B.stdout"
    canary_row.log = str(canary_log)
    canary_row.stdout = str(canary_stdout)
    rows.append(canary_row)
    try:
        canary_row.exit_code = run_valgrind(
            mlkem,
            ["--lib", str(canary), "--mode", "taint", "--param", "512"],
            None, canary_log, canary_stdout, timeout,
        )
        expect_marker(canary_stdout, r"^TAINT name=kem-seed bytes=64$",
                      "control-canary-B")
        expect_marker(canary_stdout, r"^RESULT mode=taint .* ok=1(?: |$)",
                      "control-canary-B")
        check_loaded(canary_stdout, canary, "control-canary-B")
        canary_row.errors, canary_row.contexts = parse_summary(canary_log)
        dso_base, exe_base = load_bases(canary_stdout)
        if dso_base is None or exe_base is None:
            raise Failure(
                "RG_CT_LOAD_BASE_MISSING",
                f"control-canary-B: driver did not report both load bases "
                f"(dso={dso_base!r}, exe={exe_base!r})",
            )
        canary_row.measure(canary_log, dso_sha256=canary_digest,
                           dso_base=dso_base, exe_base=exe_base,
                           dso_path=canary, exe_path=mlkem)
        canary_row.verdict = "PASS"
    except Exception as e:
        mark_attempt_failed(canary_row, e)
        raise
    return rows


def skip_is_justified(row: Row) -> bool:
    """Whether a SKIP row is a declared, recorded capability skip.

    Only a row named in ``JUSTIFIED_SKIPS`` may skip, only with that exact
    machine reason, only on the skip sentinel, and only if it produced no
    carrier/recombination/unclassified context.  Anything else is a failure,
    so the matrix cannot shrink by an unexplained skip.
    """
    return (
        row.verdict == "SKIP"
        and row.name in JUSTIFIED_SKIPS
        and row.skip_reason == JUSTIFIED_SKIPS[row.name]
        and row.exit_code == CT_SKIP_EXIT
        and row.carrier == 0
        and row.recomb == 0
        and not row.unclassified
    )


def judge(rows: list[Row]) -> None:
    by_name = {r.name: r for r in rows}

    missing = [name for name in REQUIRED_ENTRIES if name not in by_name]
    if missing:
        raise Failure(
            "RG_CT_MATRIX_INCOMPLETE",
            "required entry points did not run: " + ", ".join(missing),
        )

    # Every entry point: carrier > recombination > unclassified > PASS.
    for r in rows:
        if r.kind != "entry":
            continue
        if r.verdict == "SKIP":
            if not skip_is_justified(r):
                raise Failure(
                    "RG_CT_INVALID_SKIP",
                    f"{r.name}: SKIP is not justified "
                    f"(reason={r.skip_reason!r}, exit={r.exit_code})",
                )
            continue
        if r.carrier > 0:
            r.verdict = "CARRIER"
        elif r.recomb > 0:
            r.verdict = "RECOMB"
        elif r.unclassified:
            r.verdict = "UNCLASSIFIED"
        elif r.name == "bn-modexp" and r.errors != 0:
            r.verdict = "FAIL"
        else:
            r.verdict = "PASS"

    # Controls must behave as the instrument's contract says.
    neg = by_name["control-bn-cmpcmp"]
    if neg.carrier > 0:
        neg.verdict = "CARRIER"
    elif neg.recomb > 0:
        neg.verdict = "RECOMB"
    elif neg.unclassified:
        neg.verdict = "UNCLASSIFIED"
    else:
        neg.verdict = "PASS" if neg.errors == 0 else "FAIL"

    pos = by_name["control-bn-cmpnaive"]
    if pos.carrier > 0:
        pos.verdict = "CARRIER"
    elif pos.unclassified:
        pos.verdict = "UNCLASSIFIED"
    else:
        pos.verdict = "FIRED" if pos.errors > 0 else "FAIL"

    length = by_name["control-length-taint"]
    if length.carrier > 0:
        length.verdict = "CARRIER"
    elif length.recomb > 0:
        length.verdict = "RECOMB"
    elif length.unclassified:
        length.verdict = "UNCLASSIFIED"
    elif length.errors == 0:
        length.verdict = "FAIL"
    else:
        length.verdict = "PASS"

    recomb = by_name["control-recomb"]
    if recomb.carrier > 0:
        recomb.verdict = "CARRIER"
    elif recomb.recomb > 0:
        recomb.verdict = "RECOMB"
    elif recomb.unclassified:
        recomb.verdict = "UNCLASSIFIED"
    else:
        recomb.verdict = "SILENT"

    canary = by_name["control-canary-B"]
    if canary.unclassified:
        canary.verdict = "UNCLASSIFIED"
    elif canary.decap > 0:
        canary.verdict = "FIRED"
    else:
        canary.verdict = "FAIL"


def format_table(rows: list[Row]) -> str:
    header = (
        f"{'entry point':<24} {'kind':<8} {'mode':<10} {'tainted':<46} "
        f"{'errors':>8} {'ctx':>5} {'carrier':>7} {'recomb':>6} "
        f"{'unclass':>7} {'decap':>5} {'residue':>7}  verdict"
    )
    lines = ["", header, "-" * len(header)]
    for r in rows:
        lines.append(
            f"{r.name:<24} {r.kind:<8} {r.mode:<10} {r.tainted:<46} "
            f"{r.errors:>8} {r.contexts:>5} {r.carrier:>7} {r.recomb:>6} "
            f"{len(r.unclassified):>7} {r.decap:>5} {r.residue:>7}  {r.verdict}"
        )
    lines.append("")
    return "\n".join(lines)


def print_table(rows: list[Row]) -> None:
    print(format_table(rows))


def build_summary(report: Report, table: str) -> str:
    lines = [
        "ct-release-gate summary",
        f"verdict {report.verdict}",
        f"exit_code {report.exit_code}",
        f"started {report.started}",
        f"finished {report.finished}",
        f"libcrypto {report.subject.get('libcrypto_sha256', '')}",
        f"libssl {report.subject.get('libssl_sha256', '')}",
        f"canary {report.canary.get('sha256', '')}",
    ]
    if report.identity:
        for key, value in report.identity.items():
            lines.append(f"{key} {value}")
    skipped = [r for r in report.rows if r.verdict == "SKIP"]
    if skipped:
        lines.append("skipped " + ", ".join(
            f"{r.name}={r.skip_reason}" for r in skipped))
    lines.append("")
    lines.append(table.rstrip("\n"))
    if report.failure:
        lines.append(
            f"failure {report.failure['code']} {report.failure['detail']}"
        )
    if report.refusal:
        lines.append(
            f"refusal {report.refusal['code']} {report.refusal['detail']}"
        )
    return "\n".join(lines) + "\n"


def witness_table_digest(witnesses: Optional[tuple[Witness, ...]] = None) -> str:
    """A stable digest of the acceptance procedure's witness table.

    Bound into the run identity so re-running the same DSO under a changed
    witness table is a distinct record, never an overwrite or a silent reuse.
    """
    if witnesses is None:
        witnesses = WITNESSES
    h = hashlib.sha256()
    for w in sorted(witnesses, key=lambda x: (
            x.dso_sha256, x.profile, x.pattern, x.lo, x.hi, x.callers,
            x.inline_top)):
        h.update(repr(w.key()).encode())
        h.update(b"\n")
    return h.hexdigest()


def prepare_retention(args: argparse.Namespace,
                      report: Report) -> Optional[tuple[Path, dict]]:
    """Compute the run identity and refuse an already-retained identity."""
    if args.no_retain:
        return None
    identity = {
        "source_commit": args.source_commit or git_rev("HEAD"),
        "src_fingerprint": args.src_fingerprint or source_fingerprint(),
        "libcrypto_sha256": report.subject["libcrypto_sha256"],
        "libssl_sha256": report.subject["libssl_sha256"],
        "canary_sha256": report.canary["sha256"],
        "rsa_fixture_sha256": report.subject["rsa_fixture_sha256"],
        "gate_sha256": sha256_file(Path(__file__).resolve()),
        "witness_table_sha256": witness_table_digest(),
        "ld_preload": layout_preload() or "none",
    }
    canonical = "\n".join(f"{key} {value}" for key, value in identity.items())
    ident = hashlib.sha256(canonical.encode()).hexdigest()[:16]
    root = (Path(args.retain_root).resolve() if args.retain_root
            else DEFAULT_RETAIN_ROOT)
    dest = root / ident
    if dest.exists():
        raise Refusal(
            "RG_CT_RETAIN_EXISTS",
            f"records already exist for identity {ident} at {dest}; "
            "refusing to overwrite them",
        )
    identity["gate_identity"] = ident
    try:
        identity["retain_dir"] = str(dest.relative_to(REPO_ROOT))
    except ValueError:
        identity["retain_dir"] = str(dest)
    report.identity = identity
    return dest, identity


def retain_records(dest: Path, identity: dict, rows: list[Row], table: str,
                   report: Report) -> None:
    """Persist the complete raw output exactly once per identity."""
    try:
        dest.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise Refusal(
            "RG_CT_RETAIN_EXISTS",
            f"records already exist for identity {identity.get('gate_identity')} "
            f"at {dest}; refusing to overwrite them",
        )
    (dest / "logs").mkdir()
    with open(dest / "IDENTITY.txt", "w") as f:
        for key, value in identity.items():
            f.write(f"{key} {value}\n")

    for row in rows:
        for attr, suffix in (("log", ".log"), ("stdout", ".stdout")):
            src = getattr(row, attr)
            if not src:
                continue
            src_path = Path(src)
            if not src_path.is_file():
                # No raw output was produced.  Do not retain an absolute
                # scratch path in the durable report.
                setattr(row, attr, "")
                continue
            target = dest / "logs" / f"{row.name}{suffix}"
            shutil.copy2(src_path, target)
            # Point the retained report at the durable copy, not the scratch.
            setattr(row, attr, str(target.relative_to(dest)))

    with open(dest / "summary.txt", "w") as f:
        f.write(build_summary(report, table))
    with open(dest / "report.json", "w") as f:
        json.dump(report.as_dict(), f, indent=2)
        f.write("\n")


def run(args: argparse.Namespace) -> Report:
    report = Report(started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    retain: Optional[tuple[Path, dict]] = None
    table = ""
    try:
        check_tools()
        libcrypto = require_file(
            Path(args.libcrypto).resolve(), "RG_CT_LIBCRYPTO_MISSING", "libcrypto"
        )
        libssl = require_file(
            Path(args.libssl).resolve(), "RG_CT_LIBSSL_MISSING", "libssl"
        )
        canary = require_file(
            Path(args.canary_dso).resolve(), "RG_CT_CANARY_MISSING",
            "memory-borne canary DSO",
        )
        include = Path(args.include).resolve() if args.include else DEFAULT_INCLUDE
        if not include.is_dir():
            raise Refusal(
                "RG_CT_INCLUDE_MISSING",
                f"OpenSSL include directory not found: {include}",
            )
        rsa_key = require_file(
            Path(args.rsa_key).resolve() if args.rsa_key else RSA_FIXTURE,
            "RG_CT_RSA_FIXTURE_MISSING", "RSA fixture",
        )

        crypto_digest = normalise_digest(args.libcrypto_sha256)
        ssl_digest = normalise_digest(args.libssl_sha256)
        canary_digest = normalise_digest(args.canary_sha256)

        report.subject = {
            "libcrypto": str(libcrypto),
            "libcrypto_sha256": check_digest(
                libcrypto, crypto_digest, "RG_CT_LIBCRYPTO_DIGEST",
                "libcrypto",
            ),
            "libssl": str(libssl),
            "libssl_sha256": check_digest(
                libssl, ssl_digest, "RG_CT_LIBSSL_DIGEST", "libssl",
            ),
        }
        report.canary = {
            "path": str(canary),
            "sha256": check_digest(
                canary, canary_digest, "RG_CT_CANARY_DIGEST", "canary",
            ),
        }
        if report.canary["sha256"] == report.subject["libcrypto_sha256"]:
            raise Refusal(
                "RG_CT_CANARY_IS_SUBJECT",
                "the canary and the subject are the same DSO; the canary is a "
                "separate memory-borne control, not the candidate",
            )
        fixture_digest = sha256_file(rsa_key)
        if rsa_key == RSA_FIXTURE and fixture_digest != RSA_FIXTURE_SHA256:
            raise Refusal(
                "RG_CT_RSA_FIXTURE_CHANGED",
                f"{rsa_key} is {fixture_digest}, expected {RSA_FIXTURE_SHA256}",
            )
        report.subject["rsa_fixture"] = str(rsa_key)
        report.subject["rsa_fixture_sha256"] = fixture_digest

        # Establish the run identity and refuse an existing record *before*
        # spending time on the measurement.
        retain = prepare_retention(args, report)

        if args.workdir:
            workdir = Path(args.workdir).resolve()
        else:
            scratch = REPO_ROOT / "court/tmp"
            scratch.mkdir(parents=True, exist_ok=True)
            workdir = Path(tempfile.mkdtemp(prefix="ct-release-gate-", dir=str(scratch)))
        workdir.mkdir(parents=True, exist_ok=True)
        report.subject["workdir"] = str(workdir)

        print(f"ct-release-gate: subject libcrypto={report.subject['libcrypto_sha256']}",
              file=sys.stderr)
        print(f"ct-release-gate: subject libssl={report.subject['libssl_sha256']}",
              file=sys.stderr)
        print(f"ct-release-gate: canary={report.canary['sha256']}",
              file=sys.stderr)
        if report.identity:
            print(f"ct-release-gate: identity={report.identity['gate_identity']} "
                  f"retain={report.identity['retain_dir']}", file=sys.stderr)

        rows = report.rows
        run_subject(
            "subject", libcrypto, libssl, include, canary, rsa_key,
            workdir, args.timeout, report.subject["libcrypto_sha256"],
            report.canary["sha256"], rows,
        )
        judge(rows)
        table = format_table(rows)
        print(table)
        sys.stdout.flush()

        fatal = [r for r in rows if r.verdict in ("CARRIER", "RECOMB", "FAIL")]
        # Rows keep CARRIER/RECOMB as their (fatal) verdict, so look at the
        # recorded context list, not the row verdict, for the refusal class.
        unclassified = [r for r in rows if r.unclassified]
        # An unclassified context takes precedence: the gate can no longer
        # claim that its residue taxonomy is complete.  Carrier/recombination
        # rows are still recorded as fatal in the table.
        if unclassified:
            names = ", ".join(r.name for r in unclassified)
            report.verdict = "UNCLASSIFIED"
            report.exit_code = 3
            detail = f"unclassified secret-bearing contexts in: {names}"
            if fatal:
                detail += ("; fatal rows: " +
                           ", ".join(f"{r.name}={r.verdict}" for r in fatal))
            report.failure = {
                "code": "RG_CT_UNCLASSIFIED_CONTEXT",
                "detail": detail,
            }
            print(
                f"ct-release-gate: UNCLASSIFIED -- a context has no "
                f"classification in: {names}",
                file=sys.stderr,
            )
            return report

        if fatal:
            names = ", ".join(f"{r.name}={r.verdict}" for r in fatal)
            report.verdict = "FAIL"
            report.exit_code = 1
            report.failure = {
                "code": "RG_CT_CARRIER_RECOMB_OR_CONTROL",
                "detail": f"failing rows: {names}",
            }
            print(
                f"ct-release-gate: FAIL -- carrier/recombination/control failure "
                f"in: {names}",
                file=sys.stderr,
            )
            return report

        skipped = [r for r in rows if r.verdict == "SKIP"]
        if skipped:
            names = ", ".join(f"{r.name} ({r.skip_reason})" for r in skipped)
            report.verdict = "PASS_WITH_SKIP"
            report.exit_code = 0
            print(
                "ct-release-gate: PASS WITH SKIP -- required matrix attempted; "
                "no carrier/recombination context in the rows that ran; "
                f"SKIPPED (NOT measured, NOT a CT pass): {names}",
                file=sys.stderr,
            )
            return report

        report.verdict = "PASS"
        report.exit_code = 0
        print(
            "ct-release-gate: PASS -- required matrix complete; no carrier or "
            "recombination context; every context classified; the memory-borne "
            "canary fired; residue is reported above and is not certified clean",
            file=sys.stderr,
        )
        return report
    except Refusal as e:
        report.verdict = "REFUSED"
        report.exit_code = 2
        report.refusal = {"code": e.code, "detail": e.detail}
        print(f"REFUSED {e.code} {e.detail}", file=sys.stderr)
        return report
    except Failure as e:
        report.verdict = "FAIL"
        report.exit_code = 1
        report.failure = {"code": e.code, "detail": e.detail}
        print(f"FAIL {e.code} {e.detail}", file=sys.stderr)
        return report
    except Exception as e:
        # An unexpected exception is still a run whose partial output (rows,
        # logs, stdout) must survive; recording it as an error report keeps the
        # finally clause's retention reachable and lets --json be written.
        report.verdict = "ERROR"
        report.exit_code = 2
        report.failure = {
            "code": "RG_CT_UNEXPECTED",
            "detail": f"{type(e).__name__}: {e}",
        }
        print(f"ERROR RG_CT_UNEXPECTED {type(e).__name__}: {e}", file=sys.stderr)
        return report
    finally:
        report.finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # Retain whenever a subject was attempted (report.rows is appended to
        # before each run), not only on a completed measurement.  An early
        # refusal before any attempt still produces no rows and does not consume
        # the identity, so a corrected retry at the same identity is possible.
        if retain is not None and report.rows:
            dest, identity = retain
            try:
                retain_records(dest, identity, report.rows, table, report)
            except Refusal as e:
                report.verdict = "REFUSED"
                report.exit_code = 2
                report.refusal = {"code": e.code, "detail": e.detail}
                print(f"REFUSED {e.code} {e.detail}", file=sys.stderr)
            except OSError as e:
                report.verdict = "REFUSED"
                report.exit_code = 2
                report.refusal = {
                    "code": "RG_CT_RETAIN_FAILED",
                    "detail": f"could not persist raw output to {dest}: {e}",
                }
                print(f"REFUSED RG_CT_RETAIN_FAILED {e}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ct_release_gate.py",
        description=(
            "Fail-closed ctgrind release gate for an already-built "
            "libcrypto/libssl pair.  Supply every digest; there is no implicit "
            "current build."
        ),
    )
    p.add_argument("--libcrypto", required=True,
                   help="path to the built libcrypto.so.3")
    p.add_argument("--libcrypto-sha256", required=True,
                   help="SHA-256 the gate must find on --libcrypto")
    p.add_argument("--libssl", required=True,
                   help="path to the built libssl.so.3 of the same release")
    p.add_argument("--libssl-sha256", required=True,
                   help="SHA-256 the gate must find on --libssl")
    p.add_argument("--canary-dso", required=True,
                   help="memory-borne canary DSO (build_canary.sh ... memory)")
    p.add_argument("--canary-sha256", required=True,
                   help="SHA-256 the gate must find on --canary-dso")
    p.add_argument("--rsa-key", default=None,
                   help="RSA DER fixture (default: courts/phase18/timing/fixtures/rsa2048.der)")
    p.add_argument("--include", default=None,
                   help="OpenSSL include directory (default: artifacts/phase2/install/include)")
    p.add_argument("--workdir", default=None,
                   help="directory for logs and instrument binaries")
    p.add_argument("--timeout", type=int, default=900,
                   help="per-valgrind-run timeout in seconds (default: 900)")
    p.add_argument("--json", default=None,
                   help="write the machine-readable report to this path")
    p.add_argument("--retain-root", default=None,
                   help="durable root for the raw-output records "
                        f"(default: {DEFAULT_RETAIN_ROOT})")
    p.add_argument("--no-retain", action="store_true",
                   help="do not persist raw output (ad-hoc runs only)")
    p.add_argument("--source-commit", default=None,
                   help="build source commit to record in IDENTITY.txt "
                        "(default: git HEAD)")
    p.add_argument("--src-fingerprint", default=None,
                   help="build src fingerprint to record in IDENTITY.txt "
                        "(default: computed from the current src/)")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    report = run(args)
    if args.json:
        Path(args.json).write_text(json.dumps(report.as_dict(), indent=2) + "\n")
    return report.exit_code if report.exit_code is not None else 2


if __name__ == "__main__":
    sys.exit(main())
