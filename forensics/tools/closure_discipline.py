#!/usr/bin/env python3
"""Closure discipline for the safe-c33 consumer closures (ETP-T10).

The consumer-closure engine (`forensics/tools/consumer_closure.py`) measures a
reachable set and records, per indirect site, the targets it drops.  A closure
is only as strong as the omissions it admits, so this module audits the
omissions the engine records and the opaque operations it cannot see into:

* every omitted edge (a dropped target, an excluded production operation, an
  excluded enrolment row, an analysis limit) must carry an *independently
  checkable exclusion argument*: the edge named, the reason it cannot affect
  the claim, and a procedure a third party can run against tracked artefacts
  and the recorded candidate identity;
* every opaque external operation (an external provider call, a dispatch
  through an ABI contract, a dynamic name lookup, a call into a shared object
  the analysis does not model) must carry a *scoped contract*: what it is
  assumed to do, the scope of the assumption, and what would falsify it;
* an aggregate that reports a pass while containing a blocked row is refused.

The exclusion bar (five requirements)
------------------------------------
``edge_identity``
    the exact omitted edge is named: a consumer import, a symbol, an indirect
    site plus the dropped target, or a ``file:line:kind`` operation identity.
    A count is not an identity.
``reason``
    the argument states why the omission cannot affect the claim.
``procedure``
    a reproducible check a third party can run.  "Would be checked" is not a
    procedure.
``identity_binding``
    the check is bound to the candidate identity the closure claims (DSO
    digests, source commit, inventory identity), so it cannot be satisfied by
    a different build.
``checkable_result``
    the check's inputs are present in the tracked tree at the recorded
    identity, so the procedure can actually be run (an unavailable input makes
    the argument an assertion), and the receipt records the observed result.

A row missing any requirement fails the bar.  The output is the *count* of
rows that fail; no row is dropped to make a closure look complete.

Embedded sample bound (A0-F01)
------------------------------
A per-site residual list shorter than the population it is drawn from is a
sample, not a census.  ``precision.residual_sites_bound`` must state the sample
size, the population size and the selection rule that produced the sample; a
record carrying the shorter list without that block is refused with
``CD_RESIDUAL_SAMPLE_UNBOUNDED``.  Declaring the bound does not close the omitted
members: the failing row for the unrecorded remainder still fires.

Streamed population (G12/G13)
-----------------------------
The exclusion verdict is adjudicated over the *population*, not the bounded
prefix.  ``streamed_residual_population`` streams the digest-checked residual
shards and classifies every record as ``pass`` (an ABI-contract bound),
``explicitly_scoped`` (an enumerated closed target set, or a declared
non-claim observed on the candidate) or ``fail`` (no bound).  Only counters and
at most 20 example ids per category are retained.  The result is readable
population-wide only when ``passing + failing + scoped == population`` and the
shard digests chain to the recorded root; ``no_failing_exclusions`` requires
``exclusion_population = "streamed-population"``, the invariant, and zero
failing sites.  When the shards are absent the embedded prefix is used as
``embedded-sample`` with ``population_wide: false``; a zero-failure sample is
never a population-wide pass.

Declared non-claims
-------------------
A limitation that is *provably* outside the claim may be declared a non-claim
instead of counted as a failed exclusion.  The declaration must carry a
``claim_impact`` (what it does and does not assert about the claim) and a
``falsifier`` (the evidence that would overturn it).  A declaration missing
either is refused and the row it names stays failing: marking a row non-claim is
never, by itself, a way to remove it.  The emitted non-claims are listed in
``receipt.verdict.declared_non_claims`` and named in ``receipt.verdict.reason``.

The registry is closed: only ``LIMIT-0003`` (the residual may-bound) and
``RESID-0114`` (the application-supplied ``OsslStoreLoader::closefn`` boundary)
are declared.  The inlining limit, the analysis-input-completeness limit and the
coverage truncation are closable only by real work and are not declared.

Aggregation rule
----------------
A summary may not be stronger than its members.  An aggregate document that
reports an overall pass while containing a blocked, unresolved or
not-established row is refused with ``CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW``.
The refusal does not edit the aggregate; it records that the aggregate cannot
be cited as a pass.

Usage
-----
    python3 forensics/tools/closure_discipline.py audit --receipt PATH
    python3 forensics/tools/closure_discipline.py aggregate --name NAME
    python3 forensics/tools/closure_discipline.py emit
    python3 forensics/tools/closure_discipline.py check
    python3 forensics/tools/closure_discipline.py --self-test

Exit status: 0 when the requested check passed, 1 when a refusal fired, 2 for
a usage error.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import finding_identity

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = Path(__file__).resolve().parent

EXCLUSIONS_SCHEMA = "openssl-rs/etp-t10/exclusions/1"
OPAQUE_SCHEMA = "openssl-rs/etp-t10/opaque-operations/1"
AGGREGATES_SCHEMA = "openssl-rs/etp-t10/aggregates/1"

EVIDENCE_DIR = REPO_ROOT / "evidence" / "etp-t10"

# Section 1a: the five requirements an exclusion argument must satisfy.
BAR_REQUIREMENTS = {
    "edge_identity": "the exact omitted edge is named, not only a count",
    "reason": "the argument states why the omission cannot affect the claim",
    "procedure": "a reproducible procedure a third party can run is named",
    "identity_binding": "the procedure is bound to the recorded candidate identity",
    "checkable_result": (
        "the procedure's inputs are present at the recorded identity and the "
        "receipt records the observed result"
    ),
}

# Section 1b: a scoped contract must state three things.
CONTRACT_REQUIREMENTS = {
    "assumption": "what the operation is assumed to do",
    "scope": "the scope of the assumption",
    "falsifier": "what would falsify it",
}

CATEGORY_PRODUCTION = "production-operation-exclusions"
CATEGORY_ENROLMENT = "documented-enrolment-exclusions"
CATEGORY_TARGET_DROP = "indirect-target-drops"
CATEGORY_RESIDUAL = "unresolved-indirect-sites"
CATEGORY_ANALYSIS = "analysis-limit-omissions"
EXCLUSION_CATEGORIES = (
    CATEGORY_PRODUCTION,
    CATEGORY_ENROLMENT,
    CATEGORY_TARGET_DROP,
    CATEGORY_RESIDUAL,
    CATEGORY_ANALYSIS,
)

CLOSED_TARGET_SET_PREFIX = "CLOSED_TARGET_SET_"
ABI_CONTRACT_PREFIX = "ABI_CONTRACT_"

# --------------------------------------------------------------------------- #
# residual-slot contracts
# --------------------------------------------------------------------------- #
#
# A ``materialised`` / ``reg-top`` residual is a call through a register whose
# definition the resolver could not bound.  For a small, enumerated set of
# slots the definition is nonetheless mechanical: the call register is loaded
# from a named slot, that slot has a single named writer, and the value the
# writer installs is a symbol whose identity is observable in the candidate
# DSO's export table.  Each entry below is a *slot contract*: it names the
# slot, its symbol, the writer and its source site, the documented interface,
# and the exact target set the interface is allowed to resolve to.
#
# An entry is not a class label.  It is checked against the candidate DSO at
# the recorded identity: the reader must load this slot, every store to the
# slot must be an instance of the named writer's store pattern (the compiler
# inlines the small resolve helper into its callers), and the export table must
# show exactly the declared target set.  Any of those checks failing leaves the
# row failing.

SLOT_CONTRACTS = {
    0x90DA88: {
        "id": "abi-contract:slot:OBJ_NID2SN",
        "slot": 0x90DA88,
        "symbol": "runtime::dso_shared::OBJ_NID2SN",
        "slot_symbol_re": r"runtime10dso_shared10OBJ_NID2SN",
        "writer": "shared_obj_nid2sn",
        "writer_source": "src/runtime/dso_shared.rs:1367",
        "resolve_helper": "resolve_shared_symbol",
        "interface": "OBJ_nid2sn",
        "targets": frozenset({"OBJ_nid2sn@@OPENSSL_3.0.0"}),
        "null_means_local_body": True,
        "assumption": (
            "the slot is a lazily resolved sibling export pointer; its writer "
            "stores either the exported OBJ_nid2sn or null"),
        "scope": (
            "one reader load of this slot into the indirect call register, every "
            "store attributable to the named writer's inlined resolve, and the "
            "candidate DSO's exported OBJ_nid2sn"),
        "falsifier": (
            "a store not attributable to the named writer, a null/absent export "
            "where null is not the documented local-body case, or a target "
            "outside the declared set"),
    },
    0x90DD60: {
        # Contract A -- the user-installable allocator free hook.  Unlike
        # Contract B this is NOT a closed target set: the target is whatever
        # hook CRYPTO_set_mem_functions installed, or runtime::mem::default_free
        # when no hook is registered.  No enumeration of targets is possible or
        # claimed; the checkable obligation is the slot load, the materialised
        # default_free fallback, and a single attributable writer.
        "kind": "hook",
        "id": "abi-contract:slot:FREE_FN",
        "slot": 0x90DD60,
        "symbol": "runtime::mem::FREE_FN",
        "slot_symbol_re": r"runtime3mem7FREE_FN",
        "writer": "CRYPTO_set_mem_functions",
        "writer_source": "src/runtime/mem.rs:1238",
        "writer_inline_pattern": r"cmov[a-z]+\s+%",
        "fallback": "default_free",
        "fallback_source": "runtime::mem::default_free (src/runtime/mem.rs:490)",
        "interface": (
            "free-function hook void (*)(void *ptr, const char *file, int line), "
            "installed by CRYPTO_set_mem_functions"),
        "target_set": (
            "open: the registered hook, or runtime::mem::default_free when the "
            "slot holds null; no target enumeration is possible or claimed"),
        "assumption": (
            "the slot is the CRYPTO_set_mem_functions free hook; every reader "
            "selects the loaded hook when non-null and materialised "
            "default_free when null; its only writer is CRYPTO_set_mem_functions"),
        "scope": (
            "one reader load of this slot reconciled against the cmov/branch "
            "fallback whose alternative arm is default_free, every store to the "
            "slot attributable to the named writer or an inlined copy of it, and "
            "the documented CRYPTO_set_mem_functions free-hook interface"),
        "falsifier": (
            "a reader whose reaching definition is not the slot load, a fallback "
            "that is not default_free, a store not attributable to the writer, or "
            "more than one writer function"),
    },
}

# --------------------------------------------------------------------------- #
# residual struct-field dispatch contracts
# --------------------------------------------------------------------------- #
#
# A ``materialised`` / ``reg-top`` residual can also be a call whose target is
# loaded from a *struct field* (``mov 0xb8(%r14),%rax``) rather than a named
# BSS slot.  The field has no stable address, so it cannot join
# ``SLOT_CONTRACTS``; it is identified by its offset in a named struct.  A field
# is admitted only when it is a documented dispatch pointer whose installer set
# is closed: exactly one writer, drawn from an enumerated dispatch table whose
# close entry resolves, in the candidate DSO, to a single concrete function.
#
# This is deliberately narrower than the sibling-slot contract.  A field that
# stores an arbitrary application-supplied callback (the legacy
# ``OSS_STORE_LOADER_set_close`` slot) has no in-image target to enumerate, so
# it is recorded in ``FIELD_CONTRACT_REFUSALS`` and left failing rather than
# relabelled as bounded.

FIELD_CONTRACTS = {
    # ``OsslStoreLoader::p_close`` -- ``src/store/mod.rs:290``.  On x86-64 the
    # ``#[repr(C)]`` layout places it at offset 0xb8; the reader in
    # ``OSSL_STORE_open_ex`` (the inlined ``ossl_store_close_it``) loads it into
    # the indirect call register and calls it for a fetched provider loader.
    0xB8: {
        "kind": "struct-field-dispatch",
        "id": "abi-contract:field:OsslStoreLoader.p_close",
        "struct": "OsslStoreLoader",
        "field": "p_close",
        "offset": 0xB8,
        "reader_function_suffixes": ("STORE_open_ex", "store_open_ex"),
        "writer": "loader_from_algorithm",
        "writer_inlined_into": "construct_loader",
        "writer_source": "src/store/store_meth.rs:401",
        "interface": "OSSL_FUNC_store_close_fn (OSSL_FUNC_STORE_CLOSE = 7)",
        "dispatch_id": 7,
        "dispatch_table_suffix": "file_store_functions",
        "algorithm_table_suffixes": ("DEFLT_STORES", "BASE_STORES"),
        "target_parts": ("file_store", "file_close"),
        "target": "openssl_rs::provider::file_store::file_close",
        "assumption": (
            "offset 0xb8 of OsslStoreLoader is the provider store close dispatch "
            "pointer; its only writer is loader_from_algorithm, which installs the "
            "provider's OSSL_FUNC_STORE_CLOSE dispatch entry, and the candidate's "
            "store providers publish one dispatch table whose close entry is "
            "file_close"),
        "scope": (
            "the single reader load in OSSL_STORE_open_ex reaching the indirect "
            "call register; every store to offset 0xb8 attributable to the named "
            "writer; the candidate's OSSL_OP_STORE algorithm tables DEFLT_STORES "
            "and BASE_STORES and the one ossl_file_store_functions dispatch table "
            "they reference; a provider loaded from outside the candidate DSO is "
            "outside this scope"),
        "falsifier": (
            "a reader in another function, a store to offset 0xb8 not attributable "
            "to the named writer, an in-candidate OSSL_OP_STORE algorithm table "
            "naming a different dispatch table, a dispatch table whose "
            "OSSL_FUNC_STORE_CLOSE entry is not file_close, or a target outside "
            "the declared set"),
    },
    # ``ConfModule::init`` -- ``src/runtime/confmod/mod.rs:214-232``.  On
    # x86-64 the ``#[repr(C)]`` layout places it at offset 0x10; the reader in
    # ``CONF_modules_load`` (mod.rs:1115) loads it and calls it for each module.
    # The target set is open (an application registers a callback through
    # ``CONF_module_add`` or a DSO exports ``OPENSSL_init``), so this is an
    # external ABI contract: the checkable obligation is the reader/field and
    # the documented installer's store, never a target enumeration.
    0x10: {
        "kind": "conf-module",
        "id": "abi-contract:field:ConfModule.init",
        "struct": "ConfModule",
        "field": "init",
        "offset": 0x10,
        "reader_function_suffixes": ("CONF_modules_load",),
        "installer_symbol_suffixes": ("module_add", "CONF_module_add"),
        "interface": (
            "conf_init_func *init, registered by CONF_module_add or bound from a "
            "loaded DSO's OPENSSL_init"),
        "writer": "module_add",
        "writer_source": "src/runtime/confmod/mod.rs:854",
        "target_set": (
            "open: the module init callback registered by CONF_module_add or held "
            "by a loaded DSO's OPENSSL_init; no target enumeration is possible or "
            "claimed"),
        "assumption": (
            "offset 0x10 of ConfModule is the module init callback; its only "
            "writer is module_add, which stores its ifunc parameter at that "
            "offset, and the only in-image reader is CONF_modules_load"),
        "scope": (
            "one reader load in CONF_modules_load reaching the indirect call "
            "register; a store to offset 0x10 in the named installer function; "
            "the documented CONF_module_add / OPENSSL_init registration seam"),
        "falsifier": (
            "a reader in another function, no store to offset 0x10 by the named "
            "installer, or a second installer writer"),
    },
    # ``ConfModule::finish`` -- mod.rs:214-232, offset 0x18; read and called by
    # ``CONF_modules_load`` (mod.rs:1122) on the error/cleanup paths.
    0x18: {
        "kind": "conf-module",
        "id": "abi-contract:field:ConfModule.finish",
        "struct": "ConfModule",
        "field": "finish",
        "offset": 0x18,
        "reader_function_suffixes": ("CONF_modules_load",),
        "installer_symbol_suffixes": ("module_add", "CONF_module_add"),
        "interface": (
            "conf_finish_func *finish, registered by CONF_module_add or bound from "
            "a loaded DSO's OPENSSL_finish"),
        "writer": "module_add",
        "writer_source": "src/runtime/confmod/mod.rs:854",
        "target_set": (
            "open: the module finish callback registered by CONF_module_add or "
            "held by a loaded DSO's OPENSSL_finish; no target enumeration is "
            "possible or claimed"),
        "assumption": (
            "offset 0x18 of ConfModule is the module finish callback; its only "
            "writer is module_add, which stores its ffunc parameter at that "
            "offset, and the only in-image reader is CONF_modules_load"),
        "scope": (
            "one reader load in CONF_modules_load reaching the indirect call "
            "register; a store to offset 0x18 in the named installer function; "
            "the documented CONF_module_add / OPENSSL_finish registration seam"),
        "falsifier": (
            "a reader in another function, no store to offset 0x18 by the named "
            "installer, or a second installer writer"),
    },
}

# --------------------------------------------------------------------------- #
# in-image provider method-slot contracts (memory-operand dispatch)
# --------------------------------------------------------------------------- #
#
# A ``base-slot-partial`` residual can be a ``call *disp(%base)`` whose base is
# a pointer to an in-image, link-time-constant provider method table (the
# provider's ``ProvCipherHw`` or ``keymgmt`` descriptor), not a register the
# resolver can bound.  The table and its slot are image facts: the symbol is in
# the candidate's own symbol table, and the pointer stored at the slot is an
# in-image function start.  The target set is therefore *closed* and can be
# enumerated from the image -- no pinned call displacement beyond the declared
# slot, and no class widening: an unregistered reader function, a different
# displacement, an absent/double table, or a slot that is not an in-image
# function start all fail closed.
PROVIDER_METHOD_SLOT_CONTRACTS = (
    {
        "id": "abi-contract:provider-method-slot:CHACHA20_HW.cipher",
        "kind": "provider-method-slot",
        "struct": "ProvCipherHwChacha20",
        "field": "cipher",
        "offset": 0x8,
        "reader_function_suffixes": ("chacha20_poly1305_aead_cipher",),
        "table_symbol_suffixes": ("CHACHA20_HW",),
        "target_symbol_parts": ("provider6cipher", "chacha20_cipher"),
        "interface": (
            "ProvCipherHw.cipher, the chacha20 block-cipher implementation "
            "(src/provider/cipher.rs:15287 ProvCipherHwChacha20, :15484 "
            "CHACHA20_HW, :16698 call)"),
        "assumption": (
            "the chacha dispatch reads offset 0x8 of the in-image CHACHA20_HW "
            "table and calls the chacha20_cipher entry"),
        "scope": (
            "the one reader load in chacha20_poly1305_aead_cipher; the single "
            "CHACHA20_HW table in the candidate image; its cipher entry"),
        "falsifier": (
            "a reader in another function, a different displacement, an absent or "
            "duplicated CHACHA20_HW table, or a slot that is not the in-image "
            "chacha20_cipher function start"),
    },
    {
        "id": "abi-contract:provider-method-slot:MSBLOB_DESC.read_private_key",
        "kind": "provider-method-slot",
        "struct": "Msblob2KeyDesc",
        "field": "read_private_key",
        "offset": 0x18,
        "reader_function_suffixes": ("msblob2key_decode",),
        "table_symbol_suffixes": ("MSTYPE2DSA_DESC", "MSTYPE2RSA_DESC"),
        "target_symbol_parts": ("decode_msblob2key", "decode_void"),
        "interface": (
            "Msblob2KeyDesc.read_private_key, the key-body reader "
            "(src/provider/decode_msblob2key.rs:81, table literal :499, call "
            ":316)"),
        "assumption": (
            "the msblob decode reads offset 0x18 of the in-image "
            "MSTYPE2DSA_DESC / MSTYPE2RSA_DESC descriptor tables and calls the "
            "dsa_decode_void / rsa_decode_void entry"),
        "scope": (
            "the one reader load in msblob2key_decode; the single in-image "
            "MSTYPE2DSA_DESC and MSTYPE2RSA_DESC descriptors; their "
            "read_private_key entries"),
        "falsifier": (
            "a reader in another function, a different displacement, an absent or "
            "duplicated descriptor table, or a slot that is not the in-image "
            "dsa_decode_void / rsa_decode_void function start"),
    },
)

# Fields deliberately left without a contract.  The reason is the honest one:
# the value is an arbitrary application callback with no in-image target to
# enumerate, so any contract here would be a relabel.
FIELD_CONTRACT_REFUSALS = {
    # ``OsslStoreLoader::closefn`` -- the legacy ``OSSL_STORE_close_fn`` slot at
    # offset 0x50.  Its only writer is the public ``OSS_STORE_LOADER_set_close``
    # setter, which stores its caller's function pointer verbatim.  The crate
    # itself never installs a legacy loader, so the candidate DSO contains no
    # in-image value and the target set is open to any application.
    0x50: {
        "struct": "OsslStoreLoader",
        "field": "closefn",
        "writer": "OSS_STORE_LOADER_set_close",
        "writer_source": "src/store/store_register.rs:452",
        "reason": (
            "the legacy close callback is written only by the public "
            "OSS_STORE_LOADER_set_close setter, which stores an arbitrary "
            "application-supplied function pointer; the candidate DSO installs no "
            "in-image value and enumerates no target, so the target set is open "
            "and a contract would be a relabel"),
    },
}

# --------------------------------------------------------------------------- #
# declared non-claims
# --------------------------------------------------------------------------- #
#
# A declared non-claim is a limitation the closure records as *not* part of the
# claim, rather than as a failed exclusion.  It is admissible only when the
# declaration states what the limitation is, what it does and does not assert
# about the claim (``claim_impact``), and what evidence would overturn it
# (``falsifier``).  A declaration missing either statement is refused and the
# row it names stays failing: marking a row "non-claim" is not a way to remove
# it from the accounting.
#
# A declaration is a *named limitation*, never a pass.  ``material_limit``
# records whether the limitation narrows the claim enough that a
# ``SAFE_COMPATIBLE`` graduation may not be issued while it stands.  Both
# registry entries below are outside the claim rather than narrowing it: the
# may-bound over-approximates (it cannot hide a reachable target) and the
# application-supplied callback is an identified external boundary the claim
# does not purport to close.  A future declaration that *does* narrow the claim
# must set ``material_limit`` true, and then ``no_failing_exclusions`` stays
# false even with zero failing rows.
#
# The registry is deliberately closed.  Only a limitation that is *provably*
# outside the claim is declared here.  The inlining limit (LIMIT-0001), the
# analysis-input-completeness limit (LIMIT-0004) and the coverage truncation
# (COV-0001) are closable only by real work and are not declared.

DECLARED_NON_CLAIM_REQUIRED = ("id", "statement", "claim_impact", "falsifier")

DECLARED_NON_CLAIMS = (
    {
        "id": "LIMIT-0003",
        "selector": {"kind": "analysis", "limit_kind": "residual-may-bound"},
        "statement": (
            "the residual bound is a may-bound, not a completeness proof"),
        "claim_impact": (
            "an over-approximation admits more targets and cannot remove a "
            "reachable one, so it cannot hide reachable code"),
        "falsifier": (
            "a reachable function found with no materialised-address source "
            "admitted by the bound."),
        "material_limit": False,
    },
    {
        "id": "RESID-0114",
        "selector": {"kind": "residual", "field": "closefn"},
        "statement": (
            "OsslStoreLoader::closefn is an application-supplied callback, "
            "written only by OSS_STORE_LOADER_set_close"),
        "claim_impact": (
            "the callback is an external trust boundary supplied by the "
            "application through the public `OSS_STORE_LOADER_set_close`; the "
            "claim asserts the boundary is identified and documented, not that "
            "its target set is closed"),
        "falsifier": (
            "an in-image writer of offset 0x50 that the analysis missed."),
        "material_limit": False,
    },
)

_SLOT_GRAPH_CACHE: dict[tuple[str, str], object] = {}
_SLOT_DSO_DIGEST_CACHE: dict[str, str | None] = {}

DISPOSITION_ARGUMENT = "ARGUMENT"
DISPOSITION_ASSERTION = "ASSERTION"
DISPOSITION_ADMITTED = "ADMITTED_LIMITATION"
DISPOSITION_NON_CLAIM = "NON_CLAIM"


class ClosureDisciplineError(RuntimeError):
    """The failing-row accounting invariant did not hold; refuse the report."""

# Section 1c: states an aggregate row may carry.
BLOCKED_STATES = frozenset({
    "BLOCKED",
    "UNKNOWN",
    "NOT_ESTABLISHED",
    "NOT ESTABLISHED",
    "NOT_GRADUATED",
    "NOT RUN",
    "NOT_RUN",
    "REFUSED",
    "CONTRADICTED",
    "FAIL",
    "FAILED",
    "WITHDRAWN",
    "PARTIAL",
})
PASS_STATES = frozenset({
    "PASS",
    "ACCEPTED",
    "SAFE_COMPATIBLE",
    "ESTABLISHED",
    "DISCHARGED",
})

OPENSYM = re.compile(r"^(?:libcrypto|libssl)\.so(?:\.\d+)*$")

# The three exports the closure engine's ABI_CONTRACT_DSO_EXPORT contract names.
_DSO_EXPORT_CONTRACT_NAMES = (
    "ERR_get_state",
    "CRYPTO_malloc",
    "CRYPTO_realloc",
)

_blob_cache: dict[tuple[str, str, str], str | None] = {}
_file_cache: dict[tuple[str, str], str | None] = {}


# --------------------------------------------------------------------------- #
# identities
# --------------------------------------------------------------------------- #

def _git(args, repo: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-c", "core.fsmonitor=false",
         "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def sha256_bytes(data: bytes) -> str:
    return finding_identity.digest_bytes(data)


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return finding_identity.digest_file(path)


def blob_sha256(commit: str | None, rel_path: str, repo: Path) -> str | None:
    """The Git blob digest at ``commit``; ``None`` when absent or no commit."""
    if not commit:
        return None
    key = (str(repo), commit, rel_path)
    if key in _blob_cache:
        return _blob_cache[key]
    result = _git(["cat-file", "blob", f"{commit}:{rel_path}"], repo)
    value = sha256_bytes(result.stdout) if result.returncode == 0 else None
    _blob_cache[key] = value
    return value


def blob_exists(commit: str | None, rel_path: str, repo: Path) -> bool:
    return blob_sha256(commit, rel_path, repo) is not None


def identity_sha256(rel_path: str, commit: str | None, repo: Path) -> str | None:
    """Digest at ``commit`` when one is given, else from the worktree."""
    if commit:
        return blob_sha256(commit, rel_path, repo)
    key = (str(repo), rel_path)
    if key not in _file_cache:
        _file_cache[key] = file_sha256(repo / rel_path)
    return _file_cache[key]


def _input_present(rel_path: str, commit: str | None, repo: Path) -> bool:
    if commit:
        return blob_sha256(commit, rel_path, repo) is not None
    return (repo / rel_path).is_file()


# --------------------------------------------------------------------------- #
# the closure engine's contract registry
# --------------------------------------------------------------------------- #

def _closure_engine():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    import consumer_closure  # noqa: E402  (deliberate lazy import)
    return consumer_closure


def abi_contracts() -> dict:
    return _closure_engine().ABI_CONTRACTS


def abi_contract_classes() -> frozenset:
    return _closure_engine().ABI_CONTRACT_CLASSES


# --------------------------------------------------------------------------- #
# exclusion rows
# --------------------------------------------------------------------------- #

def _row_id(prefix: str, ordinal: int) -> str:
    return f"{prefix}-{ordinal:04d}"


def _evaluate_bar(edge, reason, check) -> dict:
    missing: list[str] = []
    if not edge:
        missing.append("edge_identity")
    if not reason:
        missing.append("reason")
    if not isinstance(check, dict) or not check.get("procedure"):
        missing.append("procedure")
    else:
        if not check.get("candidate_identity"):
            missing.append("identity_binding")
        if check.get("available") is not True:
            missing.append("checkable_result")
    if not isinstance(check, dict) or check.get("result") is None:
        if "checkable_result" not in missing:
            missing.append("checkable_result")
    if not missing:
        disposition = DISPOSITION_ARGUMENT
    elif edge is None and check is None and not reason:
        # No edge, no reason and no check: a global limitation that offers no
        # exclusion argument at all.  It is recorded as admitted, never as a
        # passing exclusion.  A row that offers a reason but no checkable
        # procedure is an assertion, not a limitation.
        disposition = DISPOSITION_ADMITTED
    else:
        disposition = DISPOSITION_ASSERTION
    return {
        "passes": not missing,
        "missing": sorted(set(missing)),
        "disposition": disposition,
    }


def _check_record(procedure, inputs, candidate_identity, absent) -> dict:
    present = not absent
    return {
        "procedure": procedure,
        "inputs": inputs,
        "candidate_identity": candidate_identity,
        "available": present,
        "absent_inputs": sorted(absent),
        "result": {
            "decision": "excluded",
            "recorded_in": None,
        } if present else None,
    }


def _candidate_identity(receipt: dict) -> dict:
    cand = receipt.get("candidate_identity") or {}
    src = receipt.get("source_identity") or {}
    return {
        "install_prefix": cand.get("install_prefix"),
        "libcrypto_so_3_sha256": cand.get("libcrypto_so_3_sha256"),
        "libssl_so_3_sha256": cand.get("libssl_so_3_sha256"),
        "source_head": src.get("span_source_commit") or src.get("repository_head"),
        "inventory_path": src.get("inventory_path"),
    }


def _install_status(receipt: dict, commit, repo: Path) -> dict:
    """Whether the recorded candidate DSO bytes are available at ``commit``.

    The check is a digest match against the recorded path.  A tracked path whose
    bytes are a *different* candidate is not the recorded identity and does not
    make the procedure runnable.
    """
    cand = receipt.get("candidate_identity") or {}
    prefix = cand.get("install_prefix") or ""
    checks = []
    for name, key in (("libcrypto.so.3", "libcrypto_so_3_sha256"),
                      ("libssl.so.3", "libssl_so_3_sha256")):
        expected = cand.get(key)
        if not expected:
            continue
        rel = f"{prefix}/lib/{name}"
        observed = identity_sha256(rel, commit, repo)
        checks.append({
            "path": rel,
            "expected_sha256": expected,
            "observed_sha256": observed,
            "match": observed == expected,
        })
    return {
        "available": bool(checks) and all(c["match"] for c in checks),
        "checks": checks,
    }


def _inventory_status(receipt: dict, commit, repo: Path) -> dict:
    src = receipt.get("source_identity") or {}
    rel = src.get("inventory_path") or ""
    return {
        "path": rel,
        "available": bool(rel) and _input_present(rel, commit, repo),
    }


def _tool_status(receipt: dict, commit, repo: Path) -> dict:
    src = receipt.get("source_identity") or {}
    commit_for_tool = src.get("span_source_commit")
    rel = "forensics/tools/consumer_closure.py"
    return {
        "path": rel,
        "bound_commit": commit_for_tool,
        "available": bool(commit_for_tool) and blob_exists(
            commit_for_tool, rel, repo),
    }


def _production_rows(receipt, consumer, commit, repo, identity, install) -> list:
    rows = []
    excluded = (receipt.get("closure_scope") or {}).get(
        "excluded_from_upper_bound") or []
    for ordinal, row in enumerate(excluded, 1):
        edge = {
            "kind": "production-operation",
            "identity": finding_identity.row_identity(
                row.get("file"), row.get("line"), row.get("kind")
            ).text,
            "file": row.get("file"),
            "line": row.get("line"),
            "operation_kind": row.get("kind"),
        }
        reason = row.get("reason") or ""
        procedure = (
            "recompute the reachable function set of the recorded candidate DSO "
            "with the recorded tool and the recorded inventory, and confirm that "
            "no function whose source is this file is in that set; the exclusion "
            "is admitted only under the same upper bound used for every obligation"
        )
        inputs = [
            f"{identity.get('install_prefix')}/lib/libcrypto.so.3",
            identity.get("inventory_path"),
            "forensics/tools/consumer_closure.py",
        ]
        absent = []
        if not install["available"]:
            absent.append(f"{identity.get('install_prefix')}/lib/libcrypto.so.3")
        if not identity.get("inventory_path"):
            absent.append("inventory")
        rows.append({
            "id": _row_id(f"EX-{consumer.upper()}-PROD", ordinal),
            "consumer": consumer,
            "category": CATEGORY_PRODUCTION,
            "edge": edge,
            "statement": "the production operation is outside the upper bound",
            "reason": reason,
            "check": _check_record(procedure, inputs, identity, absent),
            "source": f"closure_scope.excluded_from_upper_bound[{ordinal - 1}]",
        })
        rows[-1]["check"]["result"] = (
            {"decision": "excluded", "recorded_in": rows[-1]["source"]}
            if not absent else None)
    return rows


def _enrolment_rows(receipt, consumer, commit, repo, identity, inventory) -> list:
    rows = []
    excluded = (receipt.get("documented_enrollment") or {}).get(
        "excluded") or []
    src = receipt.get("source_identity") or {}
    span = src.get("span_source_commit")
    for ordinal, row in enumerate(excluded, 1):
        file = row.get("file")
        edge = {
            "kind": "documented-enrolment",
            "identity": finding_identity.row_identity(
                file, row.get("line"), row.get("kind")
            ).text,
            "file": file,
            "line": row.get("line"),
            "operation_kind": row.get("kind"),
        }
        reason = row.get("reason") or ""
        procedure = (
            "read the inventory at the recorded identity and confirm that no "
            "operation with this file, line and kind is enumerated; read the "
            "source blob at the recorded span commit and confirm the operation "
            "is absent there"
        )
        inputs = [identity.get("inventory_path"), f"{span}:{file}"]
        absent = []
        if not inventory["available"]:
            absent.append(identity.get("inventory_path") or "inventory")
        if not span or not blob_exists(span, file, repo):
            absent.append(f"{span}:{file}")
        rows.append({
            "id": _row_id(f"EX-{consumer.upper()}-ENROL", ordinal),
            "consumer": consumer,
            "category": CATEGORY_ENROLMENT,
            "edge": edge,
            "statement": "the documented operation is stale at this identity",
            "reason": reason,
            "check": _check_record(procedure, inputs, identity, absent),
            "source": f"documented_enrollment.excluded[{ordinal - 1}]",
        })
        rows[-1]["check"]["result"] = (
            {"decision": "excluded", "recorded_in": rows[-1]["source"]}
            if not absent else None)
    return rows


def _target_drop_rows(receipt, consumer, commit, repo, identity, install) -> list:
    rows = []
    sample = (receipt.get("edge_provenance") or {}).get("records_sample") or []
    declared = sum(
        ((receipt.get("edge_provenance") or {}).get("exclusion_reasons") or {})
        .values())
    ordinal = 0
    for record in sample:
        edge_id = record.get("edge_id") or "?"
        for drop in record.get("exclusions") or []:
            ordinal += 1
            target = drop.get("target")
            edge = {
                "kind": "indirect-target-drop",
                "identity": finding_identity.target_identity(edge_id, target).text,
                "edge_id": edge_id,
                "target": target,
                "drop_reason": drop.get("reason"),
            }
            procedure = (
                "recompute the site's reachable-caller contribution from the "
                "recorded candidate_source per-call-site witnesses against the "
                "candidate DSO, and confirm the excluded caller is not in the "
                "final upper bound; the validator recomputes the same mapping"
            )
            inputs = [
                f"{identity.get('install_prefix')}/lib/libcrypto.so.3",
                "forensics/tools/consumer_closure.py",
            ]
            absent = [] if install["available"] else [inputs[0]]
            rows.append({
                "id": _row_id(f"EX-{consumer.upper()}-DROP", ordinal),
                "consumer": consumer,
                "category": CATEGORY_TARGET_DROP,
                "edge": edge,
                "statement": "the target is not contributed by a reachable caller",
                "reason": drop.get("reason") or "",
                "check": _check_record(procedure, inputs, identity, absent),
                "source": f"edge_provenance.records_sample[edge_id={edge_id}]",
            })
            rows[-1]["check"]["result"] = (
                {"decision": "dropped", "recorded_in": rows[-1]["source"]}
                if not absent else None)
    if declared > len(rows):
        # The receipt declares more dropped targets than its sample records.
        # An unrecorded drop has no argument at all, so it is counted as a
        # failing row rather than left out of the population.
        rows.append({
            "id": _row_id(f"EX-{consumer.upper()}-DROP", len(rows) + 1),
            "consumer": consumer,
            "category": CATEGORY_TARGET_DROP,
            "edge": None,
            "statement": (
                f"{declared - len(rows)} declared target-drop(s) have no record "
                "in the receipt sample, so no exclusion argument exists for them"),
            "reason": "",
            "check": None,
            "source": (
                "edge_provenance.exclusion_reasons against "
                "edge_provenance.records_sample"),
        })
        rows[-1]["bar"] = _evaluate_bar(None, "", None)
        rows[-1]["bar"]["disposition"] = DISPOSITION_ASSERTION
    return rows, declared


def _analysis_limit_kind(text: str) -> str:
    lowered = text.lower()
    if "inlined callees have no out-of-line function node" in lowered:
        return "inlining"
    if "residual bound" in lowered and "may-bound" in lowered:
        return "residual-may-bound"
    if "analysis identity" in lowered and "not a proof of input completeness" in lowered:
        return "analysis-input-completeness"
    return "non-claim"


# --------------------------------------------------------------------------- #
# slot-contract observation
# --------------------------------------------------------------------------- #

def _library_digest(identity: dict, dso_name: str) -> str | None:
    """The recorded digest of ``dso_name`` in a candidate-identity record."""
    key = {
        "libcrypto.so.3": "libcrypto_so_3_sha256",
        "libssl.so.3": "libssl_so_3_sha256",
    }.get(Path(dso_name).name)
    return identity.get(key) if key else None


def _slot_dso_path(identity: dict, dso_name: str, repo: Path) -> Path | None:
    prefix = identity.get("install_prefix")
    if not prefix:
        return None
    path = Path(prefix)
    if not path.is_absolute():
        path = repo / path
    path = path / "lib" / Path(dso_name).name
    return path if path.is_file() else None


def _slot_dso_digest(path: Path) -> str | None:
    key = str(path)
    if key not in _SLOT_DSO_DIGEST_CACHE:
        _SLOT_DSO_DIGEST_CACHE[key] = file_sha256(path)
    return _SLOT_DSO_DIGEST_CACHE[key]


def _slot_graph(path: Path, digest: str):
    """The DSO graph for ``path``, reusing the closure engine's disassembly.

    ``DsoGraph`` writes the ``objdump -d`` text once and parses it into
    ``functions``; this module reads that same structure.  It never invokes a
    second disassembler.
    """
    key = (str(path), digest)
    if key not in _SLOT_GRAPH_CACHE:
        cc = _closure_engine()
        workdir = REPO_ROOT / "court" / "tmp" / "closure-discipline-slot-work"
        _SLOT_GRAPH_CACHE[key] = cc.DsoGraph(path, workdir)
    return _SLOT_GRAPH_CACHE[key]


def _function_insns(graph, start: int):
    index = getattr(graph, "_closure_slot_func_index", None)
    if index is None:
        index = {fstart: insns for fstart, insns in graph.functions}
        graph._closure_slot_func_index = index
    return index.get(start)


def _reg_family(reg: str) -> set[str]:
    reg = reg.lstrip("%").lower()
    families = {
        "rax": ("rax", "eax", "ax", "al"),
        "rbx": ("rbx", "ebx", "bx", "bl"),
        "rcx": ("rcx", "ecx", "cx", "cl"),
        "rdx": ("rdx", "edx", "dx", "dl"),
        "rsi": ("rsi", "esi", "si", "sil"),
        "rdi": ("rdi", "edi", "di", "dil"),
        "rbp": ("rbp", "ebp", "bp", "bpl"),
        "rsp": ("rsp", "esp", "sp", "spl"),
    }
    for long, aliases in families.items():
        if reg in aliases:
            return set(aliases)
    if re.fullmatch(r"r(?:[89]|1[0-5])", reg):
        return {reg, reg + "d", reg + "w", reg + "b"}
    return {reg}


def _split_operands(body: str) -> list[str]:
    """Top-level comma split (memory operands contain commas)."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            out.append(body[start:i].strip())
            start = i + 1
    tail = body[start:].strip()
    if tail:
        out.append(tail)
    return out


def _instruction_parts(text: str) -> tuple[str, list[str]]:
    body = text.split("#", 1)[0].strip()
    toks = body.split(None, 1)
    if not toks:
        return "", []
    return toks[0].lower(), _split_operands(toks[1]) if len(toks) > 1 else []


def _insn_comment_addr(text: str) -> int | None:
    m = re.search(r"#\s*(?:0x)?([0-9a-f]+)\b", text)
    return int(m.group(1), 16) if m else None


def _memory_operand(op: str) -> bool:
    op = op.strip()
    return "(" in op or re.fullmatch(r"0x[0-9a-f]+", op) is not None


def _is_store(text: str) -> bool:
    mn, ops = _instruction_parts(text)
    if not mn or not ops:
        return False
    if mn.startswith(("cmp", "test", "lea", "push", "call", "jmp", "ret",
                      "nop", "bt")):
        return False
    return _memory_operand(ops[-1])


def _writes_register(text: str, reg: str) -> bool:
    mn, ops = _instruction_parts(text)
    if not mn or not ops:
        return False
    if mn.startswith(("cmp", "test", "push", "call", "jmp", "ret", "nop")):
        return False
    dest = ops[-1].strip().lstrip("%").lower()
    return dest in _reg_family(reg)


def _as_address(value) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def _insn_comment_symbol(text: str) -> str | None:
    m = re.search(r"#\s*(?:0x)?[0-9a-f]+\s*<([^>]+)>", text)
    return m.group(1) if m else None


def _reg_of(op: str) -> str:
    return op.strip().lstrip("%").lower()


def _def_before(before, index, reg):
    """The last instruction before ``index`` that writes ``reg``.

    Returns ``(position, address, text)`` or ``None``.  The scan refuses at a
    call, jump or return so a definition is never attributed across control
    flow.
    """
    for pos in range(index - 1, -1, -1):
        addr, text = before[pos]
        mn, _ops = _instruction_parts(text)
        if mn.startswith(("call", "ret")) or mn.startswith("j"):
            return None
        if _writes_register(text, reg):
            return pos, addr, text
    return None


#: A call register may be copied before the call.  Follow a bounded chain of
#: ``mov reg,reg`` copies to the slot load or cmov; a longer chain fails closed.
_MAX_SLOT_COPY_CHAIN = 4


def _register_copy_source(text: str, reg: str) -> str | None:
    """The source register of a ``mov reg,reg`` copy into ``reg``, or ``None``.

    Only a register-to-register ``mov`` whose destination is ``reg`` is a copy.
    A memory load, an immediate and every other form return ``None`` so the
    caller can classify the instruction by its own shape.
    """
    mn, ops = _instruction_parts(text)
    if mn != "mov" or len(ops) < 2:
        return None
    src, dest = ops[0].strip(), ops[-1].strip()
    if _reg_of(dest) not in _reg_family(reg):
        return None
    if not src.startswith("%") or _memory_operand(src):
        return None
    return _reg_of(src)


def _ambiguous_same_block(before, pos: int, reg: str, nearest_text: str) -> bool:
    """Whether ``reg`` has a second same-block definition besides ``nearest``.

    ``_def_before`` returns the nearest writer, but a followed register copy
    makes a second writer visible.  A ``cmov``'s own operand materialisation
    (the slot load or the ``lea``) is the single earlier write permitted; any
    other, or a second such write, is two candidate definitions and the scan
    fails closed rather than picking one.  A control-flow boundary ends the
    block, matching :func:`_def_before`.
    """
    mn, _ops = _instruction_parts(nearest_text)
    allowed = 1 if mn.startswith("cmov") else 0
    earlier = 0
    for i in range(pos - 1, -1, -1):
        _addr, text = before[i]
        imn, _iops = _instruction_parts(text)
        if imn.startswith(("call", "ret")) or imn.startswith("j"):
            break
        if _writes_register(text, reg):
            earlier += 1
            if earlier > allowed:
                return True
    return False


#: Callee-saved registers survive a call, so a single prologue definition of
#: one of them can be attributed across intervening calls (the fallback hoist).
_CALLEE_SAVED = frozenset({"rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"})


def _callee_saved(reg: str) -> bool:
    return bool(_reg_family(reg) & _CALLEE_SAVED)


def _fallback_def_unique(before, index: int, reg: str):
    """The nearest ``lea`` defining ``reg`` before ``index``, or ``None``.

    Two compiled shapes put the ``default_free`` materialisation out of the
    ``cmov``'s basic block.  Either it is hoisted across a single unconditional
    jump (resolved by crossing that jump), or it is hoisted into the function
    prologue and survives a loop that redefines nothing (resolved as the unique
    prologue definition of a callee-saved register).  In both cases the scan is
    bounded: it stops at a conditional branch, an indirect jump, a call or a
    return, and it fails closed if the admissible window holds more than one
    definition.  A fallback that is not a ``lea`` is not a fallback.
    """
    crossed = 0
    window = []
    boundary = None
    for pos in range(index - 1, -1, -1):
        addr, text = before[pos]
        mn, ops = _instruction_parts(text)
        is_uncond = (mn in ("jmp", "jmpq")
                     and not (ops and ops[0].strip().startswith("*")))
        if mn.startswith(("call", "ret")) or (mn.startswith("j") and not is_uncond):
            boundary = pos
            break
        if is_uncond:
            crossed += 1
            if crossed > 1:
                boundary = pos
                break
            continue
        if _writes_register(text, reg):
            window.append((pos, addr, text))
    if len(window) > 1:
        return None
    if len(window) == 1:
        pos, addr, text = window[0]
        mn, _ops = _instruction_parts(text)
        return (pos, addr, text) if mn == "lea" else None
    # No definition in the window: accept a unique prologue definition of a
    # callee-saved register, which dominates the use across the loop.
    if boundary is None or not _callee_saved(reg):
        return None
    earlier = []
    for pos in range(boundary - 1, -1, -1):
        addr, text = before[pos]
        if _writes_register(text, reg):
            earlier.append((pos, addr, text))
    if len(earlier) != 1:
        return None
    pos, addr, text = earlier[0]
    mn, _ops = _instruction_parts(text)
    return (pos, addr, text) if mn == "lea" else None


def _fallback_def_reaching(graph, fstart, call_addr, reg):
    """The single ``lea`` that reaches the use of ``reg``, or ``None``.

    A sound complement to :func:`_fallback_def_unique`.  That linear heuristic
    counts every earlier write to a callee-saved register, so a register reused
    as scratch in an earlier loop defeats it even when the writes do not reach
    this use.  This resolves the definition through the closure engine's
    kill-aware reaching-definition analysis and accepts only a lone ``lea``.
    Two reaching definitions, a non-``lea`` definition, an entry definition, or
    an analysis that cannot answer all fail closed.
    """
    if graph is None or fstart is None or call_addr is None:
        return None
    if getattr(graph, "precision", None) is None:
        return None
    insns = getattr(graph.precision, "insns_by_func", {}).get(fstart)
    if not insns:
        return None
    try:
        idx = next(i for i, (a, _t) in enumerate(insns) if a == call_addr)
        cc = _closure_engine()
        defs = cc._reaching_defs(graph, fstart, idx, reg)
    except Exception:  # noqa: BLE001 -- an unobservable use fails closed
        return None
    if defs is None or len(defs) != 1:
        return None
    k = next(iter(defs))
    if not isinstance(k, int) or not 0 <= k < len(insns):
        return None
    addr, text = insns[k]
    mn, _ops = _instruction_parts(text)
    if mn != "lea":
        return None
    return (0, addr, text)


def _slot_load_through_copies(before, index: int, src: str,
                              call_reg: str, *, graph=None, fstart=None,
                              call_addr=None) -> dict | None:
    """Resolve ``call_reg`` through a bounded chain of ``mov reg,reg`` copies.

    ``index`` is the copy that writes the call register and ``src`` the
    register it copies from.  At most ``_MAX_SLOT_COPY_CHAIN`` copies
    (including that one) are followed; the chain must terminate at the
    registered-slot load or at the ``cmov`` of the slot load and the
    materialised ``default_free``.  A second definition of a followed register
    is ambiguous and fails closed.
    """
    copies = 1
    current = src
    pos = index
    seen = {call_reg}
    while copies <= _MAX_SLOT_COPY_CHAIN:
        found = _def_before(before, pos, current)
        if found is None:
            return None
        dpos, addr, text = found
        if _ambiguous_same_block(before, dpos, current, text):
            return None
        next_src = _register_copy_source(text, current)
        if next_src is not None:
            copies += 1
            if copies > _MAX_SLOT_COPY_CHAIN or next_src in seen:
                return None
            seen.add(current)
            current = next_src
            pos = dpos
            continue
        mn, ops = _instruction_parts(text)
        if mn == "mov" and len(ops) >= 2:
            info = _plain_slot_load(addr, text, current)
        elif mn.startswith("cmov") and len(ops) >= 2:
            info = _cmov_slot_load(before, dpos, ops, current,
                                   graph=graph, fstart=fstart,
                                   call_addr=call_addr)
        else:
            info = None
        if info is None:
            return None
        info["register"] = "%" + call_reg
        return info
    return None


def _plain_slot_load(addr: int, text: str, reg: str) -> dict | None:
    mn, ops = _instruction_parts(text)
    if mn != "mov" or len(ops) < 2:
        return None
    src, dest = ops[0].strip(), ops[-1].strip()
    if _reg_of(dest) not in _reg_family(reg):
        return None
    if not _memory_operand(src):
        return None
    slot = _insn_comment_addr(text)
    if slot is None:
        m2 = re.fullmatch(r"0x([0-9a-f]+)", src)
        if m2:
            slot = int(m2.group(1), 16)
    if slot is None:
        return None
    return {
        "slot": slot,
        "load_site": addr,
        "register": "%" + reg,
        "slot_symbol": _insn_comment_symbol(text),
        "fallback_site": None,
        "fallback_symbol": None,
        "shape": "load",
    }


def _cmov_slot_load(before, index: int, ops: list[str], reg: str, *,
                    graph=None, fstart=None, call_addr=None) -> dict | None:
    """A cmov-shaped load whose alternative arm is a materialised ``lea``.

    Two compiled shapes occur: the slot is loaded into the call register and a
    ``lea default_free`` is selected into the other operand, or the slot is
    loaded into a scratch register and the ``lea`` is selected into the call
    register.  Exactly one operand must resolve to a slot load and the other to
    a ``lea``; anything else fails closed.
    """
    src_reg, dest_reg = _reg_of(ops[0]), _reg_of(ops[-1])
    if dest_reg not in _reg_family(reg):
        return None
    slot_def = fallback_def = None
    slot_reg = fallback_reg = None
    for candidate in (src_reg, dest_reg):
        found = _def_before(before, index, candidate)
        if found is None:
            # The ``default_free`` ``lea`` is hoisted into the prologue (or
            # above an unconditional jump); resolve the register's unique
            # definition instead of following the intervening control flow.
            # The slot arm stays strict -- only the fallback is resolved this
            # way.
            found = _fallback_def_unique(before, index, candidate)
            if found is None and graph is not None:
                # The linear heuristic counts every earlier write, so a
                # callee-saved register reused as scratch in an earlier loop
                # defeats it.  Fall back to the engine's reaching-definition
                # analysis, which is kill-aware: it accepts only a single
                # ``lea`` that actually reaches the use.
                found = _fallback_def_reaching(
                    graph, fstart, call_addr, candidate)
            if found is None:
                continue
            if fallback_def is not None:
                return None
            fallback_def, fallback_reg = (found[1], found[2]), candidate
            continue
        _pos, addr, text = found
        mn, c_ops = _instruction_parts(text)
        if mn == "mov" and len(c_ops) >= 2 and _memory_operand(c_ops[0]):
            if slot_def is not None:
                return None
            slot_def, slot_reg = (addr, text), candidate
        elif mn == "lea" and len(c_ops) >= 2:
            if fallback_def is not None:
                return None
            fallback_def, fallback_reg = (addr, text), candidate
        else:
            return None
    if slot_def is None or fallback_def is None or slot_reg == fallback_reg:
        return None
    slot_info = _plain_slot_load(slot_def[0], slot_def[1], slot_reg)
    if slot_info is None:
        return None
    slot_info.update({
        "load_site": slot_def[0],
        "register": "%" + reg,
        "fallback_site": fallback_def[0],
        "fallback_symbol": _insn_comment_symbol(fallback_def[1]),
        "shape": "fallback",
    })
    return slot_info


def _slot_load(site: dict, graph) -> dict | None:
    """The registered-slot load reaching an indirect call, or ``None``.

    The scan is deliberately conservative.  It accepts a ``mov`` from a
    RIP-relative (or absolute) slot into the call register, or the ``cmov``
    form in which one operand is that load and the other is a materialised
    ``lea`` (Contract A's ``default_free`` fallback), or a bounded chain of
    ``mov reg,reg`` copies that reaches either.  It refuses as soon as any
    other instruction defines the call register, a call precedes the
    definition, or a followed register has two candidate definitions.  A
    refused scan leaves the residual row failing.
    """
    try:
        fstart = _as_address(site.get("function"))
        call_site = _as_address(site.get("call_site"))
    except (TypeError, ValueError):
        return None
    insns = _function_insns(graph, fstart)
    if not insns:
        return None
    call_text = next((text for addr, text in insns if addr == call_site), None)
    if call_text is None:
        call_text = site.get("text") or ""
    m = re.match(r"^(?:call|jmp)\w*\s+\*%([a-z0-9]+)", call_text.strip())
    if not m:
        return None
    reg = m.group(1)
    before = [i for i in insns if i[0] < call_site]
    for index in range(len(before) - 1, -1, -1):
        addr, text = before[index]
        mn, ops = _instruction_parts(text)
        if mn.startswith(("call", "jmp")):
            return None
        if not _writes_register(text, reg):
            continue
        if mn == "mov" and len(ops) >= 2:
            copy_src = _register_copy_source(text, reg)
            if copy_src is not None:
                return _slot_load_through_copies(
                    before, index, copy_src, reg, graph=graph, fstart=fstart,
                    call_addr=call_site)
            return _plain_slot_load(addr, text, reg)
        if mn.startswith("cmov") and len(ops) >= 2:
            return _cmov_slot_load(before, index, ops, reg, graph=graph,
                                   fstart=fstart, call_addr=call_site)
        return None
    return None


def _plain_field_load(addr: int, text: str, reg: str, fstart: int) -> dict | None:
    """A ``mov disp(base),reg`` struct-field load, or ``None``.

    Unlike a slot load, the operand is a displacement off a base register, so
    the field is identified by ``offset`` and the struct is named by the
    contract that owns that offset.  ``function_start`` is carried so the
    observation can require the declared reader.
    """
    mn, ops = _instruction_parts(text)
    if mn != "mov" or len(ops) < 2:
        return None
    src, dest = ops[0].strip(), ops[-1].strip()
    if _reg_of(dest) not in _reg_family(reg):
        return None
    m = re.fullmatch(r"0x([0-9a-f]+)\(%([a-z0-9]+)\)", src)
    if not m:
        return None
    return {
        "offset": int(m.group(1), 16),
        "base_register": "%" + m.group(2),
        "load_site": addr,
        "register": "%" + reg,
        "function_start": fstart,
        "shape": "field",
    }


def _field_load(site: dict, graph) -> dict | None:
    """The struct-field load reaching an indirect call, or ``None``.

    The same conservative backward scan as :func:`_slot_load`, but accepting a
    ``mov 0xNN(%base),%reg`` operand.  A call, jump or any other definition of
    the call register refuses the scan.
    """
    try:
        fstart = _as_address(site.get("function"))
        call_site = _as_address(site.get("call_site"))
    except (TypeError, ValueError):
        return None
    insns = _function_insns(graph, fstart)
    if not insns:
        return None
    call_text = next((text for addr, text in insns if addr == call_site), None)
    if call_text is None:
        call_text = site.get("text") or ""
    m = re.match(r"^(?:call|jmp)\w*\s+\*%([a-z0-9]+)", call_text.strip())
    if not m:
        return None
    reg = m.group(1)
    before = [i for i in insns if i[0] < call_site]
    for index in range(len(before) - 1, -1, -1):
        addr, text = before[index]
        mn, ops = _instruction_parts(text)
        if mn.startswith(("call", "jmp")):
            return None
        if not _writes_register(text, reg):
            continue
        if mn == "mov" and len(ops) >= 2:
            return _plain_field_load(addr, text, reg, fstart)
        return None
    return None


def _memory_call_load(site: dict, graph) -> dict | None:
    """A ``call *disp(%base)`` memory-operand dispatch, or ``None``.

    This is the shape a provider method-table call compiles to: the call
    operand is the table slot itself (``call *0x8(%rbx)``), not a register
    loaded from it, so :func:`_slot_load` and :func:`_field_load` cannot see it.
    Only the exact operand shape is accepted; the caller function is returned
    so a contract can require the declared reader.
    """
    try:
        fstart = _as_address(site.get("function"))
        call_site = _as_address(site.get("call_site"))
    except (TypeError, ValueError):
        return None
    insns = _function_insns(graph, fstart)
    if not insns:
        return None
    call_text = next((text for addr, text in insns if addr == call_site), None)
    if call_text is None:
        call_text = site.get("text") or ""
    m = re.match(r"^call\w*\s+\*(0x[0-9a-f]+)\(%([a-z0-9]+)\)\s*$",
                 call_text.strip())
    if not m:
        return None
    if m.group(2) in ("rip", "eip"):
        # A RIP-relative call is a PLT/sibling export reference, not a
        # provider method-table slot; it is a different mechanism.
        return None
    return {
        "displacement": int(m.group(1), 16),
        "base_register": "%" + m.group(2),
        "load_site": call_site,
        "function_start": fstart,
        "text": call_text,
        "shape": "memory-operand",
    }


def _provider_method_contract(mem: dict, graph) -> dict | None:
    """The registered provider method-slot contract for this memory call."""
    funcs = getattr(graph, "funcs", {})
    reader = funcs.get(mem.get("function_start"), "")
    for contract in PROVIDER_METHOD_SLOT_CONTRACTS:
        if mem.get("displacement") != contract["offset"]:
            continue
        if not any(suffix in reader
                   for suffix in contract["reader_function_suffixes"]):
            continue
        return contract
    return None


def _slot_writer_records(graph, slots=None) -> dict[int, list[dict]]:
    """Every store to a watched slot, keyed by slot address.

    ``slots`` extends the registry's keys with the address actually loaded by a
    site, so a contract matched by slot symbol still finds the stores in a
    candidate whose absolute address differs from the recorded one.
    """
    wanted = set(SLOT_CONTRACTS)
    if slots:
        wanted |= set(slots)
    if getattr(graph, "_closure_slot_writers_wanted", None) == wanted:
        return graph._closure_slot_writers
    records: dict[int, list[dict]] = {slot: [] for slot in wanted}
    func_names = getattr(graph, "funcs", {})
    for fstart, insns in graph.functions:
        for index, (addr, text) in enumerate(insns):
            slot = _insn_comment_addr(text)
            if slot not in wanted or not _is_store(text):
                continue
            _mn, ops = _instruction_parts(text)
            records[slot].append({
                "function": func_names.get(fstart, ""),
                "function_start": fstart,
                "store_site": addr,
                "index": index,
                "value_register": ops[0].strip() if ops else "",
                "text": text,
            })
    graph._closure_slot_writers = records
    graph._closure_slot_writers_wanted = wanted
    return records


def _writer_matches(observed: str, declared: str) -> bool:
    return bool(observed) and (observed == declared or declared in observed)


def _writer_attributed(record: dict, contract: dict, graph) -> bool:
    """Whether a store is an instance of the named writer's store.

    The source writer is a small helper, and LLVM inlines it (and its callee
    ``resolve_shared_symbol``) into every caller.  A store is therefore either
    in the out-of-line writer itself, or it stores that helper's return value
    (``%rax``) shortly after a call to the named resolution helper.  Any other
    store to the slot is a different writer and falsifies the contract.
    """
    if _writer_matches(record.get("function", ""), contract["writer"]):
        return True
    helper = contract.get("resolve_helper")
    if not helper:
        return False
    value_reg = record.get("value_register", "").lstrip("%").lower()
    if value_reg not in {"rax", "eax", "ax", "al"}:
        return False
    insns = _function_insns(graph, record["function_start"]) or []
    start = max(0, record["index"] - 16)
    for _addr, text in insns[start:record["index"]]:
        if text.strip().startswith("call") and helper in text:
            return True
    return False
def _dynamic_exports(graph) -> set[str] | None:
    """Every ``.dynsym`` export with its version suffix, or ``None``."""
    cached = getattr(graph, "_closure_dynamic_exports", None)
    if cached is not None:
        return cached
    cc = _closure_engine()
    try:
        out = cc.run(["nm", "-D", "--defined-only", str(graph.path)]).stdout
    except (OSError, cc.ToolAbsent):
        return None
    names = set()
    for line in out.splitlines():
        parsed = cc.parse_nm_line(line)
        if parsed is None:
            continue
        _addr, _typ, name = parsed
        names.add(name)
    graph._closure_dynamic_exports = names
    return names


def _writer_matches(observed: str, declared: str) -> bool:
    return bool(observed) and (observed == declared or declared in observed)


def _observe_slot_contract(contract: dict, load: dict, graph, digest: str,
                           dso_path: Path) -> dict | None:
    slot = load["slot"]
    writers = _slot_writer_records(graph, {slot}).get(slot, [])
    if not writers:
        return None
    if contract.get("kind") == "hook":
        return _observe_hook_contract(
            contract, load, writers, graph, digest, dso_path)
    return _observe_sibling_contract(
        contract, load, writers, graph, digest, dso_path)


def _dso_rel(dso_path: Path) -> str:
    try:
        return str(dso_path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(dso_path)


def _observe_hook_contract(contract: dict, load: dict, writers, graph,
                           digest: str, dso_path: Path) -> dict | None:
    """Contract A: the user-installable free hook and its default fallback.

    The target set is deliberately open -- the registered hook or
    ``default_free`` -- so nothing here enumerates targets.  The checkable
    obligation is structural: the reader selects the loaded slot against a
    materialised ``default_free``, and every store to the slot is attributable
    to the single writer (or an inlined copy of it).  Any deviation fails.
    """
    if load.get("fallback_symbol") is None:
        return None
    if contract["fallback"] not in load["fallback_symbol"]:
        return None
    if not any(_writer_matches(w["function"], contract["writer"])
               for w in writers):
        return None
    attributed = [w for w in writers if _hook_writer_attributed(w, contract, graph)]
    if len(attributed) != len(writers):
        return None
    writer_functions = sorted({w["function"] for w in writers if w["function"]})
    if not writer_functions:
        return None
    dso_rel = _dso_rel(dso_path)
    load_site = int(str(load["load_site"]), 0)
    fallback_site = int(str(load["fallback_site"]), 0)
    return {
        "procedure": (
            "slot-contract %s: disassemble the recorded candidate DSO with "
            "forensics/tools/consumer_closure.py's DsoGraph; at %s confirm the "
            "indirect call register %s is selected by a cmov/branch whose slot "
            "load is %#x (load at %s) and whose alternative arm is the "
            "materialised %s (lea at %s); confirm every store to slot %#x is "
            "attributable to %s (%s) and record the store/attribution counts; "
            "the target set is the registered hook or %s, so no target "
            "enumeration is performed or claimed" % (
                contract["id"], hex(load_site), load["register"],
                load["slot"], hex(load_site), contract["fallback"],
                hex(fallback_site), load["slot"], contract["writer"],
                contract["writer_source"], contract["fallback"])
        ),
        "inputs": [dso_rel, "forensics/tools/consumer_closure.py"],
        "candidate_identity": digest,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "bounded",
            "contract": contract["id"],
            "slot": hex(load["slot"]),
            "slot_symbol": load.get("slot_symbol") or contract["symbol"],
            "load_site": hex(load_site),
            "call_register": load["register"],
            "fallback_symbol": load["fallback_symbol"],
            "fallback_source": contract["fallback_source"],
            "fallback_site": hex(fallback_site),
            "writer": contract["writer"],
            "writer_source": contract["writer_source"],
            "writer_functions": writer_functions,
            "writer_sites": [hex(w["store_site"]) for w in writers],
            "store_count": len(writers),
            "attributed_store_count": len(attributed),
            "writer_site_count": len(writers),
            "writer_function_count": len(writer_functions),
            "interface": contract["interface"],
            "target_set": contract["target_set"],
            "assumption": contract["assumption"],
            "scope": contract["scope"],
            "falsifier": contract["falsifier"],
            "recorded_in": dso_rel,
        },
    }


def _hook_writer_attributed(record: dict, contract: dict, graph) -> bool:
    """Whether a slot store is the named writer or an inlined copy of it.

    The same pattern-matching approach as Contract B: the out-of-line writer is
    matched by name, and an inlined copy is the writer's compiled store shape (a
    ``cmov`` selecting the hook in the instructions immediately before the
    store) as declared by ``writer_inline_pattern``.  An unattributed store is a
    different writer.
    """
    if _writer_matches(record.get("function", ""), contract["writer"]):
        return True
    pattern = contract.get("writer_inline_pattern")
    if not pattern:
        return False
    value_reg = record.get("value_register", "").lstrip("%").lower()
    if not value_reg:
        return False
    family = _reg_family(value_reg)
    insns = _function_insns(graph, record["function_start"]) or []
    start = max(0, record["index"] - 6)
    for _addr, text in insns[start:record["index"]]:
        mn, ops = _instruction_parts(text)
        if not mn.startswith("cmov") or not ops:
            continue
        if not re.search(pattern, text):
            continue
        # The writer's compiled shape selects the hook into the same register
        # that is then stored; require that binding so an unrelated cmov cannot
        # be mistaken for an inlined writer copy.
        if _reg_of(ops[-1]) in family:
            return True
    return False


def _observe_sibling_contract(contract: dict, load: dict, writers, graph,
                              digest: str, dso_path: Path) -> dict | None:
    if not any(_writer_matches(w["function"], contract["writer"])
               for w in writers):
        return None
    if not all(_writer_attributed(w, contract, graph) for w in writers):
        return None
    writer_functions = sorted({w["function"] for w in writers if w["function"]})
    if not writer_functions:
        return None
    exports = _dynamic_exports(graph)
    if exports is None:
        return None
    observed = sorted(
        name for name in exports
        if name.split("@", 1)[0] == contract["interface"])
    if frozenset(observed) != contract["targets"]:
        return None
    dso_rel = _dso_rel(dso_path)
    load_site = int(str(load["load_site"]), 0)
    slot = load["slot"]
    return {
        "procedure": (
            "slot-contract %s: disassemble the recorded candidate DSO with "
            "forensics/tools/consumer_closure.py's DsoGraph; at %s find the "
            "load of the indirect call register at %s; confirm every store to "
            "the loaded RIP slot %#x is attributable to %s (%s); resolve "
            "interface %s in the DSO's dynamic export table and confirm the "
            "target set is exactly %s" % (
                contract["id"], hex(load_site), hex(load_site),
                slot, contract["writer"],
                contract["writer_source"], contract["interface"],
                sorted(contract["targets"]))
        ),
        "inputs": [dso_rel, "forensics/tools/consumer_closure.py"],
        "candidate_identity": digest,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "bounded",
            "contract": contract["id"],
            "slot": hex(slot),
            "slot_symbol": load.get("slot_symbol") or contract["symbol"],
            "load_site": hex(load_site),
            "call_register": load["register"],
            "writer": contract["writer"],
            "writer_source": contract["writer_source"],
            "writer_functions": writer_functions,
            "writer_sites": [hex(w["store_site"]) for w in writers],
            "writer_site_count": len(writers),
            "writer_function_count": len(writer_functions),
            "observed_targets": observed,
            "allowed_targets": sorted(contract["targets"]),
            "null_means_local_body": contract["null_means_local_body"],
            "recorded_in": dso_rel,
        },
    }


def _suffix_addresses(names: dict, suffix: str) -> list[int]:
    """Every address of a symbol whose (possibly mangled) name ends in ``suffix``."""
    out: set[int] = set()
    for name, addrs in names.items():
        if name.endswith(suffix):
            out.update(addrs)
    return sorted(out)


def _algorithm_implementation(graph, addr: int) -> int | None:
    """The ``implementation`` pointer of the first ``OSSL_ALGORITHM`` at ``addr``."""
    if graph.read_u64(addr) in (None, 0):
        return None
    return graph.read_u64(addr + 16)


def _dispatch_function(graph, table: int, wanted_id: int) -> int | None:
    """The function pointer of ``wanted_id`` in a terminated ``OSSL_DISPATCH`` table."""
    for index in range(64):
        entry = table + index * 16
        function_id = graph.read_u32(entry)
        if function_id is None or function_id == 0:
            return None
        if function_id == wanted_id:
            return graph.read_u64(entry + 8)
    return None


def _observe_conf_module_field(contract: dict, load: dict, graph, digest: str,
                                dso_path: Path) -> dict | None:
    """Observe a ``ConfModule.init``/``finish`` external-ABI contract.

    The target set is open (``CONF_module_add`` and a loaded DSO's
    ``OPENSSL_init``/``OPENSSL_finish`` are public seams), so nothing here
    enumerates targets.  The checkable obligation is structural: the load sits
    at the declared offset in ``CONF_modules_load``, and the named installer
    (``module_add``/``CONF_module_add``) stores its parameter to that offset.
    """
    if load.get("offset") != contract["offset"]:
        return None
    funcs = getattr(graph, "funcs", {})
    reader_name = funcs.get(load.get("function_start"), "")
    if not any(suffix in reader_name
               for suffix in contract["reader_function_suffixes"]):
        return None
    names = graph.symbol_addresses_by_name()
    # The installer is matched by *containment*: the crate's ``module_add``
    # symbol carries an ``.llvm.<hash>`` suffix, so a strict ``endswith`` would
    # miss it.  Only a symbol that names the installer is admitted; a stack
    # store is never an installer store (see the base-register guard below).
    installer_addrs = sorted({
        addr for needle in contract["installer_symbol_suffixes"]
        for name, addrs in names.items() if needle in name
        for addr in addrs})
    if not installer_addrs:
        return None
    store_sites = []
    for start in installer_addrs:
        for addr, text in _function_insns(graph, start) or []:
            mn, ops = _instruction_parts(text)
            if mn != "mov" or len(ops) < 2:
                continue
            m = re.fullmatch(r"0x([0-9a-f]+)\(%([a-z0-9]+)\)", ops[-1].strip())
            if not m:
                continue
            # A frame store is not a `ConfModule` field store.
            if m.group(2) in ("rsp", "esp"):
                continue
            if int(m.group(1), 16) == contract["offset"]:
                store_sites.append(addr)
    if not store_sites:
        return None
    dso_rel = _dso_rel(dso_path)
    load_site = int(str(load["load_site"]), 0)
    return {
        "procedure": (
            "field-contract %s: disassemble the recorded candidate DSO with "
            "forensics/tools/consumer_closure.py's DsoGraph; at %s confirm the "
            "indirect call register %s is loaded from offset %#x off %s in %s; "
            "confirm the named installer stores to the same offset (sites %s); "
            "the target set is the external %s seam, so no target enumeration "
            "is performed or claimed" % (
                contract["id"], hex(load_site), load["register"],
                load["offset"], load["base_register"], reader_name,
                sorted(hex(s) for s in store_sites), contract["interface"])
        ),
        "inputs": [dso_rel, "forensics/tools/consumer_closure.py"],
        "candidate_identity": digest,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "bounded",
            "contract": contract["id"],
            "struct": contract["struct"],
            "field": contract["field"],
            "offset": hex(load["offset"]),
            "base_register": load["base_register"],
            "load_site": hex(load_site),
            "call_register": load["register"],
            "reader_function": reader_name,
            "writer": contract["writer"],
            "writer_source": contract["writer_source"],
            "installer_store_sites": sorted(hex(s) for s in store_sites),
            "interface": contract["interface"],
            "target_set": contract["target_set"],
            "assumption": contract["assumption"],
            "scope": contract["scope"],
            "falsifier": contract["falsifier"],
            "recorded_in": dso_rel,
        },
    }


def _observe_provider_method_slot(contract: dict, mem: dict, graph, digest: str,
                                  dso_path: Path) -> dict | None:
    """Observe an in-image provider method-slot dispatch contract.

    The target set is closed: each declared table symbol must exist exactly
    once, the pointer stored at the declared slot must be an in-image function
    start, and its symbol must name the declared mechanism.  Any deviation
    (absent/duplicate table, null or non-start slot, unrelated target) refuses.
    """
    if mem.get("displacement") != contract["offset"]:
        return None
    funcs = getattr(graph, "funcs", {})
    reader_name = funcs.get(mem.get("function_start"), "")
    if not any(suffix in reader_name
               for suffix in contract["reader_function_suffixes"]):
        return None
    names = graph.symbol_addresses_by_name()
    observed: dict[str, dict] = {}
    for suffix in contract["table_symbol_suffixes"]:
        addrs = _suffix_addresses(names, suffix)
        if len(addrs) != 1:
            return None
        table_addr = addrs[0]
        target = graph.read_u64(table_addr + contract["offset"])
        if not target or target not in graph.start_set:
            return None
        symbol = graph.symbol_at(target) or ""
        if not all(part in symbol for part in contract["target_symbol_parts"]):
            return None
        observed[suffix] = {
            "table_address": table_addr, "target": target, "symbol": symbol}
    targets = sorted({v["target"] for v in observed.values()})
    dso_rel = _dso_rel(dso_path)
    call_site = int(str(mem["load_site"]), 0)
    return {
        "procedure": (
            "provider-method-slot %s: disassemble the recorded candidate DSO "
            "with forensics/tools/consumer_closure.py's DsoGraph; at %s confirm "
            "the call is %s; resolve each declared table (%s) exactly once and "
            "read its slot %#x; confirm the stored pointer is an in-image "
            "function start whose symbol names the declared mechanism; the "
            "target set is the enumerated %s" % (
                contract["id"], hex(call_site), mem["text"].strip(),
                ", ".join(contract["table_symbol_suffixes"]),
                contract["offset"], sorted(hex(t) for t in targets))
        ),
        "inputs": [dso_rel, "forensics/tools/consumer_closure.py"],
        "candidate_identity": digest,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "bounded",
            "contract": contract["id"],
            "struct": contract["struct"],
            "field": contract["field"],
            "offset": hex(contract["offset"]),
            "base_register": mem["base_register"],
            "call_site": hex(call_site),
            "reader_function": reader_name,
            "tables": {suffix: hex(v["table_address"])
                       for suffix, v in observed.items()},
            "observed_targets": [hex(t) for t in targets],
            "allowed_targets": [hex(t) for t in targets],
            "target_symbols": sorted({v["symbol"] for v in observed.values()}),
            "interface": contract["interface"],
            "assumption": contract["assumption"],
            "scope": contract["scope"],
            "falsifier": contract["falsifier"],
            "recorded_in": dso_rel,
        },
    }


def _observe_field_contract(contract: dict, load: dict, graph, digest: str,
                            dso_path: Path) -> dict | None:
    """Observe a struct-field dispatch contract against the candidate DSO.

    The load must sit in a declared reader function; the candidate must expose
    exactly one dispatch table matching the declared symbol suffix; every
    declared ``OSSL_OP_STORE`` algorithm table must reference that one table;
    and the table's declared dispatch id must resolve to a function whose
    symbol names the declared target.  Any deviation fails closed.
    """
    if contract.get("kind") == "conf-module":
        return _observe_conf_module_field(
            contract, load, graph, digest, dso_path)
    if load.get("offset") != contract["offset"]:
        return None
    funcs = getattr(graph, "funcs", {})
    reader_name = funcs.get(load.get("function_start"), "")
    if not any(suffix in reader_name
               for suffix in contract["reader_function_suffixes"]):
        return None
    names = graph.symbol_addresses_by_name()
    dispatch_addrs = _suffix_addresses(names, contract["dispatch_table_suffix"])
    if len(dispatch_addrs) != 1:
        return None
    dispatch_addr = dispatch_addrs[0]
    observed_tables: dict[str, int] = {}
    for suffix in contract["algorithm_table_suffixes"]:
        addrs = _suffix_addresses(names, suffix)
        if len(addrs) != 1:
            return None
        implementation = _algorithm_implementation(graph, addrs[0])
        if implementation is None:
            return None
        observed_tables[suffix] = implementation
    if set(observed_tables.values()) != {dispatch_addr}:
        return None
    target_addr = _dispatch_function(graph, dispatch_addr, contract["dispatch_id"])
    if target_addr is None or target_addr not in graph.start_set:
        return None
    target_symbol = graph.symbol_at(target_addr) or ""
    if not all(part in target_symbol for part in contract["target_parts"]):
        return None
    dso_rel = _dso_rel(dso_path)
    load_site = int(str(load["load_site"]), 0)
    return {
        "procedure": (
            "field-contract %s: disassemble the recorded candidate DSO with "
            "forensics/tools/consumer_closure.py's DsoGraph; at %s confirm the "
            "indirect call register %s is loaded from offset %#x off %s in %s; "
            "read each declared OSSL_OP_STORE algorithm table (%s) and confirm "
            "its implementation pointer is the single %s dispatch table at %s; "
            "read that table's id-%d entry and confirm it resolves to %s" % (
                contract["id"], hex(load_site), load["register"],
                load["offset"], load["base_register"], reader_name,
                ", ".join(contract["algorithm_table_suffixes"]),
                contract["dispatch_table_suffix"], hex(dispatch_addr),
                contract["dispatch_id"], contract["target"])
        ),
        "inputs": [dso_rel, "forensics/tools/consumer_closure.py"],
        "candidate_identity": digest,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "bounded",
            "contract": contract["id"],
            "struct": contract["struct"],
            "field": contract["field"],
            "offset": hex(load["offset"]),
            "base_register": load["base_register"],
            "load_site": hex(load_site),
            "call_register": load["register"],
            "reader_function": reader_name,
            "writer": contract["writer"],
            "writer_source": contract["writer_source"],
            "interface": contract["interface"],
            "dispatch_id": contract["dispatch_id"],
            "dispatch_table": {
                "symbol_suffix": contract["dispatch_table_suffix"],
                "address": hex(dispatch_addr),
            },
            "algorithm_tables": {
                suffix: hex(addr) for suffix, addr in observed_tables.items()
            },
            "observed_target": {
                "address": hex(target_addr), "symbol": target_symbol,
            },
            "allowed_targets": [contract["target"]],
            "assumption": contract["assumption"],
            "scope": contract["scope"],
            "falsifier": contract["falsifier"],
            "recorded_in": dso_rel,
        },
    }


def _contract_for_slot_symbol(symbol: str | None) -> dict | None:
    """The contract whose slot is identified by this load's symbol comment.

    A candidate built from a different commit may place a BSS slot at a
    different absolute address; the mangled symbol name is the stable
    identity, so it is used only when the literal address has no entry.
    """
    if not symbol:
        return None
    for contract in SLOT_CONTRACTS.values():
        pattern = contract.get("slot_symbol_re")
        if pattern and re.search(pattern, symbol):
            return contract
    return None


def _slot_contract_check(site: dict, identity: dict, repo: Path) -> dict | None:
    """A passing check for a registered-slot residual, or ``None``.

    ``None`` means the row keeps today's behaviour (failing): the site is not
    a registered-slot load, the candidate DSO is absent or a different digest,
    or any observation the contract requires could not be performed.
    """
    if site.get("class") not in ("materialised", "field"):
        return None
    dso_name = site.get("dso") or ""
    digest = _library_digest(identity, dso_name)
    if not digest:
        return None
    dso_path = _slot_dso_path(identity, dso_name, repo)
    if dso_path is None:
        return None
    if _slot_dso_digest(dso_path) != digest:
        return None
    try:
        graph = _slot_graph(dso_path, digest)
    except Exception:  # noqa: BLE001 -- an unobservable candidate fails closed
        return None
    if graph is None or getattr(graph, "sha256", None) != digest:
        return None
    load = _slot_load(site, graph)
    if load is not None:
        contract = (SLOT_CONTRACTS.get(load["slot"])
                    or _contract_for_slot_symbol(load.get("slot_symbol")))
        if contract is None:
            return None
        try:
            return _observe_slot_contract(contract, load, graph, digest, dso_path)
        except Exception:  # noqa: BLE001 -- observation failure is never a pass
            return None
    field = _field_load(site, graph)
    if field is not None:
        contract = FIELD_CONTRACTS.get(field.get("offset"))
        if contract is not None:
            try:
                return _observe_field_contract(
                    contract, field, graph, digest, dso_path)
            except Exception:  # noqa: BLE001 -- observation failure is never a pass
                return None
    # A provider method-table call is a ``call *disp(%base)`` whose operand is
    # the slot itself; it is invisible to the register-load scans above.
    mem = _memory_call_load(site, graph)
    if mem is not None:
        contract = _provider_method_contract(mem, graph)
        if contract is not None:
            try:
                return _observe_provider_method_slot(
                    contract, mem, graph, digest, dso_path)
            except Exception:  # noqa: BLE001 -- observation failure is never a pass
                return None
    # An unregistered field offset, a recorded refusal (e.g. the legacy close
    # callback), or an unregistered memory-operand dispatch keeps the row
    # failing.
    return None


def _field_contract_refusal(site: dict, identity: dict,
                            repo: Path) -> tuple[bool, dict | None]:
    """Whether a residual site is a recorded struct-field refusal.

    Returns ``(observed, record)``.  ``observed`` is True when the candidate
    DSO graph was built and the call register was resolved (to a slot or a
    field); that makes the answer authoritative even when ``record`` is None.
    ``record`` is the matching ``FIELD_CONTRACT_REFUSALS`` entry, or ``None``.

    The distinction matters for a declared non-claim: the legacy
    ``OsslStoreLoader::closefn`` callback is identified by its *observed* field
    offset, never by a row ordinal.  When the candidate DSO is unavailable the
    answer is ``(False, None)`` and no declaration may attach to the row.
    """
    if site.get("class") not in ("materialised", "field"):
        return False, None
    dso_name = site.get("dso") or ""
    digest = _library_digest(identity, dso_name)
    if not digest:
        return False, None
    dso_path = _slot_dso_path(identity, dso_name, repo)
    if dso_path is None:
        return False, None
    if _slot_dso_digest(dso_path) != digest:
        return False, None
    try:
        graph = _slot_graph(dso_path, digest)
    except Exception:  # noqa: BLE001 -- an unobservable candidate is not a match
        return False, None
    if graph is None or getattr(graph, "sha256", None) != digest:
        return False, None
    if _slot_load(site, graph) is not None:
        # A named slot load is not a struct-field callback.
        return True, None
    field = _field_load(site, graph)
    if field is None:
        return True, None
    record = FIELD_CONTRACT_REFUSALS.get(field.get("offset"))
    return True, (dict(record, offset=field.get("offset")) if record else None)


def _residual_site_scoped(site_class: str) -> bool:
    """Whether a residual site's target set is bounded by a stated argument.

    A ``CLOSED_TARGET_SET_*`` class is bounded by an enumerated in-image set; an
    ``ABI_CONTRACT_*`` class is bounded by the contract registry.  Any other
    class (``field``, ``materialised`` or an ``ABI_*`` class with no contract)
    has no argument, so it is recorded as failing rather than admitted.
    """
    if site_class.startswith(CLOSED_TARGET_SET_PREFIX):
        return True
    if site_class.startswith(ABI_CONTRACT_PREFIX):
        contract, missing = _contract_record(site_class)
        return contract is not None and not missing
    return False


def _residual_rows(receipt, consumer, identity, install,
                   repo: Path = REPO_ROOT) -> list:
    """Every unresolved reachable indirect site recorded by the receipt."""
    precision = receipt.get("precision") or {}
    sites = precision.get("residual_sites") or []
    rows = []
    dso = f"{identity.get('install_prefix')}/lib/libcrypto.so.3"
    for ordinal, site in enumerate(sites, 1):
        site_class = site.get("class") or "unclassified"
        scoped = _residual_site_scoped(site_class)
        slot_check = _slot_contract_check(site, identity, repo)
        edge = {
            "kind": "unresolved-indirect-site",
            "identity": finding_identity.site_identity(
                site.get("dso"), site.get("function"), site.get("call_site")
            ).text,
            "dso": site.get("dso"),
            "function": site.get("function"),
            "call_site": site.get("call_site"),
            "site_class": site_class,
            "text": site.get("text"),
        }
        procedure = (
            "recompute the site class and its target set from the recorded "
            "candidate DSO with forensics/tools/consumer_closure.py; for a "
            "contract class confirm the named ABI contract in the registry "
            "covers this call site; for a closed-target-set class re-enumerate "
            "the in-image set")
        inputs = [dso, "forensics/tools/consumer_closure.py"]
        absent = [] if install["available"] else [dso]
        source = f"precision.residual_sites[{ordinal - 1}]"
        if slot_check is not None:
            reason = slot_check["result"]["contract"]
            check = slot_check
            statement = "the indirect site is bounded by %s" % reason
        else:
            reason = site.get("reason") if scoped else ""
            check = _check_record(procedure, inputs, identity, absent)
            check["result"] = (
                {"decision": "bounded", "recorded_in": source}
                if (not absent and scoped) else None)
            statement = (
                "the indirect site is bounded by %s" % site_class if scoped
                else "the indirect site has no contract or closed-target-set bound")
        row = {
            "id": _row_id(f"EX-{consumer.upper()}-RESID", ordinal),
            "consumer": consumer,
            "category": CATEGORY_RESIDUAL,
            "edge": edge,
            "statement": statement,
            "reason": reason,
            "check": check,
            "source": source,
            "site_class": site_class,
        }
        rows.append(row)
    return rows


RESIDUAL_INDEX_SCHEMA = "openssl-rs/campaign/safe-c33/residual-site-index/v1"
RESIDUAL_INDEX_ALGORITHM = "sha256-ordered-digest-chain/v1"
RESIDUAL_INDEX_DOMAIN = b"openssl-rs/residual-site-index/v1\n"

RESIDUAL_SITE_POPULATION_SCOPE = "analysis-derived"


def residual_site_index_scope() -> dict:
    """The scope of the equality :func:`residual_site_index` establishes.

    The verifier proves exact set equality between the shard records and the
    population *the analysis derived* -- the receipt's reachable-function
    ledger joined to the edge-record sidecar.  That is not a proof that the
    analysis enumerated every call edge: an edge the analysis never resolved to
    a target (for example a ``call *%rax`` with no static or consumer-bound
    value) does not admit its target, so a site reachable only through it is
    absent from the ledger and hence from both sides of the equality.  Exact
    equality can therefore hold while the true reachable population is larger.

    Every consumer of the equality must carry this marker rather than inferring
    completeness from a green set comparison.  ``completeness_proven`` is a
    constant ``False`` until independent whole-binary evidence exists; a test
    fails if it is silently promoted.
    """
    return {
        "population_scope": RESIDUAL_SITE_POPULATION_SCOPE,
        "completeness_proven": False,
        "completeness_evidence": [
            {
                "axis": "represented-exactly-once",
                "established": True,
                "statement": (
                    "every reachable site in the analysis-derived population "
                    "has exactly one well-formed shard record; a duplicate, "
                    "an omission, a malformed record or a foreign record "
                    "refuses the equality"),
            },
            {
                "axis": "digest-and-candidate-bound",
                "established": True,
                "statement": (
                    "the shard digests chain to the recorded root and every "
                    "record carries an artifact digest equal to the receipt's "
                    "digest for its module, so the equality is bound to the "
                    "exact candidate build"),
            },
            {
                "axis": "analysis-derivation-complete",
                "established": False,
                "statement": (
                    "the analysis derived the complete set of call edges.  An "
                    "indirect transfer whose target it never resolved does not "
                    "admit that target, so sites reachable only through it are "
                    "absent from the sidecar and the ledger and are therefore "
                    "absent from both sides of the equality; an omission inside "
                    "the analysis is reproduced, not detected"),
            },
            {
                "axis": "whole-binary-call-graph-soundness",
                "established": False,
                "statement": (
                    "a sound whole-binary call-graph construction, with a "
                    "stated soundness argument covering unresolved indirect "
                    "transfers, reconciles the static edge set with the true "
                    "edge set; no such construction is an input to this "
                    "verifier"),
            },
            {
                "axis": "dynamic-indirect-call-trace",
                "established": False,
                "statement": (
                    "a dynamic trace over a corpus that reaches the indirect "
                    "calls, reconciled with the static set, would witness the "
                    "edges taken but still not prove unreachability; a trace "
                    "may be recorded as observed execution, but none is "
                    "reconciled here to establish completeness"),
            },
        ],
    }


def _residual_index_root(shard_digests) -> str:
    """Recompute the producer's ordered shard-digest chain, independently.

    ``consumer_closure.residual_index_root`` uses the same construction; it is
    reimplemented here so the verifier does not share the producer's code path.
    """
    h = hashlib.sha256()
    h.update(RESIDUAL_INDEX_DOMAIN)
    for digest in shard_digests:
        h.update(bytes.fromhex(digest))
    return h.hexdigest()


def _sha256_and_lines(path: Path) -> tuple[str, int]:
    """Digest a shard and count its records, streaming in bounded chunks."""
    h = hashlib.sha256()
    lines = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            lines += chunk.count(b"\n")
    return h.hexdigest(), lines


_HEX_ADDRESS = re.compile(r"^0x[0-9a-f]+$")


def _module_token(value: str) -> str:
    """A module-name token that ignores punctuation and case.

    The receipt keys the candidate digests as ``libcrypto_so_3_sha256`` while a
    record names the same module ``libcrypto.so.3``; the token makes the two
    directly comparable without a hand-written alias table.
    """
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _candidate_modules(receipt: dict) -> dict:
    """Map a normalised module token to the receipt's recorded digest."""
    candidate = receipt.get("candidate_identity") or {}
    out = {}
    for key, digest in candidate.items():
        if not isinstance(key, str):
            continue
        match = re.fullmatch(r"(.+)_sha256", key)
        if match is None:
            continue
        token = _module_token(match.group(1))
        if token:
            out[token] = digest if isinstance(digest, str) else None
    return out


def _parse_address(value):
    """Return the integer value of a ``0x`` hex address, or ``None``."""
    if not isinstance(value, str) or _HEX_ADDRESS.match(value) is None:
        return None
    return int(value, 16)


def _identity_text(identity) -> str:
    """A stable, unambiguous on-disk key for a ``(module, function, site)``."""
    module, function, site = identity
    return json.dumps([module, hex(function), hex(site)], sort_keys=True)


def _shard_record_identity(record):
    """The ``(module, function, site)`` identity a shard record must carry."""
    if not isinstance(record, dict):
        return None, "record is not a JSON object"
    module = record.get("dso")
    if not isinstance(module, str) or not module:
        return None, "record has no dso"
    function = record.get("function")
    if not isinstance(function, str) or not function:
        return None, "record has no function"
    site = record.get("call_site")
    if not isinstance(site, str) or not site:
        return None, "record has no call_site"
    function_value = _parse_address(function)
    if function_value is None:
        return None, f"function {function!r} is not a hex address"
    site_value = _parse_address(site)
    if site_value is None:
        return None, f"call_site {site!r} is not a hex address"
    return (module, function_value, site_value), None


def _sidecar_record_identity(record):
    """The identity, disposition and demotion an edge-record sidecar line carries."""
    if not isinstance(record, dict):
        return None, None, None, "record is not a JSON object"
    disposition = record.get("disposition")
    if not isinstance(disposition, str) or not disposition:
        return None, None, None, "record has no disposition"
    demotion = record.get("disposition_demotion")
    if demotion is not None and not isinstance(demotion, str):
        return None, disposition, None, "record has a non-text demotion"
    semantic = record.get("semantic_identity")
    if not isinstance(semantic, dict):
        return None, disposition, demotion, "record has no semantic_identity"
    witness = semantic.get("artifact_local_witness")
    if not isinstance(witness, dict):
        return None, disposition, demotion, "record has no artifact_local_witness"
    module = witness.get("module")
    if not isinstance(module, str) or not module:
        return None, disposition, demotion, "witness has no module"
    function = witness.get("function_address")
    if not isinstance(function, str) or not function:
        return None, disposition, demotion, "witness has no function_address"
    site = witness.get("site_address")
    if not isinstance(site, str) or not site:
        return None, disposition, demotion, "witness has no site_address"
    function_value = _parse_address(function)
    if function_value is None:
        return None, disposition, demotion, \
            f"function_address {function!r} is not a hex address"
    site_value = _parse_address(site)
    if site_value is None:
        return None, disposition, demotion, \
            f"site_address {site!r} is not a hex address"
    return (module, function_value, site_value), disposition, demotion, None


_REACHABLE_ENTRY = re.compile(r"^([^:]+):(0x[0-9a-f]+):(.*)$")


def _function_key(module: str, function: int) -> str:
    """A stable on-disk key for a ``(module, function)`` reachability edge."""
    return json.dumps([module, hex(function)], sort_keys=True)


def _reachable_functions(receipt: dict):
    """The receipt's declared reachable function set, or a refusal detail.

    The shard writer emits a row only for a residual site whose containing
    function is in the closure's reachable set.  That set is persisted with the
    receipt as sorted ``module:hex_address:name`` entries with a digest, kept
    separately from the shards, so the verifier can derive which sidecar
    records belong to the population without reading the shards.  The sidecar
    alone cannot make this distinction: its records carry a function address
    and a disposition but no reachability field, and both reachable and
    unreachable unresolved sites use the same shape.
    """
    closure = (receipt.get("graph") or {}).get("closure") or {}
    entries = closure.get("reachable_functions")
    if not isinstance(entries, list) or not entries:
        return None, ("graph.closure.reachable_functions names no reachable "
                      "function set; the reachable residual population cannot "
                      "be derived from the sidecar without it")
    pairs = []
    for entry in entries:
        if not isinstance(entry, str):
            return None, ("graph.closure.reachable_functions has a non-string "
                          "entry")
        match = _REACHABLE_ENTRY.match(entry)
        if match is None:
            return None, (f"graph.closure.reachable_functions entry {entry!r} "
                          "is not module:hex_address:name")
        module, address, _name = match.groups()
        value = _parse_address(address)
        if value is None:
            return None, (f"graph.closure.reachable_functions entry {entry!r} "
                          "carries a non-hex address")
        pairs.append((module, value))
    digest = closure.get("reachable_functions_sha256")
    if not isinstance(digest, str) or not digest:
        return None, ("graph.closure.reachable_functions carries no "
                      "reachable_functions_sha256; the ledger cannot be "
                      "independently validated against the bytes it records")
    recomputed = hashlib.sha256()
    for entry in sorted(entries):
        recomputed.update(entry.encode() + b"\n")
    if recomputed.hexdigest() != digest:
        return None, ("graph.closure.reachable_functions hashes to "
                      f"{recomputed.hexdigest()}, not the recorded {digest}")
    return pairs, None


# Documented fields a record may use to carry its artifact digest.  The
# canonical field is ``dso_sha256`` (emitted by the producer at the top level
# of every shard and sidecar record); the others are accepted legacy shapes so
# a record produced before the canonical field became mandatory can still be
# admitted, but only when it carries a digest *somewhere* documented.  A bare
# module name is never identity.
_RECORD_ARTIFACT_DIGEST_FIELDS = (
    "dso_sha256",
    "artifact_sha256",
)


def _record_artifact_digest(record):
    """Return ``(digest, documented_field)`` for a record, or ``(None, None)``.

    A record must bind to a specific artifact, not merely to a module name.
    The top-level ``dso_sha256`` is canonical; ``artifact_sha256`` at the top
    level or under ``semantic_identity`` (directly or in
    ``semantic_identity.artifact_local_witness``) is accepted as a documented
    legacy shape.  An unrecognised placement is treated as no digest, so the
    caller refuses rather than guessing.
    """
    if not isinstance(record, dict):
        return None, None
    for field in _RECORD_ARTIFACT_DIGEST_FIELDS:
        value = record.get(field)
        if isinstance(value, str) and value:
            return value, field
    identity = record.get("semantic_identity")
    if isinstance(identity, dict):
        value = identity.get("artifact_sha256")
        if isinstance(value, str) and value:
            return value, "semantic_identity.artifact_sha256"
        witness = identity.get("artifact_local_witness")
        if isinstance(witness, dict):
            value = witness.get("artifact_sha256")
            if isinstance(value, str) and value:
                return value, (
                    "semantic_identity.artifact_local_witness.artifact_sha256")
    return None, None


def _candidate_mismatch(module, digest, modules):
    """Return ``(refusal_code, detail)`` unless a record binds to the candidate.

    A record is bound to the candidate by a *specific artifact digest*: its
    module must map to a digest in the receipt's ``candidate_identity`` and the
    record's own digest must equal it.  A module name alone is not identity, an
    empty candidate-module mapping cannot bind anything, and a module whose
    receipt digest is absent is refused rather than treated as matching.
    """
    if not modules:
        return ("CD_RESIDUAL_INDEX_CANDIDATE",
                "the receipt's candidate_identity names no artifact digest; an "
                "empty candidate-module mapping cannot bind any record")
    token = _module_token(module)
    if token not in modules:
        return ("CD_RESIDUAL_INDEX_CANDIDATE",
                f"module {module!r} is not a module of the receipt candidate")
    expected = modules[token]
    if not isinstance(expected, str) or not expected:
        return ("CD_RESIDUAL_INDEX_CANDIDATE_DIGEST",
                f"the receipt records no artifact digest for module {module!r}")
    if not isinstance(digest, str) or not digest:
        return ("CD_RESIDUAL_INDEX_CANDIDATE_DIGEST",
                f"module {module!r} carries no artifact digest; a module name "
                "alone is not identity")
    if digest != expected:
        return ("CD_RESIDUAL_INDEX_CANDIDATE_DIGEST",
                f"module {module!r} maps to digest {digest}, not the receipt's "
                f"{expected}")
    return None


def residual_site_index(receipt: dict, repo: Path = REPO_ROOT) -> dict:
    """Verify the receipt's residual-site index over its shard files.

    The index (``edge_provenance.residual_site_index``) names the root, the
    shard count, the total record count and the shard path pattern.  Integrity
    relative to the receipt is necessary but not sufficient: it does not show
    that the shards cover the reachable population, because duplicated records
    can satisfy the total, an omitted record can be replaced by a duplicate,
    and a malformed or foreign record can be skipped.  The verifier therefore
    establishes, in bounded memory and against the edge-record sidecar:

    * well-formedness: every shard and sidecar record carries a ``dso``/module,
      a function and a call site, each an ``0x`` hex address (a malformed record
      is a refusal, never a skip);
    * uniqueness: no two shard records share a site identity, enforced by a
      temporary SQLite unique index rather than an in-memory set;
    * candidate binding: the receipt names a non-empty ``candidate_identity``
      module digest map, and every record carries an explicit artifact digest
      equal to the receipt's digest for its module; a record identified by a
      module name alone is refused, and so is a module whose receipt digest is
      absent;
    * sidecar binding: ``edge_provenance.records_sha256`` (and, when present,
      ``edge_provenance.admissibility.records_sha256``) must equal the digest
      of the exact sidecar bytes streamed here; a missing or mismatched digest
      refuses;
    * ledger binding: ``graph.closure.reachable_functions_sha256`` is required
      and must equal the digest of the newline-terminated ledger entries; the
      ledger is embedded in the receipt, so those entries are the bytes the
      analysis recorded;
    * exact set equality: the shard identities equal the reachable residual
      sites the sidecar records, derived independently from the shards.  The
      producer writes a shard row only for a site whose containing function is
      in the closure's reachable set, so the population is *not* every
      ``UNRESOLVED`` sidecar record: an unreachable function can carry an
      unresolved site, and a record demoted to ``UNRESOLVED`` from a proved set
      was graph-resolved.  The population is therefore the sidecar records
      whose disposition is ``UNRESOLVED`` (with no ``disposition_demotion``) or
      ``CONTRACT_BOUNDED`` *and* whose ``(module, function_address)`` is in the
      receipt's separately declared reachable-function ledger
      (``graph.closure.reachable_functions``); that ledger and its digest are
      checked rather than assumed.

    Each of the shard and sidecar stream is inserted into the same on-disk
    SQLite index, so peak memory stays flat regardless of population.  The
    ordered shard-digest chain root is re-derived as before.

    **Scope.**  The verifier establishes exact set equality between the shard
    records and the population *the analysis derived*: the receipt's own
    reachable-function ledger and edge-record sidecar.  It does **not** prove
    that the reachability analysis itself is complete.  A site the analysis
    omitted from both the sidecar and the ledger is invisible here, so a
    reachability omission inside the analysis is reproduced rather than
    detected.  This check answers "does the index cover the analysis's
    population?", not "is the analysis's population the true population?".
    """
    provenance = receipt.get("edge_provenance") or {}
    index = provenance.get("residual_site_index")
    totals = (receipt.get("precision") or {}).get("totals") or {}
    population = totals.get("reachable_unresolved_sites")
    result = {
        "schema": RESIDUAL_INDEX_SCHEMA,
        "present": isinstance(index, dict),
        **residual_site_index_scope(),
        "verified": False,
        "root": None,
        "recomputed_root": None,
        "shard_count": None,
        "total_records": None,
        "population_size": population if isinstance(population, int) else None,
        "matches_population": False,
        "shard_pattern": None,
        "shards_verified": 0,
        "identity_count": 0,
        "population_identities": 0,
        "reachable_functions": 0,
        "population_basis": None,
        "duplicate_identities": [],
        "missing_identities": [],
        "unexpected_identities": [],
        "check": None,
        "refusals": [],
    }
    if not isinstance(index, dict):
        return result

    def refuse(code: str, detail: str, source: str) -> None:
        result["refusals"].append({"code": code, "detail": detail,
                                   "source": source})

    result["root"] = index.get("root")
    result["shard_count"] = index.get("shard_count")
    result["total_records"] = index.get("total_records")
    result["shard_pattern"] = index.get("shard_pattern")

    if index.get("schema") != RESIDUAL_INDEX_SCHEMA:
        refuse("CD_RESIDUAL_INDEX_SCHEMA",
               f"edge_provenance.residual_site_index.schema is "
               f"{index.get('schema')!r}, not {RESIDUAL_INDEX_SCHEMA!r}",
               "edge_provenance.residual_site_index.schema")
    if index.get("algorithm") != RESIDUAL_INDEX_ALGORITHM:
        refuse("CD_RESIDUAL_INDEX_ALGORITHM",
               f"edge_provenance.residual_site_index.algorithm is "
               f"{index.get('algorithm')!r}, not {RESIDUAL_INDEX_ALGORITHM!r}",
               "edge_provenance.residual_site_index.algorithm")

    total = index.get("total_records")
    if not isinstance(total, int) or not isinstance(population, int):
        refuse("CD_RESIDUAL_INDEX_TOTAL",
               "the index total and precision.totals.reachable_unresolved_sites "
               "must both be integers",
               "edge_provenance.residual_site_index.total_records")
    elif total != population:
        refuse("CD_RESIDUAL_INDEX_TOTAL",
               f"the index records {total} site(s) but the receipt reports "
               f"{population} reachable unresolved site(s)",
               "edge_provenance.residual_site_index.total_records against "
               "precision.totals.reachable_unresolved_sites")
    else:
        result["matches_population"] = True

    shard_count = index.get("shard_count")
    pattern = index.get("shard_pattern")
    root = index.get("root")
    if not isinstance(shard_count, int) or shard_count < 1:
        refuse("CD_RESIDUAL_INDEX_SHARDS",
               f"edge_provenance.residual_site_index.shard_count is "
               f"{shard_count!r}; a populated index has at least one shard",
               "edge_provenance.residual_site_index.shard_count")
    if not isinstance(pattern, str) or not pattern:
        refuse("CD_RESIDUAL_INDEX_PATTERN",
               "edge_provenance.residual_site_index.shard_pattern names no path",
               "edge_provenance.residual_site_index.shard_pattern")
    if result["refusals"]:
        return result

    digests = []
    lines_total = 0
    for ordinal in range(shard_count):
        try:
            name = pattern.format(ordinal=ordinal)
        except (KeyError, IndexError, ValueError):
            refuse("CD_RESIDUAL_INDEX_PATTERN",
                   f"shard_pattern {pattern!r} does not accept an ordinal",
                   "edge_provenance.residual_site_index.shard_pattern")
            return result
        path = Path(name)
        if not path.is_absolute():
            path = repo / path
        if not path.is_file():
            refuse("CD_RESIDUAL_INDEX_SHARD_MISSING",
                   f"shard {ordinal} is absent at {path}",
                   "edge_provenance.residual_site_index.shard_pattern")
            return result
        digest, lines = _sha256_and_lines(path)
        digests.append(digest)
        lines_total += lines
        result["shards_verified"] = ordinal + 1

    recomputed = _residual_index_root(digests)
    result["recomputed_root"] = recomputed
    if root != recomputed:
        refuse("CD_RESIDUAL_INDEX_ROOT",
               f"the shard digests chain to {recomputed} but the receipt records "
               f"root {root}",
               "edge_provenance.residual_site_index.root")
    if lines_total != total:
        refuse("CD_RESIDUAL_INDEX_TOTAL",
               f"the shard files hold {lines_total} record(s) but the index "
               f"records {total}",
               "edge_provenance.residual_site_index.total_records")
    if result["refusals"]:
        return result

    # ---- reachable-population completeness against the edge-record sidecar ---
    provenance = receipt.get("edge_provenance") or {}
    records_path = provenance.get("records_path")
    modules = _candidate_modules(receipt)
    if not modules:
        refuse("CD_RESIDUAL_INDEX_CANDIDATE",
               "the receipt's candidate_identity names no artifact digest; an "
               "empty candidate-module mapping cannot bind any record, so no "
               "record is shown to belong to this build", "candidate_identity")
        return result
    reachable, reachability_problem = _reachable_functions(receipt)
    if reachability_problem is not None:
        refuse("CD_RESIDUAL_INDEX_REACHABILITY", reachability_problem,
               "graph.closure.reachable_functions")
        return result
    result["reachable_functions"] = len(reachable)
    result["population_basis"] = (
        "reachable unresolved residual sites: sidecar records whose "
        "disposition is UNRESOLVED with no disposition_demotion, or "
        "CONTRACT_BOUNDED, and whose containing function is in "
        "graph.closure.reachable_functions")
    if not isinstance(records_path, str) or not records_path:
        refuse("CD_RESIDUAL_INDEX_SIDECAR",
               "edge_provenance.records_path names no sidecar; the shard total "
               "cannot be shown to cover the reachable population without the "
               "full record stream",
               "edge_provenance.records_path")
        return result
    sidecar = Path(records_path)
    if not sidecar.is_absolute():
        sidecar = repo / sidecar
    if not sidecar.is_file():
        refuse("CD_RESIDUAL_INDEX_SIDECAR",
               f"the edge-record sidecar is absent at {sidecar}",
               "edge_provenance.records_path")
        return result

    duplicate_seen = []
    missing_seen = []
    unexpected_seen = []

    with tempfile.TemporaryDirectory(prefix="cd-residual-") as tmp:
        connection = sqlite3.connect(str(Path(tmp) / "identities.sqlite3"))
        try:
            connection.execute("PRAGMA journal_mode=OFF")
            connection.execute("PRAGMA synchronous=OFF")
            connection.execute("PRAGMA temp_store=FILE")
            connection.execute("PRAGMA cache_size=-2048")
            connection.execute("CREATE TABLE shard(id TEXT PRIMARY KEY)")
            connection.execute("CREATE TABLE population(id TEXT PRIMARY KEY)")
            connection.execute("CREATE TABLE reachable(id TEXT PRIMARY KEY)")

            def insert(table: str, identity) -> bool:
                before = connection.total_changes
                connection.execute(
                    f"INSERT OR IGNORE INTO {table}(id) VALUES (?)",
                    (_identity_text(identity),))
                return connection.total_changes != before

            for module, function in reachable:
                connection.execute(
                    "INSERT OR IGNORE INTO reachable(id) VALUES (?)",
                    (_function_key(module, function),))

            # Pass A: the shards.  A malformed record is a refusal, never a skip.
            for ordinal in range(shard_count):
                path = Path(pattern.format(ordinal=ordinal))
                if not path.is_absolute():
                    path = repo / path
                with open(path, "rb") as fh:
                    for lineno, raw in enumerate(fh, 1):
                        try:
                            record = json.loads(raw)
                        except (ValueError, UnicodeDecodeError):
                            refuse("CD_RESIDUAL_INDEX_MALFORMED",
                                   f"shard {ordinal} line {lineno} is not JSON",
                                   f"shard:{ordinal}:{lineno}")
                            continue
                        identity, problem = _shard_record_identity(record)
                        if problem is not None:
                            refuse("CD_RESIDUAL_INDEX_MALFORMED",
                                   f"shard {ordinal} line {lineno}: {problem}",
                                   f"shard:{ordinal}:{lineno}")
                            continue
                        digest, _digest_field = _record_artifact_digest(record)
                        mismatch = _candidate_mismatch(
                            identity[0], digest, modules)
                        if mismatch is not None:
                            code, detail = mismatch
                            refuse(code,
                                   f"shard {ordinal} line {lineno}: {detail}",
                                   f"shard:{ordinal}:{lineno}")
                            continue
                        if not insert("shard", identity):
                            if len(duplicate_seen) < 5:
                                duplicate_seen.append(_identity_text(identity))
                            refuse("CD_RESIDUAL_INDEX_DUPLICATE",
                                   "the site identity "
                                   f"{_identity_text(identity)} appears more "
                                   f"than once (shard {ordinal} line {lineno})",
                                   f"shard:{ordinal}:{lineno}")

            # Pass B: the sidecar, streamed again for the independent population.
            # The same bytes are hashed so the receipt's recorded digest can be
            # independently compared with what this verifier actually read.
            sidecar_hasher = hashlib.sha256()
            sidecar_lines = 0
            with open(sidecar, "rb") as fh:
                for lineno, raw in enumerate(fh, 1):
                    sidecar_hasher.update(raw)
                    sidecar_lines += 1
                    try:
                        record = json.loads(raw)
                    except (ValueError, UnicodeDecodeError):
                        refuse("CD_RESIDUAL_INDEX_SIDECAR_MALFORMED",
                               f"sidecar line {lineno} is not JSON",
                               f"sidecar:{lineno}")
                        continue
                    identity, disposition, demotion, problem = \
                        _sidecar_record_identity(record)
                    if problem is not None:
                        refuse("CD_RESIDUAL_INDEX_SIDECAR_MALFORMED",
                               f"sidecar line {lineno}: {problem}",
                               f"sidecar:{lineno}")
                        continue
                    digest, _digest_field = _record_artifact_digest(record)
                    mismatch = _candidate_mismatch(
                        identity[0], digest, modules)
                    if mismatch is not None:
                        code, detail = mismatch
                        refuse(code,
                               f"sidecar line {lineno}: {detail}",
                               f"sidecar:{lineno}")
                        continue
                    # A residual site is graph-unresolved and in a reachable
                    # function.  A demoted record was proven and then demoted,
                    # so it was not part of the producer's residual mapping.
                    if demotion is None and disposition in ("UNRESOLVED",
                                                           "CONTRACT_BOUNDED"):
                        reachable_hit = connection.execute(
                            "SELECT 1 FROM reachable WHERE id=?",
                            (_function_key(identity[0], identity[1]),)
                        ).fetchone()
                        if reachable_hit is None:
                            continue
                        if not insert("population", identity):
                            if len(duplicate_seen) < 5:
                                duplicate_seen.append(_identity_text(identity))
                            refuse("CD_RESIDUAL_INDEX_SIDECAR_DUPLICATE",
                                   "the sidecar records the site identity "
                                   f"{_identity_text(identity)} more than once "
                                   f"(line {lineno})",
                                   f"sidecar:{lineno}")

            computed_sidecar = sidecar_hasher.hexdigest()
            recorded_sidecar = provenance.get("records_sha256")
            if not isinstance(recorded_sidecar, str) or not recorded_sidecar:
                refuse("CD_RESIDUAL_INDEX_SIDECAR_DIGEST",
                       "edge_provenance.records_sha256 is absent; the sidecar "
                       "bytes are not bound to the receipt",
                       "edge_provenance.records_sha256")
            elif recorded_sidecar != computed_sidecar:
                refuse("CD_RESIDUAL_INDEX_SIDECAR_DIGEST",
                       f"the sidecar hashes to {computed_sidecar}, not the "
                       f"recorded {recorded_sidecar}",
                       "edge_provenance.records_sha256 against "
                       "edge_provenance.records_path")
            admissible = provenance.get("admissibility") or {}
            admissible_sidecar = admissible.get("records_sha256")
            if (isinstance(admissible_sidecar, str) and admissible_sidecar
                    and admissible_sidecar != computed_sidecar):
                refuse("CD_RESIDUAL_INDEX_SIDECAR_DIGEST",
                       "edge_provenance.admissibility.records_sha256 is "
                       f"{admissible_sidecar}, not the sidecar's "
                       f"{computed_sidecar}",
                       "edge_provenance.admissibility.records_sha256")
            recorded_lines = provenance.get("sidecar_lines")
            if isinstance(recorded_lines, int) and recorded_lines != sidecar_lines:
                refuse("CD_RESIDUAL_INDEX_SIDECAR_DIGEST",
                       f"the sidecar holds {sidecar_lines} line(s) but the "
                       f"receipt records {recorded_lines}",
                       "edge_provenance.sidecar_lines")

            result["identity_count"] = connection.execute(
                "SELECT COUNT(*) FROM shard").fetchone()[0]
            result["population_identities"] = connection.execute(
                "SELECT COUNT(*) FROM population").fetchone()[0]
            result["duplicate_identities"] = duplicate_seen

            missing_rows = connection.execute(
                "SELECT id FROM population EXCEPT SELECT id FROM shard")
            for (identity,) in missing_rows:
                if len(missing_seen) < 5:
                    missing_seen.append(identity)
            missing_count = connection.execute(
                "SELECT COUNT(*) FROM (SELECT id FROM population EXCEPT "
                "SELECT id FROM shard)").fetchone()[0]
            result["missing_identities"] = missing_seen

            unexpected_rows = connection.execute(
                "SELECT id FROM shard EXCEPT SELECT id FROM population")
            for (identity,) in unexpected_rows:
                if len(unexpected_seen) < 5:
                    unexpected_seen.append(identity)
            unexpected_count = connection.execute(
                "SELECT COUNT(*) FROM (SELECT id FROM shard EXCEPT "
                "SELECT id FROM population)").fetchone()[0]
            result["unexpected_identities"] = unexpected_seen
        finally:
            connection.close()

    if result["population_identities"] != population:
        refuse("CD_RESIDUAL_INDEX_POPULATION",
               "the edge-record sidecar declares "
               f"{result['population_identities']} reachable unresolved "
               f"site(s) but the receipt reports {population}",
               "edge_provenance.records_path against "
               "precision.totals.reachable_unresolved_sites")
    if missing_count:
        refuse("CD_RESIDUAL_INDEX_OMITTED",
               f"{missing_count} reachable site(s) have no shard record; "
               f"first omitted identity: {missing_seen[0] if missing_seen else '?'}",
               "edge_provenance.residual_site_index against "
               "edge_provenance.records_path")
    if unexpected_count:
        refuse("CD_RESIDUAL_INDEX_UNEXPECTED",
               f"{unexpected_count} shard record(s) are not in the sidecar's "
               f"reachable population; first unexpected identity: "
               f"{unexpected_seen[0] if unexpected_seen else '?'}",
               "edge_provenance.residual_site_index against "
               "edge_provenance.records_path")
    if result["refusals"]:
        return result

    result["verified"] = True
    result["check"] = {
        "procedure": (
            "re-hash each residual-site shard file, count its records and "
            "recompute the ordered shard-digest chain; verify the receipt's "
            "separately declared reachable-function ledger and its digest; "
            "then stream the shards and the edge-record sidecar into one "
            "on-disk SQLite unique index and require the shard identities to "
            "equal exactly the sidecar's reachable unresolved residual sites "
            "(UNRESOLVED with no demotion, or CONTRACT_BOUNDED, in a "
            "reachable function)"),
        "inputs": ([pattern, str(sidecar),
                   "graph.closure.reachable_functions"]),
        "candidate_identity": _candidate_identity(receipt),
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "covered",
            "root": root,
            "shard_count": shard_count,
            "total_records": total,
            "shards_verified": shard_count,
            "identity_count": result["identity_count"],
            "population_identities": result["population_identities"],
            "reachable_functions": result["reachable_functions"],
            "population_basis": result["population_basis"],
        },
    }
    return result


# --------------------------------------------------------------------------- #
# streamed exclusion population (G12/G13)
# --------------------------------------------------------------------------- #
#
# ``precision.residual_sites`` is a bounded *prefix* of the reachable residual
# population, so an exclusion verdict computed from it answers "do the first
# RESIDUAL_SITE_RECORD_LIMIT sites pass?", not "does the population pass?".
# The sharded index covers every site; this section classifies that population
# from the shards, one record at a time, and exposes counters rather than the
# rows.  The verdict then reads the streamed totals, and the embedded prefix is
# presentation only.
#
# A record is classified exactly as the per-row audit classifies the embedded
# row (``_residual_site_scoped`` plus the registered slot/field observations):
#
#   * ``pass``               -- a per-site ABI-contract bound (external target
#                               set the contract registry knows and scopes);
#   * ``explicitly_scoped``  -- an enumerated in-image set (``CLOSED_TARGET_SET_*``
#                               or an ABI class the closure engine reports as a
#                               closed target set) or a residual field covered by
#                               a complete declared non-claim;
#   * ``fail``               -- no bound of either kind.
#
# Every record lands in exactly one category, so
# ``passing + failing + scoped == population`` is the invariant the aggregate
# must satisfy before it may be read population-wide.

EXCLUSION_POPULATION_STREAMED = "streamed-population"
EXCLUSION_POPULATION_EMBEDDED = "embedded-sample"
EXCLUSION_POPULATION_SCHEMA = (
    "openssl-rs/etp-t10/streamed-exclusion-population/v1")
RESIDUAL_POPULATION_EXAMPLE_LIMIT = 20


def _residual_record_site(record: dict) -> dict:
    """The site shape the per-row observation helpers read, from a shard row."""
    return {
        "dso": record.get("dso"),
        "function": record.get("function"),
        "call_site": record.get("call_site"),
        "reason": record.get("reason"),
        "class": record.get("class"),
        "text": record.get("text"),
    }


def _residual_record_id(record: dict, ordinal: int) -> str:
    """A stable example id derived from the site identity, never the ordinal."""
    module = record.get("dso")
    function = record.get("function")
    call_site = record.get("call_site")
    if all(isinstance(v, str) and v for v in (module, function, call_site)):
        return f"RESID:{module}:{function}:{call_site}"
    return f"RESID:ordinal:{ordinal}"


def _residual_declared_non_claim(field_record) -> bool:
    """Whether a complete declared residual non-claim names this observed field."""
    if not isinstance(field_record, dict):
        return False
    field = field_record.get("field")
    for declaration in DECLARED_NON_CLAIMS:
        selector = declaration.get("selector") or {}
        if selector.get("kind") != "residual":
            continue
        if selector.get("field") and selector.get("field") != field:
            continue
        if _non_claim_missing(declaration):
            continue
        return True
    return False


def _streamed_residual_category(record: dict, identity: dict,
                                repo: Path) -> str:
    """Classify one residual record as ``pass`` / ``fail`` / ``explicitly_scoped``.

    The class-based decision is the per-row rule.  For a ``materialised`` or
    ``field`` record the registered slot/field observations are attempted, but
    only when the recorded candidate resolves; an unresolvable candidate makes
    the observation return ``None`` and the record is never silently promoted.
    """
    cls = record.get("class")
    if not isinstance(cls, str) or not cls:
        return "fail"
    if cls.startswith(CLOSED_TARGET_SET_PREFIX):
        return "explicitly_scoped"
    try:
        bound_kind = _closure_engine().classify_bound_kind(cls)
    except Exception:  # noqa: BLE001 -- an unavailable classifier is not a pass
        bound_kind = None
    if bound_kind == "closed-target-set":
        return "explicitly_scoped"
    if cls in ("materialised", "field"):
        site = _residual_record_site(record)
        slot = _slot_contract_check(site, identity, repo)
        if (isinstance(slot, dict)
                and (slot.get("result") or {}).get("decision") == "bounded"):
            return "pass"
        observed, field_record = _field_contract_refusal(site, identity, repo)
        if observed and _residual_declared_non_claim(field_record):
            return "explicitly_scoped"
    if _residual_site_scoped(cls):
        return "pass"
    return "fail"


def _residual_population_result() -> dict:
    return {
        "schema": EXCLUSION_POPULATION_SCHEMA,
        "population": EXCLUSION_POPULATION_EMBEDDED,
        "population_covered": None,
        "population_size": None,
        "population_wide": False,
        "invariant_holds": False,
        "passing_total": 0,
        "failing_total": 0,
        "scoped_total": 0,
        "passing_ids": [],
        "failing_ids": [],
        "scoped_ids": [],
        "passing_ids_truncated": False,
        "failing_ids_truncated": False,
        "scoped_ids_truncated": False,
        "index_present": False,
        "index_verified": False,
        "streamed_attempted": False,
        "streamed_refused": False,
        "root": None,
        "recomputed_root": None,
        "shard_count": None,
        "total_records": None,
        "refusals": [],
    }


def _accumulate_residual(result: dict, category: str,
                         record: dict, ordinal: int) -> None:
    key = {"pass": "passing", "fail": "failing",
           "explicitly_scoped": "scoped"}[category]
    result[f"{key}_total"] += 1
    ids = result[f"{key}_ids"]
    if len(ids) < RESIDUAL_POPULATION_EXAMPLE_LIMIT:
        ids.append(_residual_record_id(record, ordinal))


def _finalise_example_lists(result: dict) -> None:
    for key in ("passing", "failing", "scoped"):
        result[f"{key}_ids_truncated"] = (
            result[f"{key}_total"] > len(result[f"{key}_ids"]))


def _classify_embedded_population(receipt: dict, identity: dict,
                                 repo: Path, result: dict) -> None:
    """Classify the bounded embedded prefix (the fallback presentation)."""
    precision = receipt.get("precision") or {}
    sites = precision.get("residual_sites")
    sites = sites if isinstance(sites, list) else []
    totals = precision.get("totals") or {}
    declared = totals.get("reachable_unresolved_sites")
    for ordinal, record in enumerate(sites, 1):
        if not isinstance(record, dict):
            result["refusals"].append({
                "code": "CD_EXCLUSION_POPULATION_MALFORMED",
                "detail": f"precision.residual_sites[{ordinal - 1}] is not an object",
                "source": "precision.residual_sites",
            })
            continue
        _accumulate_residual(
            result, _streamed_residual_category(record, identity, repo),
            record, ordinal)
    result["population_covered"] = len(sites)
    result["population_size"] = declared if isinstance(declared, int) else len(sites)
    # The embedded list is bounded and classified completely, so its own
    # accounting is internally consistent; it is still not the population.
    accounted = (result["passing_total"] + result["failing_total"]
                 + result["scoped_total"])
    result["invariant_holds"] = (
        not result["refusals"] and accounted == len(sites))
    _finalise_example_lists(result)


def _resolve_shard_path(name: str, repo: Path,
                        shard_root: Path | None) -> Path:
    """Resolve one shard path; ``shard_root`` names a retained copy by basename."""
    path = Path(name)
    if path.is_absolute():
        return path
    candidate = repo / path
    if candidate.is_file() or shard_root is None:
        return candidate
    return Path(shard_root) / path.name


def streamed_residual_population(receipt: dict, *, identity: dict | None = None,
                                 repo: Path = REPO_ROOT,
                                 shard_root: Path | None = None) -> dict:
    """Classify the residual population from the shards, in bounded memory.

    The population is streamed one JSONL record at a time; only counters and at
    most :data:`RESIDUAL_POPULATION_EXAMPLE_LIMIT` example ids per category are
    retained.  The population size is the digest-checked index's
    ``total_records``, cross-checked against the shard line count and
    ``precision.totals.reachable_unresolved_sites``.  The result is readable
    population-wide only when ``population == "streamed-population"`` and
    ``invariant_holds`` is true, which requires
    ``passing + failing + scoped == population``.

    When the index is absent, or the shards cannot be read or do not verify,
    the embedded prefix is classified instead and the result is labelled
    ``embedded-sample`` with ``population_wide: false``.  A fallback is never a
    pass: the verdict only accepts ``streamed-population`` with the invariant.
    """
    result = _residual_population_result()
    identity = identity if identity is not None else _candidate_identity(receipt)
    provenance = receipt.get("edge_provenance") or {}
    index = provenance.get("residual_site_index")
    precision = receipt.get("precision") or {}
    totals = precision.get("totals") or {}
    declared_population = totals.get("reachable_unresolved_sites")

    if not isinstance(index, dict):
        _classify_embedded_population(receipt, identity, repo, result)
        return result

    result["index_present"] = True
    result["streamed_attempted"] = True
    result["root"] = index.get("root")
    result["shard_count"] = index.get("shard_count")
    result["total_records"] = index.get("total_records")

    def fall_back(code: str, detail: str, source: str) -> dict:
        result["refusals"].append(
            {"code": code, "detail": detail, "source": source})
        result["streamed_refused"] = True
        result["invariant_holds"] = False
        result["population_wide"] = False
        result["population"] = EXCLUSION_POPULATION_EMBEDDED
        _classify_embedded_population(receipt, identity, repo, result)
        return result

    if index.get("schema") != RESIDUAL_INDEX_SCHEMA:
        return fall_back(
            "CD_EXCLUSION_POPULATION_INDEX_SCHEMA",
            f"edge_provenance.residual_site_index.schema is "
            f"{index.get('schema')!r}, not {RESIDUAL_INDEX_SCHEMA!r}",
            "edge_provenance.residual_site_index.schema")
    if index.get("algorithm") != RESIDUAL_INDEX_ALGORITHM:
        return fall_back(
            "CD_EXCLUSION_POPULATION_INDEX_ALGORITHM",
            f"edge_provenance.residual_site_index.algorithm is "
            f"{index.get('algorithm')!r}, not {RESIDUAL_INDEX_ALGORITHM!r}",
            "edge_provenance.residual_site_index.algorithm")
    shard_count = index.get("shard_count")
    pattern = index.get("shard_pattern")
    total = index.get("total_records")
    if not isinstance(shard_count, int) or shard_count < 1:
        return fall_back(
            "CD_EXCLUSION_POPULATION_SHARDS",
            f"edge_provenance.residual_site_index.shard_count is "
            f"{shard_count!r}; a populated index has at least one shard",
            "edge_provenance.residual_site_index.shard_count")
    if not isinstance(pattern, str) or not pattern:
        return fall_back(
            "CD_EXCLUSION_POPULATION_PATTERN",
            "edge_provenance.residual_site_index.shard_pattern names no path",
            "edge_provenance.residual_site_index.shard_pattern")
    if not isinstance(total, int) or total < 0:
        return fall_back(
            "CD_EXCLUSION_POPULATION_TOTAL",
            f"edge_provenance.residual_site_index.total_records is {total!r}",
            "edge_provenance.residual_site_index.total_records")
    if isinstance(declared_population, int) and declared_population != total:
        return fall_back(
            "CD_EXCLUSION_POPULATION_TOTAL",
            f"the index records {total} site(s) but "
            f"precision.totals.reachable_unresolved_sites is "
            f"{declared_population}",
            "edge_provenance.residual_site_index.total_records against "
            "precision.totals.reachable_unresolved_sites")

    paths = []
    digests = []
    lines_total = 0
    for ordinal in range(shard_count):
        try:
            name = pattern.format(ordinal=ordinal)
        except (KeyError, IndexError, ValueError):
            return fall_back(
                "CD_EXCLUSION_POPULATION_PATTERN",
                f"shard_pattern {pattern!r} does not accept an ordinal",
                "edge_provenance.residual_site_index.shard_pattern")
        path = _resolve_shard_path(name, repo, shard_root)
        if not path.is_file():
            return fall_back(
                "CD_EXCLUSION_POPULATION_SHARD_MISSING",
                f"shard {ordinal} is absent at {path}",
                "edge_provenance.residual_site_index.shard_pattern")
        digest, lines = _sha256_and_lines(path)
        paths.append(path)
        digests.append(digest)
        lines_total += lines

    recomputed = _residual_index_root(digests)
    result["recomputed_root"] = recomputed
    if index.get("root") != recomputed:
        return fall_back(
            "CD_EXCLUSION_POPULATION_ROOT",
            f"the shard digests chain to {recomputed} but the receipt records "
            f"root {index.get('root')}",
            "edge_provenance.residual_site_index.root")
    if lines_total != total:
        return fall_back(
            "CD_EXCLUSION_POPULATION_TOTAL",
            f"the shard files hold {lines_total} record(s) but the index "
            f"records {total}",
            "edge_provenance.residual_site_index.total_records")
    result["index_verified"] = True

    ordinal = 0
    for path in paths:
        with open(path, "rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                ordinal += 1
                try:
                    record = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    return fall_back(
                        "CD_EXCLUSION_POPULATION_MALFORMED",
                        f"{path.name} line {lineno} is not JSON",
                        f"shard:{path.name}:{lineno}")
                _identity, problem = _shard_record_identity(record)
                if problem is not None:
                    return fall_back(
                        "CD_EXCLUSION_POPULATION_MALFORMED",
                        f"{path.name} line {lineno}: {problem}",
                        f"shard:{path.name}:{lineno}")
                _accumulate_residual(
                    result, _streamed_residual_category(record, identity, repo),
                    record, ordinal)

    population = result["passing_total"] + result["failing_total"] \
        + result["scoped_total"]
    if ordinal != total or population != total:
        return fall_back(
            "CD_EXCLUSION_POPULATION_INVARIANT",
            f"the exclusion invariant does not hold: passing "
            f"{result['passing_total']} + failing {result['failing_total']} + "
            f"explicitly_scoped {result['scoped_total']} = {population}, but "
            f"the digest-checked population is {total} and {ordinal} record(s) "
            "were streamed",
            "edge_provenance.residual_site_index.total_records")

    _finalise_example_lists(result)
    result["population"] = EXCLUSION_POPULATION_STREAMED
    result["population_covered"] = population
    result["population_size"] = total
    result["population_wide"] = True
    result["invariant_holds"] = True
    return result


def _coverage_rows(receipt, consumer, repo: Path = REPO_ROOT) -> list:
    """Omissions the receipt records as counts or lists rather than per edge."""
    rows = []
    precision = receipt.get("precision") or {}
    totals = precision.get("totals") or {}
    sites = precision.get("residual_sites") or []
    reachable = totals.get("reachable_unresolved_sites")
    ordinal = 0

    def add(statement, source, category=CATEGORY_RESIDUAL, *, check=None,
            edge=None, reason=""):
        nonlocal ordinal
        ordinal += 1
        rows.append({
            "id": _row_id(f"EX-{consumer.upper()}-COV", ordinal),
            "consumer": consumer,
            "category": category,
            "edge": edge,
            "statement": statement,
            "reason": reason,
            "check": check,
            "source": source,
        })
        rows[-1]["bar"] = _evaluate_bar(edge, reason, check)
        if check is None:
            rows[-1]["bar"]["disposition"] = DISPOSITION_ASSERTION

    if isinstance(reachable, int) and len(sites) < reachable:
        # The embedded list is a bounded sample.  The omitted members are in the
        # indexed sidecar; when that index verifies, every reachable site has a
        # per-site record and the omission is covered, otherwise it stays a
        # failing count (the A0-F01 reading).
        index = residual_site_index(receipt, repo)
        if index["verified"]:
            add(
                f"all {reachable} reachable unresolved indirect site(s) have a "
                f"per-site record in the indexed sidecar (index root "
                f"{index['root']}, {index['shard_count']} shard(s), "
                f"{index['identity_count']} distinct site identities, "
                f"{index['total_records']} records)",
                "edge_provenance.residual_site_index against "
                "precision.totals.reachable_unresolved_sites",
                check=index["check"],
                edge={"identity": f"residual-site-index:{index['root']}"},
                reason=("the shard files re-hash to the recorded ordered chain "
                        "root, their line counts sum to the recorded total, and "
                        "their distinct site identities equal the edge-record "
                        "sidecar's reachable unresolved residual identities "
                        "exactly (the receipt's reachable-function ledger "
                        "distinguishes them from unresolved sites in "
                        "unreachable functions)"))
        else:
            add(
                f"{reachable - len(sites)} of {reachable} reachable unresolved indirect "
                f"site(s) have no per-site record (the receipt records {len(sites)})",
                "precision.residual_sites against precision.totals.reachable_unresolved_sites")
    unclassified = precision.get("unclassified_reachable_sites") or []
    if unclassified:
        add(
            f"{len(unclassified)} reachable indirect site(s) are unclassified",
            "precision.unclassified_reachable_sites")
    boundary = receipt.get("boundary_coverage") or {}
    for index, path in enumerate(boundary.get("reachable_files_without_receipt") or []):
        add(
            f"reachable file {path} has no receipt",
            f"boundary_coverage.reachable_files_without_receipt[{index}]")
    conflicts = receipt.get("disposition_conflicts") or {}
    for key in ("unresolved_obligation_count", "unresolved_edge_count"):
        value = conflicts.get(key)
        if isinstance(value, int) and value > 0:
            add(
                f"{value} unresolved disposition conflict(s) recorded in {key}",
                f"disposition_conflicts.{key}")
    return rows


# --------------------------------------------------------------------------- #
# embedded residual-site sample bound (A0-F01)
# --------------------------------------------------------------------------- #

SAMPLE_BOUND_SCHEMA = "openssl-rs/etp-t10/residual-site-sample-bound/1"
SAMPLE_BOUND_STATUSES = ("COMPLETE", "TRUNCATED_BOUNDED", "TRUNCATED_UNBOUNDED")


def residual_sample_bound(receipt: dict) -> dict:
    """Whether an embedded residual-site list declares that it is a sample.

    A list shorter than the population it is drawn from is a sample, and a sample
    is admissible only when the record states its own size, the population size
    and the rule that selected it.  Without those fields a reader cannot tell a
    prefix from a census, which is the A0-F01 defect: 200 per-site rows beside a
    449-site total reads as 200 unresolved sites with the rest closed.

    A complete list needs no bound.  A sample whose record carries no bound is
    refused as ``CD_RESIDUAL_SAMPLE_UNBOUNDED``; a bound whose numbers disagree
    with the record, or that names no selection rule, is refused as
    ``CD_RESIDUAL_SAMPLE_MISMATCH`` or ``CD_RESIDUAL_SAMPLE_RULE_MISSING``.  A
    record that cannot establish its selection rule states
    ``TRUNCATED_UNBOUNDED`` and, because the rule is then ``UNKNOWN``, must name
    the method that would establish it.
    """
    precision = receipt.get("precision") or {}
    sites = precision.get("residual_sites")
    totals = precision.get("totals") or {}
    population = totals.get("reachable_unresolved_sites")
    result = {
        "schema": SAMPLE_BOUND_SCHEMA,
        "embedded_members": len(sites) if isinstance(sites, list) else None,
        "population_size": population if isinstance(population, int) else None,
        "is_sample": False,
        "bound_declared": isinstance(precision.get("residual_sites_bound"), dict),
        "status": None,
        "refused": False,
        "refusals": [],
    }
    if not isinstance(sites, list) or not isinstance(population, int):
        return result
    if len(sites) >= population:
        result["status"] = "COMPLETE"
        return result

    result["is_sample"] = True

    def refuse(code: str, detail: str, source: str) -> None:
        result["refusals"].append({"code": code, "detail": detail,
                                   "source": source})
        result["refused"] = True

    bound = precision.get("residual_sites_bound")
    if not isinstance(bound, dict):
        result["status"] = "TRUNCATED_UNBOUNDED"
        refuse(
            "CD_RESIDUAL_SAMPLE_UNBOUNDED",
            f"precision.residual_sites holds {len(sites)} member(s) against "
            f"precision.totals.reachable_unresolved_sites = {population}, and "
            "precision.residual_sites_bound is absent: the record does not state "
            "that the list is a sample, its selection rule or the population it "
            "is drawn from",
            "precision.residual_sites against precision.totals")
        return result

    status = bound.get("status")
    result["status"] = status if status in SAMPLE_BOUND_STATUSES else None
    if status not in ("TRUNCATED_BOUNDED", "TRUNCATED_UNBOUNDED"):
        refuse(
            "CD_RESIDUAL_SAMPLE_MISMATCH",
            f"precision.residual_sites_bound.status is {status!r}; a list shorter "
            "than its population must read 'TRUNCATED_BOUNDED' or "
            "'TRUNCATED_UNBOUNDED'",
            "precision.residual_sites_bound.status")
    for key, expected in (("sample_size", len(sites)),
                          ("population_size", population),
                          ("omitted_members", population - len(sites))):
        if bound.get(key) != expected:
            refuse(
                "CD_RESIDUAL_SAMPLE_MISMATCH",
                f"precision.residual_sites_bound.{key} is {bound.get(key)!r}; the "
                f"record's own members and totals give {expected}",
                f"precision.residual_sites_bound.{key}")

    rule = bound.get("selection_rule")
    stated = rule if isinstance(rule, str) else (
        rule.get("rule") if isinstance(rule, dict) else None)
    stated = stated.strip() if isinstance(stated, str) else ""
    if not stated:
        refuse(
            "CD_RESIDUAL_SAMPLE_RULE_MISSING",
            "precision.residual_sites_bound.selection_rule states no rule, so the "
            "sample cannot be re-derived",
            "precision.residual_sites_bound.selection_rule")
    elif stated == "UNKNOWN":
        method = (rule.get("method_that_would_establish")
                  if isinstance(rule, dict) else None)
        if not (isinstance(method, str) and method.strip()):
            refuse(
                "CD_RESIDUAL_SAMPLE_RULE_MISSING",
                "precision.residual_sites_bound.selection_rule reads 'UNKNOWN' and "
                "names no method that would establish the rule",
                "precision.residual_sites_bound.selection_rule")
    result["refused"] = bool(result["refusals"])
    return result


def _analysis_read_set_arguments(read_set, candidate_identity,
                                 identity_sections=None):
    """Derive the LIMIT-0004 bar from a present ``analysis_read_set`` record.

    The row passes only when the executed derivation recorded a non-empty
    read-set, every observed input is declared, the declaration covers every
    observed input, and (when the receipt carries the identity) the read-set's
    declaration agrees with ``analysis_identity.included_sections``.  Otherwise
    it returns ``check=None`` and a reason that names the first undeclared input
    (or the empty read-set).
    """
    if not isinstance(read_set, dict):
        return None, ""
    if read_set.get("nonempty") is not True:
        return None, ("the analysis read-set is empty: no input read was "
                      "recorded, so input completeness is not witnessed")
    if isinstance(identity_sections, list):
        declared = set(read_set.get("declared_sections") or [])
        identity = set(identity_sections)
        if identity != declared:
            return None, (
                "precision.analysis_read_set.declared_sections disagrees with "
                "graph.closure.analysis_identity.included_sections (only in "
                f"the identity: {sorted(identity - declared)}; only in the "
                f"read-set: {sorted(declared - identity)})")
    if (read_set.get("within_declared") is not True
            or read_set.get("declaration_covers_observed") is not True):
        first = read_set.get("first_undeclared")
        named = (json.dumps(first, sort_keys=True)
                 if isinstance(first, dict) else "an unnamed input")
        return None, ("the analysis read-set contains an input the identity "
                      f"does not declare: {named}")
    # Whole-file witness (path, size, sha256).  Present only on receipts built
    # at tool version 7+; a historical receipt without it keeps the section-only
    # bar.  When present it must be complete and bound to the candidate.
    whole = read_set.get("read_set")
    whole_result = None
    if isinstance(whole, dict):
        if whole.get("read_set_complete") is not True:
            return None, (
                "the whole-file analysis read-set is incomplete: missing "
                f"{sorted(whole.get('missing') or [])}; extra "
                f"{sorted(whole.get('extra') or [])}")
        binding = whole.get("candidate_binding") or {}
        if binding.get("all_match") is not True:
            mismatched = [row for row in (binding.get("rows") or [])
                          if not row.get("match")]
            return None, (
                "the whole-file analysis read-set is not bound to the "
                "candidate: "
                + json.dumps(mismatched, sort_keys=True))
        whole_result = {
            "read_set_root": whole.get("root"),
            "read_set_input_count": whole.get("input_count"),
            "read_set_complete": whole.get("read_set_complete"),
        }
    check = {
        "procedure": (
            "compare precision.analysis_read_set.observed_sections and "
            "observed_files with graph.closure.analysis_identity.included_sections "
            "and the identity's per-module section descriptors; every recorded "
            "read is an identity (module, section, byte range) or (path, digest), "
            "never input bytes.  Also compare the whole-file read-set inputs "
            "(path, size, sha256) against the declared whole-file input set and "
            "bind each candidate DSO digest to the installed candidate"),
        "inputs": ["precision.analysis_read_set",
                   "graph.closure.analysis_identity"],
        "candidate_identity": candidate_identity,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "read-set-within-declared",
            "observed_sections": read_set.get("observed_section_count"),
            "observed_files": read_set.get("observed_file_count"),
            "declared_sections": read_set.get("declared_sections"),
            **(whole_result or {}),
        },
    }
    reason = (
        f"the derivation read {read_set.get('observed_section_count')} "
        f"section(s) and {read_set.get('observed_file_count')} whole file(s); "
        "every observed input is declared by the analysis identity")
    if whole_result is not None:
        reason += (
            f"; the whole-file read-set records "
            f"{whole_result['read_set_input_count']} input(s) with root "
            f"{whole_result['read_set_root']}, all declared and bound to the "
            "installed candidate")
    return check, reason


def _inlined_range_arguments(table, candidate_identity,
                             receipt_debug_file=None):
    """Derive the LIMIT-0001 bar from a present inlined-range side table.

    The row passes only when the table is present and non-empty, its recorded
    candidate identity equals the receipt's, every inlined instance is
    attributable (the unattributed count is zero), and the file set is
    non-empty.  Otherwise it returns ``check=None`` and a reason naming the
    first failed condition; the row stays failing, never silently admitted.
    """
    if not isinstance(table, dict):
        return None, "precision.inlined_ranges is not a side-table record"
    totals = table.get("totals") or {}
    files = table.get("files")

    recorded = table.get("candidate_identity") or {}
    wanted = candidate_identity or {}
    keys = ("install_prefix", "libcrypto_so_3_sha256", "libssl_so_3_sha256",
            "source_head", "inventory_path")
    mismatched = [key for key in keys
                  if recorded.get(key) != wanted.get(key)]
    if isinstance(receipt_debug_file, dict):
        for field, source in (("debug_file_sha256", "sha256"),
                              ("gnu_build_id", "gnu_build_id")):
            if recorded.get(field) != receipt_debug_file.get(source):
                mismatched.append(field)
    if mismatched:
        return None, (
            "precision.inlined_ranges candidate identity does not match the "
            f"receipt ({', '.join(sorted(set(mismatched)))})")

    file_count = totals.get("files")
    range_count = totals.get("ranges")
    if not isinstance(files, dict) or not files or not file_count:
        return None, ("the inlined-range side table is empty: it names no "
                      "source file")
    if not isinstance(range_count, int) or range_count <= 0:
        return None, ("the inlined-range side table is empty: it records no "
                      "address range")
    unattributed = totals.get("unattributed_instances")
    if not isinstance(unattributed, int):
        return None, ("the inlined-range side table does not record an "
                      "integer unattributed count")
    if unattributed != 0:
        return None, (
            "the inlined-range side table records "
            f"{unattributed} unattributed inlined instance(s); every inlined "
            "instance must be attributable")

    check = {
        "procedure": (
            "resolve every DW_TAG_inlined_subroutine's abstract DW_AT_decl_file "
            "and its DW_AT_call_file through the containing unit's .debug_line "
            "file-name table, union the instance address ranges by source file, "
            "and require the unattributed-instance count to be zero"),
        "inputs": ["precision.inlined_ranges"],
        "candidate_identity": candidate_identity,
        "available": True,
        "absent_inputs": [],
        "result": {
            "decision": "inlined-ranges-attributed",
            "files": file_count,
            "ranges": range_count,
            "inlined_instances": totals.get("inlined_instances"),
            "unattributed_instances": unattributed,
        },
    }
    reason = (
        f"the side table attributes {range_count} inlined range(s) across "
        f"{file_count} source file(s); every inlined instance is attributable")
    return check, reason


def _analysis_rows(receipt, consumer) -> list:
    rows = []
    limits = (receipt.get("graph") or {}).get("limits") or []
    for ordinal, text in enumerate(limits, 1):
        kind = _analysis_limit_kind(text)
        if kind == "non-claim":
            continue
        row = {
            "id": _row_id(f"EX-{consumer.upper()}-LIMIT", ordinal),
            "consumer": consumer,
            "category": CATEGORY_ANALYSIS,
            "edge": None,
            "statement": text,
            "reason": "",
            "check": None,
            "source": f"graph.limits[{ordinal - 1}]",
            "limit_kind": kind,
        }
        if kind == "analysis-input-completeness":
            # LIMIT-0004 is derivable from the executed derivation's read-set.
            # A receipt that predates the witness keeps its historical row
            # (still failing, as an admitted limitation).
            read_set = (receipt.get("precision") or {}).get(
                "analysis_read_set")
            if isinstance(read_set, dict):
                row["source"] = "precision.analysis_read_set"
                identity = (((receipt.get("graph") or {}).get("closure") or {})
                            .get("analysis_identity") or {})
                check, reason = _analysis_read_set_arguments(
                    read_set, _candidate_identity(receipt),
                    identity.get("included_sections"))
                if check is not None:
                    row["edge"] = {"identity": (
                        "analysis-read-set:"
                        + str(read_set.get("schema") or ""))}
                    row["reason"] = reason
                    row["check"] = check
                else:
                    row["reason"] = reason
        elif kind == "inlining":
            # LIMIT-0001 is derivable from a build-id-bound DWARF side table.
            # A receipt that predates the field keeps its historical admitted
            # row, so committed historical evidence is unchanged.
            table = (receipt.get("precision") or {}).get("inlined_ranges")
            debug_file = ((receipt.get("candidate_identity") or {})
                          .get("debug_file"))
            if isinstance(table, dict):
                row["source"] = "precision.inlined_ranges"
                check, reason = _inlined_range_arguments(
                    table, _candidate_identity(receipt), debug_file)
                if check is not None:
                    row["edge"] = {"identity": (
                        "inlined-range-side-table:"
                        + str(table.get("schema") or ""))}
                    row["reason"] = reason
                    row["check"] = check
                else:
                    row["reason"] = reason
            elif debug_file is not None:
                row["source"] = "precision.inlined_ranges (absent)"
                row["reason"] = (
                    "the receipt carries a debug sidecar identity but no "
                    "precision.inlined_ranges side table: inlining attribution "
                    "is not witnessed")
        rows.append(row)
        rows[-1]["bar"] = _evaluate_bar(
            row.get("edge"), row.get("reason"), row.get("check"))
        if row.get("edge") is None:
            # No edge identity: an unargued limit stays admitted; a limit that
            # offers a reason but no checkable procedure is an assertion.
            rows[-1]["bar"]["disposition"] = (
                DISPOSITION_ASSERTION if row.get("reason")
                else DISPOSITION_ADMITTED)
    return rows


def _residual_site_from_row(row: dict) -> dict:
    """The site shape :func:`_field_contract_refusal` observes, from a row."""
    edge = row.get("edge") or {}
    return {
        "dso": edge.get("dso"),
        "function": edge.get("function"),
        "call_site": edge.get("call_site"),
        "text": edge.get("text"),
        "class": row.get("site_class"),
    }


def _non_claim_missing(declaration: dict) -> list[str]:
    """The required statements a declaration does not carry."""
    missing = []
    for field in DECLARED_NON_CLAIM_REQUIRED:
        value = declaration.get(field)
        if not (isinstance(value, str) and value.strip()):
            missing.append(field)
    return sorted(missing)


def _row_matches_non_claim(declaration: dict, row: dict,
                           field_observations: dict) -> bool:
    """Whether a declaration names this row.

    An analysis limit is matched by its limit kind.  A residual field is matched
    only by the field offset *observed* in the candidate DSO, so a declaration
    can never attach itself to a row by ordinal alone.
    """
    selector = declaration.get("selector") or {}
    kind = selector.get("kind")
    if kind == "analysis":
        return (row.get("category") == CATEGORY_ANALYSIS
                and row.get("limit_kind") == selector.get("limit_kind"))
    if kind == "residual":
        if row.get("category") != CATEGORY_RESIDUAL:
            return False
        wanted = selector.get("field")
        if wanted:
            observed, record = field_observations.get(
                row.get("id"), (False, None))
            if not observed:
                return False
            return (record or {}).get("field") == wanted
        return True
    return False


def _non_claim_record(declaration: dict, row: dict) -> dict:
    """The emitted declaration, bound to the row it was derived from."""
    return {
        "id": declaration["id"],
        "statement": declaration["statement"],
        "claim_impact": declaration["claim_impact"],
        "falsifier": declaration["falsifier"],
        "material_limit": bool(declaration.get("material_limit")),
        "selector": dict(declaration.get("selector") or {}),
        "row_id": row.get("id"),
        "source": row.get("source"),
    }


def _recorded_declarations(receipt: dict) -> list:
    """The declarations a receipt already carries, newest surface first."""
    for surface in ("verdict", "closure_discipline"):
        recorded = (receipt.get(surface) or {}).get("declared_non_claims") or []
        if recorded:
            return list(recorded)
    return []


def _explain_only_declarations(receipt: dict) -> tuple[list, list]:
    """Resolve a receipt's recorded declarations to evidence selectors.

    A recorded declaration is re-derived from the closed registry's selector
    when its id is known, so matching stays on observed evidence (limit kind,
    observed field offset) and never on a row ordinal.  A recorded id the
    registry does not know, and that carries no selector of its own, is
    unresolved: it is reported and explains nothing.
    """
    by_id = {d["id"]: d for d in DECLARED_NON_CLAIMS}
    declarations: list = []
    unresolved: list = []
    for recorded in _recorded_declarations(receipt):
        known = by_id.get(recorded.get("id"))
        if known is not None:
            declarations.append(known)
        elif recorded.get("selector"):
            declarations.append(recorded)
        else:
            unresolved.append({
                "id": recorded.get("id"),
                "reason": (
                    "recorded declaration has no observed-evidence selector "
                    "and is not in the closed registry"),
            })
    return declarations, unresolved


def _partition_failing(rows: list) -> tuple[list, list]:
    """Split failing rows into (unexplained, explained) without overlap.

    Every row that fails the bar appears in exactly one set: a row covered by
    a declared non-claim is *explained*, and every other failing row is
    counted.  Overlap or omission is an accounting defect, so the audit
    refuses rather than emitting a double count.
    """
    failing: list = []
    explained: list = []
    for row in rows:
        if row["bar"]["passes"]:
            continue
        if row.get("non_claim"):
            if row["bar"].get("disposition") != DISPOSITION_NON_CLAIM:
                raise ClosureDisciplineError(
                    f"row {row.get('id')!r} carries a non-claim without the "
                    f"{DISPOSITION_NON_CLAIM} disposition")
            explained.append(row)
        else:
            failing.append(row)
    accounted = [r.get("id") for r in failing] + [r.get("id") for r in explained]
    failing_ids = [r.get("id") for r in rows if not r["bar"]["passes"]]
    if sorted(accounted) != sorted(failing_ids):
        raise ClosureDisciplineError(
            "a failing exclusion row is in neither the counted nor the "
            "explained set")
    if len(set(accounted)) != len(accounted):
        raise ClosureDisciplineError(
            "a row id appears in both the counted and the explained set")
    return failing, explained


def _evaluate_declared_non_claims(rows: list, declarations,
                                  field_observations: dict
                                  ) -> tuple[list, list, list]:
    """Derive non-claim rows from declarations, refusing incomplete ones.

    Returns ``(emitted, refused, unmatched)``.  A declaration missing a
    required statement is recorded in ``refused`` and its row is left exactly
    as it was: the row stays failing.  An emitted non-claim marks its row with
    ``DISPOSITION_NON_CLAIM``; the row is still present, but it is no longer
    counted among the failing exclusions.
    """
    emitted: list = []
    refused: list = []
    unmatched: list = []
    seen: set = set()
    for declaration in declarations:
        missing = _non_claim_missing(declaration)
        matches = [r for r in rows
                   if _row_matches_non_claim(declaration, r, field_observations)]
        if not matches:
            unmatched.append({
                "id": declaration.get("id"),
                "reason": "no audit row matches the declaration",
            })
            continue
        for row in matches:
            key = (declaration.get("id"), row.get("id"))
            if key in seen:
                continue
            seen.add(key)
            if missing:
                refused.append({
                    "id": declaration.get("id"),
                    "row_id": row.get("id"),
                    "missing": missing,
                    "reason": (
                        "the declaration does not carry the statement a "
                        "non-claim requires; the row stays failing"),
                })
                continue
            record = _non_claim_record(declaration, row)
            row["non_claim"] = record
            row["bar"]["disposition"] = DISPOSITION_NON_CLAIM
            emitted.append(record)
    return emitted, refused, unmatched


def _record_declared_non_claims(receipt: dict, emitted: list) -> None:
    """Put the emitted non-claims in ``receipt.verdict`` and its reason."""
    verdict = receipt.setdefault("verdict", {})
    verdict["declared_non_claims"] = emitted
    if not emitted:
        return
    names = ", ".join(str(d.get("id")) for d in emitted)
    marker = "declared non-claims:"
    reason = verdict.get("reason") or ""
    if marker in reason:
        reason = reason.split(marker, 1)[0].rstrip("; ")
    verdict["reason"] = (
        (reason + "; ") if reason else "") + f"{marker} {names}"


def apply_declared_non_claims(receipt: dict, audit: dict | None = None) -> list:
    """Record declared non-claims in ``receipt.verdict``; return them."""
    if audit is None:
        audit = audit_receipt_dict(
            receipt, consumer=receipt.get("family") or "unknown",
            emit_declarations=True)
    emitted = audit.get("declared_non_claims") or []
    _record_declared_non_claims(receipt, emitted)
    return emitted


def audit_receipt_dict(receipt: dict, *, consumer: str, commit=None,
                       repo: Path = REPO_ROOT, emit_declarations: bool = False,
                       declared_non_claims=None,
                       shard_root: Path | None = None) -> dict:
    """Audit a closure receipt's omissions against the exclusion bar.

    ``emit_declarations`` is off by default: an audit of a historical receipt
    does not write new declarations into it.  A receipt that already recorded a
    declared non-claim still has that row explained on re-audit, matched on the
    same observed evidence, so the limitation is never counted both as a
    non-claim and as a failing row.  A live closure claim passes ``True`` so the
    declarations are emitted into ``receipt.verdict`` and its reason.
    ``declared_non_claims`` overrides the registry (tests use it to exercise a
    malformed declaration); it defaults to :data:`DECLARED_NON_CLAIMS`.
    """
    identity = _candidate_identity(receipt)
    install = _install_status(receipt, commit, repo)
    inventory = _inventory_status(receipt, commit, repo)
    _tool_status(receipt, commit, repo)

    rows = []
    rows.extend(_production_rows(receipt, consumer, commit, repo, identity, install))
    rows.extend(_enrolment_rows(receipt, consumer, commit, repo, identity, inventory))
    dropped, declared = _target_drop_rows(
        receipt, consumer, commit, repo, identity, install)
    rows.extend(dropped)
    rows.extend(_residual_rows(receipt, consumer, identity, install, repo))
    rows.extend(_coverage_rows(receipt, consumer, repo))
    rows.extend(_analysis_rows(receipt, consumer))

    for row in rows:
        if "bar" not in row:
            row["bar"] = _evaluate_bar(
                row.get("edge"), row.get("reason"), row.get("check"))

    field_observations = {}
    for row in rows:
        if (row.get("category") == CATEGORY_RESIDUAL
                and row.get("site_class") in ("materialised", "field")):
            field_observations[row["id"]] = _field_contract_refusal(
                _residual_site_from_row(row), identity, repo)

    emitted: list = []
    refused: list = []
    unmatched: list = []
    if emit_declarations:
        declarations = (tuple(DECLARED_NON_CLAIMS)
                        if declared_non_claims is None
                        else tuple(declared_non_claims))
        emitted, refused, unmatched = _evaluate_declared_non_claims(
            rows, declarations, field_observations)
        _record_declared_non_claims(receipt, emitted)
    else:
        # A receipt that already recorded a declared non-claim explains the
        # same row on re-audit: the limitation is counted once, as the named
        # non-claim, not again as a failing exclusion.  The recorded id is
        # resolved back to the registry's observed-evidence selector; the
        # receipt's row ordinal is never trusted.
        declarations, unmatched = _explain_only_declarations(receipt)
        if declarations:
            emitted, refused, extra = _evaluate_declared_non_claims(
                rows, declarations, field_observations)
            unmatched = unmatched + extra

    failing, explained = _partition_failing(rows)
    categories = {}
    for name in EXCLUSION_CATEGORIES:
        members = [r for r in rows if r["category"] == name]
        entry = {
            "rows": len(members),
            "passing": sum(1 for r in members if r["bar"]["passes"]),
            "failing": sum(1 for r in members
                           if not r["bar"]["passes"] and not r.get("non_claim")),
        }
        non_claim = sum(1 for r in members if r.get("non_claim"))
        if non_claim:
            entry["non_claim"] = non_claim
        explained_members = sum(
            1 for r in members
            if not r["bar"]["passes"] and r.get("non_claim"))
        if explained_members:
            entry["explained_by_declaration"] = explained_members
        categories[name] = entry
    target_drop_rows = [r for r in rows if r["category"] == CATEGORY_TARGET_DROP]
    sampled_target_drops = {
        "rows_in_receipt_sample": len(target_drop_rows),
        "declared_in_exclusion_reasons": declared,
        "complete": len(target_drop_rows) == declared,
    }

    # The residual population is classified from the shards (G12/G13), not from
    # the bounded embedded prefix.  When the shards verify, the residual
    # category and the aggregate are population-wide; otherwise the embedded
    # prefix is presentation only and ``population_wide`` is false, so a
    # zero-failure sample is never read as a population-wide pass.
    streamed = streamed_residual_population(
        receipt, identity=identity, repo=repo, shard_root=shard_root)
    streamed_ok = (streamed["population"] == EXCLUSION_POPULATION_STREAMED
                   and streamed["invariant_holds"])
    if streamed_ok:
        other_failing = [r for r in failing
                         if r["category"] != CATEGORY_RESIDUAL]
        other_explained = [r for r in explained
                           if r["category"] != CATEGORY_RESIDUAL]
        exclusions_failing = len(other_failing) + streamed["failing_total"]
        # The streamed residual failures are the ones this change makes
        # population-wide, so they lead the example list.
        failing_ids = (list(streamed["failing_ids"])
                       + [r["id"] for r in other_failing])
        explained_count = len(other_explained)
        explained_ids = [r["id"] for r in other_explained]
        categories[CATEGORY_RESIDUAL] = {
            "rows": streamed["population_covered"],
            "passing": streamed["passing_total"],
            "failing": streamed["failing_total"],
            "population": EXCLUSION_POPULATION_STREAMED,
        }
        if streamed["scoped_total"]:
            categories[CATEGORY_RESIDUAL]["non_claim"] = streamed["scoped_total"]
    else:
        exclusions_failing = len(failing)
        failing_ids = [r["id"] for r in failing]
        explained_count = len(explained)
        explained_ids = [r["id"] for r in explained]
    failing_ids_truncated = exclusions_failing > len(failing_ids)
    return {
        "consumer": consumer,
        "exclusion_rows": len(rows),
        "exclusions_failing": exclusions_failing,
        "failing_ids": failing_ids[:RESIDUAL_POPULATION_EXAMPLE_LIMIT],
        "failing_ids_total": exclusions_failing,
        "failing_ids_truncated": failing_ids_truncated,
        "exclusions_explained_by_declaration": {
            "count": explained_count,
            "ids": explained_ids[:RESIDUAL_POPULATION_EXAMPLE_LIMIT],
        },
        "declared_non_claims": emitted,
        "refused_non_claims": refused,
        "unmatched_non_claims": unmatched,
        "categories": categories,
        "target_drop_sample": sampled_target_drops,
        "sample_bound": residual_sample_bound(receipt),
        "exclusion_population": streamed["population"],
        "population_covered": streamed["population_covered"],
        "population_size": streamed["population_size"],
        "population_wide": streamed["population_wide"],
        "exclusion_invariant_holds": streamed["invariant_holds"],
        "exclusions_passing_total": streamed["passing_total"],
        "exclusions_failing_total": streamed["failing_total"],
        "exclusions_scoped_total": streamed["scoped_total"],
        "exclusion_population_refusals": streamed["refusals"],
        "residual_population": streamed,
        "candidate_identity": identity,
        "candidate_install": install,
        "inventory_availability": inventory,
        "rows": rows,
    }


def audit_receipt_path(path: Path, *, consumer: str | None = None,
                       commit=None, repo: Path = REPO_ROOT,
                       emit_declarations: bool = False,
                       declared_non_claims=None,
                       shard_root: Path | None = None) -> dict:
    receipt = json.loads(Path(path).read_text(encoding="utf-8"))
    if consumer is None:
        consumer = receipt.get("family") or Path(path).stem
    return audit_receipt_dict(
        receipt, consumer=consumer, commit=commit, repo=repo,
        emit_declarations=emit_declarations,
        declared_non_claims=declared_non_claims, shard_root=shard_root)


# --------------------------------------------------------------------------- #
# opaque external operations
# --------------------------------------------------------------------------- #

def _contract_record(cls: str) -> tuple[dict | None, list[str]]:
    contracts = abi_contracts()
    contract = contracts.get(cls)
    if not isinstance(contract, dict):
        return None, ["class has no contract in the closure engine registry"]
    missing = []
    if not contract.get("contract"):
        missing.append("assumption")
    if not contract.get("covers"):
        missing.append("scope")
    if not contract.get("does_not_cover"):
        missing.append("falsifier")
    if not contract.get("citation"):
        missing.append("citation")
    return contract, missing


def audit_opaque_dict(receipt: dict, *, consumer: str) -> dict:
    precision = receipt.get("precision") or {}
    element7 = precision.get("predicate_element_7") or {}
    rows = []
    ordinal = 0

    def add(kind, operation, sites, contract, missing, source, **extra):
        nonlocal ordinal
        ordinal += 1
        rows.append({
            "id": f"OP-{consumer.upper()}-{ordinal:04d}",
            "consumer": consumer,
            "kind": kind,
            "operation": operation,
            "sites": sites,
            "scoped_contract": bool(contract) and not missing,
            "contract": contract,
            "contract_missing": sorted(missing),
            "source": source,
            **extra,
        })

    # 1. Sites admitted under a documented ABI contract.
    by_class = element7.get("contract_bounded_by_class") or {}
    for cls, sites in sorted(by_class.items()):
        contract, missing = _contract_record(cls)
        add("contract-bounded-indirect-site", cls, sites, contract, missing,
            f"precision.predicate_element_7.contract_bounded_by_class[{cls}]")

    # 2. Sites whose candidate contract has no per-call-site witness.
    witness_missing = (precision.get("witness_rule") or {}).get(
        "witness_missing") or []
    for index, row in enumerate(witness_missing):
        add("candidate-contract-without-witness",
            row.get("candidate_class") or "unknown", 1, None,
            ["no per-call-site witness"], 
            f"precision.witness_rule.witness_missing[{index}]",
            dso=row.get("dso"), function=row.get("function"),
            call_site=row.get("call_site"), slot=row.get("slot"),
            writer=row.get("writer"), reason=row.get("reason"))

    # 3. dlsym literals not covered by the documented DSO-export contract.
    literals = precision.get("dlsym_literals") or {}
    merged: dict[str, dict] = {}
    for dso, entries in sorted(literals.items()):
        for name in sorted(entries):
            record = merged.setdefault(
                name, {"sites": 0, "dsos": [], "exported": []})
            record["sites"] += entries[name].get("sites", 1)
            record["dsos"].append(dso)
            record["exported"].append(bool(entries[name].get("exported")))
    for name in sorted(merged):
        if name in _DSO_EXPORT_CONTRACT_NAMES:
            continue
        record = merged[name]
        add("dlsym-literal-not-covered", name, record["sites"],
            None, ["no contract names this literal"],
            f"precision.dlsym_literals[{name}]", dsos=record["dsos"],
            exported=record["exported"])

    # 4. Dynamic name lookup: arbitrary module and symbol names.
    special = (receipt.get("graph") or {}).get("special_edges") or {}
    for index, name in enumerate(special.get("dynamic_name_lookup_reachable") or []):
        add("dynamic-name-lookup", name, 1, None,
            ["the resolved module and symbol names are configuration"],
            f"graph.special_edges.dynamic_name_lookup_reachable[{index}]")

    # 5. Shared objects the analysis does not model.
    needed = ((receipt.get("artifact_identity") or {}).get("dynamic") or {}).get(
        "needed") or []
    for soname in needed:
        if OPENSYM.match(soname):
            continue
        add("unmodelled-shared-object", soname, 1, None,
            ["no scoped contract for this dependency"],
            "artifact_identity.dynamic.needed")

    # 6. ABI-named classes outside the contract registry.
    unresolved = precision.get("unresolved_by_class") or {}
    contracts = abi_contracts()
    contract_classes = abi_contract_classes()
    for cls, sites in sorted(unresolved.items()):
        if not cls.startswith("ABI_"):
            continue
        if cls in contract_classes or cls in contracts:
            continue
        add("abi-class-without-contract", cls, sites, None,
            ["class is named ABI_* but the closure engine has no contract for it"],
            f"precision.unresolved_by_class[{cls}]")

    unscoped = [r for r in rows if not r["scoped_contract"]]
    return {
        "consumer": consumer,
        "operations": rows,
        "operation_rows": len(rows),
        "operation_sites": sum(r["sites"] for r in rows),
        "scoped_contract_rows": len(rows) - len(unscoped),
        "unscoped_contract_rows": len(unscoped),
        "unscoped_contract_sites": sum(r["sites"] for r in unscoped),
        "unscoped_ids": [r["id"] for r in unscoped],
    }


# --------------------------------------------------------------------------- #
# aggregate visibility
# --------------------------------------------------------------------------- #

def _load(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _rows_from_claims(doc: dict, source: str) -> list:
    rows = []
    for claim in doc.get("claims") or []:
        verdict = claim.get("verdict") or {}
        state = verdict.get("state") if isinstance(verdict, dict) else verdict
        if not isinstance(state, str):
            state = "UNKNOWN"
        rows.append({
            "id": claim.get("id") or "?",
            "state": state,
            "blocked": state in BLOCKED_STATES,
            "locator": f"{source}#/claims[id={claim.get('id')}]/verdict/state",
        })
    return rows


def _aggregate_freezes() -> dict:
    """A real aggregate that does not report a pass and keeps its rows visible."""
    path = REPO_ROOT / "evidence" / "FREEZE-b85c.json"
    doc = _load(path)
    rows = []
    measured = (doc.get("safe_compatible") or {}).get("measured") or {}
    for family, values in sorted(measured.items()):
        for key in ("BLOCKED", "UNKNOWN"):
            count = values.get(key)
            if isinstance(count, int) and count:
                rows.append({
                    "id": f"{family}.{key}",
                    "state": key,
                    "blocked": True,
                    "locator": f"safe_compatible.measured.{family}.{key}",
                })
    for index, entry in enumerate(doc.get("not_run") or []):
        rows.append({
            "id": f"not_run[{index}]",
            "state": "NOT_RUN",
            "blocked": True,
            "locator": f"not_run[{index}]",
            "detail": entry if isinstance(entry, str) else json.dumps(entry)[:200],
        })
    for index, entry in enumerate((doc.get("safe_compatible") or {}).get(
            "outstanding") or []):
        rows.append({
            "id": f"outstanding[{index}]",
            "state": "NOT_ESTABLISHED",
            "blocked": True,
            "locator": f"safe_compatible.outstanding[{index}]",
            "detail": entry if isinstance(entry, str) else json.dumps(entry)[:200],
        })
    overall = "PASS" if (doc.get("safe_compatible") or {}).get("value") is True else "FAIL"
    return _aggregate("freeze-b85c", path, doc, overall,
                      "safe_compatible.value", rows)


def _aggregate_graduation(path: Path | None = None,
                         name: str = "safe-compatible-openssh-b85c") -> dict:
    """A graduation/risk-acceptance aggregate and its visible dissent.

    The live record is a risk acceptance and reports FAIL, so it is accepted.
    The historical SAFE_COMPATIBLE bytes are audited separately as a control; a
    record that reports PASS while carrying the NOT_ESTABLISHED dissent is
    refused by ``_aggregate``.
    """
    path = path or REPO_ROOT / "evidence" / "SAFE-COMPATIBLE-openssh-b85c.json"
    doc = _load(path)
    rows = []
    verdict = doc.get("verdict") or {}
    state = verdict.get("value") if isinstance(verdict, dict) else verdict
    overall = "PASS" if state in PASS_STATES else "FAIL"
    dissent = doc.get("dissent") or {}
    if isinstance(dissent, dict) and dissent.get("statement"):
        rows.append({
            "id": "dissent",
            "state": "NOT_ESTABLISHED",
            "blocked": True,
            "locator": "dissent.statement",
            "detail": str(dissent.get("statement"))[:300],
        })
    mechanisms = doc.get("mechanism_verdicts") or {}
    if isinstance(mechanisms, dict):
        for mechanism_name, value in sorted(mechanisms.items()):
            if isinstance(value, dict):
                value = value.get("state") or value.get("verdict")
            if isinstance(value, str) and value in BLOCKED_STATES:
                rows.append({
                    "id": f"mechanism[{mechanism_name}]",
                    "state": value,
                    "blocked": True,
                    "locator": f"mechanism_verdicts[{mechanism_name}]",
                })
    elif isinstance(mechanisms, list):
        for index, entry in enumerate(mechanisms):
            if not isinstance(entry, dict):
                continue
            value = entry.get("verdict") or entry.get("state")
            if isinstance(value, str) and value in BLOCKED_STATES:
                rows.append({
                    "id": entry.get("id") or f"mechanism[{index}]",
                    "state": value,
                    "blocked": True,
                    "locator": f"mechanism_verdicts[{index}]",
                })
    retraction = doc.get("retraction") or {}
    if isinstance(retraction, dict) and retraction.get("status") == "RETRACTED":
        # A retraction of a *sub-claim* is not a blocked row of the aggregate.
        # It is recorded as history so it stays visible, but it does not make a
        # graduation pass hide a not-established row.  A retraction that
        # withdraws the aggregate's own verdict would be recorded as
        # ``withdraws_verdict`` by its producer and is handled as blocked.
        withdrawn_claim = str(retraction.get("withdrawn_claim") or "")
        withdraws_verdict = bool(retraction.get("withdraws_verdict")) or (
            "SAFE_COMPATIBLE" in withdrawn_claim.upper())
        rows.append({
            "id": "retraction",
            "state": "WITHDRAWN" if withdraws_verdict else "RETRACTED_SUB_CLAIM",
            "blocked": withdraws_verdict,
            "locator": "retraction.status",
            "detail": withdrawn_claim[:300],
        })
    return _aggregate(name, path, doc, overall,
                      "verdict.value", rows)


def _aggregate_campaign_status() -> dict:
    """The cohort counter and the adjudications it summarises."""
    path = REPO_ROOT / "forensics" / "memory-safety" / "campaign" / "safe-c33" / "CAMPAIGN-STATUS.json"
    doc = _load(path)
    rows = []
    consumers = doc.get("consumers") or {}
    count = consumers.get("safe_compatible")
    overall = "PASS" if isinstance(count, int) and count > 0 else "FAIL"
    for key in ("b85_adjudication", "b85c_adjudication", "b84_adjudication"):
        block = doc.get(key) or {}
        value = block.get("verdict") if isinstance(block, dict) else None
        if isinstance(value, str):
            state = value.split()[0].replace("-", "_")
            rows.append({
                "id": key,
                "state": "NOT_ESTABLISHED" if value.startswith("NOT ESTABLISHED") else state,
                "blocked": value.startswith("NOT ESTABLISHED") or state in BLOCKED_STATES,
                "locator": f"{key}.verdict",
                "detail": value[:200],
            })
    gates = doc.get("gates") or {}
    for name in ("boundary_gate", "seal_gate"):
        gate = gates.get(name) or {}
        state = gate.get("state") if isinstance(gate, dict) else None
        if isinstance(state, str) and state in BLOCKED_STATES:
            rows.append({
                "id": f"gates.{name}",
                "state": state,
                "blocked": True,
                "locator": f"gates.{name}.state",
            })
    return _aggregate("campaign-status", path, doc, overall,
                      "consumers.safe_compatible", rows)


def _aggregate_closure(consumer: str, rel: str) -> dict:
    path = REPO_ROOT / rel
    doc = _load(path)
    rows = []
    counts = doc.get("counts") or {}
    for key in ("BLOCKED", "UNKNOWN"):
        value = counts.get(key)
        if isinstance(value, int):
            rows.append({
                "id": f"counts.{key}",
                "state": key,
                "blocked": value > 0,
                "locator": f"counts.{key}",
            })
    element7 = ((doc.get("precision") or {}).get("predicate_element_7") or {})
    status = element7.get("status")
    if isinstance(status, str):
        rows.append({
            "id": "predicate.element_7",
            "state": status,
            "blocked": status not in PASS_STATES,
            "locator": "precision.predicate_element_7.status",
            "detail": element7.get("why"),
        })
    verdict = doc.get("verdict") or {}
    overall = "PASS" if verdict.get("safe_compatible") is True else "FAIL"
    result = _aggregate(f"closure-{consumer}", path, doc, overall,
                        "verdict.safe_compatible", rows)
    count_rows = [r for r in rows
                  if r["blocked"] and r["locator"].startswith("counts.")]
    other_rows = [r for r in rows
                  if r["blocked"] and not r["locator"].startswith("counts.")]
    result["summary_counts_hide_blocked_rows"] = bool(other_rows) and not count_rows
    return result


def _aggregate(name, path: Path, doc: dict, overall: str, source: str,
               rows: list) -> dict:
    blocked = [r for r in rows if r["blocked"]]
    visible = bool(blocked)
    refusal = None
    if overall == "PASS" and blocked:
        refusal = {
            "code": "CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW",
            "detail": (
                f"aggregate {name} reports an overall pass "
                f"({source}) while containing {len(blocked)} blocked or "
                "not-established row(s)"),
            "blocked_rows": [r["id"] for r in blocked],
        }
    return {
        "aggregate": name,
        "path": str(path.relative_to(REPO_ROOT)),
        "sha256": file_sha256(path),
        "reported_overall_state": overall,
        "reported_state_source": source,
        "rows": rows,
        "blocked_rows": [r["id"] for r in blocked],
        "blocked_rows_visible_in_document": visible,
        "refusal": refusal,
    }


def aggregate_registry() -> list:
    return [
        ("freeze-b85c", _aggregate_freezes),
        ("safe-compatible-openssh-b85c", _aggregate_graduation),
        ("campaign-status", _aggregate_campaign_status),
        ("closure-curl-049", lambda: _aggregate_closure(
            "curl", "evidence/closure-curl-049.json")),
        ("closure-ssh-b85c", lambda: _aggregate_closure(
            "ssh", "evidence/closure-ssh-b85c.json")),
        ("closure-sshd-b85c", lambda: _aggregate_closure(
            "sshd", "evidence/closure-sshd-b85c.json")),
        ("claims-etp", lambda: _aggregate_claims(
            "claims-etp", REPO_ROOT / "evidence" / "etp" / "claims.json")),
        ("claims-etp0", lambda: _aggregate_claims(
            "claims-etp0", REPO_ROOT / "evidence" / "etp0" / "CLAIMS.json")),
    ]


def _aggregate_claims(name: str, path: Path) -> dict:
    doc = _load(path)
    rows = _rows_from_claims(doc, str(path.relative_to(REPO_ROOT)))
    if any(r["state"] in BLOCKED_STATES for r in rows):
        overall = "FAIL"
    elif rows and all(r["state"] in PASS_STATES for r in rows):
        overall = "PASS"
    else:
        overall = "UNDETERMINED"
    return _aggregate(name, path, doc, overall, "claims[].verdict.state", rows)


def audit_aggregates() -> dict:
    results = []
    for name, builder in aggregate_registry():
        results.append(builder())
    refusals = [
        {"aggregate": r["aggregate"], **r["refusal"]}
        for r in results if r["refusal"]
    ]
    return {
        "schema": AGGREGATES_SCHEMA,
        "aggregates": results,
        "aggregate_count": len(results),
        "refusal_count": len(refusals),
        "refusals": refusals,
        "rule": (
            "an aggregate that reports an overall pass while containing a "
            "blocked, unresolved or not-established row is refused with "
            "CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW; the aggregate is not edited"),
    }


# --------------------------------------------------------------------------- #
# documents
# --------------------------------------------------------------------------- #

RECEIPTS = (
    ("curl", "evidence/closure-curl-049.json"),
    ("ssh", "evidence/closure-ssh-b85c.json"),
    ("sshd", "evidence/closure-sshd-b85c.json"),
)


def _check_commit(repo: Path) -> str:
    result = _git(["rev-parse", "HEAD"], repo)
    if result.returncode != 0:
        raise SystemExit("cannot resolve HEAD")
    return result.stdout.decode().strip()


def build_documents(commit: str, repo: Path = REPO_ROOT) -> tuple[dict, dict]:
    exclusions = []
    opaque = []
    per_consumer = {}
    for consumer, rel in RECEIPTS:
        audit = audit_receipt_path(repo / rel, consumer=consumer,
                                   commit=commit, repo=repo)
        exclusions.extend(audit["rows"])
        opaque_audit = audit_opaque_dict(
            _load(repo / rel), consumer=consumer)
        opaque.extend(opaque_audit["operations"])
        per_consumer[consumer] = {
            "receipt": rel,
            "receipt_sha256": identity_sha256(rel, commit, repo),
            "exclusion_rows": audit["exclusion_rows"],
            "exclusions_failing": audit["exclusions_failing"],
            "categories": audit["categories"],
            "target_drop_sample": audit["target_drop_sample"],
            "candidate_install_available": audit["candidate_install"]["available"],
            "inventory_available": audit["inventory_availability"]["available"],
            "opaque_rows": opaque_audit["operation_rows"],
            "opaque_unscoped_rows": opaque_audit["unscoped_contract_rows"],
            "opaque_unscoped_sites": opaque_audit["unscoped_contract_sites"],
        }
        if audit.get("declared_non_claims"):
            per_consumer[consumer]["declared_non_claims"] = audit[
                "declared_non_claims"]
        explained = audit["exclusions_explained_by_declaration"]
        if explained["count"]:
            per_consumer[consumer]["exclusions_explained_by_declaration"] = explained

    totals = {}
    for name in EXCLUSION_CATEGORIES:
        members = [r for r in exclusions if r["category"] == name]
        totals[name] = {
            "rows": len(members),
            "passing": sum(1 for r in members if r["bar"]["passes"]),
            "failing": sum(1 for r in members
                           if not r["bar"]["passes"] and not r.get("non_claim")),
        }
        explained = sum(1 for r in members
                        if not r["bar"]["passes"] and r.get("non_claim"))
        if explained:
            totals[name]["explained_by_declaration"] = explained
    explained_rows = [r for r in exclusions
                      if not r["bar"]["passes"] and r.get("non_claim")]
    failing_rows = [r for r in exclusions
                    if not r["bar"]["passes"] and not r.get("non_claim")]
    if (sorted([r["id"] for r in explained_rows] + [r["id"] for r in failing_rows])
            != sorted(r["id"] for r in exclusions if not r["bar"]["passes"])):
        raise ClosureDisciplineError(
            "the document failing rows do not partition into counted and "
            "explained sets")
    non_claims = [
        "A failing row is not repaired or removed by this record; it names "
        "an omission that must be closed or accepted explicitly.",
    ]
    if explained_rows:
        non_claims.append(
            "A row covered by a declared non-claim appears once: it is counted "
            "in exclusions_explained_by_declaration and excluded from "
            "exclusions_failing.  A declared non-claim is a named limitation, "
            "not a pass.")
    non_claims.extend([
        "A passing row establishes that the procedure can be run against the "
        "recorded identity; it does not establish that the procedure was "
        "re-run for this record.",
        "The audit reads closure receipts; it does not re-run the closure "
        "engine or rebuild the candidate.",
    ])
    exclusions_doc = {
        "schema": EXCLUSIONS_SCHEMA,
        "item": "ETP-T10 of docs/ETP-TODO.md",
        "identity": {
            "commit": commit,
            "digest_rule": (
                "closure receipts and their procedure inputs are read from the "
                "named commit, never from a later working tree"),
        },
        "bar": {
            "requirements": BAR_REQUIREMENTS,
            "rule": (
                "an exclusion passes only when all five requirements hold; a "
                "row missing any requirement is counted as failing, and the "
                "output is the count of failing rows, never a reduced set"),
        },
        "consumers": per_consumer,
        "totals_by_category": totals,
        "exclusion_rows": len(exclusions),
        "exclusions_passing": sum(1 for r in exclusions if r["bar"]["passes"]),
        "exclusions_failing": len(failing_rows),
        "rows": exclusions,
        "non_claims": non_claims,
    }
    if explained_rows:
        exclusions_doc["exclusions_explained_by_declaration"] = {
            "count": len(explained_rows),
            "ids": [r["id"] for r in explained_rows],
        }

    opaque_totals = {
        "operation_rows": len(opaque),
        "operation_sites": sum(r["sites"] for r in opaque),
        "scoped_contract_rows": sum(1 for r in opaque if r["scoped_contract"]),
        "unscoped_contract_rows": sum(1 for r in opaque if not r["scoped_contract"]),
        "unscoped_contract_sites": sum(
            r["sites"] for r in opaque if not r["scoped_contract"]),
    }
    opaque_doc = {
        "schema": OPAQUE_SCHEMA,
        "item": "ETP-T10 of docs/ETP-TODO.md",
        "identity": {
            "commit": commit,
            "digest_rule": (
                "the operation population is read from the closure receipts at "
                "the named commit"),
        },
        "contract_requirements": CONTRACT_REQUIREMENTS,
        "rule": (
            "an opaque operation is scoped only when the closure engine's "
            "contract registry supplies an assumption, a scope and a falsifier "
            "bound to a documented interface; a site that stays unresolved "
            "without such a contract is listed"),
        "totals": opaque_totals,
        "operations": opaque,
        "non_claims": [
            "A scoped contract bounds what the operation is assumed to do; it "
            "does not establish the behaviour or memory safety of the external "
            "implementation.",
            "An operation listed without a contract is not thereby unsafe; it is "
            "an admission that the closure cannot see into it under a documented "
            "interface.",
        ],
    }
    return exclusions_doc, opaque_doc


def write_documents(commit: str | None = None, repo: Path = REPO_ROOT) -> dict:
    commit = commit or _check_commit(repo)
    exclusions_doc, opaque_doc = build_documents(commit, repo)
    aggregates_doc = audit_aggregates()
    aggregates_doc["identity"] = {"commit": commit}
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, document in (
        ("EXCLUSIONS.json", exclusions_doc),
        ("OPAQUE-OPERATIONS.json", opaque_doc),
        ("AGGREGATES.json", aggregates_doc),
    ):
        path = EVIDENCE_DIR / name
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        written[name] = {
            "path": str(path.relative_to(REPO_ROOT)),
            "sha256": file_sha256(path),
        }
    return written


# --------------------------------------------------------------------------- #
# refusals used by the claim algebra
# --------------------------------------------------------------------------- #

def closure_receipt_failure(path: Path, *, repo: Path = REPO_ROOT,
                            commit: str | None = None) -> dict:
    """Audit a closure receipt for the SAFE_COMPATIBLE exclusion requirement.

    When ``commit`` is named, the candidate DSO and inventory inputs are
    resolved at that commit, so the audit is bound to the claim's identity
    rather than to whatever the working tree happens to contain.
    """
    audit = audit_receipt_path(path, commit=commit, repo=repo)
    return {
        "path": str(path),
        "bound_commit": commit,
        "exclusions_failing": audit["exclusions_failing"],
        "failing_ids": audit["failing_ids"][:20],
        "failure_total": audit["failing_ids_total"],
        "exclusion_population": audit["exclusion_population"],
        "population_covered": audit["population_covered"],
        "population_wide": audit["population_wide"],
        "exclusion_invariant_holds": audit["exclusion_invariant_holds"],
        "exclusions_passing_total": audit["exclusions_passing_total"],
        "exclusions_failing_total": audit["exclusions_failing_total"],
        "exclusions_scoped_total": audit["exclusions_scoped_total"],
    }


# --------------------------------------------------------------------------- #
# self-test
# --------------------------------------------------------------------------- #

def _synthetic_receipt() -> dict:
    """A minimal receipt-shaped document exercising every refusal."""
    return {
        "family": "synthetic",
        "candidate_identity": {
            "install_prefix": "artifacts/phase2/install",
            "libcrypto_so_3_sha256": "0" * 64,
            "libssl_so_3_sha256": None,
        },
        "source_identity": {
            "span_source_commit": "0" * 40,
            "inventory_path": "does/not/exist.json",
        },
        "closure_scope": {
            "excluded_from_upper_bound": [{
                "file": "src/x.rs", "line": 1, "kind": "UNSAFE_FN_DEF",
                "reason": "file is not in the reachable set",
            }],
        },
        "documented_enrollment": {"excluded": [{
            "file": "src/y.rs", "line": 2, "kind": "UNSAFE_FN_DEF",
            "reason": "stale at this identity",
        }]},
        "edge_provenance": {
            "exclusion_reasons": {"not-contributed-by-reachable-callers": 1},
            "records_sample": [{
                "edge_id": "libcrypto.so.3::f::call::argument-callback::1",
                "exclusions": [{
                    "target": "TARGET", "reason": "not-contributed-by-reachable-callers",
                }],
            }],
        },
        "graph": {"limits": [
            "inlined callees have no out-of-line function node; their code is "
            "attributed to the caller",
            "a dynamic trace proves execution, not unreachability",
        ], "special_edges": {
            "dynamic_name_lookup_reachable": ["DSO_bind_func"],
        }},
        "artifact_identity": {"dynamic": {"needed": [
            "libcrypto.so.3", "libc.so.6"]}},
        "precision": {
            "predicate_element_7": {"contract_bounded_by_class": {
                "ABI_CONTRACT_PROVIDER": 2,
            }},
            "witness_rule": {"witness_missing": [{
                "candidate_class": "ABI_CONTRACT_PROVIDER", "dso": "libcrypto.so.3",
                "function": "f", "call_site": "0x1", "slot": "s",
                "writer": "w", "reason": "no witness",
            }]},
            "dlsym_literals": {
                "libcrypto.so.3": {
                    "ERR_get_state": {"sites": 1, "exported": True},
                    "MYSTERY": {"sites": 1, "exported": True},
                },
            },
            "unresolved_by_class": {"ABI_OPEN_METHOD_TABLE": 3},
        },
    }


def self_test() -> int:
    failures = []

    def check(name, condition, detail=""):
        if not condition:
            failures.append(f"{name}: {detail}")

    # 1. The bar refuses a row with no edge identity.
    bar = _evaluate_bar(None, "reason", None)
    check("bar-no-edge", not bar["passes"] and "edge_identity" in bar["missing"],
          bar)
    check("bar-no-edge-disposition", bar["disposition"] == DISPOSITION_ASSERTION,
          bar)

    # 1b. A limitation with no edge, no reason and no procedure is admitted,
    # never counted as a passing exclusion.
    bar = _evaluate_bar(None, "", None)
    check("bar-admitted-limitation",
          not bar["passes"] and bar["disposition"] == DISPOSITION_ADMITTED, bar)

    # 1c. Each individual bar requirement is load-bearing: a row with every
    # requirement but one must name exactly that requirement.
    for dropped in ("edge_identity", "reason", "procedure",
                    "identity_binding", "checkable_result"):
        edge = {"identity": "x"} if dropped != "edge_identity" else None
        reason = "" if dropped == "reason" else "a stated reason"
        if dropped == "procedure":
            candidate = _check_record("", ["input"], {"x": 1}, [])
        elif dropped == "identity_binding":
            candidate = _check_record("proc", ["input"], {}, [])
        elif dropped == "checkable_result":
            candidate = _check_record("proc", ["input"], {"x": 1}, ["input"])
        else:
            candidate = _check_record("proc", ["input"], {"x": 1}, [])
        bar = _evaluate_bar(edge, reason, candidate)
        check(f"bar-requires-{dropped}", not bar["passes"], bar)
        check(f"bar-names-{dropped}", dropped in bar["missing"], bar)

    # 2. The bar refuses an edge whose procedure inputs are absent.
    absent_check = _check_record("proc", ["input"], {"x": 1}, ["input"])
    bar = _evaluate_bar({"identity": "x"}, "reason", absent_check)
    check("bar-absent-input", not bar["passes"], bar)
    check("bar-absent-input-missing", "checkable_result" in bar["missing"], bar)

    # 3. A complete argument passes.
    good = _check_record("proc", ["input"], {"x": 1}, [])
    bar = _evaluate_bar({"identity": "x"}, "reason", good)
    check("bar-complete", bar["passes"] and bar["disposition"] == DISPOSITION_ARGUMENT,
          bar)

    # 4. A synthetic receipt classifies every category and refuses what it must.
    audit = audit_receipt_dict(_synthetic_receipt(), consumer="synthetic",
                               commit=None, repo=REPO_ROOT)
    check("synthetic-categories",
          set(audit["categories"]) == set(EXCLUSION_CATEGORIES), audit["categories"])
    check("synthetic-fails",
          audit["exclusions_failing"] == 4, audit["exclusions_failing"])
    check("synthetic-analysis-omission",
          audit["categories"][CATEGORY_ANALYSIS]["failing"] == 1,
          audit["categories"][CATEGORY_ANALYSIS])
    check("synthetic-target-drops",
          audit["target_drop_sample"]["complete"] is True,
          audit["target_drop_sample"])

    # 5. Opaque operations: the contract class is scoped, the rest are listed.
    opaque = audit_opaque_dict(_synthetic_receipt(), consumer="synthetic")
    kinds = {r["kind"] for r in opaque["operations"]}
    check("opaque-contract", kinds == {
        "contract-bounded-indirect-site",
        "candidate-contract-without-witness",
        "dlsym-literal-not-covered",
        "dynamic-name-lookup",
        "unmodelled-shared-object",
        "abi-class-without-contract",
    }, sorted(kinds))
    unscoped = [r for r in opaque["operations"] if not r["scoped_contract"]]
    check("opaque-unscoped", len(unscoped) == 5, len(unscoped))
    check("opaque-covered-literal",
          all(r["operation"] != "ERR_get_state" for r in unscoped), [
              r["operation"] for r in unscoped])
    check("opaque-abis",
          any(r["operation"] == "ABI_OPEN_METHOD_TABLE" for r in unscoped),
          [r["operation"] for r in unscoped])

    # 6. Aggregate refusal: a pass containing a blocked row is refused.
    blocked_row = {"id": "cell", "state": "NOT_ESTABLISHED", "blocked": True,
                   "locator": "cell"}
    aggregate = _aggregate("synthetic-pass", Path(__file__).resolve(),
                           {}, "PASS", "verdict.value", [blocked_row])
    check("aggregate-refused",
          (aggregate["refusal"] or {}).get("code")
          == "CD_AGGREGATE_PASS_HIDES_BLOCKED_ROW", aggregate)
    aggregate = _aggregate("synthetic-fail", Path(__file__).resolve(),
                           {}, "FAIL", "verdict.value", [blocked_row])
    check("aggregate-fail-not-refused", aggregate["refusal"] is None, aggregate)

    # 7. Determinism: the real documents are byte-stable over two builds.
    commit = _check_commit(REPO_ROOT)
    first = build_documents(commit)
    second = build_documents(commit)
    first_bytes = tuple(
        json.dumps(doc, indent=2, sort_keys=True).encode() for doc in first)
    second_bytes = tuple(
        json.dumps(doc, indent=2, sort_keys=True).encode() for doc in second)
    check("deterministic", first_bytes == second_bytes, "two builds differ")
    check("deterministic-aggregates",
          json.dumps(audit_aggregates(), sort_keys=True)
          == json.dumps(audit_aggregates(), sort_keys=True),
          "aggregate audits differ")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 1
    print(f"closure discipline self-test: {7} control groups passed")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _emit(payload) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit")
    audit.add_argument("--receipt", required=True)
    audit.add_argument("--consumer", default=None)
    audit.add_argument("--commit", default=None)

    aggregate = sub.add_parser("aggregate")
    aggregate.add_argument("--name", default=None)

    emit = sub.add_parser("emit")
    emit.add_argument("--commit", default=None)

    check = sub.add_parser("check")
    check.add_argument("--commit", default=None)

    parser.add_argument("--self-test", action="store_true")

    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.command == "audit":
        result = audit_receipt_path(
            Path(args.receipt), consumer=args.consumer, commit=args.commit)
        _emit(result)
        bound = result.get("sample_bound") or {}
        for refusal in bound.get("refusals") or []:
            print(f"REFUSED {refusal['code']} {refusal['source']}: "
                  f"{refusal['detail']}", file=sys.stderr)
        return 0 if (result["exclusions_failing"] == 0
                     and not bound.get("refusals")) else 1

    if args.command == "aggregate":
        aggregates = audit_aggregates()
        if args.name:
            selected = [a for a in aggregates["aggregates"]
                        if a["aggregate"] == args.name]
            if not selected:
                print(f"unknown aggregate {args.name!r}", file=sys.stderr)
                return 2
            _emit(selected[0])
            return 0 if selected[0]["refusal"] is None else 1
        _emit(aggregates)
        return 0 if aggregates["refusal_count"] == 0 else 1

    if args.command == "emit":
        written = write_documents(args.commit)
        exclusions = _load(EVIDENCE_DIR / "EXCLUSIONS.json")
        opaque = _load(EVIDENCE_DIR / "OPAQUE-OPERATIONS.json")
        _emit({
            "written": written,
            "exclusion_rows": exclusions["exclusion_rows"],
            "exclusions_failing": exclusions["exclusions_failing"],
            "opaque_rows": opaque["totals"]["operation_rows"],
            "opaque_unscoped_rows": opaque["totals"]["unscoped_contract_rows"],
        })
        return 0

    if args.command == "check":
        commit = args.commit or _check_commit(REPO_ROOT)
        exclusions_doc, opaque_doc = build_documents(commit)
        aggregates = audit_aggregates()
        sample_bounds = {
            consumer: residual_sample_bound(_load(REPO_ROOT / rel))
            for consumer, rel in RECEIPTS}
        sample_bound_refusals = {
            consumer: bound["refusals"]
            for consumer, bound in sample_bounds.items() if bound["refusals"]}
        summary = {
            "commit": commit,
            "exclusion_rows": exclusions_doc["exclusion_rows"],
            "exclusions_failing": exclusions_doc["exclusions_failing"],
            "exclusions_failing_by_consumer": {
                name: data["exclusions_failing"]
                for name, data in exclusions_doc["consumers"].items()},
            "opaque_unscoped_rows": opaque_doc["totals"]["unscoped_contract_rows"],
            "opaque_unscoped_sites": opaque_doc["totals"]["unscoped_contract_sites"],
            "aggregate_refusals": aggregates["refusals"],
            "sample_bound_status_by_consumer": {
                consumer: bound["status"]
                for consumer, bound in sample_bounds.items()},
            "sample_bound_refusals": sample_bound_refusals,
        }
        for consumer, refusals in sample_bound_refusals.items():
            for refusal in refusals:
                print(f"REFUSED {refusal['code']} {consumer}:{refusal['source']}: "
                      f"{refusal['detail']}", file=sys.stderr)
        _emit(summary)
        return 0 if (exclusions_doc["exclusions_failing"] == 0
                     and aggregates["refusal_count"] == 0
                     and not sample_bound_refusals) else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
