#!/usr/bin/env python3
"""FRC-5 — a mechanically checked call-site inventory for the cryptographic kernels.

The compositional obligation FRC-5 must make mechanical is

    ∀ c ∈ ReachableCallSites(K) : Pre(c) ⇒ P

for every kernel K on the operation's path.  This tool derives the *inventory* of
those call sites — it does not discharge the obligation.  Each site is classified
exactly one of three ways, and the classification is honest about what is not yet
done:

  * ``DISCHARGED`` — the callee's FRC-1 / FRC-2 obligation is actually discharged
    and the caller is shown to establish ``P``.  **This is never assigned here**,
    because FRC-1 and FRC-2 are both ``PARTIAL`` (see ``evidence/frc1/RECEIPT.md``
    and ``evidence/frc2/RECEIPT.md``); a site may not be marked discharged on the
    strength of anything this slice records.
  * ``EXCLUDED`` — the site carries a written witness naming why it cannot violate
    the precondition.  In this slice the only mechanically supported exclusion is
    a test-only source call site: the enclosing item is ``#[cfg(test)]`` / inside a
    ``mod tests`` block and is not compiled into the shipped DSO, so the site is
    outside ``ReachableCallSites(K)``.
  * ``BLOCKED`` — a reachable site whose precondition is not established; the
    record names the obligation that would discharge it.

The inventory is derived from two sources, and both identities are recorded:

  * **object code** — ``objdump -d`` of ``artifacts/phase2/install/lib/libcrypto.so.3``
    (its sha256 is verified against the pinned digest first).  Direct ``call``/``jmp``
    edges whose target is the entry address of one of the five surviving kernel
    symbols are attributed to the enclosing DSO function.  Indirect transfers are
    resolved in two witness-backed classes: a register whose only reaching
    definition in the same basic block is a load of the kernel entry address (the
    ``lea`` ... ``call *%r12`` pattern, at any instruction distance), and a
    RIP-relative memory operand reading a data slot whose only writer is an
    ``R_X86_64_RELATIVE`` relocation to the kernel entry (the GOT dispatch class,
    read from ``readelf -rW``).  Everything else is recorded but unresolved.
  * **source** — a grep of ``src/`` for calls to the same five kernel names and to
    their inlined helpers (which have no symbol in the DSO).

The kernels are the five that survive as symbols in the shipped DSO
(``mont_mul_fallible``, ``mod_exp_core_consttime_staged``, ``wide_mul_x86``,
``mont_reduce_into``, ``mont_mul_ladder_into``); the inlined helpers are the
schedule / primitive functions those kernels call and which the optimiser inlined
(no ``nm`` entry), matching ``evidence/frc4/INLINE-EXTENTS.json``.

Usage
-----
    python3 forensics/tools/frc_callsites.py --write
    python3 forensics/tools/frc_callsites.py --check
    python3 forensics/tools/frc_callsites.py --list
    python3 forensics/tools/frc_callsites.py --self-test

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DSO = REPO_ROOT / "artifacts/phase2/install/lib/libcrypto.so.3"
OUT = REPO_ROOT / "evidence/frc5/CALL-SITES.json"
SCHEMA = "openssl-rs.frc5.call-sites/v1"

EXIT_NOT_RUN = 2

EXPECTED_SHA256 = "6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52"

# The five kernels whose preconditions exist (FRC-1 / FRC-2) and which survive as
# out-of-line symbols in the shipped DSO.
KERNELS = (
    "mont_mul_fallible",
    "mod_exp_core_consttime_staged",
    "wide_mul_x86",
    "mont_reduce_into",
    "mont_mul_ladder_into",
)

# Inlined helpers the five kernels call, which the optimiser inlined (no symbol).
# ``mont_n0`` and ``mul_add_carry`` are the FRC-1 / FRC-11 proved primitives named
# by evidence/frc4/INLINE-EXTENTS.json; the rest are the Montgomery schedule /
# REDC helpers the kernels dispatch to.
INLINED_HELPERS = (
    "mont_n0",
    "mul_add_carry",
    "mont_mul_sos_into",
    "mont_mul_cios_into",
    "mont_mul_cios_fixed",
    "mont_mul_cios_dispatch",
    "mont_mul_fallible_with",
    "redc_into",
)

DISPOSITIONS = ("DISCHARGED", "EXCLUDED", "BLOCKED")

# Default subject identity for the prose in EXCLUDED/BLOCKED records.  A caller
# that inventories a different DSO (e.g. libssl's embedded crypto copy) passes
# its own ``artifact_path`` / ``artifact_desc`` so the witness names the DSO it
# actually describes.  The defaults are the shipped libcrypto DSO, so the
# shipped-DSO gate is unchanged.
SHIPPED_ARTIFACT = "artifacts/phase2/install/lib/libcrypto.so.3"
SHIPPED_DESC = "shipped DSO"

# Refusal codes (stable, with one firing control each in the test module).
FRC5_DSO_ABSENT = "FRC5_DSO_ABSENT"
FRC5_DSO_DIGEST_MISMATCH = "FRC5_DSO_DIGEST_MISMATCH"
FRC5_MISSING = "FRC5_MISSING"
FRC5_SCHEMA_DRIFT = "FRC5_SCHEMA_DRIFT"
FRC5_SITE_NO_DISPOSITION = "FRC5_SITE_NO_DISPOSITION"
FRC5_SITE_BAD_DISPOSITION = "FRC5_SITE_BAD_DISPOSITION"
FRC5_DISCHARGED_UNSUPPORTED = "FRC5_DISCHARGED_UNSUPPORTED"
FRC5_EXCLUDED_WITHOUT_WITNESS = "FRC5_EXCLUDED_WITHOUT_WITNESS"
FRC5_BLOCKED_WITHOUT_OBLIGATION = "FRC5_BLOCKED_WITHOUT_OBLIGATION"
FRC5_OBJECT_SITE_WITHOUT_WITNESS = "FRC5_OBJECT_SITE_WITHOUT_WITNESS"
FRC5_COUNT_MISMATCH = "FRC5_COUNT_MISMATCH"
FRC5_DRIFT = "FRC5_DRIFT"


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class ToolAbsent(RuntimeError):
    """An external tool needed to derive the register is not installed.

    This is an environment gap, not a failed check: it is reported as NOT_RUN
    and names the tool, instead of aborting the whole register as a traceback.
    A tool that is present but exits nonzero still raises
    ``subprocess.CalledProcessError`` and is a failure.
    """

    def __init__(self, tool: str) -> None:
        super().__init__(f"{tool} absent")
        self.tool = tool


# ---------------------------------------------------------------------------
# subprocess helpers (measured, never retyped)
# ---------------------------------------------------------------------------

def _run(argv: list[str]) -> str:
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, check=True
        ).stdout
    except FileNotFoundError as exc:
        # ID-ABSENT-TOOL: the executable is not installed here. Report NOT_RUN
        # rather than turning an environment gap into a failed register.
        raise ToolAbsent(argv[0]) from exc


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_id(dso: Path) -> str | None:
    notes = _run(["readelf", "-n", str(dso)])
    match = re.search(r"Build ID:\s*([0-9a-f]+)", notes)
    return match.group(1) if match else None


def tool_version(tool: str) -> str:
    return _run([tool, "--version"]).splitlines()[0]


# ---------------------------------------------------------------------------
# nm: the surviving kernel symbols
# ---------------------------------------------------------------------------

def parse_nm(nm_text: str, kernels: tuple[str, ...]) -> dict[str, dict]:
    """Return, for each kernel name, its mangled symbol, entry address and size.

    Expects GNU ``nm --print-size --defined-only`` output (``addr size kind name``).
    Rust v0 mangling encodes the final identifier as ``<len><name>``, so a symbol
    matches a kernel name exactly when it ends with ``str(len(name)) + name``.
    """
    symbols: dict[str, dict] = {}
    for name in kernels:
        symbols[name] = {"name": name, "symbol": None, "address": None,
                         "size": None, "present": False}
    encodings = {name: f"{len(name)}{name}" for name in kernels}
    for line in nm_text.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address, size, kind, mangled = fields[0], fields[1], fields[2].lower(), fields[3]
        if kind not in ("t", "w", "T", "W"):
            continue
        for name, encoding in encodings.items():
            if mangled.endswith(encoding):
                symbols[name] = {
                    "name": name,
                    "symbol": mangled,
                    "address": f"0x{int(address, 16):x}",
                    "size": size,
                    "present": True,
                }
    return symbols


def _is_hex(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]+", text))


# ---------------------------------------------------------------------------
# objdump: direct and indirect call / jmp edges
# ---------------------------------------------------------------------------

FN_HEADER = re.compile(r"^([0-9a-f]{16}) <([^>]+)>:$")
INSN = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")
INDIRECT = re.compile(r"^\*%([a-z0-9]+)$")
SYMBOL_REF = re.compile(r"#\s*([0-9a-f]+)\s*<([^>]+)>")
RELOCATION = re.compile(
    r"^\s*([0-9a-f]+)\s+[0-9a-f]+\s+(R_X86_64_[A-Z0-9_]+)\s+([0-9a-f]+)\s*$")

# A write to any alias invalidates the 64-bit value.  Tracking only the 64-bit
# name would let `lea sym,%rax` survive a later `mov $0,%eax`.
_REGISTER_ALIASES: dict[str, str] = {}
for _wide, _narrow in {
    "rax": ("eax", "ax", "al", "ah"),
    "rbx": ("ebx", "bx", "bl", "bh"),
    "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"),
    "rsi": ("esi", "si", "sil"),
    "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"),
    "rsp": ("esp", "sp", "spl"),
    "r8": ("r8d", "r8w", "r8b"),
    "r9": ("r9d", "r9w", "r9b"),
    "r10": ("r10d", "r10w", "r10b"),
    "r11": ("r11d", "r11w", "r11b"),
    "r12": ("r12d", "r12w", "r12b"),
    "r13": ("r13d", "r13w", "r13b"),
    "r14": ("r14d", "r14w", "r14b"),
    "r15": ("r15d", "r15w", "r15b"),
}.items():
    _REGISTER_ALIASES[_wide] = _wide
    for _alias in _narrow:
        _REGISTER_ALIASES[_alias] = _wide

CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi",
                "r8", "r9", "r10", "r11")

# Instructions whose final operand is the destination register (AT&T order).
_DEST_LAST = (
    "mov", "lea", "add", "sub", "and", "or", "xor", "adc", "sbb",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr",
    "imul", "cmov", "set", "bts", "btr", "btc",
    "popcnt", "lzcnt", "tzcnt", "bsf", "bsr",
    "padd", "psub", "pxor", "por", "pand", "punpck", "pack",
    "pmul", "pmadd", "pshuf", "pmov", "vmov", "vpxor", "vpadd",
    "vpsub", "vand", "vor", "vperm", "vinsert", "vextract",
    "vpbroadcast", "vpshuf",
)
# Instructions that write no general-purpose register we track.
_NO_DEST = (
    "cmp", "test", "nop", "nopw", "nopl", "ret", "retq", "call", "jmp",
    "push", "hlt", "ud2", "endbr64", "prefetch", "prefetcht0",
    "prefetcht1", "prefetcht2", "prefetchnta", "int3",
    "clc", "stc", "cld", "std", "mfence", "lfence", "sfence", "pause",
)
# Instructions whose write set is implicit or not modelled: clear everything.
_OPAQUE = (
    "xchg", "xadd", "cmpxchg", "mul", "div", "idiv", "cpuid", "rdtsc",
    "syscall", "rep", "stos", "lods", "scas", "cmps", "movs",
)


def parse_relocations(readelf_text: str) -> dict[int, int]:
    """Return ``r_offset -> addend`` for every ``R_X86_64_RELATIVE`` row.

    A relative relocation writes a known absolute value (the addend, i.e. the
    target virtual address) into a data slot before the object is used.  When the
    addend is a kernel entry address, a call through that slot targets the kernel,
    and the relocation is the slot's writer.
    """
    slots: dict[int, int] = {}
    for line in readelf_text.splitlines():
        match = RELOCATION.match(line)
        if match is None or match.group(2) != "R_X86_64_RELATIVE":
            continue
        slots[int(match.group(1), 16)] = int(match.group(3), 16)
    return slots


def _register(text: str) -> str | None:
    match = re.fullmatch(r"%([a-z0-9]+)", text.strip())
    if match is None:
        return None
    return _REGISTER_ALIASES.get(match.group(1), match.group(1))


def _is_wide_register(text: str) -> bool:
    """True for a 64-bit general-purpose register operand (not ``%eax`` etc.)."""
    match = re.fullmatch(r"%([a-z0-9]+)", text.strip())
    if match is None:
        return False
    name = match.group(1)
    return name != "rip" and _REGISTER_ALIASES.get(name) == name


def _rip_relative_slot(operand: str) -> int | None:
    """The memory-slot virtual address of a RIP-relative operand, taken from
    objdump's resolved comment (``# 8f3e20 <...>``); ``None`` otherwise."""
    if "(%rip)" not in operand.split("#")[0]:
        return None
    ref = SYMBOL_REF.search(operand)
    return int(ref.group(1), 16) if ref is not None else None


def _written_register(mnemonic: str, operand: str) -> str | None:
    """The canonical destination register, ``"*"`` when the write set is not
    modelled, or ``None`` when no tracked register is written."""
    text = operand.split("#")[0].strip()
    if not text or mnemonic in _NO_DEST:
        return None
    if any(mnemonic == name or mnemonic.startswith(name) for name in _OPAQUE):
        return "*"
    if mnemonic in ("pop", "inc", "dec", "neg", "not", "bswap"):
        return _register(text)
    if mnemonic == "imul" and "," not in text:
        # One-operand imul writes rax and rdx implicitly.
        return "*"
    if any(mnemonic.startswith(name) for name in _DEST_LAST):
        return _register(text.rsplit(",", 1)[-1])
    return "*"


def _is_conditional_jump(mnemonic: str) -> bool:
    return mnemonic.startswith("j") and mnemonic != "jmp"


def _branch_targets(instructions: list[dict]) -> set[int]:
    addresses = {insn["address"] for insn in instructions}
    targets: set[int] = set()
    for insn in instructions:
        if insn["mnemonic"] != "jmp" and not _is_conditional_jump(insn["mnemonic"]):
            continue
        operand = insn["operand"].split("#")[0].strip()
        if not operand:
            continue
        first = operand.split()[0]
        if _is_hex(first) and int(first, 16) in addresses:
            targets.add(int(first, 16))
    return targets


def _apply_instruction(state: dict[str, dict], insn: dict,
                       by_address: dict[int, str],
                       got_slots: dict[int, str]) -> None:
    """Update the register -> kernel-address map for one instruction."""
    mnemonic = insn["mnemonic"]
    operand = insn["operand"]
    semantic = operand.split("#")[0].strip()
    if mnemonic in ("lea", "mov", "movabs") and semantic:
        parts = [part.strip() for part in semantic.split(",")]
        if len(parts) != 2:
            state.clear()
            return
        source, destination = parts
        destination_register = _register(destination)
        if destination_register is None:
            # A store writes memory, not a tracked register.
            return
        definition = None
        if mnemonic == "lea":
            ref = SYMBOL_REF.search(operand)
            if (ref is not None and _is_wide_register(destination)
                    and int(ref.group(1), 16) in by_address):
                address = int(ref.group(1), 16)
                definition = {
                    "callee": by_address[address],
                    "written_at": insn["address"],
                    "written_by": f"{mnemonic} {operand.strip()}",
                    "via": "symbol-address",
                    "slot": address,
                    "copies": [],
                }
        else:
            source_register = _register(source)
            if (source_register is not None and source_register in state
                    and _is_wide_register(source) and _is_wide_register(destination)):
                previous = state[source_register]
                definition = dict(previous)
                definition["copies"] = previous["copies"] + [insn["address"]]
            else:
                slot = _rip_relative_slot(operand)
                if (slot is not None and slot in got_slots
                        and _is_wide_register(destination)):
                    definition = {
                        "callee": got_slots[slot],
                        "written_at": insn["address"],
                        "written_by": f"{mnemonic} {operand.strip()}",
                        "via": "memory-slot",
                        "slot": slot,
                        "copies": [],
                    }
        if definition is None:
            state.pop(destination_register, None)
        else:
            state[destination_register] = definition
        return
    written = _written_register(mnemonic, operand)
    if written == "*":
        state.clear()
    elif written is not None:
        state.pop(written, None)


def _target_witness(callee: str, kernel_symbols: dict[str, dict], caller: str,
                    insn: dict, detail: dict) -> dict:
    kernel = kernel_symbols[callee]
    witness = {
        "caller": caller,
        "call_instruction": f"{insn['mnemonic']} {insn['operand'].strip()}",
        "target": callee,
        "target_symbol": kernel["symbol"],
        "target_address": kernel["address"],
    }
    witness.update(detail)
    return {"callee": callee, "witness": witness}


def _resolve_group(indices: list[int], instructions: list[dict],
                   kernel_symbols: dict[str, dict], got_slots: dict[int, str],
                   resolutions: dict[int, dict]) -> None:
    """Resolve indirect transfers inside one function, one basic block at a time.

    State is dropped at every block boundary (function entry, a direct branch
    target, and the instruction after a transfer), so a resolution never depends
    on a path that could have skipped or overwritten the definition.
    """
    group = [instructions[index] for index in indices]
    caller = group[0]["function"]
    if caller is None:
        return
    by_address = {int(k["address"], 16): k["name"]
                  for k in kernel_symbols.values() if k["address"]}
    targets = _branch_targets(group)
    state: dict[str, dict] = {}
    previous_transfer = False
    for position, index in enumerate(indices):
        insn = instructions[index]
        if position == 0 or previous_transfer or insn["address"] in targets:
            state = {}
        mnemonic = insn["mnemonic"]
        operand = insn["operand"]
        if mnemonic in ("call", "jmp"):
            semantic = operand.split("#")[0].strip()
            match = INDIRECT.match(semantic)
            if match is not None:
                register = _REGISTER_ALIASES.get(match.group(1), match.group(1))
                definition = state.get(register)
                if definition is not None:
                    detail = {
                        "class": "register-reaching-def",
                        "slot": f"%{register}",
                        "slot_written_at": f"0x{definition['written_at']:x}",
                        "slot_written_by": definition["written_by"],
                        "slot_written_in": caller,
                        "materialised_via": definition["via"],
                        "copied_at": [f"0x{a:x}" for a in definition["copies"]],
                        "rule": ("the register's only reaching definition in the same "
                                 "basic block is a load of the kernel's entry address; no "
                                 "write to the register or branch intervenes"),
                    }
                    if definition["via"] == "memory-slot":
                        detail["slot_value_written_by"] = (
                            f"R_X86_64_RELATIVE relocation with addend 0x{definition['slot']:x}")
                    resolutions[index] = _target_witness(
                        definition["callee"], kernel_symbols, caller, insn, detail)
            elif semantic.startswith("*"):
                slot = _rip_relative_slot(operand)
                if slot is not None and slot in got_slots:
                    detail = {
                        "class": "rip-relative-memory-slot",
                        "slot": f"0x{slot:x}",
                        "slot_written_by": ("the single R_X86_64_RELATIVE relocation whose "
                                            "addend is the kernel entry address, applied by "
                                            "the dynamic loader before RELRO"),
                        "slot_written_in": "the DSO relocation table",
                        "rule": ("the RIP-relative memory operand names a data slot with one "
                                 "writer and no runtime store; the slot is RELRO"),
                    }
                    resolutions[index] = _target_witness(
                        got_slots[slot], kernel_symbols, caller, insn, detail)
        _apply_instruction(state, insn, by_address, got_slots)
        if mnemonic == "call":
            for register in CALLER_SAVED:
                state.pop(register, None)
        previous_transfer = (mnemonic == "jmp" or _is_conditional_jump(mnemonic)
                             or mnemonic in ("ret", "retq", "loop"))


def _resolve_indirect_edges(instructions: list[dict], kernel_symbols: dict[str, dict],
                            got_slots: dict[int, str]) -> dict[int, dict]:
    resolutions: dict[int, dict] = {}
    current: list[int] = []
    current_function: object = object()
    for index, insn in enumerate(instructions):
        if insn["function"] != current_function:
            if current:
                _resolve_group(current, instructions, kernel_symbols, got_slots,
                               resolutions)
            current = []
            current_function = insn["function"]
        current.append(index)
    if current:
        _resolve_group(current, instructions, kernel_symbols, got_slots, resolutions)
    return resolutions


RELOCATION_FULL = re.compile(
    r"^\s*([0-9a-f]+)\s+[0-9a-f]+\s+(R_X86_64_[A-Z0-9_]+)\s+(.*)$")

# `disp(base,index,scale)` / `disp(base)` / `(base)` / `(,index,scale)`.
_MEMORY_SHAPE = re.compile(
    r"^(?:(-?0x[0-9a-f]+))?\((%[a-z0-9]*)(?:,(%[a-z0-9]+),([0-9]+))?\)$")

_DEST_LAST_GENERAL = (
    "mov", "lea", "add", "sub", "and", "or", "xor", "adc", "sbb",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr",
    "imul", "cmov", "set", "bts", "btr", "btc", "pop", "inc", "dec",
    "neg", "not", "bswap",
)
_OPAQUE_GENERAL = (
    "mul", "div", "idiv", "cpuid", "rdtsc", "syscall", "rep", "xchg",
    "xadd", "cmpxchg", "stos", "lods", "scas", "cmps", "movs",
)

# Mechanism groups for the non-kernel inventory.  The subject (DSO) and the
# module filter are parameters; this default reproduces the four groups the
# libssl adjudication records as `BLOCKED_NO_FRC_COVERAGE`.
NON_KERNEL_GROUPS: dict[str, tuple[str, ...]] = {
    "TLS-HANDSHAKE": (
        "openssl_rs::ssl::tls13_enc", "openssl_rs::provider::kdf",
        "openssl_rs::provider::ecdh_exch", "openssl_rs::provider::exchange",
        "openssl_rs::ec::",
    ),
    "TLS-RECORD": (
        "openssl_rs::modes::", "openssl_rs::aes::",
        "openssl_rs::provider::cipher", "openssl_rs::evp::e_aes",
        "openssl_rs::digest::sha2", "openssl_rs::digest::sha1",
        "openssl_rs::provider::digest", "openssl_rs::mac::hmac",
        "openssl_rs::provider::mac",
    ),
    "CERT-CHAIN-VERIFY": (
        "openssl_rs::x509::x509_vfy", "openssl_rs::x509::v3_",
        "openssl_rs::x509::pcy_", "openssl_rs::x509::by_",
        "openssl_rs::x509::x509_vpm", "openssl_rs::x509::x509_trust",
        "openssl_rs::provider::rsa_sig", "openssl_rs::rsa::",
        "openssl_rs::evp::signature", "openssl_rs::evp::pkey_ctx",
        "openssl_rs::evp::pkey",
    ),
    "X509-PARSE": (
        "openssl_rs::asn1::", "openssl_rs::x509::x_",
        "openssl_rs::x509::t_", "openssl_rs::x509::x509_lu",
        "openssl_rs::x509::dane", "openssl_rs::x509::x509_acert",
    ),
}


def parse_relocations_full(readelf_text: str) -> dict[str, dict[int, object]]:
    """Return ``{"relative": slot->addend, "imports": slot->symbol}``.

    ``R_X86_64_RELATIVE`` rows name no symbol and carry an addend: the loader
    writes that local address into the slot.  ``R_X86_64_GLOB_DAT``,
    ``R_X86_64_JUMP_SLOT`` and ``R_X86_64_64`` rows name the imported/exported
    symbol the loader writes.  Both are loader-relocation witnesses: the slot's
    writer is the loader, not the running program.  This does not prove the
    loaded target is memory-safe; it only proves no *application-controlled*
    writer fills the slot.
    """
    relative: dict[int, int] = {}
    imports: dict[int, str] = {}
    for line in readelf_text.splitlines():
        match = RELOCATION_FULL.match(line)
        if match is None:
            continue
        slot = int(match.group(1), 16)
        kind = match.group(2)
        rest = match.group(3).split()
        if not rest:
            continue
        if kind == "R_X86_64_RELATIVE":
            if _is_hex(rest[0]):
                relative[slot] = int(rest[0], 16)
        elif kind in ("R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT",
                      "R_X86_64_64"):
            # readelf prints `<addend> <symbol> + <offset>` for these rows.
            symbol = rest[1] if len(rest) >= 2 else rest[0]
            imports[slot] = symbol.split("@")[0]
    return {"relative": relative, "imports": imports}


def _split_operands(text: str) -> list[str]:
    """Split an AT&T operand list on top-level commas only."""
    out: list[str] = []
    depth = 0
    current = ""
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            out.append(current.strip())
            current = ""
        else:
            current += char
    if current.strip():
        out.append(current.strip())
    return out


def _memory_shape(text: str) -> tuple[int, str, str | None, int] | None:
    """``(disp, base, index, scale)`` of a memory operand, or ``None``."""
    match = _MEMORY_SHAPE.match(text.strip())
    if match is None:
        return None
    disp = int(match.group(1), 16) if match.group(1) else 0
    base = match.group(2) or ""
    index = match.group(3)
    scale = int(match.group(4)) if match.group(4) else 0
    return disp, base, index, scale


def _base_witness(definition: dict | None) -> dict:
    """What the reaching definition says about the base *struct type*.

    A base register's displacement is not, by itself, a type: two distinct
    structs can share a field offset (``ASN1_TEMPLATE.item`` and
    ``ASN1_ITEM.funcs`` are both at ``0x20``).  A type is named only when the
    reaching definition identifies the storage by a symbol the binary
    actually carries:

    * ``mutable-global`` — the base register was loaded from a named writable
      global (its symbol *is* the witness);
    * ``symbol-address`` — the base register was formed by ``lea`` of a named
      static object (a method table / accessor table); the symbol is the
      witness.

    An incoming argument, a call result, or a field of either does not name
    a type in the instruction stream, so it is ``unestablished``.  A field
    load carries the witness of *its* base, so a chain that starts at a named
    static stays established.
    """
    if definition is None:
        return {"kind": "unestablished",
                "reason": "base register has no reaching definition in the same "
                          "basic block"}
    kind = definition.get("class")
    if kind == "mutable-global":
        return {"kind": "named-global", "symbol": definition.get("symbol")}
    if kind == "symbol-address":
        return {"kind": "named-static", "symbol": definition.get("symbol")}
    if kind == "field":
        return definition.get("base_witness") or {
            "kind": "unestablished",
            "reason": "base is a field of a struct that is not established"}
    return {"kind": "unestablished",
            "reason": f"base witness class {kind} does not name a struct type"}


def _apply_general(state: dict[str, dict], stack: dict[int, dict], insn: dict,
                   relative: dict[int, int], imports: dict[int, str]) -> None:
    """Update the general register/stack definition map for one instruction.

    This is the same reaching-definition discipline as :func:`_apply_instruction`,
    generalised from "the five kernel entry addresses" to any local target, any
    loader-filled slot, any object field and any stack spill.  State is dropped at
    a basic-block boundary and on an unmodelled write, so a resolution never
    depends on a path that skipped the definition.  A definition that is not
    modelled is an *absence*, never an invented target.
    """
    mnemonic = insn["mnemonic"]
    semantic = insn["operand"].split("#")[0].strip()
    if not semantic:
        return
    parts = _split_operands(semantic)
    if mnemonic in ("lea", "mov", "movabs", "movslq", "movsxd", "movl",
                    "movq", "movzbl", "movzwl", "movsbl"):
        if len(parts) != 2:
            state.clear()
            return
        source, destination = parts
        destination_register = _register(destination)
        if destination_register is None:
            shape = _memory_shape(destination)
            source_register = _register(source)
            if (shape is not None and source_register is not None
                    and shape[1] == "%rsp" and shape[2] is None
                    and source_register in state):
                spilled = dict(state[source_register])
                spilled["copies"] = spilled.get("copies", []) + [insn["address"]]
                stack[shape[0]] = spilled
            return
        definition = None
        source_register = _register(source)
        if mnemonic == "lea":
            ref = SYMBOL_REF.search(insn["operand"])
            if ref is not None and source.endswith("(%rip)"):
                definition = {
                    "class": "symbol-address",
                    "target": int(ref.group(1), 16),
                    "symbol": ref.group(2),
                    "written_at": insn["address"],
                    "written_by": f"{mnemonic} {insn['operand'].strip()}",
                    "copies": [],
                }
            else:
                shape = _memory_shape(source)
                if shape is not None and shape[2]:
                    definition = {
                        "class": "table-base",
                        "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
        elif source_register is not None:
            if source_register in state:
                definition = dict(state[source_register])
                definition["copies"] = (definition.get("copies", [])
                                        + [insn["address"]])
        elif source.startswith("$"):
            definition = {
                "class": "immediate", "target": source,
                "written_at": insn["address"],
                "written_by": f"{mnemonic} {insn['operand'].strip()}",
                "copies": [],
            }
        else:
            slot = _rip_relative_slot(insn["operand"])
            shape = _memory_shape(source)
            reference = SYMBOL_REF.search(insn["operand"])
            if slot is not None:
                if slot in relative and relative[slot] != 0:
                    definition = {
                        "class": "relative-slot", "target": relative[slot],
                        "slot": slot, "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
                elif slot in imports:
                    definition = {
                        "class": "import-slot", "target": imports[slot],
                        "slot": slot, "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
                elif reference is not None:
                    # A BSS/`.data` global (no loader relocation, or a null
                    # RELATIVE): a *mutable* slot.  If its value is later
                    # called, the target is written by whatever sets the
                    # global, not by the loader.
                    definition = {
                        "class": "mutable-global", "symbol": reference.group(2),
                        "slot": slot, "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
                elif slot in relative:
                    definition = {
                        "class": "relative-slot", "target": relative[slot],
                        "slot": slot, "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
            elif shape is not None:
                disp, base, index, _scale = shape
                if base == "%rsp" and index is None:
                    definition = dict(stack.get(disp, {"class": "stack-unknown",
                                                      "slot": disp}))
                    definition["written_at"] = insn["address"]
                elif index is not None:
                    definition = {
                        "class": "table-offset", "table_base": None,
                        "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
                else:
                    definition = {
                        "class": "field", "base": base, "disp": disp,
                        "base_witness": _base_witness(state.get(_register(base))),
                        "written_at": insn["address"],
                        "written_by": f"{mnemonic} {insn['operand'].strip()}",
                        "copies": [],
                    }
        if definition is None:
            state.pop(destination_register, None)
        else:
            state[destination_register] = definition
        return
    if mnemonic.startswith("cmov") and len(parts) == 2:
        source, destination = parts
        source_register = _register(source)
        destination_register = _register(destination)
        if destination_register is not None:
            members = []
            for candidate in (state.get(source_register) if source_register else None,
                              state.get(destination_register)):
                members.append(dict(candidate) if candidate is not None else None)
            state[destination_register] = {
                "class": "select", "members": members,
                "written_at": insn["address"],
                "written_by": f"{mnemonic} {insn['operand'].strip()}",
                "copies": [],
            }
        return
    if mnemonic == "add" and len(parts) == 2:
        source, destination = parts
        source_register = _register(source)
        destination_register = _register(destination)
        source_definition = state.get(source_register) if source_register else None
        destination_definition = (state.get(destination_register)
                                  if destination_register else None)
        if (destination_definition and destination_definition["class"] == "table-offset"
                and source_definition and source_definition["class"] == "symbol-address"):
            state[destination_register] = {
                "class": "jump-table", "base": source_definition["target"],
                "written_at": insn["address"],
                "written_by": f"{mnemonic} {insn['operand'].strip()}",
                "copies": [],
            }
            return
        if (source_definition and source_definition["class"] == "table-offset"
                and destination_definition and destination_definition["class"] == "symbol-address"):
            state[source_register] = {
                "class": "jump-table", "base": destination_definition["target"],
                "written_at": insn["address"],
                "written_by": f"{mnemonic} {insn['operand'].strip()}",
                "copies": [],
            }
            return
        if destination_register:
            state.pop(destination_register, None)
        return
    if any(mnemonic == name or mnemonic.startswith(name) for name in _DEST_LAST_GENERAL):
        written = _register(semantic.rsplit(",", 1)[-1])
        if written:
            state.pop(written, None)
        return
    if any(mnemonic == name or mnemonic.startswith(name) for name in _OPAQUE_GENERAL):
        state.clear()


def _classify_general(operand: str, state: dict[str, dict],
                      stack: dict[int, dict]) -> tuple[str, dict]:
    """Classify one indirect transfer from its reaching definition."""
    semantic = operand.split("#")[0].strip()
    register = (_REGISTER_ALIASES.get(match.group(1), match.group(1))
                if (match := INDIRECT.match(semantic)) else None)
    if register is not None:
        definition = state.get(register)
        hops = 0
        while (definition is not None and definition["class"] == "stack-unknown"
               and hops < 4):
            hops += 1
            definition = stack.get(definition.get("slot"))
        if definition is None:
            return "unresolved", {"register": register,
                                  "reason": "no reaching definition in the same basic block"}
        kind = definition["class"]
        if kind == "select":
            members = definition["members"]
            if any(member is None for member in members):
                return "unresolved", {"register": register,
                                      "reason": "conditional selection with an "
                                                "untracked arm"}
            classes = {member["class"] for member in members}
            if "mutable-global" in classes:
                chosen = next(member for member in members
                              if member["class"] == "mutable-global")
                return "interface-dispatch", {
                    "global_symbol": chosen["symbol"], "slot": chosen["slot"],
                    "selected": sorted(classes),
                }
            if "field" in classes:
                return "field-dispatch", next(member for member in members
                                              if member["class"] == "field")
            if classes <= {"symbol-address", "jump-table"}:
                return "compiler-materialised", {
                    "class": "symbol-address", "target": members[0].get("target"),
                    "selected": sorted(classes),
                }
            if classes <= {"relative-slot", "import-slot"}:
                return "loader-relocation", next(
                    member for member in members
                    if member["class"] in ("relative-slot", "import-slot"))
            return "unresolved", {"register": register,
                                  "reason": f"conditional selection over {sorted(classes)}"}
        if kind == "mutable-global":
            return "interface-dispatch", {"global_symbol": definition["symbol"],
                                          "slot": definition["slot"]}
        if kind in ("symbol-address", "jump-table"):
            return "compiler-materialised", definition
        if kind in ("relative-slot", "import-slot"):
            return "loader-relocation", definition
        if kind == "field":
            return "field-dispatch", definition
        if kind == "table-offset":
            return "unresolved", {"register": register,
                                  "reason": "table offset without a materialised base"}
        if kind == "stack-unknown":
            return "unresolved", {"register": register,
                                  "reason": "target reloaded from an untracked stack slot"}
        return "unresolved", {"register": register,
                              "reason": f"unmodelled definition class {kind}"}
    slot = _rip_relative_slot(operand)
    if slot is not None:
        return "rip-slot", {"slot": slot}
    body = semantic[1:] if semantic.startswith("*") else semantic
    shape = _memory_shape(body)
    if shape is not None:
        disp, base, index, scale = shape
        if index is not None:
            return "indexed", {"base": base, "index": index, "scale": scale}
        if base == "%rsp":
            return "stack-mem", {"disp": disp}
        return "field-dispatch", {
            "base": base, "disp": disp,
            "base_witness": _base_witness(state.get(_register(base))),
        }
    return "unresolved", {"reason": "unrecognised indirect operand"}


def _module_of(name: str | None) -> str | None:
    """The `openssl_rs::module::…` path of a demangled Rust symbol, or ``None``."""
    if not name:
        return None
    match = re.match(r"^(?:<)?(openssl_rs::.+)", name)
    return match.group(1) if match else None


def derive_module_inventory(objdump_text: str, nm_defined_demangled: str,
                            relocations: dict[str, dict[int, object]],
                            groups: dict[str, tuple[str, ...]], *,
                            dso_path: Path | None = None,
                            expected_sha256: str | None = None,
                            artifact_path: str | None = None,
                            artifact_desc: str | None = None) -> dict:
    """Enumerate indirect call/jmp sites inside a set of mechanism modules.

    The subject (``dso_path`` / ``expected_sha256``), the mechanism groups and the
    module filter (``groups``: group -> path prefixes) are parameters.  Each site
    is classified by the *mechanism* that writes its target:

    * ``compiler-materialised`` — the target is encoded by the call or produced
      by a same-block ``lea`` of a local symbol, or is a computed jump table.  No
      caller obligation: the program does not read an execution target from
      mutable storage.
    * ``loader-relocation`` — the target is read from a RIP-relative slot whose
      only writer is an ``R_X86_64_RELATIVE`` / ``GLOB_DAT`` / ``JUMP_SLOT``
      relocation the dynamic loader applies before RELRO.  No caller obligation:
      no application write fills the slot.
    * ``field-dispatch`` — the target is read from an object field (a base
      register plus displacement).  Provenance is *not* established by the
      instruction stream; this class is **not** excludable and names a per-site
      witness obligation.
    * ``unresolved`` — the reaching definition lies outside the same basic block,
      crosses a call, is an incoming argument, or is otherwise unmodelled.  This
      is the conservative limit of the basic-block-local method, not a safety
      claim.

    A function is attributed to the first group whose prefix matches its
    demangled path.  Functions that demangle to a generic `core`/`std` item are
    not attributed (they are not the module's own code).
    """
    subject = dso_path if dso_path is not None else DSO
    artifact_path = artifact_path if artifact_path is not None else SHIPPED_ARTIFACT
    artifact_desc = artifact_desc if artifact_desc is not None else SHIPPED_DESC
    relative = relocations.get("relative", {})
    imports = relocations.get("imports", {})

    # address -> demangled name (text symbols only), from `nm -C --print-size`.
    address_to_name: dict[int, str] = {}
    for line in nm_defined_demangled.splitlines():
        fields = line.split(None, 3)
        if len(fields) < 4 or fields[2] not in ("t", "T", "w", "W"):
            continue
        try:
            address_to_name[int(fields[0], 16)] = fields[3]
        except ValueError:
            continue

    def group_of(name: str | None) -> str | None:
        path = _module_of(name)
        if path is None:
            return None
        for group, prefixes in groups.items():
            if any(path.startswith(prefix) for prefix in prefixes):
                return group
        return None

    # Parse instructions grouped by function header.
    functions: list[tuple[int, str, int]] = []
    instructions: list[dict] = []
    current_header: str | None = None
    for line in objdump_text.splitlines():
        header = FN_HEADER.match(line)
        if header:
            address = int(header.group(1), 16)
            current_header = address_to_name.get(address, header.group(2))
            functions.append((address, current_header, len(instructions)))
            continue
        match = INSN.match(line)
        if match is None:
            continue
        parts = match.group(2).split(None, 1)
        instructions.append({
            "address": int(match.group(1), 16),
            "mnemonic": parts[0] if parts else "",
            "operand": parts[1] if len(parts) > 1 else "",
        })

    sites: list[dict] = []
    counts: dict[str, dict[str, int]] = {group: {} for group in groups}
    for index, (header_address, name, start) in enumerate(functions):
        end = (functions[index + 1][2] if index + 1 < len(functions)
               else len(instructions))
        group = group_of(name)
        if group is None:
            continue
        block = instructions[start:end]
        targets = _branch_targets(block)
        written_anywhere = set()
        for insn in block:
            if insn["mnemonic"] in ("lea", "mov", "movabs", "movslq", "movsxd",
                                     "movl", "movq", "add", "pop", "inc", "dec"):
                operands = _split_operands(insn["operand"].split("#")[0])
                if operands:
                    written = _register(operands[-1])
                    if written:
                        written_anywhere.add(written)
        state: dict[str, dict] = {}
        stack: dict[int, dict] = {}
        previous_transfer = False
        for position, insn in enumerate(block):
            if position == 0 or previous_transfer or insn["address"] in targets:
                state = {}
            if insn["mnemonic"] in ("call", "jmp") and insn["operand"].startswith("*"):
                kind, detail = _classify_general(insn["operand"], state, stack)
                target_symbol = None
                target_address = None
                target_import = None
                global_symbol = None
                slot = None
                if kind == "rip-slot":
                    slot = detail["slot"]
                    if slot in relative:
                        kind = "loader-relocation"
                        target_address = relative[slot]
                        target_symbol = address_to_name.get(target_address)
                        rule = ("RIP-relative slot with a single R_X86_64_RELATIVE "
                                "relocation to a local target; the dynamic loader "
                                "writes the slot before RELRO")
                        roll_up = "relative-slot"
                    elif slot in imports:
                        kind = "loader-relocation"
                        target_import = imports[slot]
                        rule = ("RIP-relative slot with an R_X86_64_GLOB_DAT/"
                                "JUMP_SLOT relocation to an imported symbol; the "
                                "dynamic loader writes the slot")
                        roll_up = "import-slot"
                    else:
                        kind = "unresolved"
                        detail = {"slot": slot,
                                  "reason": "slot with no relocation entry"}
                        rule = detail["reason"]
                        roll_up = "slot-without-relocation"
                elif kind == "compiler-materialised":
                    target_address = detail.get("target")
                    target_symbol = address_to_name.get(target_address) if target_address else None
                    roll_up = detail.get("class", "symbol-address")
                    if roll_up == "jump-table":
                        rule = ("computed jump table: a sign-extended table load plus "
                                "the table base computes the target; the table is "
                                "read-only compiler data")
                    else:
                        rule = ("the register's only reaching definition in the same "
                                "basic block is a RIP-relative `lea` of the target "
                                "entry; no runtime writer and no application slot")
                elif kind == "loader-relocation":
                    roll_up = detail.get("class", "slot")
                    if roll_up == "import-slot":
                        target_import = detail.get("target")
                        rule = ("the register's reaching definition loads a loader-filled "
                                "GLOB_DAT/JUMP_SLOT to an imported symbol")
                    else:
                        target_address = detail.get("target")
                        target_symbol = (address_to_name.get(target_address)
                                         if target_address is not None else None)
                        rule = ("the register's reaching definition loads a slot with a "
                                "single R_X86_64_RELATIVE relocation; the dynamic loader "
                                "writes it")
                elif kind in ("field-dispatch", "interface-dispatch"):
                    if kind == "field-dispatch":
                        roll_up = "field"
                        rule = ("the target is read from an object field (base register + "
                                "displacement); the instruction stream does not establish "
                                "who writes the field, so this is not excludable by class")
                    else:
                        roll_up = "mutable-global"
                        rule = ("the target is read from a writable data/BSS global with "
                                "no loader relocation; the instruction stream does not "
                                "establish who writes the global, so this is not "
                                "excludable by class")
                        global_symbol = detail.get("global_symbol")
                elif kind == "indexed":
                    if insn["mnemonic"] == "jmp":
                        kind = "compiler-materialised"
                        roll_up = "jump-table-direct"
                        rule = ("an indexed `jmp *TABLE(,%index,scale)` is a computed "
                                "jump table over read-only compiler data")
                    else:
                        kind = "unresolved"
                        roll_up = "indexed-call"
                        rule = "indexed indirect call with an unmodelled table"
                elif kind == "stack-mem":
                    kind = "unresolved"
                    roll_up = "stack"
                    detail = {"reason": "stack-spilled target"}
                    rule = detail["reason"]
                elif kind == "unresolved":
                    register = detail.get("register")
                    if register is not None and register not in written_anywhere:
                        roll_up = "incoming-argument"
                        detail["reason"] = ("register is never written in this "
                                            "function; it holds an incoming argument")
                    else:
                        roll_up = "cross-block"
                        detail["reason"] = ("reaching definition lies outside the "
                                            "same basic block")
                    rule = detail["reason"]
                else:  # pragma: no cover - defensive
                    roll_up = "unmodelled"
                    rule = "unmodelled indirect transfer"
                final_class = ("interface-dispatch"
                               if kind in ("field-dispatch", "interface-dispatch")
                               else kind)
                site = {
                    "provenance": "object",
                    "group": group,
                    "call_site": f"0x{insn['address']:x}",
                    "caller": name,
                    "caller_module": _module_of(name),
                    "instruction": f"{insn['mnemonic']} {insn['operand'].strip()}",
                    "class": final_class,
                    "dispatch": kind,
                    "mechanism": roll_up,
                    "target_symbol": target_symbol,
                    "target_address": (f"0x{target_address:x}"
                                       if target_address is not None else None),
                    "target_import": target_import,
                    "slot": f"0x{slot:x}" if slot is not None else None,
                    "field": ({k: detail[k] for k in ("base", "disp") if k in detail}
                              if kind == "field-dispatch" else None),
                    "base_witness": (
                        detail.get("base_witness")
                        if kind == "field-dispatch"
                        else {"kind": "named-global", "symbol": global_symbol}
                        if kind == "interface-dispatch" and global_symbol
                        else None),
                    "global_symbol": global_symbol,
                    "register": detail.get("register"),
                    "detail": detail.get("reason"),
                    "witness": {"class": roll_up, "rule": rule},
                }
                sites.append(site)
                counts[group][final_class] = counts[group].get(final_class, 0) + 1
            if insn["mnemonic"] == "call":
                for caller_saved in CALLER_SAVED:
                    state.pop(caller_saved, None)
            if insn["mnemonic"] in ("jmp", "ret", "retq", "loop"):
                state = {}
                stack = {}
                previous_transfer = True
            else:
                previous_transfer = _is_conditional_jump(insn["mnemonic"])
            _apply_general(state, stack, insn, relative, imports)

    sites.sort(key=lambda site: (site["group"], int(site["call_site"], 16)))
    summary = {
        group: {
            "total": sum(counts[group].values()),
            "by_class": dict(sorted(counts[group].items())),
        }
        for group in groups
    }
    return {
        "schema": "openssl-rs.frc5.module-call-sites/v1",
        "subject": {
            "path": str(subject.relative_to(REPO_ROOT)),
            "sha256": expected_sha256,
            "artifact_path": artifact_path,
            "artifact_desc": artifact_desc,
        },
        "groups": {name: list(prefixes) for name, prefixes in groups.items()},
        "summary": summary,
        "sites": sites,
        "limits": [
            "an indirect target resolved to a loader-filled slot is not a memory-safety "
            "claim about the target; it establishes only that no application write fills "
            "the slot",
            "field-dispatch is not excludable by class: the field's writer is not "
            "established by the instruction stream",
            "unresolved means the reaching definition is outside the same basic block or "
            "unmodelled; it is a limit of the method, not a safety result",
            "only indirect `call`/`jmp` transfers are inventoried; direct calls are not "
            "sites of this inventory",
            "the module filter is a parameter; a function attributed to no group is not "
            "inventoried, and the group membership uses the first matching prefix",
        ],
    }


# A mutable-global dispatch whose symbol is one of these is the
# CRYPTO_set_mem_functions allocator seam.  The symbol is the witness: the
# reaching definition loaded the function pointer from that named global.
ALLOCATOR_HOOK_SYMBOLS = ("MALLOC_FN", "REALLOC_FN", "FREE_FN")


def interface_name(site: dict) -> dict | None:
    """Name the interface behind an indirect dispatch site from its witness.

    Returns ``None`` for a site that is not an interface dispatch.  A site is
    named only from evidence the binary carries:

    * ``mutable-global`` — the named global holding the function pointer; this
      is how the allocator seam is identified (``runtime::mem::FREE_FN`` …).
    * ``field-dispatch`` with a ``named-static`` base witness — the base
      register is a ``lea`` of a named static object, so the static's symbol
      names the storage the dispatch reads.

    A field-dispatch whose base type is *not* established by such a witness
    is ``UNIDENTIFIED``.  The caller module and the displacement are not type
    witnesses: two structs may share any displacement, so neither is used to
    invent a type name.
    """
    if site.get("class") != "interface-dispatch":
        return None
    if site.get("mechanism") == "mutable-global" or site.get("dispatch") == "interface-dispatch":
        symbol = site.get("global_symbol") or ""
        if any(hook in symbol for hook in ALLOCATOR_HOOK_SYMBOLS):
            return {
                "interface": "CRYPTO_set_mem_functions allocation hooks",
                "application_fillable": True,
                "filled_by": ("CRYPTO_set_mem_functions "
                              f"(named global {symbol})"),
                "base_type_witness": "named-global",
            }
        return {
            "interface": f"mutable global function pointer ({symbol or 'unknown'})",
            "application_fillable": True,
            "filled_by": "a runtime writer of the writable global (not the loader)",
            "base_type_witness": "named-global",
        }
    witness = site.get("base_witness") or {}
    if witness.get("kind") == "named-static" and witness.get("symbol"):
        return {
            "interface": f"dispatch via named static {witness['symbol']}",
            "application_fillable": True,
            "filled_by": ("the named static object the base register is formed "
                          "from; the symbol is the type witness"),
            "base_type_witness": "named-static",
        }
    reason = witness.get("reason") or (
        "base is an incoming argument, a call result, or a field of either")
    return {
        "interface": "UNIDENTIFIED",
        "application_fillable": True,
        "filled_by": ("no binary witness establishes the base struct type ("
                      + reason + ")"),
        "base_type_witness": witness.get("kind", "unestablished"),
    }


def _address_references(instructions: list[dict], by_address: dict[int, str]) -> dict:
    """Count every instruction that names a kernel entry address.

    This is the census-coverage check: an indirect transfer can reach a kernel
    only from an address that was materialised (``lea``/``mov``) or read from a
    data slot (a relocation).  If every named reference is either a direct call,
    a materialisation with a resolved call, or a relocation slot, then no kernel
    call site is left unclassified in this artifact.
    """
    counts = {"direct_call": 0, "address_materialisation": 0, "other": 0}
    for insn in instructions:
        ref = SYMBOL_REF.search(insn["operand"])
        if ref is not None and int(ref.group(1), 16) in by_address:
            if insn["mnemonic"] in ("lea", "mov", "movabs"):
                counts["address_materialisation"] += 1
            else:
                counts["other"] += 1
            continue
        if insn["mnemonic"] in ("call", "jmp"):
            target = _direct_target(insn["operand"])
            if target is not None and target in by_address:
                counts["direct_call"] += 1
    return counts


def parse_objdump(objdump_text: str, kernel_symbols: dict[str, dict],
                  got_slots: dict[int, str] | None = None) -> dict:
    """Parse ``objdump -d --no-show-raw-insn`` text into kernel call edges.

    A direct ``call``/``jmp`` is a kernel edge exactly when the instruction encodes
    a kernel entry address.  An indirect transfer is resolved in two classes, each
    with a per-call-site witness:

    * ``register-reaching-def`` — the register's only reaching definition in the
      same basic block is a ``lea``/``mov`` of the kernel entry address (or a copy
      of a register holding it); state is dropped at every block boundary and on
      any unmodelled write, so the definition dominates the call.
    * ``rip-relative-memory-slot`` — the operand reads a data slot at a known
      virtual address whose only writer is an ``R_X86_64_RELATIVE`` relocation to
      the kernel entry (``got_slots`` maps slot -> kernel).

    Every other indirect transfer is recorded but not resolved.
    """
    got_slots = got_slots or {}
    by_address = {int(k["address"], 16): k["name"]
                  for k in kernel_symbols.values() if k["address"]}

    instructions: list[dict] = []
    current_function: str | None = None
    for line in objdump_text.splitlines():
        header = FN_HEADER.match(line)
        if header:
            current_function = header.group(2)
            continue
        insn = INSN.match(line)
        if not insn:
            continue
        address = int(insn.group(1), 16)
        text = insn.group(2)
        parts = text.split(None, 1)
        mnemonic = parts[0] if parts else ""
        operand = parts[1] if len(parts) > 1 else ""
        instructions.append({
            "address": address,
            "mnemonic": mnemonic,
            "operand": operand,
            "function": current_function,
        })

    resolutions = _resolve_indirect_edges(instructions, kernel_symbols, got_slots)
    address_references = _address_references(instructions, by_address)

    edges: list[dict] = []
    indirect: list[dict] = []
    for index, insn in enumerate(instructions):
        if insn["mnemonic"] not in ("call", "jmp"):
            continue
        operand = insn["operand"]
        if operand.startswith("*"):
            resolution = resolutions.get(index)
            indirect.append({
                "address": f"0x{insn['address']:x}",
                "caller": insn["function"],
                "operand": operand.split("#")[0].strip(),
                "resolved_callee": resolution["callee"] if resolution else None,
                "witness": resolution["witness"] if resolution else None,
            })
            if (resolution is not None
                    and insn["function"] != kernel_symbols[resolution["callee"]]["symbol"]):
                edges.append({
                    "address": f"0x{insn['address']:x}",
                    "caller": insn["function"],
                    "callee": resolution["callee"],
                    "kind": resolution["witness"]["class"],
                    "witness": resolution["witness"],
                })
            continue
        target = _direct_target(operand)
        if target is None:
            continue
        if target in by_address and insn["function"] != kernel_symbols[by_address[target]]["symbol"]:
            callee = by_address[target]
            kernel = kernel_symbols[callee]
            edges.append({
                "address": f"0x{insn['address']:x}",
                "caller": insn["function"],
                "callee": callee,
                "kind": "direct",
                "witness": {
                    "class": "direct-call",
                    "caller": insn["function"],
                    "call_instruction": f"{insn['mnemonic']} {operand.strip()}",
                    "target": callee,
                    "target_symbol": kernel["symbol"],
                    "target_address": kernel["address"],
                    "rule": "the call instruction encodes the kernel entry address directly",
                },
            })

    # De-duplicate by (address, caller, callee) to be safe; deterministic order.
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for edge in edges:
        key = (edge["address"], edge["caller"] or "", edge["callee"])
        if key not in seen:
            seen.add(key)
            unique.append(edge)
    return {"edges": unique, "indirect": indirect,
            "address_references": address_references}


def _direct_target(operand: str) -> int | None:
    """Return the target address of a direct call/jmp operand, else None."""
    operand = operand.strip()
    if not operand:
        return None
    first = operand.split()[0]
    if not _is_hex(first):
        return None
    return int(first, 16)


# ---------------------------------------------------------------------------
# source: call sites to kernels and inlined helpers
# ---------------------------------------------------------------------------

def source_call_sites(files: dict[str, list[str]],
                      targets: tuple[str, ...]) -> list[dict]:
    """Grep source text for calls to ``targets``; classify test-only by scope.

    A call site is a line matching ``name(`` that is not the function's own
    definition and not inside a comment.  ``test_only`` is true when the line lies
    inside a ``mod tests { ... }`` block or an item carrying ``#[cfg(test)]`` or
    ``#[cfg(kani)]`` (neither is compiled into the shipped DSO).
    """
    sites: list[dict] = []
    pattern = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(re.escape(t) for t in targets) + r")\s*\(")
    for path, lines in files.items():
        test_ranges = _test_only_ranges(lines)
        enclosing = _enclosing_functions(lines)
        for lineno, line in enumerate(lines, start=1):
            for match in pattern.finditer(line):
                callee = match.group(1)
                if _is_definition(line, callee) or _is_comment(line):
                    continue
                sites.append({
                    "file": path,
                    "line": lineno,
                    "caller": enclosing.get(lineno),
                    "callee": callee,
                    "test_only": any(lo <= lineno <= hi for lo, hi in test_ranges),
                })
    return sites


_DEFN = re.compile(
    r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?(?:const\s+)?fn\s+")


def _is_definition(line: str, name: str) -> bool:
    return bool(_DEFN.match(line) and re.match(rf"{_DEFN.pattern}{re.escape(name)}\s*\(", line))


def _is_comment(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _enclosing_functions(lines: list[str]) -> dict[int, str]:
    """Map line number -> nearest preceding ``fn NAME`` declaration (best-effort)."""
    fn_re = re.compile(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]")
    enclosing: dict[int, str] = {}
    current: str | None = None
    for lineno, line in enumerate(lines, start=1):
        match = fn_re.match(line)
        if match:
            current = match.group(1)
        enclosing[lineno] = current
    return enclosing


def _test_only_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """Return (start, end) line ranges that are inside ``mod tests`` or a
    ``#[cfg(test)]`` / ``#[cfg(kani)]`` item.  Conservative: only positively
    identified ranges."""
    ranges: list[tuple[int, int]] = []
    before, after = _line_depths(lines)
    length = len(lines)
    index = 0
    while index < length:
        line = lines[index]
        stripped = line.strip()
        if stripped.startswith("#[cfg(test)]") or stripped.startswith("#[cfg(kani)]"):
            # The attribute applies to the next item; find its opening ``{``.
            open_line = _next_open_brace(lines, index + 1)
            end = _block_end(before, after, open_line) if open_line else None
            if end is not None:
                ranges.append((index + 1, end))
                index = end
                continue
        if re.match(r"^\s*mod\s+tests\s*\{", line):
            end = _block_end(before, after, index + 1)
            if end is not None:
                ranges.append((index + 1, end))
                index = end
                continue
        index += 1
    return ranges


def _line_depths(lines: list[str]) -> tuple[list[int], list[int]]:
    """Brace depth at the start and end of each line, ignoring line comments,
    block comments and string/char literals.  Raw-string delimiters are handled
    approximately (backslash is literal after an ``r`` prefix)."""
    before: list[int] = []
    after: list[int] = []
    depth = 0
    in_block_comment = False
    for line in lines:
        before.append(depth)
        depth = _scan_line(line, depth, in_block_comment)
        in_block_comment = _ends_in_block_comment(line, in_block_comment)
        after.append(depth)
    return before, after


def _scan_line(line: str, depth: int, in_block_comment: bool) -> int:
    i = 0
    n = len(line)
    raw_prefix = False
    while i < n:
        if in_block_comment:
            if line[i] == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        char = line[i]
        if char == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if char == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        if char == "r" and i + 1 < n and (line[i + 1] in "\"'#"):
            raw_prefix = True
            i += 1
            continue
        if char in "\"'":
            quote = char
            i += 1
            while i < n:
                if not raw_prefix and line[i] == "\\":
                    i += 2
                    continue
                if line[i] == quote:
                    i += 1
                    break
                i += 1
            raw_prefix = False
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        raw_prefix = False
        i += 1
    return depth


def _ends_in_block_comment(line: str, in_block_comment: bool) -> bool:
    i = 0
    n = len(line)
    while i < n:
        if in_block_comment:
            if line[i] == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if line[i] == "/" and i + 1 < n and line[i + 1] == "/":
            return False
        if line[i] == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        i += 1
    return in_block_comment


def _next_open_brace(lines: list[str], start: int) -> int | None:
    """First 1-based line at or after ``start`` whose code contains ``{``."""
    for lineno in range(start, len(lines) + 1):
        if "{" in lines[lineno - 1]:
            return lineno
    return None


def _block_end(before: list[int], after: list[int], open_line: int) -> int | None:
    """1-based line of the ``}`` matching the opening ``{`` on ``open_line``."""
    if open_line is None or open_line < 1 or open_line > len(after):
        return None
    base = before[open_line - 1]
    for lineno in range(open_line, len(after) + 1):
        if after[lineno - 1] == base:
            return lineno
    return None


# ---------------------------------------------------------------------------
# disposition
# ---------------------------------------------------------------------------

def _obligation(callee: str, inlined: bool, artifact_desc: str = SHIPPED_DESC) -> str:
    base = (f"FRC-1 mathematical correctness and FRC-2 memory correctness of "
            f"`{callee}` are not discharged; the caller's Pre(c) => P is not "
            f"established at this call site")
    if inlined:
        base += (f"; `{callee}` is inlined in the {artifact_desc} (no symbol), so "
                 f"FRC-4 source-to-binary correspondence is additionally unresolved")
    return base


def _witness(callee: str, artifact_path: str = SHIPPED_ARTIFACT) -> str:
    return (f"test-only source: the enclosing item is `#[cfg(test)]` / `#[cfg(kani)]` "
            f"/ inside a `mod tests` block and is not compiled into "
            f"`{artifact_path}`, so the site is outside "
            f"ReachableCallSites(`{callee}`) and cannot violate the precondition in "
            f"the shipped artefact")


def _assign(site: dict, artifact_path: str = SHIPPED_ARTIFACT,
            artifact_desc: str = SHIPPED_DESC) -> dict:
    callee = site["callee"]
    inlined = callee in INLINED_HELPERS
    if site["provenance"] == "object":
        return {"disposition": "BLOCKED",
                "obligation": _obligation(callee, inlined, artifact_desc),
                "witness": site.get("witness")}
    if site["test_only"]:
        return {"disposition": "EXCLUDED", "obligation": None,
                "witness": _witness(callee, artifact_path)}
    return {"disposition": "BLOCKED",
            "obligation": _obligation(callee, inlined, artifact_desc),
            "witness": None}


# ---------------------------------------------------------------------------
# the derivation pipeline (pure over strings; tests feed synthetic input)
# ---------------------------------------------------------------------------

def derive_inventory(objdump_text: str, nm_text: str,
                     source_files: dict[str, list[str]],
                     dso_sha256: str, dso_build_id: str | None,
                     relocations: dict[int, int] | None = None, *,
                     dso_path: Path | None = None,
                     expected_sha256: str | None = None,
                     artifact_path: str | None = None,
                     artifact_desc: str | None = None) -> dict:
    # The subject is a parameter: ``dso_path``/``expected_sha256`` bind the
    # structured identity, and ``artifact_path``/``artifact_desc`` are the prose
    # that names the DSO in EXCLUDED/BLOCKED records.  Defaults reproduce the
    # shipped libcrypto DSO, so the historical gate is byte-for-byte unchanged.
    subject = dso_path if dso_path is not None else DSO
    artifact_path = artifact_path if artifact_path is not None else SHIPPED_ARTIFACT
    artifact_desc = artifact_desc if artifact_desc is not None else SHIPPED_DESC
    kernels = parse_nm(nm_text, KERNELS)
    address_to_name = {int(k["address"], 16): k["name"]
                       for k in kernels.values() if k["address"]}
    kernel_slots = {slot: address_to_name[addend]
                    for slot, addend in (relocations or {}).items()
                    if addend in address_to_name}
    parsed = parse_objdump(objdump_text, kernels, kernel_slots)
    object_sites = []
    for edge in parsed["edges"]:
        object_sites.append({
            "provenance": "object",
            "location": edge["address"],
            "caller": edge["caller"],
            "callee": edge["callee"],
            "kind": edge["kind"],
            "witness": edge.get("witness"),
        })

    source_sites = []
    for site in source_call_sites(source_files, KERNELS + INLINED_HELPERS):
        source_sites.append({
            "provenance": "source",
            "location": f"{site['file']}:{site['line']}",
            "caller": site["caller"],
            "callee": site["callee"],
            "test_only": site["test_only"],
        })

    sites: list[dict] = []
    for site in object_sites + source_sites:
        record = dict(site)
        record.update(_assign(site, artifact_path, artifact_desc))
        sites.append(record)

    # Deterministic ordering: object sites by address, source sites by file:line.
    def sort_key(site: dict) -> tuple:
        if site["provenance"] == "object":
            return (0, int(site["location"], 16), site["callee"], site["caller"] or "")
        return (1, site["location"], site["callee"], site["caller"] or "")

    sites.sort(key=sort_key)

    counts = {"total": len(sites), "discharged": 0, "excluded": 0, "blocked": 0,
              "object": 0, "source": 0}
    for site in sites:
        counts[site["disposition"].lower()] += 1
        counts[site["provenance"]] += 1

    resolved_indirect = [i for i in parsed["indirect"] if i["resolved_callee"]]
    indirect_summary = {
        "total": len(parsed["indirect"]),
        "resolved_to_kernel": len(resolved_indirect),
        "unresolved": len(parsed["indirect"]) - len(resolved_indirect),
        "note": ("unresolved indirect call/jmp instructions are attributed to their "
                 "enclosing function but cannot be resolved to a kernel target, so "
                 "they are counted here and not listed as kernel sites"),
    }
    resolution_classes: dict[str, int] = {}
    for edge in parsed["edges"]:
        resolution_classes[edge["kind"]] = resolution_classes.get(edge["kind"], 0) + 1

    return {
        "schema": SCHEMA,
        "purpose": (
            "mechanically derived call-site inventory for the cryptographic "
            "kernels, with each site DISCHARGED, EXCLUDED (written witness), or "
            "BLOCKED (named obligation). FRC-1 / FRC-2 are PARTIAL, so no site is "
            "DISCHARGED; a BLOCKED site is not a discharged precondition."),
        "dso": {
            "path": str(subject.relative_to(REPO_ROOT)),
            "sha256": dso_sha256,
            "build_id": dso_build_id,
        },
        "expected_sha256": (expected_sha256 if expected_sha256 is not None
                            else EXPECTED_SHA256),
        "kernels": kernels,
        "inlined_helpers": list(INLINED_HELPERS),
        "sites": sites,
        "indirect_calls": indirect_summary,
        "indirect_resolved_to_kernel": resolved_indirect,
        "resolution_classes": resolution_classes,
        "kernel_slots": {f"0x{slot:x}": name for slot, name in sorted(kernel_slots.items())},
        "address_references": dict(parsed["address_references"],
                                   data_slots=len(kernel_slots)),
        "counts": counts,
        "limits": [
            "extent resolution is not refinement; this inventory names call sites, "
            "it proves nothing about the bytes",
            "DISCHARGED is never assigned: FRC-1 and FRC-2 are PARTIAL, so a "
            "BLOCKED site is not a discharged precondition",
            "two indirect classes are resolved, each with a per-call-site witness: "
            "(a) register-reaching-def, where the register's only reaching definition "
            "in the same basic block is a load of the kernel entry address, and "
            "(b) rip-relative-memory-slot, where the operand reads a slot whose only "
            "writer is an R_X86_64_RELATIVE relocation to the kernel entry. State is "
            "dropped at every block boundary and on any unmodelled write, so a "
            "resolution is path-safe; it is also conservative, so an unmodelled but "
            "harmless instruction can cause an edge to be missed, never invented",
            "still invisible: indirect transfers through non-RIP-relative memory "
            "(trait-object vtables, jump tables, stack/heap slots), through a "
            "register whose value crosses a basic block or a call in a caller-saved "
            "register, through interprocedural function-pointer flow, through "
            "relocation types other than a single R_X86_64_RELATIVE, and through "
            "addresses computed rather than loaded",
            "source test-only detection is conservative: a site is EXCLUDED only "
            "when positively inside `mod tests` / a `#[cfg(test)]` / `#[cfg(kani)]` "
            "item, so an unrecognised test site is BLOCKED, never falsely EXCLUDED",
            "only this DSO digest and these five kernels (and their inlined "
            "helpers) are covered",
        ],
    }


# ---------------------------------------------------------------------------
# validation (used by --check and the tests)
# ---------------------------------------------------------------------------

def validate(document: dict) -> list[Refusal]:
    findings: list[Refusal] = []
    if document.get("schema") != SCHEMA:
        findings.append(Refusal(FRC5_SCHEMA_DRIFT,
                                f"schema is {document.get('schema')!r}"))
    if document.get("dso", {}).get("sha256") != EXPECTED_SHA256:
        findings.append(Refusal(FRC5_DSO_DIGEST_MISMATCH,
                                "the recorded DSO sha256 does not match the pinned digest"))
    sites = document.get("sites")
    if not isinstance(sites, list):
        findings.append(Refusal(FRC5_COUNT_MISMATCH, "`sites` is not a list"))
        return findings

    counts = document.get("counts", {})
    for disposition in ("DISCHARGED", "EXCLUDED", "BLOCKED"):
        key = disposition.lower()
        expected = sum(1 for s in sites if s.get("disposition") == disposition)
        if counts.get(key) != expected:
            findings.append(Refusal(FRC5_COUNT_MISMATCH,
                                    f"counts.{key} is {counts.get(key)!r}, expected {expected}"))
    if counts.get("total") != len(sites):
        findings.append(Refusal(FRC5_COUNT_MISMATCH,
                                f"counts.total is {counts.get('total')!r}, expected {len(sites)}"))

    for site in sites:
        disposition = site.get("disposition")
        if disposition is None:
            findings.append(Refusal(FRC5_SITE_NO_DISPOSITION,
                                    f"site {site.get('location')!r} has no disposition"))
            continue
        if site.get("provenance") == "object" and not site.get("witness"):
            findings.append(Refusal(FRC5_OBJECT_SITE_WITHOUT_WITNESS,
                                    f"object site {site.get('location')!r} has no "
                                    f"per-call-site witness"))
        if disposition not in DISPOSITIONS:
            findings.append(Refusal(FRC5_SITE_BAD_DISPOSITION,
                                    f"site {site.get('location')!r} has disposition {disposition!r}"))
            continue
        if disposition == "DISCHARGED":
            findings.append(Refusal(FRC5_DISCHARGED_UNSUPPORTED,
                                    f"site {site.get('location')!r} is DISCHARGED, which no "
                                    f"FRC-1/FRC-2 evidence supports"))
        elif disposition == "EXCLUDED" and not site.get("witness"):
            findings.append(Refusal(FRC5_EXCLUDED_WITHOUT_WITNESS,
                                    f"site {site.get('location')!r} is EXCLUDED without a witness"))
        elif disposition == "BLOCKED" and not site.get("obligation"):
            findings.append(Refusal(FRC5_BLOCKED_WITHOUT_OBLIGATION,
                                    f"site {site.get('location')!r} is BLOCKED without an obligation"))
    return findings


# ---------------------------------------------------------------------------
# collection and CLI
# ---------------------------------------------------------------------------

def collect(root: Path) -> dict:
    dso = root / DSO.relative_to(REPO_ROOT)
    if not dso.is_file():
        raise Refusal(FRC5_DSO_ABSENT, f"{dso} is absent")
    digest = sha256(dso)
    if digest != EXPECTED_SHA256:
        raise Refusal(FRC5_DSO_DIGEST_MISMATCH,
                      f"{dso} sha256 is {digest}, expected {EXPECTED_SHA256}")

    objdump_text = _run(["objdump", "-d", "--no-show-raw-insn", str(dso)])
    nm_text = _run(["nm", "--print-size", "--defined-only", str(dso)])
    relocations = parse_relocations(_run(["readelf", "-rW", str(dso)]))

    source_files: dict[str, list[str]] = {}
    src = root / "src"
    for path in sorted(src.rglob("*.rs")):
        relative = str(path.relative_to(root))
        source_files[relative] = path.read_text(encoding="utf-8").splitlines()

    return derive_inventory(objdump_text, nm_text, source_files, digest, build_id(dso),
                            relocations)


def _write(root: Path) -> Path:
    document = collect(root)
    refusals = validate(document)
    if refusals:
        raise refusals[0]
    document["tools"] = {
        "objdump": tool_version("objdump"),
        "nm": tool_version("nm"),
        "readelf": tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")
    return OUT


def _check(root: Path) -> list[Refusal]:
    if not OUT.is_file():
        return [Refusal(FRC5_MISSING, f"{OUT} is absent")]
    document = json.loads(OUT.read_text(encoding="utf-8"))
    findings = validate(document)
    if findings:
        return findings
    derived = collect(root)
    derived["tools"] = document.get("tools", {})
    current = json.dumps(derived, indent=1, sort_keys=True)
    recorded = json.dumps(document, indent=1, sort_keys=True)
    if current != recorded:
        findings.append(Refusal(FRC5_DRIFT,
                                "the recorded inventory no longer matches the derived one"))
    return findings


def _self_test() -> int:
    synthetic_objdump = """\
artifacts/phase2/install/lib/libcrypto.so.3:     file format elf64-x86-64

Disassembly of section .text:

0000000000161120 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000192c30 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into>:
  192c30:\tsub    $0x8,%rsp
  192c37:\tret

0000000000200000 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith15run_mont_ladder>:
  200000:\tcall   161120 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible>
  200005:\tcall   192c30 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into>
  20000a:\tcall   *%rax
  20000b:\tlea    0xffffffffffff1115(%rip),%r12        # 161120 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible>
  200012:\tmov    $0x1,%ecx
  200017:\tcall   *%r12
  200019:\tret
"""
    synthetic_nm = """\
0000000000161120 0000000000000791 t _RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible
0000000000192c30 0000000000001edf t _RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into
"""
    kernels = parse_nm(synthetic_nm, ("mont_mul_fallible", "mont_mul_ladder_into"))
    parsed = parse_objdump(synthetic_objdump, kernels)
    edges = parsed["edges"]
    caller = "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith15run_mont_ladder"
    expected = [
        ("0x200000", caller, "mont_mul_fallible"),
        ("0x200005", caller, "mont_mul_ladder_into"),
        ("0x200017", caller, "mont_mul_fallible"),
    ]
    got = sorted((e["address"], e["caller"] or "", e["callee"]) for e in edges)
    if got != expected:
        print(f"self-test FAILED: edges {got} != expected {expected}")
        return 1

    # A site without a disposition must be refused.
    document = {
        "schema": SCHEMA,
        "dso": {"sha256": EXPECTED_SHA256},
        "sites": [{"location": "0x1", "caller": "f", "callee": "mont_mul_fallible"}],
        "counts": {"total": 1, "discharged": 0, "excluded": 0, "blocked": 0},
    }
    refusals = validate(document)
    if not any(r.code == FRC5_SITE_NO_DISPOSITION for r in refusals):
        print("self-test FAILED: a site without a disposition was not refused")
        return 1

    print("self-test: ok (parser edges and missing-disposition refusal)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.self_test:
        return _self_test()

    try:
        if args.write:
            path = _write(root)
            document = json.loads(path.read_text(encoding="utf-8"))
            counts = document["counts"]
            print(f"frc-callsites: wrote {path.relative_to(root)} "
                  f"({counts['total']} sites: {counts['discharged']} discharged, "
                  f"{counts['excluded']} excluded, {counts['blocked']} blocked)")
            return 0
        if args.list:
            if not OUT.is_file():
                raise Refusal(FRC5_MISSING, f"{OUT} is absent")
            document = json.loads(OUT.read_text(encoding="utf-8"))
            for site in document["sites"]:
                print(f"{site['location']}\t{site['caller']}\t{site['callee']}\t"
                      f"{site['disposition']}")
            return 0
        refusals = _check(root)
    except ToolAbsent as absent:
        print(f"NOT_RUN  frc-callsites: external tool {absent.tool!r} is "
              "absent; the call-site register cannot be derived")
        return EXIT_NOT_RUN
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}")
        return 1

    for refusal in refusals:
        print(f"[{refusal.code}] {refusal.detail}")
    if refusals:
        return 1
    print("frc-callsites: ok: the recorded call-site inventory matches the derived one")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
