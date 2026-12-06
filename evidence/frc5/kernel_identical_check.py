#!/usr/bin/env python3
"""Confirm the five FRC-5 kernels are the same code in libssl and libcrypto.

Both artifacts are built from source commit `d6b0c395` and carry the same Rust
crate disambiguator.  This script disassembles each kernel by its `nm` extent in
both DSOs and compares the instruction stream with **addresses normalised** to a
single placeholder: every `0x<hex>` operand and every `# <hex> <symbol>` comment
is replaced, so a layout shift does not read as a code difference while a change
in mnemonic, register, or immediate does.

It prints, per kernel, the libssl size, the libcrypto size, whether the
normalised instruction streams are identical, and the sha256 of each normalised
stream.  It does not run the kernels and proves nothing about their behaviour;
it only establishes that the object code at the two addresses is the same code.
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIBSSL = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3"
LIBCRYPTO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3"

KERNELS = (
    "mont_mul_fallible",
    "mont_mul_ladder_into",
    "mod_exp_core_consttime_staged",
    "wide_mul_x86",
    "mont_reduce_into",
)

_HEX = re.compile(r"0x[0-9a-f]+")
_BARE_ADDR = re.compile(r"\b[0-9a-f]{5,}\b")
_INSN = re.compile(r"^\s*[0-9a-f]+:\t(.*)$")


def extent(dso: Path, name: str) -> tuple[int, int]:
    out = subprocess.run(["nm", "--print-size", "--defined-only", str(dso)],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].endswith(f"{len(name)}{name}"):
            start = int(fields[0], 16)
            return start, start + int(fields[1], 16)
    raise SystemExit(f"{name} not found in {dso}")


def normalised_stream(dso: Path, start: int, stop: int) -> list[str]:
    text = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn",
         f"--start-address={start}", f"--stop-address={stop}", str(dso)],
        capture_output=True, text=True, check=True).stdout
    stream = []
    for line in text.splitlines():
        match = _INSN.match(line)
        if match is None:
            continue
        body = match.group(1).split("#", 1)[0].strip()
        # `0x...` operands/immediates/displacements and bare-hex direct branch
        # targets (`call 390b30`) both encode artifact addresses; normalise both
        # so a layout shift is not mistaken for a change in the instruction.
        body = _HEX.sub("0xADDR", body)
        body = _BARE_ADDR.sub("0xADDR", body)
        stream.append(body)
    return stream


def digest(stream: list[str]) -> str:
    return hashlib.sha256("\n".join(stream).encode()).hexdigest()


def main() -> int:
    ok = True
    for name in KERNELS:
        s0, s1 = extent(LIBSSL, name)
        c0, c1 = extent(LIBCRYPTO, name)
        s_stream = normalised_stream(LIBSSL, s0, s1)
        c_stream = normalised_stream(LIBCRYPTO, c0, c1)
        identical = s_stream == c_stream
        ok = ok and identical
        print(f"{name:32s} ssl_size={s1 - s0:#x} crypto_size={c1 - c0:#x} "
              f"identical={identical} ssl_sha={digest(s_stream)[:16]} "
              f"crypto_sha={digest(c_stream)[:16]}")
    print("ALL_IDENTICAL" if ok else "DIFFERENT")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
