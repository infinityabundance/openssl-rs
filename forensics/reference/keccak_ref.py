"""Independent reference model of Keccak-f[1600], SHA-3 and SHAKE (FIPS 202).

This module answers one question independently of the Rust crate: *is the
Keccak-f[1600] permutation and the SHA-3 / SHAKE sponge that the post-quantum
parameter sets (ML-KEM, ML-DSA, SLH-DSA) rely on reproduced correctly from the
FIPS 202 definition?* It is written from the specification and elementary
polynomial arithmetic only (standard library, no build, no Rust), so it shares
no code path, table or generator with ``src/digest/sha3.rs``.

What it derives from first principles
-------------------------------------
* the Keccak-f[1600] round constants ``RC[24]`` from the FIPS 202 LFSR
  ``rc(t)`` over ``GF(2)[x]/(x^8 + x^6 + x^5 + x^4 + 1)`` and the bit positions
  ``2**j - 1`` (Algorithm 5/6), imported from the already-audited
  :mod:`forensics.reference.primitive_constants_ref` rather than re-typed as
  opaque literals;
* the rho rotation offsets from the Keccak lane tour, likewise imported;
* theta, rho, pi, chi and iota over a 64-bit lane state;
* the multi-rate sponge with the FIPS 202 domain-separation suffixes:
  SHA3-256 (rate 136, ``0x06``), SHA3-384 (104, ``0x06``), SHA3-512 (72,
  ``0x06``), SHAKE128 (168, ``0x1f``) and SHAKE256 (136, ``0x1f``), with an
  arbitrary output length for the two XOFs.

Non-claims (see ``docs/CAMPAIGN-B/KECCAK-SHAKE-MODEL.md``)
----------------------------------------------------------
This model does **not** prove the Rust ``sha3.rs`` computes correctly, does not
prove constant-time behaviour, and does not establish that the Rust and this
model agree on *behaviour*.  It validates the *spec model* and its outputs
against standard known-answer vectors only.  A Rust<->model behavioural
differential requires a build window and is ``NOT_RUN``.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

from .primitive_constants_ref import sha3_rc, sha3_rot_offsets

#: Keccak-f[1600] lane width and state size.
LANE_BITS = 64
STATE_LANES = 25
MASK64 = (1 << LANE_BITS) - 1
WIDTH_BITS = 1600

#: ``RC[24]`` derived from the spec LFSR (FIPS 202 Algorithm 5/6), not typed in.
ROUND_CONSTANTS: list[int] = sha3_rc()

#: The rho offsets indexed ``[y][x]``, derived from the Keccak lane tour.
_RHO_YX: list[list[int]] = sha3_rot_offsets()


def _rotl64(value: int, amount: int) -> int:
    """Rotate a 64-bit lane left by ``amount`` modulo 64."""
    amount &= LANE_BITS - 1
    if amount == 0:
        return value & MASK64
    return ((value << amount) | (value >> (LANE_BITS - amount))) & MASK64


def rho_offset(x: int, y: int) -> int:
    """The FIPS 202 rho rotation offset for lane ``(x, y)``."""
    return _RHO_YX[y][x]


def keccak_f1600(state: list[int]) -> None:
    """Apply the Keccak-f[1600] permutation in place.

    ``state`` is a 25-lane array indexed ``x + 5*y`` in the FIPS 202
    ``A[x][y]`` order; every lane is a 64-bit unsigned integer.
    """
    if len(state) != STATE_LANES:
        raise ValueError(f"Keccak-f[1600] needs {STATE_LANES} lanes, got {len(state)}")

    for rc in ROUND_CONSTANTS:
        # Theta: C[x] and D[x] over the five columns.
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x + 5 * y] ^= dx

        # Rho and Pi: B[y][2x + 3y] = rotl(A[x][y], r[x][y]).
        b = [0] * STATE_LANES
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _RHO_YX[y][x]
                )

        # Chi: A[x][y] = B[x][y] ^ (~B[x+1][y] & B[x+2][y]).
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y] & MASK64) & b[(x + 2) % 5 + 5 * y]
                )

        # Iota.
        state[0] ^= rc


def rate_bytes(security_bits: int) -> int:
    """``(1600 - 2*security_bits) / 8`` — the sponge rate in bytes.

    This is the same expression the Rust ``sha3_blocksize`` uses:
    ``SHA3_BLOCKSIZE(bitlen) = (KECCAK1600_WIDTH - bitlen*2) / 8``.
    """
    if security_bits <= 0 or security_bits % 8:
        raise ValueError("security_bits must be a positive multiple of 8")
    return (WIDTH_BITS - 2 * security_bits) // 8


#: The five spellings the parameter sets use, as (rate, domain-separation byte).
PARAMETERS = {
    "SHA3-256": (rate_bytes(256), 0x06),
    "SHA3-384": (rate_bytes(384), 0x06),
    "SHA3-512": (rate_bytes(512), 0x06),
    "SHAKE128": (rate_bytes(128), 0x1F),
    "SHAKE256": (rate_bytes(256), 0x1F),
}


def _absorb_block(state: list[int], block: bytes, rate: int) -> None:
    """XOR one rate-byte block into the state (little-endian lanes) and permute."""
    for i in range(rate // 8):
        state[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
    keccak_f1600(state)


def sponge(message: bytes, rate: int, domain: int, outlen: int) -> bytes:
    """The FIPS 202 sponge with ``pad10*1`` and a domain-separation suffix.

    ``message`` is absorbed with ``domain`` XORed at the first padding byte and
    ``0x80`` at the last byte of the final block (they coincide when the message
    ends one byte short of the rate).  ``outlen`` bytes are squeezed, permuting
    between rate-sized blocks.
    """
    if outlen < 0:
        raise ValueError("outlen must be non-negative")
    if outlen == 0:
        return b""

    state = [0] * STATE_LANES

    padded = bytearray(message)
    pad_len = rate - (len(padded) % rate)
    padded += bytes(pad_len)
    padded[len(message)] ^= domain
    padded[-1] ^= 0x80

    for offset in range(0, len(padded), rate):
        _absorb_block(state, padded[offset : offset + rate], rate)

    out = bytearray()
    squeeze_next = False
    while len(out) < outlen:
        if squeeze_next:
            keccak_f1600(state)
        squeeze_next = True
        block = b"".join(
            state[i].to_bytes(8, "little") for i in range(rate // 8)
        )
        out += block[: outlen - len(out)]
    return bytes(out)


def sha3_256(message: bytes) -> bytes:
    """SHA3-256 (FIPS 202): rate 136, domain separation ``0x06``, 32-byte output."""
    rate, domain = PARAMETERS["SHA3-256"]
    return sponge(message, rate, domain, 32)


def sha3_384(message: bytes) -> bytes:
    """SHA3-384 (FIPS 202): rate 104, domain separation ``0x06``, 48-byte output."""
    rate, domain = PARAMETERS["SHA3-384"]
    return sponge(message, rate, domain, 48)


def sha3_512(message: bytes) -> bytes:
    """SHA3-512 (FIPS 202): rate 72, domain separation ``0x06``, 64-byte output."""
    rate, domain = PARAMETERS["SHA3-512"]
    return sponge(message, rate, domain, 64)


def shake128(message: bytes, outlen: int) -> bytes:
    """SHAKE128 (FIPS 202 XOF): rate 168, domain separation ``0x1f``."""
    rate, domain = PARAMETERS["SHAKE128"]
    return sponge(message, rate, domain, outlen)


def shake256(message: bytes, outlen: int) -> bytes:
    """SHAKE256 (FIPS 202 XOF): rate 136, domain separation ``0x1f``."""
    rate, domain = PARAMETERS["SHAKE256"]
    return sponge(message, rate, domain, outlen)
