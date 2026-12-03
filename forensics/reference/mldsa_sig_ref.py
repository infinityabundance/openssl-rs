"""Independent ML-DSA (FIPS 204) signature reference model: KeyGen, Sign, Verify.

Scope
-----
This module implements the ML-DSA *external* and *internal* algorithms of
FIPS 204 (``ML-DSA.KeyGen``, ``.Sign``, ``.Verify``) on top of the already
verified, independently written primitives:

* :mod:`forensics.reference.mldsa_ref` — the field ``Z_q``, the negacyclic NTT
  (``Z_q[x]/(x^256+1)``), Montgomery reduction, ``Power2Round``,
  ``Decompose``/``HighBits``/``LowBits``, ``MakeHint`` and ``UseHint``;
* :mod:`forensics.reference.keccak_ref` — SHAKE128 / SHAKE256.

Everything else — ``ExpandA``/``ExpandS``/``ExpandMask``, ``SampleInBall``,
the bit packing codecs, ``pkEncode``/``skEncode``/``sigEncode`` and the hint
codec — is implemented here directly from the FIPS 204 pseudocode.

The parameter sets are the three FIPS 204 sets and are checked against
``src/ml_dsa/mod.rs`` by the tests; the byte lengths are *derived* from the
bit widths here and asserted equal to the authority's constants there.

What this establishes
---------------------
* The end-to-end FIPS 204 signature construction is internally consistent and
  reproduces NIST ACVP ``ML-DSA-keyGen-FIPS204`` and
  ``ML-DSA-sigGen-FIPS204`` generated vectors for the replayed subset.
* Key, secret-key and signature lengths follow from the FIPS 204 packing
  widths and equal the authority's declared lengths.
* Deterministic signing (``rnd = 0^32``) is reproducible; randomised signing
  with different ``rnd`` produces different signatures that still verify.
* Tampering with the signature, the message or the public key is rejected.

Non-claims
----------
* This is **not** the Rust implementation. The crate is checked separately
  against the same NIST ACVP expected values this module reproduces
  (``src/ml_dsa/tests_acvp.rs``); that is an external-oracle differential, not a
  direct model↔crate comparison.
* It is **not** constant-time and analyses **no** timing behaviour.  The
  rejection-sampling loop and ``SampleInBall``'s rejection are data-dependent
  in this model.
* ACVP vectors replayed by the tests are a small retrieved subset of the NIST
  ACVP-Server *generated sample* files; they are not a validation certificate
  and do not cover the full ACVP test space.
* No strong-unforgeability, side-channel or fault property is established.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import os
from typing import NamedTuple

from forensics.reference import keccak_ref as K
from forensics.reference import mldsa_ref as R

Q = R.Q
N = R.N
D_BITS = R.D_BITS

#: ``R^{-1} mod q``.  ``mldsa_ref.inv_ntt(ntt(x)) == x * R mod q``; every
#: inverse transform in a multiplication therefore needs this one correction.
_R_INV = pow(R.R, -1, Q)


class Params(NamedTuple):
    """One FIPS 204 parameter set, with the derived packing widths and lengths."""

    name: str
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    omega: int
    lam: int

    @property
    def eta_bits(self) -> int:
        """Bit width of one packed ``s1``/``s2`` coefficient."""
        return 3 if self.eta == 2 else 4

    @property
    def gamma1_bits(self) -> int:
        """Bit width of one packed ``z`` coefficient (``BitLength(γ1-1)+1``)."""
        return 18 if self.gamma1 == (1 << 17) else 20

    @property
    def w1_bits(self) -> int:
        """Bit width of one packed ``w1`` coefficient."""
        return 6 if self.gamma2 == (Q - 1) // 88 else 4

    @property
    def c_tilde_bytes(self) -> int:
        """``λ/4``: the challenge seed length."""
        return self.lam // 4

    @property
    def pk_len(self) -> int:
        """``32 + 320·k``: ``rho`` plus 10-bit ``t1``."""
        return 32 + 32 * 10 * self.k

    @property
    def sk_len(self) -> int:
        """``128 + 32·eta_bits·(k+l) + 416·k``."""
        return 128 + 32 * self.eta_bits * (self.k + self.l) + 32 * 13 * self.k

    @property
    def sig_len(self) -> int:
        """``λ/4 + 32·gamma1_bits·l + omega + k``."""
        return (
            self.c_tilde_bytes
            + 32 * self.gamma1_bits * self.l
            + self.omega
            + self.k
        )


PARAMS: dict[str, Params] = {
    "ML-DSA-44": Params(
        name="ML-DSA-44",
        k=4,
        l=4,
        eta=2,
        tau=39,
        beta=78,
        gamma1=1 << 17,
        gamma2=(Q - 1) // 88,
        omega=80,
        lam=128,
    ),
    "ML-DSA-65": Params(
        name="ML-DSA-65",
        k=6,
        l=5,
        eta=4,
        tau=49,
        beta=196,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,
        omega=55,
        lam=192,
    ),
    "ML-DSA-87": Params(
        name="ML-DSA-87",
        k=8,
        l=7,
        eta=2,
        tau=60,
        beta=120,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,
        omega=75,
        lam=256,
    ),
}


def get_params(name: str) -> Params:
    """Return the named parameter set, or raise ``KeyError``."""
    return PARAMS[name]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _center(x: int) -> int:
    """Centered representative of ``x mod q`` in ``(-q/2, q/2)``."""
    x %= Q
    return x if x <= Q // 2 else x - Q


def _int_to_bytes(x: int, n: int) -> bytes:
    return int(x).to_bytes(n, "little")


class _Xof:
    """Byte-at-a-time reader over a SHAKE XOF with prefix-consistent growth.

    FIPS 204 squeezes bytes incrementally; ``keccak_ref`` is one-shot, so this
    wrapper re-squeezes a longer prefix on demand.  Outputs are prefixes of each
    other, so the byte stream is identical to incremental squeezing.

    ``_pos`` is the *absolute* byte offset already consumed.  On regrowth it is
    deliberately not reset: the longer squeeze contains the already-consumed
    prefix, so reading resumes at the same offset (resetting it would re-emit
    bytes 0.. on every growth and corrupt every stream longer than the initial
    512-byte buffer).  This constructor was the quarantined module's defect;
    ``test_mldsa_sig_ref`` pins the stream against a one-shot squeeze.
    """

    def __init__(self, seed: bytes, xof) -> None:
        self._seed = seed
        self._xof = xof
        self._buf = b""
        self._pos = 0
        self._want = 512

    def read(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            if self._pos >= len(self._buf):
                self._buf = self._xof(self._seed, self._want)
                self._want *= 2
            take = min(n - len(out), len(self._buf) - self._pos)
            out += self._buf[self._pos : self._pos + take]
            self._pos += take
        return bytes(out)


# ---------------------------------------------------------------------------
# Bit packing (FIPS 204 Algorithms 16-20 style, LSB-first)
# ---------------------------------------------------------------------------


def bit_pack(values: list[int], width: int) -> bytes:
    """Pack non-negative ``width``-bit values, least significant bit first."""
    out = bytearray()
    acc = 0
    nbits = 0
    limit = 1 << width
    for v in values:
        if not 0 <= v < limit:
            raise ValueError(f"bit_pack: {v} does not fit in {width} bits")
        acc |= v << nbits
        nbits += width
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def bit_unpack(data: bytes, width: int, count: int) -> list[int]:
    """Inverse of :func:`bit_pack` for ``count`` values."""
    need = (count * width + 7) // 8
    if len(data) < need:
        raise ValueError("bit_unpack: short input")
    out = []
    acc = 0
    nbits = 0
    mask = (1 << width) - 1
    pos = 0
    for _ in range(count):
        while nbits < width:
            acc |= data[pos] << nbits
            pos += 1
            nbits += 8
        out.append(acc & mask)
        acc >>= width
        nbits -= width
    return out


# ---------------------------------------------------------------------------
# Sampling (FIPS 204 Algorithms 30-34)
# ---------------------------------------------------------------------------


def rej_ntt_poly(seed: bytes) -> list[int]:
    """``RejNTTPoly(ρ)``: rejection-sample a uniform polynomial in ``Z_q``.

    SHAKE128; each three-byte candidate is a 23-bit little-endian integer
    (the top bit of the third byte masked off) accepted when ``< q``.
    """
    xof = _Xof(seed, K.shake128)
    coeffs: list[int] = []
    while len(coeffs) < N:
        b = xof.read(3)
        v = b[0] | (b[1] << 8) | ((b[2] & 0x7F) << 16)
        if v < Q:
            coeffs.append(v)
    return coeffs


def rej_bounded_poly(seed: bytes, eta: int) -> list[int]:
    """``RejBoundedPoly(ρ)``: rejection-sample coefficients in ``[-η, η]``.

    SHAKE256.  Each byte splits into two nibbles; ``η = 4`` accepts ``0..8``
    and maps ``z → 4 - z``; ``η = 2`` rejects nibble 15 and maps
    ``z → 2 - (z mod 5)``.  This is the FIPS 204 algorithm, not a
    distributionally equivalent substitute.
    """
    xof = _Xof(seed, K.shake256)
    coeffs: list[int] = []
    while len(coeffs) < N:
        z = xof.read(1)[0]
        z0 = z & 0x0F
        z1 = z >> 4
        if eta == 2:
            if z0 < 15:
                coeffs.append(2 - (z0 % 5))
            if z1 < 15 and len(coeffs) < N:
                coeffs.append(2 - (z1 % 5))
        else:
            if z0 <= 8:
                coeffs.append(4 - z0)
            if z1 <= 8 and len(coeffs) < N:
                coeffs.append(4 - z1)
    return coeffs


def expand_a(rho: bytes, p: Params) -> list[list[list[int]]]:
    """``ExpandA(ρ)``: the ``k×l`` matrix, already in NTT domain.

    The sample seed for entry ``(r, s)`` is ``ρ || IntegerToBytes(s,1) ||
    IntegerToBytes(r,1)`` (column index first), squeezed with SHAKE128.  FIPS
    204 samples the NTT coefficients directly (``RejNTTPoly``); no forward
    transform is applied to them.
    """
    a_hat = []
    for r in range(p.k):
        row = []
        for s in range(p.l):
            seed = rho + bytes([s]) + bytes([r])
            row.append(rej_ntt_poly(seed))
        a_hat.append(row)
    return a_hat


def expand_s(rho_prime: bytes, p: Params) -> tuple[list[list[int]], list[list[int]]]:
    """``ExpandS(ρ')``: ``(s1, s2)`` sampled with SHAKE256 and ``RejBoundedPoly``."""
    s1 = [rej_bounded_poly(rho_prime + _int_to_bytes(r, 2), p.eta) for r in range(p.l)]
    s2 = [
        rej_bounded_poly(rho_prime + _int_to_bytes(p.l + r, 2), p.eta)
        for r in range(p.k)
    ]
    return s1, s2


def expand_mask(rho_pp: bytes, kappa: int, p: Params) -> list[list[int]]:
    """``ExpandMask(ρ'', κ)``: ``y`` in ``(-γ1, γ1]``.

    Each polynomial ``r`` owns a SHAKE256 stream over
    ``ρ'' || IntegerToBytes(κ + r, 2)``; its 256 ``gamma1_bits``-bit chunks
    ``v`` are mapped to ``γ1 − v`` (FIPS 204 Algorithm 34).
    """
    width = p.gamma1_bits
    out = []
    for r in range(p.l):
        seed = rho_pp + _int_to_bytes(kappa + r, 2)
        raw = K.shake256(seed, 32 * width)
        out.append([p.gamma1 - v for v in bit_unpack(raw, width, N)])
    return out


def sample_in_ball(c_tilde: bytes, p: Params) -> list[int]:
    """``SampleInBall(c̃)``: a polynomial with exactly ``τ`` coefficients ±1.

    The first eight squeezed bytes are the sign bits (LSB first); each of the
    remaining ``τ`` coefficients is placed by rejecting a byte ``> i`` and
    copying ``c[j]`` into the new position.
    """
    xof = _Xof(c_tilde, K.shake256)
    signs = int.from_bytes(xof.read(8), "little")
    c = [0] * N
    for i in range(N - p.tau, N):
        while True:
            j = xof.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        bit = (signs >> (i - (N - p.tau))) & 1
        c[j] = 1 - 2 * bit
    return c


# ---------------------------------------------------------------------------
# Poly-vector arithmetic in the NTT domain
# ---------------------------------------------------------------------------


def _mat_vec(a_hat: list[list[list[int]]], v_hat: list[list[int]], p: Params):
    """``A ∘ v`` in the NTT domain, returned as canonical polynomials."""
    out = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.l):
            a = a_hat[i][j]
            b = v_hat[j]
            for idx in range(N):
                acc[idx] = (acc[idx] + a[idx] * b[idx]) % Q
        out.append([(x * _R_INV) % Q for x in R.inv_ntt(acc)])
    return out


def _scalar_mul_hat(c_hat: list[int], v_hat: list[list[int]]):
    """``c ∘ v`` in the NTT domain for every polynomial of ``v``."""
    out = []
    for poly in v_hat:
        acc = [(c_hat[idx] * poly[idx]) % Q for idx in range(N)]
        out.append([(x * _R_INV) % Q for x in R.inv_ntt(acc)])
    return out


# ---------------------------------------------------------------------------
# Encodings (FIPS 204 Algorithms 22-26)
# ---------------------------------------------------------------------------


def _eta_pack(vec: list[list[int]], p: Params) -> bytes:
    return bit_pack([p.eta - v for poly in vec for v in poly], p.eta_bits)


def _eta_unpack(data: bytes, num_polys: int, p: Params) -> list[list[int]]:
    vals = bit_unpack(data, p.eta_bits, N * num_polys)
    return [
        [p.eta - v for v in vals[i * N : (i + 1) * N]] for i in range(num_polys)
    ]


def _t0_pack(vec: list[list[int]]) -> bytes:
    half = 1 << (D_BITS - 1)
    return bit_pack([half - v for poly in vec for v in poly], D_BITS)


def _t0_unpack(data: bytes, num_polys: int) -> list[list[int]]:
    half = 1 << (D_BITS - 1)
    vals = bit_unpack(data, D_BITS, N * num_polys)
    return [
        [half - v for v in vals[i * N : (i + 1) * N]] for i in range(num_polys)
    ]


def _z_pack(vec: list[list[int]], p: Params) -> bytes:
    return bit_pack([p.gamma1 - v for poly in vec for v in poly], p.gamma1_bits)


def _z_unpack(data: bytes, num_polys: int, p: Params) -> list[list[int]]:
    vals = bit_unpack(data, p.gamma1_bits, N * num_polys)
    return [
        [p.gamma1 - v for v in vals[i * N : (i + 1) * N]]
        for i in range(num_polys)
    ]


def _w1_encode(w1: list[list[int]], p: Params) -> bytes:
    return bit_pack([v for poly in w1 for v in poly], p.w1_bits)


def _hint_pack(h: list[list[int]], p: Params) -> bytes:
    """``HintBitPack(h)``; returns ``None`` if the weight exceeds ``ω``."""
    out = bytearray(p.omega + p.k)
    index = 0
    for i in range(p.k):
        for j in range(N):
            if h[i][j]:
                if index >= p.omega:
                    return None
                out[index] = j
                index += 1
        out[p.omega + i] = index
    return bytes(out)


def _hint_unpack(data: bytes, p: Params) -> list[list[int]] | None:
    """``HintBitUnpack``; ``None`` on any malformed hint.

    Mirrors the FIPS 204 / reference checks: each polynomial's limit byte is
    non-decreasing and ``<= ω``; indices within a polynomial are strictly
    increasing; unused index bytes are zero.
    """
    if len(data) != p.omega + p.k:
        return None
    indices = data[: p.omega]
    limits = data[p.omega :]
    h = [[0] * N for _ in range(p.k)]
    coeff_index = 0
    for i in range(p.k):
        limit = limits[i]
        if limit < coeff_index or limit > p.omega:
            return None
        last = -1
        while coeff_index < limit:
            byte = indices[coeff_index]
            coeff_index += 1
            if byte <= last:
                return None
            last = byte
            h[i][byte] = 1
    while coeff_index < p.omega:
        if indices[coeff_index] != 0:
            return None
        coeff_index += 1
    return h


def pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + bit_pack([v for poly in t1 for v in poly], 10)


def pk_decode(pk: bytes, p: Params) -> tuple[bytes, list[list[int]]]:
    if len(pk) != p.pk_len:
        raise ValueError("pkDecode: wrong length")
    rho = pk[:32]
    vals = bit_unpack(pk[32:], 10, N * p.k)
    t1 = [vals[i * N : (i + 1) * N] for i in range(p.k)]
    return rho, t1


def sk_encode(
    rho: bytes,
    key: bytes,
    tr: bytes,
    s1: list[list[int]],
    s2: list[list[int]],
    t0: list[list[int]],
    p: Params,
) -> bytes:
    return rho + key + tr + _eta_pack(s1, p) + _eta_pack(s2, p) + _t0_pack(t0)


def sk_decode(sk: bytes, p: Params):
    if len(sk) != p.sk_len:
        raise ValueError("skDecode: wrong length")
    rho = sk[:32]
    key = sk[32:64]
    tr = sk[64:128]
    pos = 128
    eta_len = 32 * p.eta_bits
    s1 = _eta_unpack(sk[pos : pos + eta_len * p.l], p.l, p)
    pos += eta_len * p.l
    s2 = _eta_unpack(sk[pos : pos + eta_len * p.k], p.k, p)
    pos += eta_len * p.k
    t0 = _t0_unpack(sk[pos : pos + 32 * 13 * p.k], p.k)
    return rho, key, tr, s1, s2, t0


def sig_encode(c_tilde: bytes, z: list[list[int]], h: list[list[int]], p: Params):
    packed_h = _hint_pack(h, p)
    if packed_h is None:
        return None
    return c_tilde + _z_pack(z, p) + packed_h


def sig_decode(sig: bytes, p: Params):
    if len(sig) != p.sig_len:
        raise ValueError("sigDecode: wrong length")
    c_len = p.c_tilde_bytes
    c_tilde = sig[:c_len]
    z_len = 32 * p.gamma1_bits * p.l
    z = _z_unpack(sig[c_len : c_len + z_len], p.l, p)
    h = _hint_unpack(sig[c_len + z_len :], p)
    if h is None:
        raise ValueError("sigDecode: invalid hint")
    return c_tilde, z, h


# ---------------------------------------------------------------------------
# Key generation (FIPS 204 Algorithm 6)
# ---------------------------------------------------------------------------


def keygen(p: Params, xi: bytes | None = None) -> tuple[bytes, bytes]:
    """``ML-DSA.KeyGen_internal(ξ)``: return ``(pk, sk)``.

    ``ξ`` is the 32-byte seed; when omitted, fresh bytes are drawn, making the
    function a random key generator (this model does not use OpenSSL's RNG).
    """
    if xi is None:
        xi = os.urandom(32)
    if len(xi) != 32:
        raise ValueError("keygen: seed must be 32 bytes")

    expanded = K.shake256(xi + bytes([p.k, p.l]), 128)
    rho = expanded[:32]
    rho_prime = expanded[32:96]
    key = expanded[96:128]

    a_hat = expand_a(rho, p)
    s1, s2 = expand_s(rho_prime, p)

    s1_hat = [R.ntt([v % Q for v in poly]) for poly in s1]
    t = _mat_vec(a_hat, s1_hat, p)
    t = [[(t[i][j] + s2[i][j]) % Q for j in range(N)] for i in range(p.k)]

    t1 = []
    t0 = []
    for poly in t:
        r1 = []
        r0 = []
        for v in poly:
            hi, lo = R.power2round(v)
            r1.append(hi)
            r0.append(lo)
        t1.append(r1)
        t0.append(r0)

    pk = pk_encode(rho, t1)
    tr = K.shake256(pk, 64)
    sk = sk_encode(rho, key, tr, s1, s2, t0, p)
    return pk, sk


# ---------------------------------------------------------------------------
# Signing (FIPS 204 Algorithm 7)
# ---------------------------------------------------------------------------


def sign(
    p: Params,
    sk: bytes,
    msg: bytes,
    ctx: bytes = b"",
    rnd: bytes | None = None,
) -> bytes:
    """``ML-DSA.Sign(sk, M, ctx)``: the external signing interface.

    ``M' = IntegerToBytes(0,1) || IntegerToBytes(|ctx|,1) || ctx || M``.  When
    ``rnd`` is ``None`` fresh 32 bytes are drawn; pass ``b"\\x00" * 32`` for the
    deterministic variant.
    """
    if len(ctx) > 255:
        raise ValueError("sign: context longer than 255 bytes")
    if rnd is None:
        rnd = os.urandom(32)
    if len(rnd) != 32:
        raise ValueError("sign: rnd must be 32 bytes")
    m_prime = bytes([0, len(ctx)]) + ctx + msg
    return sign_internal(p, sk, m_prime, rnd)


def sign_internal(p: Params, sk: bytes, m_prime: bytes, rnd: bytes) -> bytes:
    """``ML-DSA.Sign_internal(sk, M', rnd)``; ``M'`` is already encoded."""
    if len(rnd) != 32:
        raise ValueError("sign_internal: rnd must be 32 bytes")
    rho, key, tr, s1, s2, t0 = sk_decode(sk, p)

    mu = K.shake256(tr + m_prime, 64)
    rho_pp = K.shake256(key + rnd + mu, 64)

    a_hat = expand_a(rho, p)
    s1_hat = [R.ntt([v % Q for v in poly]) for poly in s1]
    s2_hat = [R.ntt([v % Q for v in poly]) for poly in s2]
    t0_hat = [R.ntt([v % Q for v in poly]) for poly in t0]

    kappa = 0
    while True:
        if kappa >= (1 << 16):
            raise RuntimeError("sign: kappa exhausted (impossible in practice)")
        y = expand_mask(rho_pp, kappa, p)
        kappa += p.l

        y_hat = [R.ntt([v % Q for v in poly]) for poly in y]
        w = _mat_vec(a_hat, y_hat, p)
        w1 = [[R.highbits(v, p.gamma2) for v in poly] for poly in w]

        c_tilde = K.shake256(mu + _w1_encode(w1, p), p.c_tilde_bytes)
        c = sample_in_ball(c_tilde, p)
        c_hat = R.ntt([v % Q for v in c])

        cs1 = [[_center(v) for v in poly] for poly in _scalar_mul_hat(c_hat, s1_hat)]
        cs2 = [[_center(v) for v in poly] for poly in _scalar_mul_hat(c_hat, s2_hat)]
        ct0 = [[_center(v) for v in poly] for poly in _scalar_mul_hat(c_hat, t0_hat)]

        z = [[y[i][j] + cs1[i][j] for j in range(N)] for i in range(p.l)]
        z_max = max(abs(v) for poly in z for v in poly)
        w_minus_cs2 = [
            [(w[i][j] - cs2[i][j]) % Q for j in range(N)] for i in range(p.k)
        ]
        r0 = [[R.lowbits(v, p.gamma2) for v in poly] for poly in w_minus_cs2]
        r0_max = max(abs(v) for poly in r0 for v in poly)

        # FIPS 204 Algorithm 7 line 21: reject on the γ1−β / γ2−β bounds.
        if z_max >= p.gamma1 - p.beta or r0_max >= p.gamma2 - p.beta:
            continue

        hint = []
        for i in range(p.k):
            row = []
            for j in range(N):
                r_plus_ct0 = (w_minus_cs2[i][j] + ct0[i][j]) % Q
                row.append(R.make_hint(-ct0[i][j], r_plus_ct0, p.gamma2))
            hint.append(row)

        ct0_max = max(abs(v) for poly in ct0 for v in poly)
        if ct0_max >= p.gamma2 or sum(sum(row) for row in hint) > p.omega:
            continue

        sig = sig_encode(c_tilde, z, hint, p)
        if sig is None:
            continue
        return sig


# ---------------------------------------------------------------------------
# Verification (FIPS 204 Algorithm 8)
# ---------------------------------------------------------------------------


def verify(p: Params, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """``ML-DSA.Verify(pk, M, ctx, σ)``: the external verification interface."""
    if len(ctx) > 255:
        return False
    m_prime = bytes([0, len(ctx)]) + ctx + msg
    return verify_internal(p, pk, m_prime, sig)


def verify_internal(p: Params, pk: bytes, m_prime: bytes, sig: bytes) -> bool:
    """``ML-DSA.Verify_internal(pk, M', σ)``."""
    try:
        rho, t1 = pk_decode(pk, p)
        c_tilde, z, hint = sig_decode(sig, p)
    except ValueError:
        return False

    z_max = max(abs(v) for poly in z for v in poly)
    if z_max >= p.gamma1 - p.beta:
        return False

    tr = K.shake256(pk, 64)
    mu = K.shake256(tr + m_prime, 64)

    a_hat = expand_a(rho, p)
    c = sample_in_ball(c_tilde, p)
    c_hat = R.ntt([v % Q for v in c])

    t1_hat = [R.ntt([(v << D_BITS) % Q for v in poly]) for poly in t1]
    z_hat = [R.ntt([v % Q for v in poly]) for poly in z]

    w1 = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.l):
            a = a_hat[i][j]
            b = z_hat[j]
            for idx in range(N):
                acc[idx] = (acc[idx] + a[idx] * b[idx]) % Q
        for idx in range(N):
            acc[idx] = (acc[idx] - c_hat[idx] * t1_hat[i][idx]) % Q
        w_approx = [(x * _R_INV) % Q for x in R.inv_ntt(acc)]
        w1.append(
            [R.use_hint(hint[i][idx], w_approx[idx], p.gamma2) for idx in range(N)]
        )

    expected = K.shake256(mu + _w1_encode(w1, p), p.c_tilde_bytes)
    return expected == c_tilde


__all__ = [
    "PARAMS",
    "Params",
    "get_params",
    "bit_pack",
    "bit_unpack",
    "rej_ntt_poly",
    "rej_bounded_poly",
    "expand_a",
    "expand_s",
    "expand_mask",
    "sample_in_ball",
    "pk_encode",
    "pk_decode",
    "sk_encode",
    "sk_decode",
    "sig_encode",
    "sig_decode",
    "keygen",
    "sign",
    "sign_internal",
    "verify",
    "verify_internal",
]
