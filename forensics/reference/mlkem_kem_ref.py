"""Independent end-to-end reference of ML-KEM (FIPS 203), including implicit rejection.

This module is the *specification model* of the ML-KEM key-encapsulation
mechanism: ``KeyGen``, ``Encaps`` and ``Decaps`` for all three parameter sets,
built only from the Python standard library plus the two already-audited
independent references:

* :mod:`forensics.reference.mlkem_ref` — the incomplete NTT/inverse NTT and the
  ``Compress_d``/``Decompress_d`` maps (FIPS 203 Algorithms 9, 10 and eqs 4.7/4.8);
* :mod:`forensics.reference.keccak_ref` — SHA3-256 (``H``), SHA3-512 (``G``),
  SHAKE256 (``PRF``/``J``) and SHAKE128 (the ``SampleNTT`` XOF).

What it implements (FIPS 203)
-----------------------------
* ``ByteEncode_d`` / ``ByteDecode_d`` (Algorithms 5, 6), including the
  ``d = 12`` reduction modulo ``q``;
* ``SampleNTT`` (Algorithm 7) — SHAKE128 rejection sampling of 12-bit values
  below ``q``;
* ``SamplePolyCBD_eta`` (Algorithm 8) for ``eta in {2, 3}``;
* ``K-PKE.KeyGen`` / ``K-PKE.Encrypt`` / ``K-PKE.Decrypt`` (Algorithms 13–15);
* ``ML-KEM.KeyGen`` / ``ML-KEM.Encaps`` / ``ML-KEM.Decaps`` (Algorithms 16–18),
  **including the implicit-rejection branch** ``K = J(z || c)`` when the
  re-encryption ``c'`` differs from the received ciphertext ``c``.

Parameter sets (confirmed against ``src/ml_kem/mod.rs``)
--------------------------------------------------------
================  ===  =====  =====  ====  ====  =================  ==========
set               k    eta1   eta2   du    dv    ek / dk bytes      ct bytes
================  ===  =====  =====  ====  ====  =================  ==========
ML-KEM-512        2    3      2      10    4     800 / 1632         768
ML-KEM-768        3    2      2      10    4     1184 / 2400        1088
ML-KEM-1024       4    2      2      11    5     1568 / 3168        1568
================  ===  =====  =====  ====  ====  =================  ==========

``eta1 = 3`` only for ML-KEM-512 (the source selects ``cbd_3`` for
``EVP_PKEY_ML_KEM_512`` and ``cbd_2`` otherwise); ``eta2 = 2`` for every set.

Security classification (AGENTS.md §5, §12)
-------------------------------------------
* ``m`` (the encapsulating message), ``d``/``z`` (keygen coins), ``sigma``/``r``
  (PRF seeds), the decryption/encryption noise (``s``, ``e``, ``y``, ``e1``,
  ``e2``), ``s_hat`` and the shared secret ``K`` are **secret-bearing**
  (``SECRET_DATA`` / ``CLEANSING_REQUIRED`` in the Rust crate).
* ``ek`` (the encapsulation key), ``rho`` and the ciphertext ``c`` are public.

Non-claims (AGENTS.md §8, §11, §17)
-----------------------------------
This is a **specification model**, not the Rust implementation.  A passing run
establishes: the end-to-end FIPS 203 algorithm (keygen/encaps/decaps and the
implicit-rejection branch) is internally consistent, deterministic under fixed
coins, and reproduces the published byte sizes for all three sets.  It does
**not** establish any of:

* correctness of the Rust ML-KEM provider/KEM code (``src/ml_kem``) — the
  Rust↔model behavioural differential is ``BUILD NOT_RUN``;
* constant-time execution, cache- or branch-timing behaviour, or any
  side-channel property (this Python model is explicitly *not* constant-time);
* conformance to NIST ACVP/CAVP vectors unless such vectors were actually
  retrieved and replayed in the run log;
* compatibility with any deployed OpenSSL build.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from forensics.reference import keccak_ref as K
from forensics.reference import mlkem_ref as A

#: Ring degree and modulus (identical to ``mlkem_ref`` / ``src/ml_kem``).
N = A.N
Q = A.Q

#: FIPS 203 final parameter sets. ``k`` is the module rank; ``eta1``/``eta2``
#: are the CBD widths for the key/encryption noise; ``du``/``dv`` are the
#: ciphertext compression widths of ``u`` and ``v``.
PARAM_SETS = {
    "ML-KEM-512": {"k": 2, "eta1": 3, "eta2": 2, "du": 10, "dv": 4},
    "ML-KEM-768": {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4},
    "ML-KEM-1024": {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5},
}

#: Multiplication root table ``gamma_i = zeta^{2*BitRev7(i)+1}`` for the base-case
#: multiply of NTT-domain pairs (FIPS 203 Algorithm 11). Computed once.
_ZETAS_MOD = A.zetas_mod()


@dataclass(frozen=True)
class Params:
    """A resolved ML-KEM parameter set."""

    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    # -- byte sizes (FIPS 203 §7.1; equals src/ml_kem/mod.rs helpers) ----------
    @property
    def ek_bytes(self) -> int:
        """Encapsulation-key length: ``384*k + 32``."""
        return 384 * self.k + 32

    @property
    def dk_bytes(self) -> int:
        """Decapsulation-key length: ``768*k + 96``."""
        return 768 * self.k + 96

    @property
    def ct_bytes(self) -> int:
        """Ciphertext length: ``32 * (du*k + dv)``."""
        return 32 * (self.du * self.k + self.dv)

    @property
    def dk_pke_bytes(self) -> int:
        """Embedded K-PKE secret-key length: ``384*k``."""
        return 384 * self.k

    @property
    def ek_pke_bytes(self) -> int:
        """Embedded K-PKE public-key length: ``384*k + 32``."""
        return 384 * self.k + 32


def params(set_name: str) -> Params:
    """Return the :class:`Params` for a named set (e.g. ``"ML-KEM-768"``)."""
    try:
        p = PARAM_SETS[set_name]
    except KeyError as exc:  # pragma: no cover - programmer error
        raise ValueError(f"unknown ML-KEM set {set_name!r}") from exc
    return Params(name=set_name, **p)


# ---------------------------------------------------------------------------
# Polynomial helpers. A polynomial is a length-N list of ints in [0, q).
# ---------------------------------------------------------------------------

def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _poly_mul_hat(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """``MultiplyNTTs`` (FIPS 203 Algorithm 11): base-case pair multiply.

    Contract: both inputs are in the NTT domain (length ``N``, entries in
    ``[0, q)``).  Returns the NTT-domain product using
    ``gamma_i = zeta^{2*BitRev7(i)+1}`` for pair ``i``.
    """
    h = [0] * N
    for i in range(N // 2):
        f0, f1 = f_hat[2 * i], f_hat[2 * i + 1]
        g0, g1 = g_hat[2 * i], g_hat[2 * i + 1]
        gamma = _ZETAS_MOD[i]
        h[2 * i] = (f0 * g0 + f1 * g1 * gamma) % Q
        h[2 * i + 1] = (f0 * g1 + f1 * g0) % Q
    return h


def poly_mul_coeff(a: list[int], b: list[int]) -> list[int]:
    """Ring product ``a * b`` in ``R_q = Z_q[x]/(x^256 + 1)`` via the NTT.

    Contract: coefficient-domain inputs in ``[0, q)``. This is
    ``InvNTT(MultiplyNTTs(NTT(a), NTT(b)))`` and is the product the KEM uses.
    """
    return A.inv_ntt(_poly_mul_hat(A.ntt(a), A.ntt(b)))


def poly_mul_schoolbook(a: list[int], b: list[int]) -> list[int]:
    """Negacyclic convolution, used only as an independent check of the NTT.

    ``c[t] = sum_{i+j=t} a_i b_j - sum_{i+j=t+256} a_i b_j`` modulo ``q``.
    """
    c = [0] * N
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj == 0:
                continue
            t = i + j
            if t < N:
                c[t] += ai * bj
            else:
                c[t - N] -= ai * bj
    return [x % Q for x in c]


# ---------------------------------------------------------------------------
# ByteEncode_d / ByteDecode_d (FIPS 203 Algorithms 5 and 6)
# ---------------------------------------------------------------------------

def byte_encode(values: list[int], d: int) -> bytes:
    """``ByteEncode_d``: little-endian ``d``-bit packing of 256 integers.

    Contract: ``1 <= d <= 12``; every value in ``[0, 2^d)``.  Returns exactly
    ``32*d`` bytes.
    """
    if not 1 <= d <= 12:
        raise ValueError("byte_encode: d must be in [1, 12]")
    limit = 1 << d
    acc = 0
    nbits = 0
    out = bytearray()
    for v in values:
        if not 0 <= v < limit:
            raise ValueError(f"byte_encode: value {v} out of range for d={d}")
        acc |= v << nbits
        nbits += d
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def byte_decode(data: bytes, d: int) -> list[int]:
    """``ByteDecode_d``: inverse of :func:`byte_encode`.

    Contract: ``1 <= d <= 12`` and ``len(data) == 32*d``.  For ``d == 12`` the
    decoded 12-bit integer is reduced modulo ``q``, exactly as FIPS 203
    Algorithm 6 step 13 requires.
    """
    if not 1 <= d <= 12:
        raise ValueError("byte_decode: d must be in [1, 12]")
    if len(data) != 32 * d:
        raise ValueError(f"byte_decode: expected {32 * d} bytes, got {len(data)}")
    mask = (1 << d) - 1
    values: list[int] = []
    acc = 0
    nbits = 0
    idx = 0
    for _ in range(N):
        while nbits < d:
            acc |= data[idx] << nbits
            idx += 1
            nbits += 8
        m = acc & mask
        acc >>= d
        nbits -= d
        if d == 12:
            m %= Q
        values.append(m)
    return values


# ---------------------------------------------------------------------------
# SampleNTT (Algorithm 7) and SamplePolyCBD (Algorithm 8)
# ---------------------------------------------------------------------------

def sample_ntt(seed: bytes) -> list[int]:
    """``SampleNTT``: SHAKE128 rejection sampling into the NTT domain.

    Contract: ``seed`` is 34 bytes (``rho || j || i``).  Reads 3-byte windows
    from the SHAKE128 stream, forming two 12-bit candidates ``d1`` (low 12 bits
    of bytes 0–1) and ``d2`` (high nibble of byte 1 + byte 2); a candidate is
    accepted iff strictly less than ``q``.  Output is length ``N`` in ``[0, q)``.
    """
    if len(seed) != 34:
        raise ValueError("sample_ntt: seed must be 34 bytes (rho||j||i)")
    outlen = 168 * 4  # ~3 SHAKE128 blocks; grown on demand (never silently short)
    while True:
        stream = K.shake128(seed, outlen)
        coeffs: list[int] = []
        for pos in range(0, len(stream) - 2, 3):
            b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
            d1 = (b0 | (b1 << 8)) & 0x0FFF
            d2 = ((b1 >> 4) | (b2 << 4)) & 0x0FFF
            if d1 < Q:
                coeffs.append(d1)
                if len(coeffs) == N:
                    return coeffs
            if d2 < Q:
                coeffs.append(d2)
                if len(coeffs) == N:
                    return coeffs
        outlen *= 2  # pathological run of rejections; extend the same XOF stream


def _bits_lsb(data: bytes) -> list[int]:
    """Expand bytes to a little-endian bit list (FIPS 203 ``BitsToBytes`` inverse)."""
    bits: list[int] = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    return bits


def sample_cbd(data: bytes, eta: int) -> list[int]:
    """``SamplePolyCBD_eta``: centred binomial distribution from bit pairs.

    Contract: ``eta in {2, 3}`` and ``len(data) == 64*eta``.  For each output
    coefficient, ``a`` is the sum of ``eta`` consecutive bits and ``b`` the sum
    of the next ``eta`` bits; the coefficient is ``(a - b) mod q``.
    """
    if eta not in (2, 3):
        raise ValueError("sample_cbd: eta must be 2 or 3")
    if len(data) != 64 * eta:
        raise ValueError(f"sample_cbd: expected {64 * eta} bytes, got {len(data)}")
    bits = _bits_lsb(data)
    coeffs: list[int] = []
    for i in range(N):
        base = 2 * i * eta
        a = sum(bits[base + j] for j in range(eta))
        b = sum(bits[base + eta + j] for j in range(eta))
        coeffs.append((a - b) % Q)
    return coeffs


def prf(seed: bytes, counter: int, eta: int) -> list[int]:
    """``PRF_eta(seed, counter)`` then ``SamplePolyCBD`` (FIPS 203 eq. 4.3 / Algo 8).

    ``PRF`` is ``SHAKE256(seed || counter, 64*eta)`` with ``counter`` one byte.
    """
    if not 0 <= counter <= 255:
        raise ValueError("prf: counter must be a single byte")
    stream = K.shake256(seed + bytes([counter]), 64 * eta)
    return sample_cbd(stream, eta)


# ---------------------------------------------------------------------------
# Matrix expansion and K-PKE (FIPS 203 Algorithms 13-15)
# ---------------------------------------------------------------------------

def expand_matrix(rho: bytes, k: int) -> list[list[list[int]]]:
    """Build ``A_hat`` (k x k) in the NTT domain.

    ``A_hat[i][j] = SampleNTT(rho || j || i)`` per FIPS 203 Algorithm 13 line 5.
    """
    if len(rho) != 32:
        raise ValueError("expand_matrix: rho must be 32 bytes")
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def kpke_keygen(p: Params, d: bytes) -> tuple[bytes, bytes]:
    """``K-PKE.KeyGen(d)`` — returns ``(ek_pke, dk_pke)``.

    ``(rho, sigma) = G(d || k)``; ``A_hat`` from ``rho``; ``s``, ``e`` from
    ``PRF(sigma, N)`` with ``eta1``; ``t_hat = A_hat o s_hat + e_hat``.
    """
    if len(d) != 32:
        raise ValueError("kpke_keygen: d must be 32 bytes")
    g = K.sha3_512(d + bytes([p.k]))
    rho, sigma = g[:32], g[32:]
    a_hat = expand_matrix(rho, p.k)

    counter = 0
    s_vec: list[list[int]] = []
    for _ in range(p.k):
        s_vec.append(prf(sigma, counter, p.eta1))
        counter += 1
    e_vec: list[list[int]] = []
    for _ in range(p.k):
        e_vec.append(prf(sigma, counter, p.eta1))
        counter += 1

    s_hat = [A.ntt(x) for x in s_vec]
    e_hat = [A.ntt(x) for x in e_vec]

    t_hat: list[list[int]] = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.k):
            acc = _poly_add(acc, _poly_mul_hat(a_hat[i][j], s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))

    ek_pke = b"".join(byte_encode(x, 12) for x in t_hat) + rho
    dk_pke = b"".join(byte_encode(x, 12) for x in s_hat)
    assert len(ek_pke) == p.ek_pke_bytes
    assert len(dk_pke) == p.dk_pke_bytes
    return ek_pke, dk_pke


def kpke_encrypt(p: Params, ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    """``K-PKE.Encrypt(ek_pke, m, r)`` — returns the ciphertext ``c``.

    ``(t_hat, rho)`` from ``ek_pke``; ``y`` (``eta1``), ``e1``/``e2`` (``eta2``)
    from ``PRF(r, N)``; ``u = InvNTT(A_hat^T o y_hat) + e1``;
    ``v = InvNTT(t_hat^T o y_hat) + e2 + Decompress_1(ByteDecode_1(m))``;
    ``c = ByteEncode_du(Compress_du(u)) || ByteEncode_dv(Compress_dv(v))``.
    """
    if len(ek_pke) != p.ek_pke_bytes:
        raise ValueError("kpke_encrypt: ek_pke has the wrong length")
    if len(m) != 32 or len(r) != 32:
        raise ValueError("kpke_encrypt: m and r must be 32 bytes")

    t_hat = [byte_decode(ek_pke[i * 384:(i + 1) * 384], 12) for i in range(p.k)]
    rho = ek_pke[384 * p.k:384 * p.k + 32]
    a_hat = expand_matrix(rho, p.k)

    counter = 0
    y_vec: list[list[int]] = []
    for _ in range(p.k):
        y_vec.append(prf(r, counter, p.eta1))
        counter += 1
    e1_vec: list[list[int]] = []
    for _ in range(p.k):
        e1_vec.append(prf(r, counter, p.eta2))
        counter += 1
    e2_vec = prf(r, counter, p.eta2)
    counter += 1

    y_hat = [A.ntt(v) for v in y_vec]

    u_vec: list[list[int]] = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.k):
            # (A_hat^T)[i][j] = A_hat[j][i]
            acc = _poly_add(acc, _poly_mul_hat(a_hat[j][i], y_hat[j]))
        u_vec.append(_poly_add(A.inv_ntt(acc), e1_vec[i]))

    acc = [0] * N
    for j in range(p.k):
        acc = _poly_add(acc, _poly_mul_hat(t_hat[j], y_hat[j]))
    v_vec = _poly_add(A.inv_ntt(acc), e2_vec)

    mu = [A.decompress(bit, 1) for bit in byte_decode(m, 1)]
    v_vec = _poly_add(v_vec, mu)

    c1 = b"".join(
        byte_encode([A.compress(x, p.du) for x in u], p.du) for u in u_vec
    )
    c2 = byte_encode([A.compress(x, p.dv) for x in v_vec], p.dv)
    c = c1 + c2
    assert len(c) == p.ct_bytes
    return c


def kpke_decrypt(p: Params, dk_pke: bytes, c: bytes) -> bytes:
    """``K-PKE.Decrypt(dk_pke, c)`` — returns the 32-byte message ``m``.

    ``w = v - InvNTT(s_hat^T o NTT(u))``; ``m = ByteEncode_1(Compress_1(w))``.
    """
    if len(dk_pke) != p.dk_pke_bytes:
        raise ValueError("kpke_decrypt: dk_pke has the wrong length")
    if len(c) != p.ct_bytes:
        raise ValueError("kpke_decrypt: ciphertext has the wrong length")

    s_hat = [byte_decode(dk_pke[i * 384:(i + 1) * 384], 12) for i in range(p.k)]

    u_bytes = 32 * p.du * p.k
    c1, c2 = c[:u_bytes], c[u_bytes:]
    u_vec = [
        [A.decompress(y, p.du)
         for y in byte_decode(c1[i * 32 * p.du:(i + 1) * 32 * p.du], p.du)]
        for i in range(p.k)
    ]
    v_vec = [A.decompress(y, p.dv) for y in byte_decode(c2, p.dv)]

    acc = [0] * N
    for j in range(p.k):
        acc = _poly_add(acc, _poly_mul_hat(s_hat[j], A.ntt(u_vec[j])))
    w = _poly_sub(v_vec, A.inv_ntt(acc))
    return byte_encode([A.compress(x, 1) for x in w], 1)


# ---------------------------------------------------------------------------
# ML-KEM (FIPS 203 Algorithms 16-18), including implicit rejection
# ---------------------------------------------------------------------------

def keygen(p: Params, d: bytes | None = None, z: bytes | None = None) -> tuple[bytes, bytes]:
    """``ML-KEM.KeyGen()`` — returns ``(ek, dk)``.

    ``dk = dk_pke || ek || H(ek) || z``.  ``d``/``z`` are the 32-byte random
    coins; when omitted they are drawn from ``os.urandom`` (non-deterministic).
    """
    if d is None:
        d = os.urandom(32)
    if z is None:
        z = os.urandom(32)
    if len(d) != 32 or len(z) != 32:
        raise ValueError("keygen: d and z must be 32 bytes")

    ek_pke, dk_pke = kpke_keygen(p, d)
    h = K.sha3_256(ek_pke)
    ek = ek_pke
    dk = dk_pke + ek_pke + h + z
    assert len(ek) == p.ek_bytes
    assert len(dk) == p.dk_bytes
    return ek, dk


def encaps(p: Params, ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """``ML-KEM.Encaps(ek)`` — returns ``(K, c)``.

    ``(K_bar, r) = G(m || H(ek))``; ``c = K-PKE.Encrypt(ek, m, r)``; ``K = K_bar``.
    ``m`` is the 32-byte encapsulating message; drawn from ``os.urandom`` when
    omitted (non-deterministic).
    """
    if len(ek) != p.ek_bytes:
        raise ValueError("encaps: ek has the wrong length")
    if m is None:
        m = os.urandom(32)
    if len(m) != 32:
        raise ValueError("encaps: m must be 32 bytes")

    h = K.sha3_256(ek)
    g = K.sha3_512(m + h)
    k_bar, r = g[:32], g[32:]
    c = kpke_encrypt(p, ek, m, r)
    assert len(c) == p.ct_bytes
    return k_bar, c


def _decaps_impl(p: Params, dk: bytes, c: bytes, always_accept: bool) -> bytes:
    """Decapsulation core. ``always_accept`` is a **test-only mutation control**:
    when true it skips the ``c' != c`` check and returns ``K'`` unconditionally
    (i.e. it *disables implicit rejection*), which must break the
    implicit-rejection property. Never use it outside the negative-control test.
    """
    if len(dk) != p.dk_bytes:
        raise ValueError("decaps: dk has the wrong length")
    if len(c) != p.ct_bytes:
        raise ValueError("decaps: ciphertext has the wrong length")

    dk_pke = dk[:p.dk_pke_bytes]
    ek_pke = dk[p.dk_pke_bytes:p.dk_pke_bytes + p.ek_pke_bytes]
    h = dk[p.dk_pke_bytes + p.ek_pke_bytes:p.dk_pke_bytes + p.ek_pke_bytes + 32]
    z = dk[-32:]

    m_prime = kpke_decrypt(p, dk_pke, c)
    g = K.sha3_512(m_prime + h)
    k_prime, r_prime = g[:32], g[32:]
    c_prime = kpke_encrypt(p, ek_pke, m_prime, r_prime)

    if always_accept or c_prime == c:
        return k_prime
    # Implicit rejection: J(z || c) with J = SHAKE256 (32-byte output).
    return K.shake256(z + c, 32)


def decaps(p: Params, dk: bytes, c: bytes) -> bytes:
    """``ML-KEM.Decaps(dk, c)`` — returns the 32-byte shared secret.

    Runs ``K-PKE.Decrypt`` → ``G(m' || h)`` → re-encrypt → compare.  On a
    mismatch it returns ``J(z || c)`` (implicit rejection) rather than raising;
    a structurally valid but wrong ciphertext therefore never raises.
    """
    return _decaps_impl(p, dk, c, always_accept=False)


def implicit_rejection_secret(dk: bytes, c: bytes) -> bytes:
    """The value decapsulation must return for a rejected ``c``: ``J(z || c)``.

    Exposed so a test can assert the branch is taken (rather than merely that
    the output differs from the true shared secret).
    """
    z = dk[-32:]
    return K.shake256(z + c, 32)
