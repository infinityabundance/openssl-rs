#!/usr/bin/env python3
"""Generate the ML-KEM-768 and ML-KEM-1024 cross-language reference vectors.

Mirrors the ML-KEM-512 vector in `mlkem-reference-vector.json`: fixed `d`, `z`
and `m`; `ek`/`dk` from the reference keygen, `K`/`c` from the reference
encapsulation, and `J(z || c')` for `c'` = `c` with `c'[0] ^= 0x01`.

Run from the repository root:

    python3 evidence/build-window-2026-12-02/mlkem-vectors-gen.py

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.getcwd())

from forensics.reference import mlkem_kem_ref as R  # noqa: E402

#: Per-set fixed coins, deliberately distinct between the two new sets.
SEEDS = {
    "ML-KEM-768": {
        "d": bytes(range(0x00, 0x20)),
        "z": bytes(range(0x20, 0x40)),
        "m": bytes(range(0x40, 0x60)),
    },
    "ML-KEM-1024": {
        "d": bytes(range(0x60, 0x80)),
        "z": bytes(range(0x80, 0xA0)),
        "m": bytes(range(0xA0, 0xC0)),
    },
}

OUT_DIR = "src/ml_kem/testdata"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def generate(set_name: str) -> dict:
    p = R.params(set_name)
    d = SEEDS[set_name]["d"]
    z = SEEDS[set_name]["z"]
    m = SEEDS[set_name]["m"]

    ek, dk = R.keygen(p, d=d, z=z)
    K, c = R.encaps(p, ek, m)
    c_prime = bytearray(c)
    c_prime[0] ^= 0x01
    c_prime = bytes(c_prime)
    j = R.implicit_rejection_secret(dk, c_prime)

    assert len(ek) == p.ek_bytes, (set_name, "ek", len(ek))
    assert len(dk) == p.dk_bytes, (set_name, "dk", len(dk))
    assert len(c) == p.ct_bytes, (set_name, "c", len(c))
    assert len(K) == 32 and len(j) == 32, (set_name, "secret length")

    return {
        "reference_model": "forensics/reference/mlkem_kem_ref.py (independent Python FIPS 203 model)",
        "invocation": (
            f"python3: p = mlkem_kem_ref.params('{set_name}'); "
            "d = bytes(range(0x%02x,0x%02x)); z = bytes(range(0x%02x,0x%02x)); "
            "m = bytes(range(0x%02x,0x%02x)); ek,dk = keygen(p,d=d,z=z); "
            "K,c = encaps(p,ek,m); c' = c with c'[0] ^= 0x01; "
            "j = implicit_rejection_secret(dk,c')"
            % (d[0], d[-1] + 1, z[0], z[-1] + 1, m[0], m[-1] + 1)
        ),
        "param_set": set_name,
        "seed_d_hex": d.hex(),
        "seed_z_hex": z.hex(),
        "message_m_hex": m.hex(),
        "ek_hex": ek.hex(),
        "dk_hex": dk.hex(),
        "ciphertext_hex": c.hex(),
        "shared_secret_hex": K.hex(),
        "tampered_ciphertext_hex": c_prime.hex(),
        "rejection_secret_hex": j.hex(),
        "sizes": {
            "ek": len(ek),
            "dk": len(dk),
            "c": len(c),
            "c_prime": len(c_prime),
            "K": len(K),
            "j": len(j),
        },
        "sha256": {
            "ek": sha256(ek),
            "dk": sha256(dk),
            "c": sha256(c),
            "K": sha256(K),
            "c_prime": sha256(c_prime),
            "j": sha256(j),
        },
    }


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    for set_name in ("ML-KEM-768", "ML-KEM-1024"):
        doc = generate(set_name)
        rank = R.params(set_name).k
        path = os.path.join(OUT_DIR, f"mlkem-reference-vector-{rank * 256}.json")
        with open(path, "w", encoding="ascii") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        print(f"wrote {path} ({os.path.getsize(path)} bytes)")


if __name__ == "__main__":
    main()
