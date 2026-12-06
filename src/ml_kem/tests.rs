//! Phase 8 — `crypto/ml_kem/ml_kem.c`'s known-answer tests, driven from the authority's vectors.
//!
//! The vectors are the authority's own `test/recipes/30-test_evp_data/evppkey_ml_kem_*.txt` files,
//! embedded here with `include_str!` so this test compares against the bytes the authority's own
//! `evp_test` driver reads rather than against a second transcription. The three families are all
//! **published** vectors — the keygen and encap KATs from Michael Baentsch's FIPS 203
//! implementation, and the `encapDecap` set generated from NIST's ACVP-Server
//! `ML-KEM-encapDecap-FIPS203/internalProjection.json` (the header of
//! `evppkey_ml_kem_encap_decap.txt` says so). Nothing is typed: every seed, key, entropy,
//! ciphertext and expected output below is parsed out of those files at test time.
//!
//! Three properties are checked, for every variant:
//!
//!   * **The keygen KAT agrees.** A 64-byte `(d, z)` seed goes in through `ossl_ml_kem_set_seed`
//!     and `ossl_ml_kem_genkey`, and both the encoded public key and the encoded private key must
//!     equal the vector's bytes. That closes matrix expansion, the CBD samplers, the NTT and its
//!     inverse, the matrix products and both encoders in one comparison.
//!   * **The encap KAT agrees.** The vector's `Entropy` plus its `EncodedPublicKey` must produce
//!     its `Ciphertext` and its `Output` shared secret, through
//!     `ossl_ml_kem_encap_seed`.
//!   * **The decap KAT agrees.** The vector's `EncodedPrivateKey` and its `Input` ciphertext must
//!     produce its `Output`, through `ossl_ml_kem_decap` — including the implicit-rejection arm,
//!     whose `Output` differs from the encapsulation's when the ciphertext is not the one the
//!     private key's own encapsulation would have produced.
//!
//! A differential court proves two implementations agree; these published vectors are what says
//! the bytes are ML-KEM's (D400's rule).
//!
//! SPDX-License-Identifier: Apache-2.0

#![allow(clippy::panic)]
// a failing assertion's message is this test's whole report
// A record that is missing a field this test needs is this test's own failure mode, and the text
// it carries is the report; `expect` is how the rest of the suite says that.
#![allow(clippy::expect_used)]

use core::ffi::c_int;
use core::ptr;

use crate::context::{OSSL_LIB_CTX_free, OSSL_LIB_CTX_new};

use super::key::{
    ossl_ml_kem_decap, ossl_ml_kem_encap_seed, ossl_ml_kem_encode_private_key,
    ossl_ml_kem_encode_public_key, ossl_ml_kem_genkey, ossl_ml_kem_get_vinfo, ossl_ml_kem_key_free,
    ossl_ml_kem_key_new, ossl_ml_kem_parse_private_key, ossl_ml_kem_parse_public_key,
    ossl_ml_kem_set_seed,
};
use super::{
    MlKemKey, MlKemVinfo, EVP_PKEY_ML_KEM_1024, EVP_PKEY_ML_KEM_512, EVP_PKEY_ML_KEM_768,
    ML_KEM_RANDOM_BYTES, ML_KEM_SEED_BYTES, ML_KEM_SHARED_SECRET_BYTES,
};
use crate::digest::sha3::{
    ossl_sha3_init, ossl_sha3_squeeze, ossl_sha3_update, KeccakCtx, KECCAK_BUF_LEN, XOF_STATE_INIT,
};

/// The authority's nine vector files, three per variant.
///
/// `ossl_rs_authority_vectors` is set by `build.rs` only when all ten authority vector files are
/// present; the packaged crate excludes the authority source tree, so these embedding tests are
/// absent there rather than failing to compile.
#[cfg(ossl_rs_authority_vectors)]
const KEYGEN_FILES: [(&str, &str); 3] = [
    (
        "ML-KEM-512",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_keygen.txt"),
    ),
    (
        "ML-KEM-768",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_keygen.txt"),
    ),
    (
        "ML-KEM-1024",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_keygen.txt"),
    ),
];

#[cfg(ossl_rs_authority_vectors)]
const ENCAP_FILES: [(&str, &str); 3] = [
    (
        "ML-KEM-512",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_encap.txt"),
    ),
    (
        "ML-KEM-768",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_encap.txt"),
    ),
    (
        "ML-KEM-1024",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_encap.txt"),
    ),
];

#[cfg(ossl_rs_authority_vectors)]
const DECAP_FILES: [(&str, &str); 3] = [
    (
        "ML-KEM-512",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_decap.txt"),
    ),
    (
        "ML-KEM-768",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_decap.txt"),
    ),
    (
        "ML-KEM-1024",
        include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_decap.txt"),
    ),
];

/// The ACVP `encapDecap` set, which carries a `Kem` line per record and so needs no per-file split.
#[cfg(ossl_rs_authority_vectors)]
const ACVP_ENCAP_DECAP: &str = include_str!("../../forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt");

/// `ML-KEM-###` -> the crate's `EVP_PKEY_ML_KEM_###` NID.
fn evp_type_of(name: &str) -> Option<c_int> {
    match name.strip_prefix("ML-KEM-")? {
        "512" => Some(EVP_PKEY_ML_KEM_512),
        "768" => Some(EVP_PKEY_ML_KEM_768),
        "1024" => Some(EVP_PKEY_ML_KEM_1024),
        _ => None,
    }
}

/// One `key = value` record of a `30-test_evp_data` file, in file order.
#[cfg(ossl_rs_authority_vectors)]
type Record = Vec<(&'static str, &'static str)>;

/// Every record of one vector file. A record begins at each `Kem = ` or `KeyGen = ` line, which is
/// how the authority's own `evp_test` driver splits them; comments and blank lines are skipped.
#[cfg(ossl_rs_authority_vectors)]
fn records(text: &'static str) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    let mut cur: Record = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if (k == "Kem" || k == "KeyGen") && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.push((k, v));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The first value for `key` in a record, or None.
#[cfg(ossl_rs_authority_vectors)]
fn field<'a>(rec: &'a Record, key: &str) -> Option<&'a str> {
    rec.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// A lowercase-hex string of even length, decoded.
fn hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len().is_multiple_of(2), "even-length hex: {s}");
    (0..b.len() / 2)
        .map(|i| {
            let hi = (b[2 * i] as char).to_digit(16).expect("hex digit");
            let lo = (b[2 * i + 1] as char).to_digit(16).expect("hex digit");
            ((hi << 4) | lo) as u8
        })
        .collect()
}

/// A fresh library context, the way every other unit-level vector test takes one.
fn fresh_libctx() -> *mut core::ffi::c_void {
    let ctx = OSSL_LIB_CTX_new();
    assert!(!ctx.is_null(), "a fresh library context");
    ctx
}

/// The variant's `MlKemVinfo`, asserted present.
fn vinfo_of(evp_type: c_int) -> &'static MlKemVinfo {
    let vinfo = ossl_ml_kem_get_vinfo(evp_type);
    assert!(!vinfo.is_null(), "vinfo for {evp_type}");
    // SAFETY: the static table outlives the test.
    unsafe { &*vinfo }
}

/// **The keygen KAT agrees.** `hexseed` -> `hexpub` and `hexpriv`, for every record.
#[cfg(ossl_rs_authority_vectors)]
#[test]
fn the_keygen_kats_agree_with_every_vector() {
    for (name, text) in KEYGEN_FILES {
        let evp_type = evp_type_of(name).expect("a known variant");
        let vinfo = vinfo_of(evp_type);
        let mut checked = 0;
        for rec in records(text) {
            let Some(seed) = field(&rec, "Ctrl").and_then(|c| c.strip_prefix("hexseed:")) else {
                continue;
            };
            let mut want_pub: Option<Vec<u8>> = None;
            let mut want_prv: Option<Vec<u8>> = None;
            for (k, v) in &rec {
                let _ = k;
                if let Some(hexed) = v.strip_prefix("hexpub:") {
                    want_pub = Some(hex(hexed));
                } else if let Some(hexed) = v.strip_prefix("hexpriv:") {
                    want_prv = Some(hex(hexed));
                }
            }
            let (want_pub, want_prv) = (want_pub.expect("hexpub"), want_prv.expect("hexpriv"));
            let seed = hex(seed);

            let libctx = fresh_libctx();
            // SAFETY: every pointer is this test's own and the lengths come from the vinfo.
            unsafe {
                let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
                assert!(!key.is_null(), "{name}: key creation");
                assert_eq!(
                    ossl_ml_kem_set_seed(seed.as_ptr(), seed.len(), key),
                    key,
                    "{name}: set_seed"
                );
                let mut pubenc = vec![0u8; vinfo.pubkey_bytes];
                assert_eq!(
                    ossl_ml_kem_genkey(pubenc.as_mut_ptr(), pubenc.len(), key),
                    1,
                    "{name}: genkey"
                );
                assert_eq!(pubenc.len(), want_pub.len(), "{name}: public key length");
                assert_eq!(pubenc, want_pub, "{name}: hexpub");

                let mut prvenc = vec![0u8; vinfo.prvkey_bytes];
                assert_eq!(
                    ossl_ml_kem_encode_private_key(prvenc.as_mut_ptr(), prvenc.len(), key),
                    1,
                    "{name}: encode_private_key"
                );
                assert_eq!(prvenc.len(), want_prv.len(), "{name}: private key length");
                assert_eq!(prvenc, want_prv, "{name}: hexpriv");

                ossl_ml_kem_key_free(key);
                OSSL_LIB_CTX_free(libctx);
            }
            checked += 1;
        }
        assert!(checked > 0, "{name}: no keygen records in the vector file");
    }
}

/// **The encap KAT agrees.** `Entropy` + `EncodedPublicKey` -> `Ciphertext` and `Output`.
///
/// The 768 and 1024 files also carry 120 records each whose `Result` is
/// `TEST_PARSE_PUBLIC_KEY_ERROR` — a deliberately invalid `EncodedPublicKey` whose parse must be
/// refused. Those are checked as refusals rather than skipped, because a refusal is the whole of
/// what such a record asserts.
#[cfg(ossl_rs_authority_vectors)]
#[test]
fn the_encapsulation_kats_agree_with_every_vector() {
    for (name, text) in ENCAP_FILES {
        let evp_type = evp_type_of(name).expect("a known variant");
        let vinfo = vinfo_of(evp_type);
        let mut checked = 0;
        let mut refused = 0;
        for rec in records(text) {
            let Some(pubkey) = field(&rec, "EncodedPublicKey") else {
                continue;
            };
            let pubkey = hex(pubkey);
            let expect_refusal = field(&rec, "Result") == Some("TEST_PARSE_PUBLIC_KEY_ERROR");

            let libctx = fresh_libctx();
            // SAFETY: every pointer is this test's own and the lengths come from the vinfo.
            unsafe {
                let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
                assert!(!key.is_null(), "{name}: key creation");
                let parsed = ossl_ml_kem_parse_public_key(pubkey.as_ptr(), pubkey.len(), key);

                if expect_refusal {
                    assert_eq!(parsed, 0, "{name}: an invalid public key must be refused");
                    ossl_ml_kem_key_free(key);
                    OSSL_LIB_CTX_free(libctx);
                    refused += 1;
                    continue;
                }
                assert!(
                    field(&rec, "Result").is_none(),
                    "{name}: unmodelled Result {:?}",
                    field(&rec, "Result")
                );
                assert_eq!(parsed, 1, "{name}: parse_public_key");

                let entropy = hex(field(&rec, "Entropy").expect("Entropy"));
                let want_ctext = hex(field(&rec, "Ciphertext").expect("Ciphertext"));
                let want_out = hex(field(&rec, "Output").expect("Output"));

                let mut ctext = vec![0u8; vinfo.ctext_bytes];
                let mut secret = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
                assert_eq!(
                    ossl_ml_kem_encap_seed(
                        ctext.as_mut_ptr(),
                        ctext.len(),
                        secret.as_mut_ptr(),
                        secret.len(),
                        entropy.as_ptr(),
                        entropy.len(),
                        key,
                    ),
                    1,
                    "{name}: encap_seed"
                );
                assert_eq!(ctext, want_ctext, "{name}: Ciphertext");
                assert_eq!(secret, want_out, "{name}: Output");

                ossl_ml_kem_key_free(key);
                OSSL_LIB_CTX_free(libctx);
            }
            checked += 1;
        }
        assert!(checked > 0, "{name}: no encap records in the vector file");
        if name != "ML-KEM-512" {
            assert_eq!(refused, 120, "{name}: the invalid-public-key records");
        }
    }
}

/// **The decap KAT agrees**, implicit-rejection and refusal records included.
///
/// The 768 and 1024 files also carry 120 `TEST_PARSE_PRIVATE_KEY_ERROR` records (an invalid
/// `EncodedPrivateKey`) and 20 `TEST_DECAPSULATE_ERROR` records (a ciphertext the decapsulator
/// must refuse — the empty `Input` is a zero length against the variant's `ctext_bytes`).
#[cfg(ossl_rs_authority_vectors)]
#[test]
fn the_decapsulation_kats_agree_with_every_vector() {
    for (name, text) in DECAP_FILES {
        let evp_type = evp_type_of(name).expect("a known variant");
        let mut checked = 0;
        let mut refused_parse = 0;
        let mut refused_decap = 0;
        for rec in records(text) {
            let Some(prvkey) = field(&rec, "EncodedPrivateKey") else {
                continue;
            };
            let prvkey = hex(prvkey);
            let result = field(&rec, "Result");
            let input = hex(field(&rec, "Input").unwrap_or(""));

            let libctx = fresh_libctx();
            // SAFETY: every pointer is this test's own and the lengths come from the vector.
            unsafe {
                let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
                assert!(!key.is_null(), "{name}: key creation");
                let parsed = ossl_ml_kem_parse_private_key(prvkey.as_ptr(), prvkey.len(), key);

                let mut secret = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
                match result {
                    Some("TEST_PARSE_PRIVATE_KEY_ERROR") => {
                        assert_eq!(parsed, 0, "{name}: an invalid private key must be refused");
                        refused_parse += 1;
                    }
                    Some("TEST_DECAPSULATE_ERROR") => {
                        assert_eq!(parsed, 1, "{name}: parse_private_key");
                        assert_eq!(
                            ossl_ml_kem_decap(
                                secret.as_mut_ptr(),
                                secret.len(),
                                input.as_ptr(),
                                input.len(),
                                key,
                            ),
                            0,
                            "{name}: an invalid ciphertext must be refused"
                        );
                        refused_decap += 1;
                    }
                    other => {
                        assert!(other.is_none(), "{name}: unmodelled Result {other:?}");
                        assert_eq!(parsed, 1, "{name}: parse_private_key");
                        assert_eq!(
                            ossl_ml_kem_decap(
                                secret.as_mut_ptr(),
                                secret.len(),
                                input.as_ptr(),
                                input.len(),
                                key,
                            ),
                            1,
                            "{name}: decap"
                        );
                        assert_eq!(
                            secret,
                            hex(field(&rec, "Output").expect("Output")),
                            "{name}: Output"
                        );
                        checked += 1;
                    }
                }

                ossl_ml_kem_key_free(key);
                OSSL_LIB_CTX_free(libctx);
            }
        }
        assert!(checked > 0, "{name}: no decap records in the vector file");
        if name != "ML-KEM-512" {
            assert_eq!(
                refused_parse, 120,
                "{name}: the invalid-private-key records"
            );
            assert_eq!(refused_decap, 20, "{name}: the invalid-ciphertext records");
        }
    }
}

/// A self-check on the one primitive the encapsulation's `v` half alone uses.
///
/// `scalar_decode_decompress_add` (`ml_kem.c:1095`) is `ByteDecode_1` + `Decompress_1` + add in
/// one unrolled pass, and it is reached from nowhere else in the unit. The two-step form is
/// written out independently here — `Decompress_1` maps the bit 1 to `(q >> 1) + 1` and the bit 0
/// to 0, which is what `decompress(x, 1)` computes for `x` in {0, 1} — so a disagreement between
/// the two says which of the pair is wrong rather than only that one of them is.
#[test]
fn the_one_shot_decode_and_decompress_agrees_with_the_two_step_path() {
    use super::arith::{decompress, scalar_add, scalar_decode_decompress_add};
    use super::Scalar;

    // A fixed, non-degenerate bit pattern and base scalar, so the comparison is exhaustive over
    // all 256 coefficients rather than over a random sample.
    let mut input = [0u8; 32];
    for (i, b) in input.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(0x5a);
    }
    let mut base = Scalar::ZERO;
    for i in 0..256 {
        base.c[i] = ((i as u16).wrapping_mul(7).wrapping_add(11)) % 3329;
    }

    let mut combined = base;
    // SAFETY: both are live stack scalars and the input is 32 bytes.
    unsafe { scalar_decode_decompress_add(&mut combined, input.as_ptr()) };

    let mut one = Scalar::ZERO;
    for i in 0..256 {
        let bit = (input[i / 8] >> (i % 8)) & 1;
        one.c[i] = decompress(bit as u16, 1);
    }
    let mut two = base;
    // SAFETY: both are live stack scalars.
    unsafe { scalar_add(&mut two, &one) };

    assert_eq!(combined.c, two.c);
}

/// **The ACVP `encapDecap` set agrees**, both arms of every record it carries.
/// The authority's own `evp_test` driver reads this file through its KEM section, where an
/// `Entropy` field makes the record an encapsulation: the produced ciphertext and shared secret
/// are both compared against the file's own bytes (`test/evp_test.c:2390-2401`). The file carries
/// 78 encapsulation records and 30 decapsulation ones.
#[cfg(ossl_rs_authority_vectors)]
#[test]
fn the_acvp_encap_decap_set_agrees() {
    let mut encapped = 0;
    let mut decapped = 0;
    for rec in records(ACVP_ENCAP_DECAP) {
        let Some(kem) = field(&rec, "Kem") else {
            continue;
        };
        let Some(evp_type) = evp_type_of(kem) else {
            continue;
        };
        let vinfo = vinfo_of(evp_type);

        if let Some(entropy) = field(&rec, "Entropy") {
            let pubkey = hex(field(&rec, "EncodedPublicKey").expect("EncodedPublicKey"));
            let want_ctext = hex(field(&rec, "Ciphertext").expect("Ciphertext"));
            let want_secret = hex(field(&rec, "Output").expect("Output"));
            let entropy = hex(entropy);

            let libctx = fresh_libctx();
            // SAFETY: every pointer is this test's own.
            unsafe {
                let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
                assert!(!key.is_null(), "{kem}: key creation");
                assert_eq!(
                    ossl_ml_kem_parse_public_key(pubkey.as_ptr(), pubkey.len(), key),
                    1,
                    "{kem}: parse_public_key"
                );
                let mut ctext = vec![0u8; vinfo.ctext_bytes];
                let mut secret = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
                assert_eq!(
                    ossl_ml_kem_encap_seed(
                        ctext.as_mut_ptr(),
                        ctext.len(),
                        secret.as_mut_ptr(),
                        secret.len(),
                        entropy.as_ptr(),
                        entropy.len(),
                        key,
                    ),
                    1,
                    "{kem}: encap_seed"
                );
                assert_eq!(ctext, want_ctext, "{kem}: Ciphertext");
                assert_eq!(secret, want_secret, "{kem}: Output");
                ossl_ml_kem_key_free(key);
                OSSL_LIB_CTX_free(libctx);
            }
            encapped += 1;
        }

        if let Some(prvkey) = field(&rec, "EncodedPrivateKey") {
            let input = hex(field(&rec, "Input").expect("Input"));
            let want = hex(field(&rec, "Output").expect("Output"));
            let prvkey = hex(prvkey);

            let libctx = fresh_libctx();
            // SAFETY: every pointer is this test's own.
            unsafe {
                let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
                assert!(!key.is_null(), "{kem}: key creation");
                assert_eq!(
                    ossl_ml_kem_parse_private_key(prvkey.as_ptr(), prvkey.len(), key),
                    1,
                    "{kem}: parse_private_key"
                );
                let mut secret = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
                assert_eq!(
                    ossl_ml_kem_decap(
                        secret.as_mut_ptr(),
                        secret.len(),
                        input.as_ptr(),
                        input.len(),
                        key,
                    ),
                    1,
                    "{kem}: decap"
                );
                assert_eq!(secret, want, "{kem}: Output");
                ossl_ml_kem_key_free(key);
                OSSL_LIB_CTX_free(libctx);
            }
            decapped += 1;
        }
    }
    assert!(encapped > 0, "the ACVP file's encapsulation records");
    assert!(decapped > 0, "the ACVP file's decapsulation records");
}

/// **Decapsulation returns the encapsulated secret, or the implicit-rejection secret (PFP-31).**
///
/// This is the direct behavioural check behind the mask repair: the same `decap` that the
/// branch audit disassembles is exercised end to end. For each parameter set it generates a key
/// from a fixed `(d, z)` seed, encapsulates with fixed entropy, and then:
///
/// * decapsulating the **valid** ciphertext returns exactly the encapsulation's shared secret
///   (`kr`);
/// * decapsulating a **malformed** ciphertext of the correct length returns a secret that is
///   *not* the encapsulated one (implicit rejection), is deterministic for that ciphertext, and
///   changes when the ciphertext changes (it is bound to the ciphertext through `kdf(z, ctext)`).
///
/// The malformed case is the one whose comparison result the mask selects on, so a repair that
/// selected the wrong arm would fail here rather than only in the differential court.
#[test]
fn the_decap_returns_the_encapsulated_secret_or_the_implicit_rejection_secret() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let evp_type = evp_type_of(name).expect("a known variant");
        let vinfo = vinfo_of(evp_type);
        let libctx = fresh_libctx();
        // SAFETY: every pointer is this test's own and the lengths come from the vinfo.
        unsafe {
            let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
            assert!(!key.is_null(), "{name}: key creation");

            let mut seed = [0u8; ML_KEM_SEED_BYTES];
            for (i, b) in seed.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(17).wrapping_add(3);
            }
            assert_eq!(
                ossl_ml_kem_set_seed(seed.as_ptr(), seed.len(), key),
                key,
                "{name}: set_seed"
            );
            let mut pubenc = vec![0u8; vinfo.pubkey_bytes];
            assert_eq!(
                ossl_ml_kem_genkey(pubenc.as_mut_ptr(), pubenc.len(), key),
                1,
                "{name}: genkey"
            );

            let mut entropy = [0u8; ML_KEM_RANDOM_BYTES];
            for (i, b) in entropy.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(29).wrapping_add(7);
            }
            let mut ctext = vec![0u8; vinfo.ctext_bytes];
            let mut encapped = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_encap_seed(
                    ctext.as_mut_ptr(),
                    ctext.len(),
                    encapped.as_mut_ptr(),
                    encapped.len(),
                    entropy.as_ptr(),
                    entropy.len(),
                    key,
                ),
                1,
                "{name}: encap_seed"
            );

            let mut got = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_decap(
                    got.as_mut_ptr(),
                    got.len(),
                    ctext.as_ptr(),
                    ctext.len(),
                    key,
                ),
                1,
                "{name}: decap(valid)"
            );
            assert_eq!(
                got, encapped,
                "{name}: a valid ciphertext must return the encapsulated secret"
            );

            // Malformed, same length: one bit flipped in the ciphertext body.
            let mut bad = ctext.clone();
            bad[0] ^= 0x01;
            let mut rej = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_decap(rej.as_mut_ptr(), rej.len(), bad.as_ptr(), bad.len(), key,),
                1,
                "{name}: decap(malformed)"
            );
            assert_ne!(
                rej, encapped,
                "{name}: a malformed ciphertext must not return the encapsulated secret"
            );

            // Deterministic for a given ciphertext, and bound to it.
            let mut rej_again = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_decap(
                    rej_again.as_mut_ptr(),
                    rej_again.len(),
                    bad.as_ptr(),
                    bad.len(),
                    key,
                ),
                1,
                "{name}: decap(malformed) replay"
            );
            assert_eq!(
                rej, rej_again,
                "{name}: the rejection secret is deterministic"
            );

            let mut bad2 = ctext.clone();
            bad2[1] ^= 0x80;
            let mut rej2 = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_decap(
                    rej2.as_mut_ptr(),
                    rej2.len(),
                    bad2.as_ptr(),
                    bad2.len(),
                    key,
                ),
                1,
                "{name}: decap(second malformed)"
            );
            assert_ne!(
                rej, rej2,
                "{name}: the rejection secret is bound to the ciphertext"
            );

            ossl_ml_kem_key_free(key);
            OSSL_LIB_CTX_free(libctx);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MLKEM_IMPLICIT_REJECTION_CT — the functional half of FIPS 203 Algorithm 18's rejection branch.
//
// The independent reference model (`docs/CAMPAIGN-B/REFERENCE-MODEL-MLKEM-KEM.md`) fixes the
// branch as `J(z, c) = SHAKE256(z || c, 32)`, where `dk = dk_pke || ek || H(ek) || z` and `z` is
// the final 32 bytes of the decapsulation key. These tests pin that exact construction on the
// converted implementation. They do **not** establish constant-time behaviour; that claim is
// NOT_RUN here and belongs to the constant-time evidence axis.
// ---------------------------------------------------------------------------------------------

/// A generated key and one valid encapsulation for a parameter set, released on drop.
struct KemFixture {
    key: *mut MlKemKey,
    libctx: *mut core::ffi::c_void,
    ctext: Vec<u8>,
    encapped: Vec<u8>,
    /// `z`, taken from the final `ML_KEM_RANDOM_BYTES` of the encoded decapsulation key.
    z: Vec<u8>,
}

impl Drop for KemFixture {
    fn drop(&mut self) {
        // SAFETY: `key` and `libctx` were created by `kem_fixture` for this value and are released
        // exactly once here; both frees accept the live pointers it returned.
        unsafe {
            ossl_ml_kem_key_free(self.key);
            OSSL_LIB_CTX_free(self.libctx);
        }
    }
}

/// Generate a key from a fixed seed and encapsulate with fixed entropy, returning the material the
/// rejection tests need. The setup mirrors the existing decap test so both agree on the vectors.
fn kem_fixture(name: &str) -> KemFixture {
    let evp_type = evp_type_of(name).expect("a known variant");
    let vinfo = vinfo_of(evp_type);
    let libctx = fresh_libctx();
    // SAFETY: every pointer is this test's own and the lengths come from the vinfo.
    unsafe {
        let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
        assert!(!key.is_null(), "{name}: key creation");

        let mut seed = [0u8; ML_KEM_SEED_BYTES];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        assert_eq!(
            ossl_ml_kem_set_seed(seed.as_ptr(), seed.len(), key),
            key,
            "{name}: set_seed"
        );
        let mut pubenc = vec![0u8; vinfo.pubkey_bytes];
        assert_eq!(
            ossl_ml_kem_genkey(pubenc.as_mut_ptr(), pubenc.len(), key),
            1,
            "{name}: genkey"
        );

        let mut entropy = [0u8; ML_KEM_RANDOM_BYTES];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(7);
        }
        let mut ctext = vec![0u8; vinfo.ctext_bytes];
        let mut encapped = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
        assert_eq!(
            ossl_ml_kem_encap_seed(
                ctext.as_mut_ptr(),
                ctext.len(),
                encapped.as_mut_ptr(),
                encapped.len(),
                entropy.as_ptr(),
                entropy.len(),
                key,
            ),
            1,
            "{name}: encap_seed"
        );

        let mut dk = vec![0u8; vinfo.prvkey_bytes];
        assert_eq!(
            ossl_ml_kem_encode_private_key(dk.as_mut_ptr(), dk.len(), key),
            1,
            "{name}: encode_private_key"
        );
        // FIPS 203: `dk = dk_pke || ek || H(ek) || z`, so `z` is the trailing 32 bytes.
        let z = dk[dk.len() - ML_KEM_RANDOM_BYTES..].to_vec();

        KemFixture {
            key,
            libctx,
            ctext,
            encapped,
            z,
        }
    }
}

/// SHAKE256(input, 32), computed through the crate's own Keccak sponge rather than the EVP `kdf`
/// path the implementation uses, so the assertion is not a restatement of `kdf`.
fn shake256_32(input: &[u8]) -> [u8; ML_KEM_SHARED_SECRET_BYTES] {
    // SHAKE256: capacity 512 bits => bit length 256, rate `(1600 - 512) / 8 = 136`, pad `0x1f`.
    const SHAKE_PAD: u8 = 0x1f;
    const SHAKE256_BITLEN: usize = 256;

    let mut ctx = KeccakCtx {
        a: [0u64; 25],
        buf: [0u8; KECCAK_BUF_LEN],
        block_size: 0,
        md_size: 0,
        bufsz: 0,
        pad: 0,
        xof_state: XOF_STATE_INIT,
    };
    let mut out = [0u8; ML_KEM_SHARED_SECRET_BYTES];
    // SAFETY: `ctx` is a live, fully initialised `KeccakCtx` this function owns; `input` is
    // readable for its length; `out` is writable for `out.len()` bytes. The three calls use the
    // established SHAKE256 parameters on a fresh context and consume it in order.
    unsafe {
        assert_eq!(
            ossl_sha3_init(&mut ctx, SHAKE_PAD, SHAKE256_BITLEN),
            1,
            "SHAKE256 init"
        );
        assert_eq!(
            ossl_sha3_update(&mut ctx, input.as_ptr(), input.len()),
            1,
            "SHAKE256 update"
        );
        assert_eq!(
            ossl_sha3_squeeze(&mut ctx, out.as_mut_ptr(), out.len()),
            1,
            "SHAKE256 squeeze"
        );
    }
    out
}

/// `J(z, c)` — FIPS 203 equation (4.4).
fn j_of_z_and_c(z: &[u8], ctext: &[u8]) -> [u8; ML_KEM_SHARED_SECRET_BYTES] {
    let mut input = Vec::with_capacity(z.len() + ctext.len());
    input.extend_from_slice(z);
    input.extend_from_slice(ctext);
    shake256_32(&input)
}

/// Decapsulate `ctext` with `key`, returning `(return code, secret)`.
fn decap(key: *const MlKemKey, ctext: &[u8]) -> (c_int, Vec<u8>) {
    let mut secret = vec![0u8; ML_KEM_SHARED_SECRET_BYTES];
    // SAFETY: `key` is live (owned by the caller's fixture), `ctext` is readable for its length,
    // and `secret` is writable for `ML_KEM_SHARED_SECRET_BYTES`. A wrong `ctext` length is a
    // deliberate refusal case and still leaves `secret` writable for the API's random fill.
    let rc = unsafe {
        ossl_ml_kem_decap(
            secret.as_mut_ptr(),
            secret.len(),
            ctext.as_ptr(),
            ctext.len(),
            key,
        )
    };
    (rc, secret)
}

/// **The rejection secret is exactly `J(z, c)` (FIPS 203 Algorithm 18, implicit rejection).**
///
/// Tamper one byte of a valid ciphertext, decapsulate it, and assert the result is *successful*
/// (implicit rejection is not an API failure), 32 bytes, different from the true shared secret,
/// and byte-equal to `SHAKE256(z || c, 32)` with `z` taken from the FIPS 203 decapsulation-key
/// layout. That pins the rejection branch to the independent reference model's construction.
#[test]
fn implicit_rejection_returns_j_of_z_and_c() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let f = kem_fixture(name);
        let mut tampered = f.ctext.clone();
        tampered[0] ^= 0x01;

        let (rc, got) = decap(f.key, &tampered);
        assert_eq!(
            rc, 1,
            "{name}: implicit rejection must return success, not an API error"
        );
        assert_eq!(
            got.len(),
            ML_KEM_SHARED_SECRET_BYTES,
            "{name}: the rejection secret is 32 bytes"
        );
        assert_ne!(
            got, f.encapped,
            "{name}: the rejection secret must differ from the true shared secret"
        );
        let expected = j_of_z_and_c(&f.z, &tampered);
        assert_eq!(
            got.as_slice(),
            expected.as_slice(),
            "{name}: rejection secret must equal SHAKE256(z || tampered_c, 32) = J(z, c)"
        );
    }
}

/// **The rejection secret is deterministic for a ciphertext and bound to it.**
///
/// Two different tampered ciphertexts must produce two different secrets, and each must be stable
/// on recomputation and equal to its own `J(z, c)`.
#[test]
fn implicit_rejection_is_deterministic_and_input_bound() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let f = kem_fixture(name);
        let mut bad1 = f.ctext.clone();
        bad1[0] ^= 0x01;
        let mut bad2 = f.ctext.clone();
        bad2[1] ^= 0x80;

        let (rc1, got1) = decap(f.key, &bad1);
        let (rc1_replay, got1_replay) = decap(f.key, &bad1);
        let (rc2, got2) = decap(f.key, &bad2);
        assert_eq!(
            (rc1, rc1_replay, rc2),
            (1, 1, 1),
            "{name}: each rejection must return success"
        );
        assert_eq!(
            got1, got1_replay,
            "{name}: the rejection secret must be deterministic"
        );
        assert_ne!(
            got1, got2,
            "{name}: different ciphertexts must yield different rejection secrets"
        );
        assert_ne!(
            got1, f.encapped,
            "{name}: first rejection is not the true shared secret"
        );
        assert_ne!(
            got2, f.encapped,
            "{name}: second rejection is not the true shared secret"
        );
        let expected1 = j_of_z_and_c(&f.z, &bad1);
        let expected2 = j_of_z_and_c(&f.z, &bad2);
        assert_eq!(
            got1.as_slice(),
            expected1.as_slice(),
            "{name}: first rejection must equal J(z, c1)"
        );
        assert_eq!(
            got2.as_slice(),
            expected2.as_slice(),
            "{name}: second rejection must equal J(z, c2)"
        );
    }
}

/// **A valid ciphertext still round-trips.** This guards the tamper tests from accidentally passing
/// by accepting everything: `decaps(encaps)` must return the encapsulated shared secret.
#[test]
fn valid_roundtrip_unchanged() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let f = kem_fixture(name);
        let (rc, got) = decap(f.key, &f.ctext);
        assert_eq!(rc, 1, "{name}: decaps(encaps) must succeed");
        assert_eq!(
            got, f.encapped,
            "{name}: decaps(encaps) must return the encapsulated shared secret"
        );
    }
}

/// The independent Python reference model's deterministic ML-KEM-512 vector, embedded at compile
/// time. `forensics/reference/mlkem_kem_ref.py` generated every byte below from fixed coins; the
/// file also records the exact invocation. This is the Rust↔model link that
/// `docs/CAMPAIGN-B/REFINEMENT-CHAIN.md` records as NOT_RUN: an *external* implementation's
/// ciphertext decapsulated by the converted crate.
const REFERENCE_VECTOR: &str = include_str!("testdata/mlkem-reference-vector.json");

/// The independent Python reference model's deterministic ML-KEM-768 vector, generated by
/// `evidence/build-window-2026-12-02/mlkem-vectors-gen.py` from fixed `(d, z, m)` and packaged
/// under `src/` so the Rust↔model link does not depend on the evidence tree.
const REFERENCE_VECTOR_768: &str = include_str!("testdata/mlkem-reference-vector-768.json");

/// The independent Python reference model's deterministic ML-KEM-1024 vector, generated by the
/// same script from fixed `(d, z, m)` and packaged under `src/`.
const REFERENCE_VECTOR_1024: &str = include_str!("testdata/mlkem-reference-vector-1024.json");

/// The hex value of a top-level `"name": "<hex>"` field in the embedded reference vector.
/// The vector is our own generator's output, so a missing field is a test-setup failure.
fn reference_field_of(vector: &str, name: &str) -> Vec<u8> {
    let needle = std::format!("\"{name}\": \"");
    let start = vector
        .find(&needle)
        .unwrap_or_else(|| std::panic!("reference vector has no field {name}"))
        + needle.len();
    let rest = &vector[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| std::panic!("reference vector field {name} is unterminated"));
    hex(&rest[..end])
}

/// The ML-KEM-512 reference vector's named hex field.
fn reference_field(name: &str) -> Vec<u8> {
    reference_field_of(REFERENCE_VECTOR, name)
}

/// **Rust decapsulation reproduces the independent reference model's shared secret.**
///
/// The vector in `src/ml_kem/testdata/mlkem-reference-vector.json` is produced by the
/// Python specification model (`forensics/reference/mlkem_kem_ref.py`) from fixed `(d, z)` and a
/// fixed encapsulation message `m`. This test imports that *external* material through the crate's
/// public parsers and never regenerates it:
///
/// * the reference `ek` bytes go through `ossl_ml_kem_parse_public_key`, and re-encoding the
///   imported key with `ossl_ml_kem_encode_public_key` must return the same bytes (the decoder
///   accepts the external key, not merely a key it produced itself);
/// * the reference `dk` bytes go through `ossl_ml_kem_parse_private_key`, and
///   `ossl_ml_kem_decap` on the reference ciphertext `c` must return the reference `K`
///   byte-for-byte;
/// * `ossl_ml_kem_decap` on the reference tampered ciphertext `c'` must return the reference
///   `J(z || c')` byte-for-byte, so implicit rejection is checked against the external model's
///   branch rather than against the crate's own `kdf`.
#[test]
fn decaps_matches_reference_vector() {
    let ek = reference_field("ek_hex");
    let dk = reference_field("dk_hex");
    let ctext = reference_field("ciphertext_hex");
    let expected_k = reference_field("shared_secret_hex");
    let tampered = reference_field("tampered_ciphertext_hex");
    let expected_j = reference_field("rejection_secret_hex");

    let vinfo = vinfo_of(EVP_PKEY_ML_KEM_512);
    assert_eq!(ek.len(), vinfo.pubkey_bytes, "reference ek length");
    assert_eq!(dk.len(), vinfo.prvkey_bytes, "reference dk length");
    assert_eq!(
        ctext.len(),
        vinfo.ctext_bytes,
        "reference ciphertext length"
    );
    assert_eq!(
        tampered.len(),
        vinfo.ctext_bytes,
        "reference tampered length"
    );
    assert_eq!(expected_k.len(), ML_KEM_SHARED_SECRET_BYTES);
    assert_eq!(expected_j.len(), ML_KEM_SHARED_SECRET_BYTES);

    let libctx = fresh_libctx();
    // SAFETY: every pointer below is this test's own; the reference buffers are readable for their
    // lengths (checked above) and the crate objects are live between creation and free.
    unsafe {
        // Import the external encapsulation key and prove the parser round-trips it.
        let pubkey = ossl_ml_kem_key_new(libctx, ptr::null(), EVP_PKEY_ML_KEM_512);
        assert!(!pubkey.is_null(), "public-key object");
        assert_eq!(
            ossl_ml_kem_parse_public_key(ek.as_ptr(), ek.len(), pubkey),
            1,
            "the reference ek must parse"
        );
        let mut reencoded = vec![0u8; vinfo.pubkey_bytes];
        assert_eq!(
            ossl_ml_kem_encode_public_key(reencoded.as_mut_ptr(), reencoded.len(), pubkey),
            1,
            "the imported ek must re-encode"
        );
        assert_eq!(
            reencoded, ek,
            "the imported reference ek must re-encode to the same bytes"
        );
        ossl_ml_kem_key_free(pubkey);

        // Import the external decapsulation key and decapsulate the external ciphertexts.
        let key = ossl_ml_kem_key_new(libctx, ptr::null(), EVP_PKEY_ML_KEM_512);
        assert!(!key.is_null(), "private-key object");
        assert_eq!(
            ossl_ml_kem_parse_private_key(dk.as_ptr(), dk.len(), key),
            1,
            "the reference dk must parse"
        );

        let (rc, got) = decap(key, &ctext);
        assert_eq!(rc, 1, "decaps of the reference ciphertext must succeed");
        assert_eq!(
            got, expected_k,
            "Rust decaps must reproduce the reference model's shared secret K"
        );

        let (rc_j, got_j) = decap(key, &tampered);
        assert_eq!(rc_j, 1, "implicit rejection still returns success");
        assert_eq!(
            got_j, expected_j,
            "Rust decaps must reproduce the reference model's J(z || c') for the tampered vector"
        );

        ossl_ml_kem_key_free(key);
        OSSL_LIB_CTX_free(libctx);
    }
}

/// The shared body of the cross-language reference-vector tests: import the external key material
/// through the crate's public parsers, re-encode the public key, then assert both the valid and the
/// tampered reference ciphertexts decapsulate to the reference model's bytes.
fn assert_reference_decaps_matches(vector: &str, evp_type: c_int, label: &str) {
    let ek = reference_field_of(vector, "ek_hex");
    let dk = reference_field_of(vector, "dk_hex");
    let ctext = reference_field_of(vector, "ciphertext_hex");
    let expected_k = reference_field_of(vector, "shared_secret_hex");
    let tampered = reference_field_of(vector, "tampered_ciphertext_hex");
    let expected_j = reference_field_of(vector, "rejection_secret_hex");

    let vinfo = vinfo_of(evp_type);
    assert_eq!(ek.len(), vinfo.pubkey_bytes, "{label} reference ek length");
    assert_eq!(dk.len(), vinfo.prvkey_bytes, "{label} reference dk length");
    assert_eq!(
        ctext.len(),
        vinfo.ctext_bytes,
        "{label} reference ciphertext length"
    );
    assert_eq!(
        tampered.len(),
        vinfo.ctext_bytes,
        "{label} reference tampered length"
    );
    assert_eq!(expected_k.len(), ML_KEM_SHARED_SECRET_BYTES);
    assert_eq!(expected_j.len(), ML_KEM_SHARED_SECRET_BYTES);
    assert_ne!(
        tampered, ctext,
        "{label}: the tampered ciphertext must differ from the reference ciphertext"
    );

    let libctx = fresh_libctx();
    // SAFETY: every pointer below is this test's own; the reference buffers are readable for their
    // lengths (checked above) and the crate objects are live between creation and free.
    unsafe {
        let pubkey = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
        assert!(!pubkey.is_null(), "{label} public-key object");
        assert_eq!(
            ossl_ml_kem_parse_public_key(ek.as_ptr(), ek.len(), pubkey),
            1,
            "{label}: the reference ek must parse"
        );
        let mut reencoded = vec![0u8; vinfo.pubkey_bytes];
        assert_eq!(
            ossl_ml_kem_encode_public_key(reencoded.as_mut_ptr(), reencoded.len(), pubkey),
            1,
            "{label}: the imported ek must re-encode"
        );
        assert_eq!(
            reencoded, ek,
            "{label}: the imported reference ek must re-encode to the same bytes"
        );
        ossl_ml_kem_key_free(pubkey);

        let key = ossl_ml_kem_key_new(libctx, ptr::null(), evp_type);
        assert!(!key.is_null(), "{label} private-key object");
        assert_eq!(
            ossl_ml_kem_parse_private_key(dk.as_ptr(), dk.len(), key),
            1,
            "{label}: the reference dk must parse"
        );

        let (rc, got) = decap(key, &ctext);
        assert_eq!(
            rc, 1,
            "{label}: decaps of the reference ciphertext must succeed"
        );
        assert_eq!(
            got, expected_k,
            "{label}: Rust decaps must reproduce the reference model's shared secret K"
        );

        let (rc_j, got_j) = decap(key, &tampered);
        assert_eq!(rc_j, 1, "{label}: implicit rejection still returns success");
        assert_eq!(
            got_j, expected_j,
            "{label}: Rust decaps must reproduce the reference model's J(z || c') for the tampered vector"
        );

        ossl_ml_kem_key_free(key);
        OSSL_LIB_CTX_free(libctx);
    }
}

/// **Rust ML-KEM-768 decapsulation reproduces the independent reference model.**
///
/// The vector in `src/ml_kem/testdata/mlkem-reference-vector-768.json` is produced by the Python
/// specification model from fixed `(d, z, m)`; the test imports that external material through
/// `ossl_ml_kem_parse_public_key` / `ossl_ml_kem_parse_private_key` and asserts the valid `K` and
/// the tampered `J(z || c')` byte-for-byte.
#[test]
fn decaps_matches_reference_vector_768() {
    assert_reference_decaps_matches(REFERENCE_VECTOR_768, EVP_PKEY_ML_KEM_768, "ML-KEM-768");
}

/// **Rust ML-KEM-1024 decapsulation reproduces the independent reference model.**
///
/// The vector in `src/ml_kem/testdata/mlkem-reference-vector-1024.json` is produced by the Python
/// specification model from fixed `(d, z, m)`; the test imports that external material through
/// `ossl_ml_kem_parse_public_key` / `ossl_ml_kem_parse_private_key` and asserts the valid `K` and
/// the tampered `J(z || c')` byte-for-byte.
#[test]
fn decaps_matches_reference_vector_1024() {
    assert_reference_decaps_matches(REFERENCE_VECTOR_1024, EVP_PKEY_ML_KEM_1024, "ML-KEM-1024");
}

/// **A ciphertext of the wrong length is an API misuse error, not implicit rejection.**
///
/// This leaves the length-check semantics untouched and distinguishes a malformed *length*
/// (refused with `0`) from a well-formed-length ciphertext that is cryptographically wrong
/// (accepted, with the `J(z, c)` rejection secret).
#[test]
fn wrong_length_rejected() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let f = kem_fixture(name);
        let truncated = &f.ctext[..f.ctext.len() - 1];
        let mut overlong = f.ctext.clone();
        overlong.push(0);

        for (label, candidate) in [("truncated", truncated), ("overlong", overlong.as_slice())] {
            let (rc, _secret) = decap(f.key, candidate);
            assert_eq!(
                rc, 0,
                "{name}: a {label} ciphertext is a length misuse and must be refused with 0"
            );
        }
    }
}
