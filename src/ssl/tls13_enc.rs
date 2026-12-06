//! Phase 17.2c — `ssl/tls13_enc.c` and the record-protection half of `ssl/t1_enc.c`: the
//! reduced TLS 1.3 key schedule.
//!
//! 17.2a landed the client's `ClientHello` and 17.2b the server's `ServerHello`, both over a
//! plaintext record write/read. Neither side could produce a handshake traffic key, so the server
//! stopped at `TLS_ST_SW_ENCRYPTED_EXTENSIONS` and the client at `TLS_ST_CR_SRVR_HELLO`. This
//! module lands the key schedule the authority's `ssl/tls13_enc.c` owns, reduced to the one path a
//! fresh, non-resuming, non-HelloRetryRequest `TLS_method` flight takes:
//!
//! * **HKDF.** [`hkdf_extract`] is `HKDF-Extract` (`hkdf.c:1044`); [`hkdf_expand`] is
//!   `HKDF-Expand` (`hkdf.c:1104`); [`hkdf_expand_label`] builds the authority's `HkdfLabel`
//!   (`prov_tls13_hkdf_expand`, `hkdf.c:1212`) and runs the expand. The provider's
//!   `EVP_KDF`-based `tls13_hkdf_expand_ex` (`tls13_enc.c:33`) is the same operation; the reduced
//!   form calls HMAC directly through the crate's `HMAC` (`crypto/hmac/hmac.c`).
//! * **Secrets.** [`tls13_generate_secret`] is `tls13_generate_secret` (`tls13_enc.c:164`) —
//!   `Derive-Secret(prevsecret, "derived", Hash(""))` then `HKDF-Extract` — and the early/
//!   handshake/master wrappers are `tls13_generate_secret`'s three callers (`ssl_gensecret`,
//!   `s3_lib.c:5448`; `tls13_generate_handshake_secret`, `tls13_enc.c:231`;
//!   `tls13_generate_master_secret`, `tls13_enc.c:246`).
//! * **Traffic secrets and keys.** [`tls13_derive_handshake_traffic`] and
//!   [`tls13_derive_application_traffic`] are the `"c hs traffic"`/`"s hs traffic"` and
//!   `"c ap traffic"`/`"s ap traffic"` arms of `tls13_change_cipher_state` (`tls13_enc.c:608-661`),
//!   and [`tls13_change_cipher_state`] installs the derived key/IV (`derive_secret_key_and_iv`,
//!   `tls13_enc.c:348`; `tls13_derive_key`/`tls13_derive_iv`, `tls13_enc.c:122/137`).
//! * **Finished.** [`tls13_finished_mac`] is `tls13_final_finish_mac` (`tls13_enc.c:267`): the
//!   `"finished"` key over the transcript hash, `HMAC`ed.
//! * **Records.** [`tls13_encrypt_record`]/[`tls13_decrypt_record`] are the AEAD half of
//!   `tls13_enc`/`tls13_dec` (`ssl/record/methods/tls13_meth.c`): `type || version || length`
//!   here is the authority's AEAD AAD, and the inner content type is the trailing non-zero byte of
//!   the plaintext.
//!
//! ## Named boundaries (recorded, not fabricated)
//!
//! * **The cipher is the reduced three-suite TLS1.3 table.** [`cipher_for_id`] names the
//!   `AES-128-GCM`/`AES-256-GCM`/`ChaCha20-Poly1305` rows and the SHA256/SHA384 hash each selects
//!   (`ssl_cipher_get_evp`, `t1_enc.c`); the CCM suites, the NULL cipher and the legacy MAC path
//!   are not built.
//! * **The transcript is buffered, then replayed.** The authority holds unhashed records in
//!   `s3.handshake_buffer` and calls `ssl3_digest_cached_records` (`s3_enc.c`) once the cipher is
//!   known; the reduced schedule buffers on the connection ([`transcript_update`]) and replays on
//!   [`tls13_init_transcript`], which is the same observable over the one small flight.
//! * **PSK, early data, HelloRetryRequest, key update and the exporter/resumption masters are not
//!   derived.** No connection in the probe resumes or sends early data; `ssl_update_key`,
//!   `tls13_update_key` (`tls13_enc.c:771`) and the `res master`/`exp master` arms are named here
//!   rather than built.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr;

use crate::crypto_abi::EVP_PKEY_new_raw_public_key_ex;
use crate::crypto_abi::{
    EVP_CIPHER_CTX_ctrl, EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_new, EVP_DecryptFinal_ex,
    EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_EncryptFinal_ex, EVP_EncryptInit_ex,
    EVP_EncryptUpdate,
};
use crate::crypto_abi::{
    EVP_CIPHER_fetch, EVP_CIPHER_free, EVP_CIPHER_get_iv_length, EVP_CIPHER_get_key_length,
};
use crate::crypto_abi::{
    EVP_DigestFinal_ex, EVP_DigestInit_ex, EVP_DigestUpdate, EVP_MD_CTX_copy_ex, EVP_MD_CTX_free,
    EVP_MD_CTX_new, EVP_MD_get_size,
};
use crate::crypto_abi::{
    EVP_KDF_CTX_free, EVP_KDF_CTX_new, EVP_KDF_derive, EVP_KDF_fetch, EVP_KDF_free,
    OSSL_PARAM_construct_end, OSSL_PARAM_construct_octet_string, OSSL_PARAM_construct_utf8_string,
};
use crate::crypto_abi::{
    EVP_MAC_CTX_free, EVP_MAC_CTX_new, EVP_MAC_fetch, EVP_MAC_final, EVP_MAC_free, EVP_MAC_init,
    EVP_MAC_update,
};
use crate::crypto_abi::{EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_from_pkey};
use crate::crypto_abi::{EVP_PKEY_derive, EVP_PKEY_derive_init, EVP_PKEY_derive_set_peer};
use crate::crypto_abi::{EVP_sha256, EVP_sha384};
use crate::evp_leaf::EvpPkey;
use crate::evp_leaf::{EvpMd, OsslParam};
#[cfg(test)]
use crate::mac::hmac::HMAC;
use crate::mem_coords::SeamFile;
use crate::owned_leaf::OwnedBuf;
use crate::owned_leaf::SecretArray;
use crate::ssl::ssl_lib::{Ssl, TLS13_HS_BUF_LEN};

// --- `ssl3.h` change-cipher-state selectors ------------------------------------------------
/// `SSL3_CC_READ` — `ssl3.h:342`.
pub(crate) const SSL3_CC_READ: c_int = 0x001;
/// `SSL3_CC_WRITE` — `ssl3.h:343`.
pub(crate) const SSL3_CC_WRITE: c_int = 0x002;
/// `SSL3_CC_CLIENT` — `ssl3.h:344`.
pub(crate) const SSL3_CC_CLIENT: c_int = 0x010;
/// `SSL3_CC_SERVER` — `ssl3.h:345`.
pub(crate) const SSL3_CC_SERVER: c_int = 0x020;
/// `SSL3_CC_HANDSHAKE` — `ssl3.h:347`.
pub(crate) const SSL3_CC_HANDSHAKE: c_int = 0x080;
/// `SSL3_CC_APPLICATION` — `ssl3.h:348`.
pub(crate) const SSL3_CC_APPLICATION: c_int = 0x100;
/// `SSL3_CHANGE_CIPHER_CLIENT_WRITE` — `ssl3.h:349`.
pub(crate) const SSL3_CHANGE_CIPHER_CLIENT_WRITE: c_int = SSL3_CC_CLIENT | SSL3_CC_WRITE;
/// `SSL3_CHANGE_CIPHER_SERVER_READ` — `ssl3.h:350`.
pub(crate) const SSL3_CHANGE_CIPHER_SERVER_READ: c_int = SSL3_CC_SERVER | SSL3_CC_READ;
/// `SSL3_CHANGE_CIPHER_CLIENT_READ` — `ssl3.h:351`.
pub(crate) const SSL3_CHANGE_CIPHER_CLIENT_READ: c_int = SSL3_CC_CLIENT | SSL3_CC_READ;
/// `SSL3_CHANGE_CIPHER_SERVER_WRITE` — `ssl3.h:352`.
pub(crate) const SSL3_CHANGE_CIPHER_SERVER_WRITE: c_int = SSL3_CC_SERVER | SSL3_CC_WRITE;

/// `TLS1_2_VERSION` — `ssl3.h`. TLS 1.3 protected records carry `0x0303` as `legacy_record_version`
/// (`rec_layer_s3.c`: *"The record version for TLS1.3 is always TLS1.2"*; RFC 8446 §5.1).
const TLS1_2_VERSION: c_int = 0x0303;
/// `SSL3_RT_APPLICATION_DATA` — `ssl3.h` (23): the outer type of every TLS1.3 protected record.
const SSL3_RT_APPLICATION_DATA: u8 = 23;
/// `EVP_CTRL_AEAD_SET_IVLEN` — `evp.h:388`.
const EVP_CTRL_AEAD_SET_IVLEN: c_int = 0x9;
/// `EVP_CTRL_AEAD_GET_TAG` — `evp.h:389`.
const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
/// `EVP_CTRL_AEAD_SET_TAG` — `evp.h:390`.
const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;
/// The three-suite reduced cipher record: `(name, key_len, iv_len, tag_len, md_kind)`.
///
/// `md_kind` is 0 for SHA256 and 1 for SHA384, the mapping `ssl_cipher_get_evp` (`t1_enc.c`) makes
/// from `SSL_CIPHER.algorithm2`.
fn cipher_for_id(id: u16) -> Option<(&'static [u8], usize, usize, usize, c_int)> {
    match id {
        0x1301 => Some((b"AES-128-GCM\0", 16, 12, 16, 0)),
        0x1302 => Some((b"AES-256-GCM\0", 32, 12, 16, 1)),
        0x1303 => Some((b"ChaCha20-Poly1305\0", 32, 12, 16, 0)),
        _ => None,
    }
}

/// `const EVP_MD *ssl_handshake_md(SSL_CONNECTION *s)` — the reduced md selector.
fn handshake_md(s: *const Ssl) -> *const EvpMd {
    // SAFETY: the caller passes a live connection.
    if unsafe { (*s).hs_md_kind } == 1 {
        EVP_sha384()
    } else {
        EVP_sha256()
    }
}

/// The largest digest the reduced schedule accepts (`EVP_MAX_MD_SIZE`).
const HASH_MAX: usize = crate::ssl::ssl_lib::EVP_MAX_MD_SIZE;
/// The largest `HkdfLabel` RFC 8446 §7.1 can encode: a two-byte output length, a
/// one-byte `"tls13 " || label` length (at most 255), and a one-byte context length
/// (at most 255) followed by that context.
#[cfg(test)]
const HKDF_LABEL_MAX: usize = 2 + 1 + u8::MAX as usize + 1 + u8::MAX as usize;
/// The largest `HKDF-Expand` HMAC input: `T(i-1) | info | i` (direct reference).
#[cfg(test)]
const HKDF_EXPAND_INPUT_MAX: usize = HASH_MAX + HKDF_LABEL_MAX + 1;

// Test-only view of the shared stack wipe: `(drops, drops that held a non-zero
// byte)`. Thread-local, because the test harness runs one test per thread; a
// failure-path test can therefore attribute the events to itself.
#[cfg(test)]
fn cleanse_events() -> (usize, usize) {
    let events = crate::owned_leaf::secret::cleanse_hooks::events();
    let non_zero = events.iter().filter(|e| e.nonzero_before > 0).count();
    (events.len(), non_zero)
}

/// Bounds-checked writer for the `HkdfLabel` fields; the analogue of the
/// authority's `WPACKET` calls, without an unsafe byte store or a raw pointer.
#[cfg(test)]
struct LabelWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

#[cfg(test)]
impl<'a> LabelWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn written(&self) -> usize {
        self.pos
    }

    fn put_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            return false;
        };
        let Some(dst) = self.buf.get_mut(self.pos..end) else {
            return false;
        };
        dst.copy_from_slice(bytes);
        self.pos = end;
        true
    }

    fn put_u8(&mut self, value: u8) -> bool {
        self.put_bytes(&[value])
    }

    fn put_u16(&mut self, value: u16) -> bool {
        self.put_bytes(&value.to_be_bytes())
    }
}

/// Encodes RFC 8446 §7.1's `HkdfLabel` into `info` and returns its length.
///
/// Every length is range-checked before a write and every write is a
/// bounds-checked slice copy, so a label or context that cannot be expressed in
/// its field is refused instead of truncating or overrunning the buffer. The
/// limits match `tls13_hkdf_expand_ex`'s `TLS13_MAX_LABEL_LEN` and the
/// provider's `WPACKET_*_u8`/`u16` framing.
#[cfg(test)]
fn encode_hkdf_label(
    out_len: usize,
    label: &[u8],
    context: &[u8],
    info: &mut [u8; HKDF_LABEL_MAX],
) -> Option<usize> {
    // ASCII "tls13 ", the authority's `label_prefix` (`tls13_enc.c:23`).
    const PREFIX: &[u8] = b"tls13 ";
    let full = PREFIX.len().checked_add(label.len())?;
    let out_len = u16::try_from(out_len).ok()?;
    let full = u8::try_from(full).ok()?;
    let context_len = u8::try_from(context.len()).ok()?;
    let mut w = LabelWriter::new(info);
    let ok = w.put_u16(out_len)
        && w.put_u8(full)
        && w.put_bytes(PREFIX)
        && w.put_bytes(label)
        && w.put_u8(context_len)
        && w.put_bytes(context);
    ok.then(|| w.written())
}

/// Map the live handshake digest method to the provider's digest name.
///
/// TLS 1.3 selects only SHA-256 or SHA-384 ([`handshake_md`]); any other method is
/// refused rather than silently mapped to a different digest.
fn hkdf_digest_name(md: *const EvpMd) -> Option<&'static core::ffi::CStr> {
    let (sha256, sha384) = (EVP_sha256(), EVP_sha384());
    if md == sha384 {
        Some(c"SHA384")
    } else if md == sha256 {
        Some(c"SHA256")
    } else {
        None
    }
}

/// One-shot `HMAC` through the provider `EVP_MAC` `"HMAC"` implementation.
///
/// The finished/binder sites (`COMPUTE-ROUTING-PLAN.md` sites 8–9) compute
/// `HMAC(key = finished_key, data = transcript_hash)`; `md` selects the digest.
/// The provider copies the key into its own context and cleanses that copy with
/// `CRYPTO_clear_free` on free (`provider/mac.rs` `hmac_free`), so routing adds
/// no uncleansed key storage; the caller's `SecretArray` is still cleansed. The
/// fetched method and the context are freed on every path.
///
/// # Safety
/// `md` is live; `out` does not overlap `key` or `data`.
unsafe fn evp_hmac(md: *const EvpMd, key: &[u8], data: &[u8], out: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX || out.len() < hash_len {
        return 0;
    }
    let Some(name) = hkdf_digest_name(md) else {
        return 0;
    };
    // The direct `HMAC` writes exactly `hash_len` bytes; ask the provider for that.
    let out = &mut out[..hash_len];
    // SAFETY: NULL libctx/properties select the default library context and properties.
    let mac = unsafe { EVP_MAC_fetch(ptr::null_mut(), c"HMAC".as_ptr(), ptr::null()) };
    if mac.is_null() {
        return 0;
    }
    // SAFETY: `mac` is live; the new context holds its own reference.
    let ctx = unsafe { EVP_MAC_CTX_new(mac) };
    if ctx.is_null() {
        // SAFETY: `mac` is owned here and not freed again.
        unsafe { EVP_MAC_free(mac) };
        return 0;
    }
    let mut params: [OsslParam; 2] = [
        // SAFETY: `OSSL_PARAM_construct_end` only writes a terminator descriptor.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
    ];
    // SAFETY: `name` is a static NUL-terminated string; `key`/`data` stay live across the calls
    // below; the constructor only writes a descriptor.
    unsafe {
        params[0] =
            OSSL_PARAM_construct_utf8_string(c"digest".as_ptr(), name.as_ptr().cast_mut(), 0);
    }
    let mut outl: usize = 0;
    // SAFETY: `ctx` is live; `key`/`data` are the caller's slices; `params` is an
    // `OSSL_PARAM_END`-terminated array of live descriptors; `out` is writable for `out.len()`.
    let r = unsafe {
        let mut r = EVP_MAC_init(ctx, key.as_ptr(), key.len(), params.as_ptr());
        if r > 0 && !data.is_empty() {
            r = EVP_MAC_update(ctx, data.as_ptr(), data.len());
        }
        if r > 0 {
            r = EVP_MAC_final(ctx, out.as_mut_ptr(), &mut outl, out.len());
        }
        r
    };
    // SAFETY: `ctx` and `mac` are owned here and not freed again.
    unsafe {
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(mac);
    }
    if r <= 0 {
        return 0;
    }
    // HMAC's output is exactly the digest size; anything else would be a truncated or
    // over-long MAC and is refused rather than reported as success.
    c_int::from(outl == hash_len)
}

/// `int HKDF_Extract(...)` — `hkdf.c:1044-1057`: `PRK = HMAC-Hash(salt, IKM)`.
///
/// Routed through the provider `HKDF` KDF (`mode=EXTRACT_ONLY`): `key` carries the
/// IKM and `salt` the salt. An empty salt is HMAC's zero-padded empty key, exactly
/// as the direct call. [`hkdf_extract_local`] is the direct-HMAC reference the
/// parity test compares against.
///
/// # Safety
/// `md` is live; `out` does not overlap `salt` or `ikm`.
unsafe fn hkdf_extract(md: *const EvpMd, salt: &[u8], ikm: &[u8], out: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX || out.len() < hash_len {
        return 0;
    }
    let Some(name) = hkdf_digest_name(md) else {
        return 0;
    };
    // The direct call writes exactly `hash_len` bytes even when `out` is longer, so
    // the provider is asked for exactly that.
    let out = &mut out[..hash_len];
    // SAFETY: NULL libctx/properties select the default library context and properties.
    let kdf = unsafe { EVP_KDF_fetch(ptr::null_mut(), c"HKDF".as_ptr(), ptr::null()) };
    if kdf.is_null() {
        return 0;
    }
    // SAFETY: `kdf` is live; the new context holds its own reference.
    let ctx = unsafe { EVP_KDF_CTX_new(kdf) };
    if ctx.is_null() {
        // SAFETY: `kdf` is owned here and not freed again.
        unsafe { EVP_KDF_free(kdf) };
        return 0;
    }
    let mut params: [OsslParam; 5] = [
        // SAFETY: `OSSL_PARAM_construct_end` only writes a terminator descriptor.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
    ];
    // SAFETY: `name` and the mode are static NUL-terminated strings; `salt`/`ikm` stay live
    // across the derive call below; the constructors only write descriptors.
    unsafe {
        params[0] =
            OSSL_PARAM_construct_utf8_string(c"digest".as_ptr(), name.as_ptr().cast_mut(), 0);
        params[1] = OSSL_PARAM_construct_utf8_string(
            c"mode".as_ptr(),
            c"EXTRACT_ONLY".as_ptr().cast_mut(),
            0,
        );
        params[2] = OSSL_PARAM_construct_octet_string(
            c"key".as_ptr(),
            ikm.as_ptr().cast_mut().cast::<c_void>(),
            ikm.len(),
        );
        params[3] = OSSL_PARAM_construct_octet_string(
            c"salt".as_ptr(),
            salt.as_ptr().cast_mut().cast::<c_void>(),
            salt.len(),
        );
    }
    // SAFETY: `ctx` is live; `out` is writable for `out.len()`; `params` is an `OSSL_PARAM_END`-
    // terminated array of live descriptors.
    let r = unsafe { EVP_KDF_derive(ctx, out.as_mut_ptr(), out.len(), params.as_ptr()) };
    // SAFETY: `ctx` and `kdf` are owned here and not freed again.
    unsafe {
        EVP_KDF_CTX_free(ctx);
        EVP_KDF_free(kdf);
    }
    if r > 0 {
        1
    } else {
        0
    }
}

/// Direct-HMAC `HKDF-Extract` (`hkdf.c:1044-1057`), kept as the parity reference.
///
/// # Safety
/// `md` is live; `out` does not overlap `salt` or `ikm`.
#[cfg(test)]
unsafe fn hkdf_extract_local(md: *const EvpMd, salt: &[u8], ikm: &[u8], out: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX || out.len() < hash_len {
        return 0;
    }
    // `HMAC` takes the key length as `int`.
    if salt.len() > c_int::MAX as usize {
        return 0;
    }
    let mut l: c_uint = 0;
    // SAFETY: `md` is live; `salt`/`ikm` are slices for their lengths; `out` is
    // writable for at least the digest size (checked above).
    let r = unsafe {
        HMAC(
            md,
            salt.as_ptr().cast(),
            salt.len() as c_int,
            ikm.as_ptr().cast(),
            ikm.len(),
            out.as_mut_ptr().cast(),
            &mut l,
        )
    };
    c_int::from(!r.is_null())
}

/// `int HKDF_Expand(...)` — `hkdf.c:1104-1167`: `T(i) = HMAC-Hash(PRK, T(i-1) | info | i)`.
///
/// The interior works over slices: the `T(i-1) | info | i` assembly and the output
/// copy are bounds-checked, and both scratch blocks are cleansed on every exit.
///
/// # Safety
/// `md` is live. Every buffer is a Rust slice, so length and initialization are
/// carried by the type; `info` longer than an `HkdfLabel` is refused with 0.
///
/// Direct-HMAC reference for the parity test; production expand-label routing goes
/// through the provider `TLS13-KDF`.
#[cfg(test)]
unsafe fn hkdf_expand(md: *const EvpMd, prk: &[u8], info: &[u8], out: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX {
        return 0;
    }
    let n = out.len().div_ceil(hash_len);
    if n > 255 {
        return 0;
    }
    // The scratch block holds `T(i-1) | info | i`; refuse an `info` that could not
    // have come from [`encode_hkdf_label`] rather than letting an extent decide.
    if info.len() > HKDF_LABEL_MAX {
        return 0;
    }
    // `HMAC` takes the key length as `int`.
    if prk.len() > c_int::MAX as usize {
        return 0;
    }
    let mut t = SecretArray::<HASH_MAX>::new();
    let mut done: usize = 0;
    // Wider than `u8`: the final increment after the 255th iteration must not
    // overflow (the counter itself is always at most 255 because `n <= 255`).
    let mut i: u16 = 1;
    while done < out.len() {
        let ctr = i as u8;
        let mut buf = SecretArray::<HKDF_EXPAND_INPUT_MAX>::new();
        let mut p = 0usize;
        if i > 1 {
            buf.as_mut_slice()[..hash_len].copy_from_slice(&t.as_slice()[..hash_len]);
            p += hash_len;
        }
        buf.as_mut_slice()[p..p + info.len()].copy_from_slice(info);
        p += info.len();
        buf.as_mut_slice()[p..p + 1].copy_from_slice(&[ctr]);
        p += 1;

        let mut l: c_uint = 0;
        // SAFETY: `md` is live and `prk` is the caller's slice; `buf` is
        // initialised for `p` bytes; `t` is writable for the digest length.
        let r = unsafe {
            HMAC(
                md,
                prk.as_ptr().cast(),
                prk.len() as c_int,
                buf.as_slice().as_ptr(),
                p,
                t.as_mut_slice().as_mut_ptr(),
                &mut l,
            )
        };
        if r.is_null() {
            return 0;
        }
        let take = core::cmp::min(hash_len, out.len() - done);
        out[done..done + take].copy_from_slice(&t.as_slice()[..take]);
        done += take;
        i += 1;
    }
    1
}

/// `static int prov_tls13_hkdf_expand(...)` — `hkdf.c:1212-1246`, the `HkdfLabel` it packs.
///
/// Routed through the provider `TLS13-KDF` (`mode=EXPAND_ONLY`): `key` is the
/// secret, `prefix` is `"tls13 "`, `label` the caller's label, and `data` the
/// context (the provider names its context parameter `data`). The provider packs
/// the identical `u16 length | u8 label length | label | u8 context length |
/// context` frame. [`hkdf_expand_label_local`] is the direct reference.
///
/// # Safety
/// `md` is live; `out` does not overlap `secret` or `context`.
unsafe fn hkdf_expand_label(
    md: *const EvpMd,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX {
        return 0;
    }
    // Conserve the direct encoder's bounds: the u16 output length, the u8
    // `"tls13 " || label` and context lengths, and the 255-block HKDF limit.
    const PREFIX: &[u8] = b"tls13 ";
    if out.len() > u16::MAX as usize
        || out.len().div_ceil(hash_len) > 255
        || label.len() > u8::MAX as usize - PREFIX.len()
        || context.len() > u8::MAX as usize
    {
        return 0;
    }
    let Some(name) = hkdf_digest_name(md) else {
        return 0;
    };
    // SAFETY: NULL libctx/properties select the default library context and properties.
    let kdf = unsafe { EVP_KDF_fetch(ptr::null_mut(), c"TLS13-KDF".as_ptr(), ptr::null()) };
    if kdf.is_null() {
        return 0;
    }
    // SAFETY: `kdf` is live; the new context holds its own reference.
    let ctx = unsafe { EVP_KDF_CTX_new(kdf) };
    if ctx.is_null() {
        // SAFETY: `kdf` is owned here and not freed again.
        unsafe { EVP_KDF_free(kdf) };
        return 0;
    }
    let mut params: [OsslParam; 7] = [
        // SAFETY: `OSSL_PARAM_construct_end` only writes a terminator descriptor.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
        // SAFETY: see above.
        unsafe { OSSL_PARAM_construct_end() },
    ];
    // SAFETY: `name`, the mode and `PREFIX` are static; `secret`/`label`/`context` stay live
    // across the derive call below; the constructors only write descriptors.
    unsafe {
        params[0] =
            OSSL_PARAM_construct_utf8_string(c"digest".as_ptr(), name.as_ptr().cast_mut(), 0);
        params[1] = OSSL_PARAM_construct_utf8_string(
            c"mode".as_ptr(),
            c"EXPAND_ONLY".as_ptr().cast_mut(),
            0,
        );
        params[2] = OSSL_PARAM_construct_octet_string(
            c"key".as_ptr(),
            secret.as_ptr().cast_mut().cast::<c_void>(),
            secret.len(),
        );
        params[3] = OSSL_PARAM_construct_octet_string(
            c"prefix".as_ptr(),
            PREFIX.as_ptr().cast_mut().cast::<c_void>(),
            PREFIX.len(),
        );
        params[4] = OSSL_PARAM_construct_octet_string(
            c"label".as_ptr(),
            label.as_ptr().cast_mut().cast::<c_void>(),
            label.len(),
        );
        params[5] = OSSL_PARAM_construct_octet_string(
            c"data".as_ptr(),
            context.as_ptr().cast_mut().cast::<c_void>(),
            context.len(),
        );
    }
    // SAFETY: `ctx` is live; `out` is writable for `out.len()`; `params` is an `OSSL_PARAM_END`-
    // terminated array of live descriptors.
    let r = unsafe { EVP_KDF_derive(ctx, out.as_mut_ptr(), out.len(), params.as_ptr()) };
    // SAFETY: `ctx` and `kdf` are owned here and not freed again.
    unsafe {
        EVP_KDF_CTX_free(ctx);
        EVP_KDF_free(kdf);
    }
    if r > 0 {
        1
    } else {
        0
    }
}

/// Direct `HkdfLabel` encoder + `HKDF-Expand`, kept as the parity reference.
///
/// # Safety
/// `md` is live; `out` does not overlap `secret` or `context`.
#[cfg(test)]
unsafe fn hkdf_expand_label_local(
    md: *const EvpMd,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> c_int {
    let mut info = [0u8; HKDF_LABEL_MAX];
    let Some(info_len) = encode_hkdf_label(out.len(), label, context, &mut info) else {
        return 0;
    };
    // SAFETY: `md` is live per this function's contract; `info` holds exactly
    // `info_len` encoded bytes.
    unsafe { hkdf_expand(md, secret, &info[..info_len], out) }
}

/// `int tls13_derive_secret` — the `"derived"`/traffic-secret expand (`tls13_enc.c:348-375`).
///
/// # Safety
/// `md` is live; `hash` and `out` must be the digest length and `out` must not overlap `secret` or
/// `hash`.
unsafe fn derive_secret(
    md: *const EvpMd,
    secret: &[u8],
    label: &[u8],
    hash: &[u8],
    out: &mut [u8],
) -> c_int {
    // SAFETY: `md` is live.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    // Derive-Secret always produces and consumes `Hash.length` bytes.
    if hash.len() != hash_len || out.len() != hash_len {
        return 0;
    }
    // SAFETY: `md` is live; the lengths were just checked.
    unsafe { hkdf_expand_label(md, secret, label, hash, out) }
}

/// `static int tls13_derive_key(...)` — `tls13_enc.c:122-131`: the `"key"` label.
///
/// # Safety
/// `md` is live.
unsafe fn tls13_derive_key(md: *const EvpMd, secret: &[u8], key: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    unsafe { hkdf_expand_label(md, secret, b"key", &[], key) }
}

/// `static int tls13_derive_iv(...)` — `tls13_enc.c:137-146`: the `"iv"` label.
///
/// # Safety
/// `md` is live.
unsafe fn tls13_derive_iv(md: *const EvpMd, secret: &[u8], iv: &mut [u8]) -> c_int {
    // SAFETY: `md` is live per this function's contract.
    unsafe { hkdf_expand_label(md, secret, b"iv", &[], iv) }
}

/// `static int tls13_derive_finishedkey(...)` — `tls13_enc.c:148-157`.
///
/// # Safety
/// `md` is live.
unsafe fn tls13_derive_finishedkey(md: *const EvpMd, secret: &[u8], fin: &mut [u8]) -> c_int {
    // SAFETY: `md` is live.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 || fin.len() != sz as usize {
        return 0;
    }
    // SAFETY: `md` is live per this function's contract.
    unsafe { hkdf_expand_label(md, secret, b"finished", &[], fin) }
}

/// `Hash("")` — the empty transcript hash `tls13_generate_secret` uses as the `"derived"` context.
///
/// # Safety
/// `md` is live.
unsafe fn hash_empty(md: *const EvpMd, out: &mut [u8]) -> c_int {
    // SAFETY: `md` is live.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 || out.len() < sz as usize {
        return 0;
    }
    // SAFETY: no preconditions.
    let ctx = unsafe { EVP_MD_CTX_new() };
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is live; `out` holds the digest.
    let r = unsafe {
        let mut l: c_uint = 0;
        let r = EVP_DigestInit_ex(ctx, md, ptr::null_mut());
        if r > 0 {
            EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut l)
        } else {
            r
        }
    };
    // SAFETY: `ctx` is this frame's.
    unsafe { EVP_MD_CTX_free(ctx) };
    c_int::from(r > 0)
}

/// `int tls13_generate_secret(...)` — `tls13_enc.c:164-224`.
///
/// `prevsecret == NULL` uses a zero salt (the authority's `default_zeros`); `insecret == NULL` uses
/// a zero IKM of the hash length. The pre-extract `"derived"` step runs only when `prevsecret` is
/// given.
///
/// # Safety
/// `s` is live; the optional slices are readable; `out` holds the digest length and does not
/// overlap `prevsecret` or `insecret`.
pub(crate) unsafe fn tls13_generate_secret(
    s: *mut Ssl,
    prevsecret: Option<&[u8]>,
    insecret: Option<&[u8]>,
    out: &mut [u8],
) -> c_int {
    // SAFETY: `s` is live.
    let md = handshake_md(s);
    // SAFETY: `s` is live; `md` is the connection's digest selector.
    unsafe { tls13_generate_secret_md(md, prevsecret, insecret, out) }
}

/// [`tls13_generate_secret`] with an explicit digest — used by the PSK binder, whose digest comes
/// from the session's ciphersuite before the handshake digest is known (`tls_psk_do_binder`,
/// `extensions.c:1519`).
///
/// # Safety
/// `md` is live; the optional slices are readable; `out` holds the digest length and does not
/// overlap `prevsecret` or `insecret`.
pub(crate) unsafe fn tls13_generate_secret_md(
    md: *const EvpMd,
    prevsecret: Option<&[u8]>,
    insecret: Option<&[u8]>,
    out: &mut [u8],
) -> c_int {
    // SAFETY: `md` is live.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hash_len = sz as usize;
    if hash_len > HASH_MAX || out.len() < hash_len {
        return 0;
    }
    let zeros = [0u8; crate::ssl::ssl_lib::EVP_MAX_MD_SIZE];
    let mut salt = SecretArray::<HASH_MAX>::new();
    let salt: &[u8] = if let Some(prev) = prevsecret {
        let mut empty_hash = SecretArray::<HASH_MAX>::new();
        // SAFETY: `md` is live; the buffers are this frame's.
        if unsafe { hash_empty(md, empty_hash.as_mut_slice()) } == 0 {
            return 0;
        }
        // SAFETY: `md` is live; `prev` is readable; `salt` is writable for the hash length.
        if unsafe {
            derive_secret(
                md,
                prev,
                b"derived",
                &empty_hash.as_slice()[..hash_len],
                &mut salt.as_mut_slice()[..hash_len],
            )
        } == 0
        {
            return 0;
        }
        &salt.as_slice()[..hash_len]
    } else {
        &zeros[..hash_len]
    };
    let ikm: &[u8] = match insecret {
        Some(ins) => ins,
        None => &zeros[..hash_len],
    };
    // SAFETY: `md` is live; `salt`/`ikm`/`out` are initialised for their lengths.
    unsafe { hkdf_extract(md, salt, ikm, out) }
}

/// `int ssl_gensecret(...)` — `s3_lib.c:5448-5471` for a fresh connection: the early secret from
/// the zero IKM, then the handshake secret from the shared secret.
///
/// # Safety
/// `s` is live; `pms` readable for `pms.len()`.
pub(crate) unsafe fn tls13_generate_handshake_secret(s: *mut Ssl, pms: &[u8]) -> c_int {
    // SAFETY: `s` is live; `hs_md_len` is the negotiated hash length.
    let hash_len = unsafe { (*s).hs_md_len };
    if hash_len == 0 || hash_len > HASH_MAX {
        return 0;
    }
    // A selected resumption PSK replaces the zero early-secret IKM (`extensions.c:1519`); an empty
    // `psk_secret_len` keeps the fresh-handshake behaviour. Both the length and the field are
    // checked before the slice is derived.
    // SAFETY: `s` is live.
    let psk_len = unsafe { (*s).psk_secret_len };
    let psk_slice: Option<&[u8]> = if psk_len > 0 {
        // SAFETY: `s` is live; the slice is a checked prefix of the connection's field.
        unsafe { (*s).psk_secret.get(..psk_len) }
    } else {
        None
    };
    // SAFETY: `s` is live; the buffers are checked prefixes of the connection's fields.
    if unsafe {
        tls13_generate_secret(
            s,
            None,
            psk_slice,
            &mut (&mut (*s).early_secret)[..hash_len],
        )
    } == 0
    {
        return 0;
    }
    // SAFETY: `s` is live; `early_secret` and `handshake_secret` are distinct fields.
    unsafe {
        tls13_generate_secret(
            s,
            Some(&(&(*s).early_secret)[..hash_len]),
            Some(pms),
            &mut (&mut (*s).handshake_secret)[..hash_len],
        )
    }
}

/// `int tls13_generate_master_secret(...)` — `tls13_enc.c:246-261`.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_generate_master_secret(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live; `hs_md_len` is the negotiated hash length.
    let hs_len = unsafe { (*s).hs_md_len };
    if hs_len == 0 || hs_len > HASH_MAX {
        return 0;
    }
    // SAFETY: `s` is live; both slices are checked prefixes of distinct fields.
    unsafe {
        tls13_generate_secret(
            s,
            Some(&(&(*s).handshake_secret)[..hs_len]),
            None,
            &mut (&mut (*s).master_secret)[..hs_len],
        )
    }
}

/// `ssl_handshake_md(s)->md_size` — the negotiated transcript hash length. (Retained for the
/// join to `tls13_enc.c`'s `ssl_handshake_md`.)
///
/// # Safety
/// `s` is live.
#[allow(dead_code)]
pub(crate) unsafe fn tls13_hash_len(s: *const Ssl) -> usize {
    // SAFETY: `s` is live.
    unsafe { (*s).hs_md_len }
}

// --- transcript ----------------------------------------------------------------------------

/// Buffer a handshake message, or hash it once the transcript is initialised — the authority's
/// `s3.handshake_buffer` plus `ssl_handshake_hash` (`ssl/ssl_lib.c:6094`).
///
/// # Safety
/// `s` is live; `data` readable for `len`.
pub(crate) unsafe fn transcript_update(s: *mut Ssl, data: *const u8, len: usize) -> c_int {
    // SAFETY: `s` is live; `data` is readable for `len` (a NULL pointer is only permitted when
    // `len == 0`, which selects the empty slice).
    unsafe {
        let data: &[u8] = if len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(data, len)
        };
        if (*s).hs_md_ctx.is_null() {
            let Some(end) = (*s).hs_buf_len.checked_add(data.len()) else {
                return 0;
            };
            let Some(dst) = (*s).hs_buf.get_mut((*s).hs_buf_len..end) else {
                return 0;
            };
            dst.copy_from_slice(data);
            (*s).hs_buf_len = end;
            return 1;
        }
        EVP_DigestUpdate((*s).hs_md_ctx.cast(), data.as_ptr().cast(), data.len())
    }
}

/// `ssl3_digest_cached_records` (`ssl/s3_enc.c`) once the cipher (and so the hash) is known: init
/// the transcript with `md_kind` and replay the buffered bytes.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_init_transcript(s: *mut Ssl, md_kind: c_int) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        if !(*s).hs_md_ctx.is_null() {
            return 1;
        }
        let md = if md_kind == 1 {
            EVP_sha384()
        } else {
            EVP_sha256()
        };
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() {
            return 0;
        }
        if EVP_DigestInit_ex(ctx.cast(), md, ptr::null_mut()) <= 0 {
            EVP_MD_CTX_free(ctx);
            return 0;
        }
        if (*s).hs_buf_len != 0 {
            // The buffered prefix is a checked slice of the fixed transcript buffer.
            let Some(buffered) = (*s).hs_buf.get(..(*s).hs_buf_len) else {
                EVP_MD_CTX_free(ctx);
                return 0;
            };
            if EVP_DigestUpdate(ctx.cast(), buffered.as_ptr().cast(), buffered.len()) <= 0 {
                EVP_MD_CTX_free(ctx);
                return 0;
            }
        }
        (*s).hs_md_ctx = ctx.cast();
        (*s).hs_buf_len = 0;
        (*s).hs_md_kind = md_kind;
        (*s).hs_md_len = EVP_MD_get_size(md) as usize;
    }
    1
}

/// `int tls13_save_handshake_digest_for_pha(SSL_CONNECTION *s)` — `statem_lib.c:2846-2867`:
/// snapshot the running handshake digest (which is then through the client Finished) so the PHA
/// exchange can restart the transcript from it.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_save_handshake_digest_for_pha(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        if !(*s).pha_dgst.is_null() {
            return 1;
        }
        if (*s).hs_md_ctx.is_null() {
            return 0;
        }
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() {
            return 0;
        }
        if EVP_MD_CTX_copy_ex(ctx, (*s).hs_md_ctx.cast()) <= 0 {
            EVP_MD_CTX_free(ctx);
            return 0;
        }
        (*s).pha_dgst = ctx.cast();
    }
    1
}

/// `int tls13_restore_handshake_digest_for_pha(SSL_CONNECTION *s)` — `statem_lib.c:2873-2885`:
/// restore the saved PHA digest into the running transcript.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_restore_handshake_digest_for_pha(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        if (*s).pha_dgst.is_null() || (*s).hs_md_ctx.is_null() {
            return 0;
        }
        EVP_MD_CTX_copy_ex((*s).hs_md_ctx.cast(), (*s).pha_dgst.cast())
    }
}

/// `int ssl_handshake_hash(SSL_CONNECTION *s, ...)` — `ssl/ssl_lib.c:6094`: the current transcript
/// hash, without disturbing the running context (`EVP_MD_CTX_copy_ex`).
///
/// # Safety
/// `s` is live; `out` writable for the md size; `out_len` NULL or writable.
pub(crate) unsafe fn transcript_hash(s: *mut Ssl, out: *mut u8, out_len: *mut usize) -> c_int {
    // SAFETY: `s` is live; `out` is writable for the digest size carried by the connection.
    unsafe {
        if (*s).hs_md_ctx.is_null() {
            return 0;
        }
        let hash_len = (*s).hs_md_len;
        if hash_len == 0 || hash_len > HASH_MAX || out.is_null() {
            return 0;
        }
        let out = core::slice::from_raw_parts_mut(out, hash_len);
        let tmp = EVP_MD_CTX_new();
        if tmp.is_null() {
            return 0;
        }
        if EVP_MD_CTX_copy_ex(tmp.cast(), (*s).hs_md_ctx.cast()) <= 0 {
            EVP_MD_CTX_free(tmp);
            return 0;
        }
        let mut l: c_uint = 0;
        let r = EVP_DigestFinal_ex(tmp.cast(), out.as_mut_ptr(), &mut l);
        EVP_MD_CTX_free(tmp);
        if r <= 0 || l as usize != out.len() {
            return 0;
        }
        if !out_len.is_null() {
            *out_len = out.len();
        }
    }
    1
}

// --- traffic secrets -----------------------------------------------------------------------

/// The `"c hs traffic"`/`"s hs traffic"` arms of `tls13_change_cipher_state` (`tls13_enc.c:608`):
/// save the `CH || SH` transcript hash, then derive both handshake traffic secrets.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_derive_handshake_traffic(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        let md = handshake_md(s);
        let hash_len = (*s).hs_md_len;
        if hash_len == 0 || hash_len > HASH_MAX {
            return 0;
        }
        let mut hash = SecretArray::<HASH_MAX>::new();
        if transcript_hash(s, hash.as_mut_ptr(), ptr::null_mut()) == 0 {
            return 0;
        }
        let hash = hash.as_slice();
        let Some(traffic_hash) = (*s).handshake_traffic_hash.get_mut(..hash_len) else {
            return 0;
        };
        traffic_hash.copy_from_slice(&hash[..hash_len]);
        let hs = &(&(*s).handshake_secret)[..hash_len];
        let Some(out) = (*s).client_hs_traffic.get_mut(..hash_len) else {
            return 0;
        };
        if derive_secret(md, hs, b"c hs traffic", &hash[..hash_len], out) == 0 {
            return 0;
        }
        let Some(out) = (*s).server_hs_traffic.get_mut(..hash_len) else {
            return 0;
        };
        derive_secret(md, hs, b"s hs traffic", &hash[..hash_len], out);
        // `ssl_log_secret` for the two handshake traffic secrets (`tls13_enc.c:718-722`).
        ssl_log_secret(
            s,
            b"CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            &(&(*s).client_hs_traffic)[..hash_len],
        );
        ssl_log_secret(
            s,
            b"SERVER_HANDSHAKE_TRAFFIC_SECRET",
            &(&(*s).server_hs_traffic)[..hash_len],
        );
        1
    }
}

/// The `"c ap traffic"`/`"s ap traffic"` arms of `tls13_change_cipher_state` (`tls13_enc.c:629`/
/// `:655`): save the post-server-Finished transcript hash and derive both application traffic
/// secrets from the master secret.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_derive_application_traffic(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        let md = handshake_md(s);
        let hash_len = (*s).hs_md_len;
        if hash_len == 0 || hash_len > HASH_MAX {
            return 0;
        }
        let mut hash = SecretArray::<HASH_MAX>::new();
        if transcript_hash(s, hash.as_mut_ptr(), ptr::null_mut()) == 0 {
            return 0;
        }
        let hash = hash.as_slice();
        let Some(finished_hash) = (*s).server_finished_hash.get_mut(..hash_len) else {
            return 0;
        };
        finished_hash.copy_from_slice(&hash[..hash_len]);
        if tls13_generate_master_secret(s) == 0 {
            return 0;
        }
        let ms = &(&(*s).master_secret)[..hash_len];
        let Some(out) = (*s).client_app_traffic.get_mut(..hash_len) else {
            return 0;
        };
        if derive_secret(md, ms, b"c ap traffic", &hash[..hash_len], out) == 0 {
            return 0;
        }
        let Some(out) = (*s).server_app_traffic.get_mut(..hash_len) else {
            return 0;
        };
        derive_secret(md, ms, b"s ap traffic", &hash[..hash_len], out);
        // `ssl_log_secret` for the two application traffic secrets and the exporter secret
        // (`tls13_enc.c:712-724`).
        ssl_log_secret(
            s,
            b"CLIENT_TRAFFIC_SECRET_0",
            &(&(*s).client_app_traffic)[..hash_len],
        );
        ssl_log_secret(
            s,
            b"SERVER_TRAFFIC_SECRET_0",
            &(&(*s).server_app_traffic)[..hash_len],
        );
        let mut exporter = SecretArray::<HASH_MAX>::new();
        if derive_secret(
            md,
            ms,
            b"exp master",
            &hash[..hash_len],
            &mut exporter.as_mut_slice()[..hash_len],
        ) != 0
        {
            ssl_log_secret(s, b"EXPORTER_SECRET", &exporter.as_slice()[..hash_len]);
        }
        1
    }
}

/// The `"res master"` derivation of `tls13_change_cipher_state` (`tls13_enc.c:675-685`): when the
/// client-application secret is derived, the authority also stores
/// `Derive-Secret(master_secret, "res master", ClientHello...client Finished)`. On the server that
/// happens while reading the client Finished (`SSL3_CHANGE_CIPHER_SERVER_READ`); on the client while
/// writing its own Finished (`SSL3_CHANGE_CIPHER_CLIENT_WRITE`). The caller must invoke this after
/// the client Finished has entered the transcript.
///
/// # Safety
/// `s` is live with a current transcript and a derived master secret.
pub(crate) unsafe fn tls13_derive_resumption_master_secret(s: *mut Ssl) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        let md = handshake_md(s);
        let hash_len = (*s).hs_md_len;
        if hash_len == 0 || hash_len > HASH_MAX {
            return 0;
        }
        let mut hash = SecretArray::<HASH_MAX>::new();
        if transcript_hash(s, hash.as_mut_ptr(), ptr::null_mut()) == 0 {
            return 0;
        }
        let hash = hash.as_slice();
        let ms = &(&(*s).master_secret)[..hash_len];
        let Some(out) = (*s).resumption_master_secret.get_mut(..hash_len) else {
            return 0;
        };
        derive_secret(md, ms, b"res master", &hash[..hash_len], out)
    }
}

/// The digest selector for a TLS1.3 ciphersuite id: 0 is SHA256, 1 is SHA384, `-1` unknown
/// (`ssl_cipher_get_evp`'s `md_kind` mapping, `t1_enc.c`).
pub(crate) fn tls13_cipher_md_kind(id: u16) -> c_int {
    match id {
        0x1301 | 0x1303 => 0,
        0x1302 => 1,
        _ => -1,
    }
}

/// The `EVP_MD *` for a [`tls13_cipher_md_kind`] selector.
pub(crate) fn tls13_md_for_kind(kind: c_int) -> *const EvpMd {
    if kind == 1 {
        EVP_sha384()
    } else {
        EVP_sha256()
    }
}

/// The digest size for a [`tls13_cipher_md_kind`] selector, or 0 when the selector is unknown.
/// This is the length of a TLS1.3 binder for that suite (`hashsize` in `tls_psk_do_binder`), so a
/// received binder of any other length must be refused before the constant-time compare reads it.
pub(crate) fn tls13_md_size(kind: c_int) -> usize {
    if kind < 0 {
        return 0;
    }
    // SAFETY: `tls13_md_for_kind` answers one of the crate's live static digests.
    let n = unsafe { EVP_MD_get_size(tls13_md_for_kind(kind)) };
    if n > 0 {
        n as usize
    } else {
        0
    }
}

/// `int tls_psk_do_binder(...)` — `ssl/statem/extensions.c:1463-1638`, the internal (resumption)
/// arm: derive the early secret from the session's PSK, the `"res binder"` binder key, and its
/// finished key, then HMAC `Hash(ClientHello up to the binders)` (`extensions.c:1519-1627`).
///
/// When `sign` is false the received binder is compared in constant time; here the caller supplies
/// the receive slice to compare. Both the received binder and the output buffer must be exactly the
/// digest size, and that is checked *before* any secret is derived or any byte is read, so a binder
/// of any other length cannot be read past its slice or drive the key schedule.
///
/// `transcript` is the ClientHello bytes before the `binders` vector (`msgstart[..binderoffset]` in
/// `extensions.c:1574-1591`); its extent is the slice length, not a separately asserted offset.
///
/// # Safety
/// `md` is live.
pub(crate) unsafe fn tls13_psk_do_binder(
    md: *const EvpMd,
    transcript: &[u8],
    psk: &[u8],
    binder: &mut [u8],
    sign: bool,
    received: &[u8],
) -> c_int {
    // SAFETY: `md` is live.
    let sz = unsafe { EVP_MD_get_size(md) };
    if sz <= 0 {
        return 0;
    }
    let hashsize = sz as usize;
    if hashsize > HASH_MAX || binder.len() != hashsize {
        return 0;
    }
    // `tls_parse_ctos_psk` requires `PACKET_remaining(&binder) == hashsize`
    // (`extensions_srvr.c:1441-1448`). Refusing here, before the derivation, is what keeps a short
    // received binder from ever being read.
    if !sign && received.len() != hashsize {
        return 0;
    }
    // `tls13_generate_secret(s, md, NULL, sess->master_key, sess->master_key_length, early)`.
    let mut early = SecretArray::<HASH_MAX>::new();
    // SAFETY: `md` is live; `psk` is the caller's slice; the output is the digest-sized prefix.
    if unsafe {
        tls13_generate_secret_md(md, None, Some(psk), &mut early.as_mut_slice()[..hashsize])
    } == 0
    {
        return 0;
    }
    // `hash = Hash("")` (`extensions.c:1526-1533`).
    let mut empty_hash = SecretArray::<HASH_MAX>::new();
    // SAFETY: `md` is live; the buffer is this frame's.
    if unsafe { hash_empty(md, empty_hash.as_mut_slice()) } == 0 {
        return 0;
    }
    // `binderkey = HKDF-Expand-Label(early_secret, "res binder", hash, hashsize)`.
    let mut binderkey = SecretArray::<HASH_MAX>::new();
    // SAFETY: `md` is live; every buffer is this frame's with its actual extent.
    if unsafe {
        hkdf_expand_label(
            md,
            &early.as_slice()[..hashsize],
            b"res binder",
            &empty_hash.as_slice()[..hashsize],
            &mut binderkey.as_mut_slice()[..hashsize],
        )
    } == 0
    {
        return 0;
    }
    // `finishedkey = HKDF-Expand-Label(binderkey, "finished", "", hashsize)`.
    let mut finishedkey = SecretArray::<HASH_MAX>::new();
    // SAFETY: `md` is live; every buffer is this frame's with its actual extent.
    if unsafe {
        tls13_derive_finishedkey(
            md,
            &binderkey.as_slice()[..hashsize],
            &mut finishedkey.as_mut_slice()[..hashsize],
        )
    } == 0
    {
        return 0;
    }
    // `hash = Hash(msgstart[..binderoffset])` (`extensions.c:1574-1591`).
    // SAFETY: no preconditions.
    let ctx = unsafe { EVP_MD_CTX_new() };
    if ctx.is_null() {
        return 0;
    }
    let mut th = SecretArray::<HASH_MAX>::new();
    // SAFETY: `ctx` is this frame's; `transcript` is the caller's slice.
    let ok = unsafe {
        let mut r = EVP_DigestInit_ex(ctx, md, ptr::null_mut()) > 0;
        if r && !transcript.is_empty() {
            r = EVP_DigestUpdate(ctx, transcript.as_ptr().cast(), transcript.len()) > 0;
        }
        if r {
            let mut l: c_uint = 0;
            r = EVP_DigestFinal_ex(ctx, th.as_mut_ptr().cast(), &mut l) > 0;
        }
        r
    };
    // SAFETY: `ctx` is this frame's.
    unsafe { EVP_MD_CTX_free(ctx) };
    if !ok {
        return 0;
    }
    // `binder = HMAC(finishedkey, hash)` (`extensions.c:1610-1627`), routed through the
    // provider `EVP_MAC` `"HMAC"`. `binder.len() == hashsize` was established above, so the
    // MAC cannot leave the caller's slice.
    // SAFETY: `md` is live; `finishedkey`/`th` are live for `hashsize`; `binder` is disjoint
    // from both and writable for `hashsize`.
    if unsafe {
        evp_hmac(
            md,
            &finishedkey.as_slice()[..hashsize],
            &th.as_slice()[..hashsize],
            binder,
        )
    } == 0
    {
        return 0;
    }
    if !sign {
        // Constant-time compare against the received binder (`extensions.c:1628-1636`). Both
        // lengths equal `hashsize`, so every index is in range; the accumulation stays full-length.
        let mut diff = 0u8;
        for (&computed, &received_byte) in binder.iter().zip(received) {
            diff |= computed ^ received_byte;
        }
        if diff != 0 {
            return 0;
        }
    }
    1
}

/// The ticket nonce expansion of `tls_construct_new_session_ticket` (`statem_srvr.c:4433-4441`):
/// `HKDF-Expand-Label(resumption_master_secret, "resumption", tick_nonce, Hash.length)`. The
/// nonce is the 8-byte big-endian ticket nonce, not a transcript hash, so this cannot use
/// [`derive_secret`].
///
/// # Safety
/// `s` is live with a derived resumption master secret; `out` holds the hash length.
pub(crate) unsafe fn tls13_ticket_psk(s: *mut Ssl, nonce: &[u8], out: &mut [u8]) -> c_int {
    // SAFETY: `s` is live.
    let md = handshake_md(s);
    // SAFETY: `s` is live.
    let hash_len = unsafe { (*s).hs_md_len };
    if hash_len == 0 || hash_len > HASH_MAX || out.len() != hash_len {
        return 0;
    }
    // SAFETY: `md` is live; the secret is a checked prefix of the connection's field; `nonce` and
    // `out` are the caller's slices of their actual extents.
    unsafe {
        hkdf_expand_label(
            md,
            &(&(*s).resumption_master_secret)[..hash_len],
            b"resumption",
            nonce,
            out,
        )
    }
}

/// `int ssl_log_secret(SSL_CONNECTION *s, const char *label, const uint8_t *secret,`
/// `size_t secret_len)` — `ssl/ssl_lib.c:7077-7086` -> `nss_keylog_int` (`:7030-7076`).
///
/// Formats `LABEL <client_random hex> <secret hex>` and hands it to the context's
/// `SSL_CTX_set_keylog_callback`. The optional write-to-file path is not modelled; a NULL callback
/// is a no-op.
///
/// # Safety
/// `s` is live; `secret` is readable for `secret.len()`.
unsafe fn ssl_log_secret(s: *mut Ssl, label: &[u8], secret: &[u8]) {
    // SAFETY: `s` is live.
    let ctx = unsafe { (*s).ctx };
    if ctx.is_null() {
        return;
    }
    // SAFETY: `ctx` is the live context read above.
    let Some(cb) = (unsafe { (*ctx).keylog_callback }) else {
        return;
    };
    // The formatted line contains the secret in hexadecimal; it is a cleansed owner so the bytes
    // are wiped after the callback returns, on the no-callback path too.
    let mut line = SecretArray::<256>::new();
    let out = line.as_mut_slice();
    let mut n = 0usize;
    let hex = b"0123456789abcdef";
    for &b in label {
        if n < out.len() - 1 {
            out[n] = b;
            n += 1;
        }
    }
    if n < out.len() - 1 {
        out[n] = b' ';
        n += 1;
    }
    // SAFETY: `s` is live; `client_random` is the 32-byte field.
    for &b in unsafe { &(*s).client_random } {
        for hi in [b >> 4, b & 0xf] {
            if n < out.len() - 1 {
                out[n] = hex[hi as usize];
                n += 1;
            }
        }
    }
    if n < out.len() - 1 {
        out[n] = b' ';
        n += 1;
    }
    for &b in secret {
        for hi in [b >> 4, b & 0xf] {
            if n < out.len() - 1 {
                out[n] = hex[hi as usize];
                n += 1;
            }
        }
    }
    out[n] = 0;
    // SAFETY: the callback is the application's `SSL_CTX_keylog_cb_func`; `s` and the
    // NUL-terminated buffer are the ones it was installed to receive.
    unsafe { cb(s, out.as_ptr().cast::<core::ffi::c_char>()) };
}

/// `size_t tls13_final_finish_mac(...)` — `tls13_enc.c:267-317`: the `"finished"` key over the
/// current transcript hash. Returns the verify-data length (0 on error).
///
/// # Safety
/// `s` is live; `secret` is the hash-length secret; `out` holds the digest length.
pub(crate) unsafe fn tls13_finished_mac(s: *mut Ssl, secret: &[u8], out: &mut [u8]) -> usize {
    // SAFETY: `s` is live.
    unsafe {
        let md = handshake_md(s);
        let hash_len = (*s).hs_md_len;
        if hash_len == 0 || hash_len > HASH_MAX || secret.len() != hash_len || out.len() < hash_len
        {
            return 0;
        }
        let mut finsecret = SecretArray::<HASH_MAX>::new();
        if tls13_derive_finishedkey(md, secret, &mut finsecret.as_mut_slice()[..hash_len]) == 0 {
            return 0;
        }
        let mut hash = SecretArray::<HASH_MAX>::new();
        if transcript_hash(s, hash.as_mut_ptr(), ptr::null_mut()) == 0 {
            return 0;
        }
        // `verify_data = HMAC(finishedkey, transcript_hash)`, routed through the provider
        // `EVP_MAC` `"HMAC"`; `evp_hmac` writes exactly `hash_len` bytes and refuses any other
        // length. The direct call's output length was `l`, always `hash_len`.
        // SAFETY: `md` is live; `finsecret`/`hash` are live for `hash_len`; `out` is writable
        // for at least `hash_len` bytes (checked above) and disjoint from both.
        if evp_hmac(
            md,
            &finsecret.as_slice()[..hash_len],
            &hash.as_slice()[..hash_len],
            out,
        ) == 0
        {
            return 0;
        }
        hash_len
    }
}

// --- installing keys -----------------------------------------------------------------------

/// `int tls13_change_cipher_state(SSL_CONNECTION *s, int which)` — `tls13_enc.c:474-769`, the
/// install half: derive the traffic key/IV (`derive_secret_key_and_iv`, `:348`) and arm the read
/// or write direction. The fetched cipher (`ssl_cipher_get_evp_cipher`) is cached on the
/// connection.
///
/// # Safety
/// `s` is live; `cipher_id` is the negotiated wire ciphersuite id.
pub(crate) unsafe fn tls13_change_cipher_state(s: *mut Ssl, which: c_int, cipher_id: u16) -> c_int {
    // SAFETY: `s` is live.
    unsafe {
        let md = handshake_md(s);
        let hash_len = (*s).hs_md_len;
        let key_len = (*s).cipher_key_len;
        let iv_len = (*s).cipher_iv_len;
        let hs = (which & SSL3_CC_HANDSHAKE) != 0;
        // `(CLIENT && WRITE) || (SERVER && READ)` uses the client's secret direction, exactly as
        // `tls13_change_cipher_state` chooses (`tls13_enc.c:514-516`, `:642`).
        let client = (((which & SSL3_CC_CLIENT) != 0) && ((which & SSL3_CC_WRITE) != 0))
            || (((which & SSL3_CC_SERVER) != 0) && ((which & SSL3_CC_READ) != 0));
        let is_read = (which & SSL3_CC_READ) != 0;
        if hash_len == 0 || hash_len > HASH_MAX {
            return 0;
        }
        let mut key = SecretArray::<32>::new();
        let mut iv = SecretArray::<16>::new();
        if key_len == 0
            || iv_len == 0
            || key_len > key.as_slice().len()
            || iv_len > iv.as_slice().len()
        {
            return 0;
        }
        let secret: &[u8] = if hs {
            if client {
                &(&(*s).client_hs_traffic)[..hash_len]
            } else {
                &(&(*s).server_hs_traffic)[..hash_len]
            }
        } else if client {
            &(&(*s).client_app_traffic)[..hash_len]
        } else {
            &(&(*s).server_app_traffic)[..hash_len]
        };
        if tls13_derive_key(md, secret, &mut key.as_mut_slice()[..key_len]) == 0
            || tls13_derive_iv(md, secret, &mut iv.as_mut_slice()[..iv_len]) == 0
        {
            return 0;
        }
        let _ = cipher_id;
        if is_read {
            let Some(dst) = (*s).dec_key.get_mut(..key_len) else {
                return 0;
            };
            dst.copy_from_slice(&key.as_slice()[..key_len]);
            let Some(dst) = (*s).dec_iv.get_mut(..iv_len) else {
                return 0;
            };
            dst.copy_from_slice(&iv.as_slice()[..iv_len]);
            (*s).dec_seq = 0;
            (*s).dec_active = 1;
        } else {
            let Some(dst) = (*s).enc_key.get_mut(..key_len) else {
                return 0;
            };
            dst.copy_from_slice(&key.as_slice()[..key_len]);
            let Some(dst) = (*s).enc_iv.get_mut(..iv_len) else {
                return 0;
            };
            dst.copy_from_slice(&iv.as_slice()[..iv_len]);
            (*s).enc_seq = 0;
            (*s).enc_active = 1;
        }
    }
    1
}

/// `ssl_cipher_get_evp` (`t1_enc.c`) — cache the AEAD cipher and its key length for the negotiated
/// suite. `md_kind` selects the transcript hash used from here on.
///
/// # Safety
/// `s` is live.
pub(crate) unsafe fn tls13_setup_cipher(s: *mut Ssl, cipher_id: u16) -> c_int {
    let Some((name, key_len, iv_len, tag_len, md_kind)) = cipher_for_id(cipher_id) else {
        return 0;
    };
    // SAFETY: `s` is live.
    unsafe {
        if (*s).tls13_cipher.is_null() {
            let libctx = (*(*s).ctx).libctx;
            let propq = (*(*s).ctx).propq();
            let c = EVP_CIPHER_fetch(libctx, name.as_ptr().cast::<c_char>(), propq);
            if c.is_null() {
                return 0;
            }
            // The lengths are read from the fetched cipher (`EVP_CIPHER_get_key_length`), as the
            // authority's `derive_secret_key_and_iv` does.
            let klen = EVP_CIPHER_get_key_length(c);
            let ivlen = EVP_CIPHER_get_iv_length(c);
            if klen <= 0 || ivlen < 0 {
                EVP_CIPHER_free(c);
                return 0;
            }
            (*s).tls13_cipher = c.cast();
            (*s).cipher_key_len = klen as usize;
            (*s).cipher_iv_len = ivlen as usize;
            (*s).cipher_tag_len = tag_len;
        }
        let _ = key_len;
        let _ = iv_len;
        tls13_init_transcript(s, md_kind)
    }
}

/// TLS1.3 NIST-curve key shares use the uncompressed point form (`0x04 || X || Y`). The
/// provider's point import also accepts compressed and hybrid encodings, and a bare `0x00` is its
/// point-at-infinity encoding, so the wire boundary pins the form here. The length is separately
/// fixed by the group table. Raw curves (`X25519`/`X448`) and the KEM hybrids carry opaque bytes
/// and are not constrained.
pub(crate) fn tls13_ec_share_is_uncompressed(group: u16, share: &[u8]) -> bool {
    match crate::ssl::t1_lib::tls1_group_id2kex(group) {
        Some((alg, _)) if alg == c"EC" => share.first() == Some(&0x04),
        _ => true,
    }
}

/// Generate this side's TLS1.3 ephemeral for `group` and write its encoded `KeyShareEntry` into
/// `out`. Returns the generated key (owned by the caller) and the share length, or `None` on
/// failure.
///
/// Every group in [`crate::ssl::t1_lib::TLS13_GROUPS`] is accepted: the classical ECDHE rows
/// (`X25519`, `X448`, `secp256r1`, `secp384r1`, `secp521r1`) and the RFC 10024 hybrid KEMs. A
/// generated share whose length disagrees with the group table fails closed rather than being
/// written.
///
/// # Safety
/// `s` is live; `out` is writable for `out_cap` bytes.
pub(crate) unsafe fn tls13_generate_key_share(
    s: *mut Ssl,
    group: u16,
    out: *mut u8,
    out_cap: usize,
) -> Option<(*mut c_void, usize)> {
    use crate::crypto_abi::evp_pkey_keygen;
    use crate::crypto_abi::{EVP_PKEY_free, EVP_PKEY_get1_encoded_public_key};
    use crate::ssl::crypto_abi::CRYPTO_free;

    let info = crate::ssl::t1_lib::tls13_group_info(group)?;
    if out.is_null() || out_cap < info.client_share_len {
        return None;
    }
    // SAFETY: `s` is live per the contract.
    let (libctx, propq) = unsafe { ((*(*s).ctx).libctx, (*(*s).ctx).propq()) };
    // A classical NIST-curve row needs its named group supplied to the provider keygen; the
    // raw-curve (`X25519`/`X448`) rows and the KEM hybrids take no group parameter.
    // `tls1_group_id2kex` is the authority's own table, so the curve name cannot drift from the
    // TLS1.2 ECDHE path.
    let mut params = [crate::evp_leaf::OSSL_PARAM_END; 2];
    if info.hybrid.is_none() {
        let (alg, group_name) = crate::ssl::t1_lib::tls1_group_id2kex(group)?;
        if alg != info.keygen_alg {
            return None;
        }
        if alg == c"EC" {
            // SAFETY: `group_name` is a `'static` NUL-terminated string; `params` has room.
            params[0] = unsafe {
                crate::crypto_abi::OSSL_PARAM_construct_utf8_string(
                    c"group".as_ptr(),
                    group_name.as_ptr().cast_mut(),
                    0,
                )
            };
        }
    }
    // SAFETY: `libctx`/`propq` are the context's; `info.keygen_alg` is a static NUL-terminated
    // name; `params` is a terminated array. The answer is a fresh, owned key.
    let key =
        unsafe { evp_pkey_keygen(libctx, info.keygen_alg.as_ptr(), propq, params.as_mut_ptr()) };
    if key.is_null() {
        return None;
    }
    let mut pub_ = ptr::null_mut::<u8>();
    // SAFETY: `key` is live; `pub_` is this frame's writable slot.
    let len = unsafe { EVP_PKEY_get1_encoded_public_key(key, &mut pub_) };
    if len != info.client_share_len || len > out_cap {
        // SAFETY: a non-NULL `pub_` is the allocator's block owned here; `key` is this frame's.
        unsafe {
            if !pub_.is_null() {
                CRYPTO_free(pub_.cast(), ptr::null(), 0);
            }
            EVP_PKEY_free(key);
        }
        return None;
    }
    // SAFETY: `pub_` is readable for `len`; `out` is writable for `out_cap >= len`; the ranges do
    // not overlap (one is a fresh allocation, the other the caller's).
    unsafe {
        ptr::copy_nonoverlapping(pub_, out, len);
        CRYPTO_free(pub_.cast(), ptr::null(), 0);
    }
    Some((key.cast(), len))
}

/// Wrap a peer's hybrid `KeyShareEntry` as the public key the KEM encapsulate/decapsulate path
/// expects. The bytes are the provider's own encoded hybrid public key, so the length is the
/// group's client-share length.
///
/// # Safety
/// `s` is live; `share` is readable for its length.
pub(crate) unsafe fn tls13_hybrid_peer_key(s: *mut Ssl, group: u16, share: &[u8]) -> *mut c_void {
    let Some(info) = crate::ssl::t1_lib::tls13_group_info(group) else {
        return ptr::null_mut();
    };
    if info.hybrid.is_none() || share.len() != info.client_share_len {
        return ptr::null_mut();
    }
    // SAFETY: `s` is live.
    let (libctx, propq) = unsafe { ((*(*s).ctx).libctx, (*(*s).ctx).propq()) };
    // SAFETY: the algorithm name is a static NUL-terminated string; `share` is readable for its
    // length; the constructor answers a fresh key owned by the caller.
    unsafe {
        EVP_PKEY_new_raw_public_key_ex(
            libctx,
            info.keygen_alg.as_ptr(),
            propq,
            share.as_ptr(),
            share.len(),
        )
        .cast()
    }
}

/// The responder's half of a hybrid TLS1.3 exchange: encapsulate to the client's hybrid public
/// key, writing the server's `KeyShareEntry` into `out_share` and the combined shared secret into
/// `out_secret` (classical ‖ ML-KEM in the authority's per-group order).
///
/// A length that disagrees with the group table is a refusal, and the secret buffer is cleansed
/// before returning so no partial secret survives.
///
/// # Safety
/// `s` is live; `peer_key` is a live hybrid `EVP_PKEY`; the output buffers are writable for
/// their stated capacities.
pub(crate) unsafe fn tls13_server_encapsulate(
    s: *mut Ssl,
    group: u16,
    peer_key: *mut c_void,
    out_share: *mut u8,
    out_share_cap: usize,
    out_secret: *mut u8,
    out_secret_cap: usize,
) -> Option<(usize, usize)> {
    use crate::crypto_abi::{EVP_PKEY_encapsulate, EVP_PKEY_encapsulate_init};

    let info = crate::ssl::t1_lib::tls13_group_info(group)?;
    if info.hybrid.is_none()
        || peer_key.is_null()
        || out_share.is_null()
        || out_secret.is_null()
        || out_share_cap < info.server_share_len
        || out_secret_cap < info.shared_len
    {
        return None;
    }
    // SAFETY: `s` is live.
    let (libctx, propq) = unsafe { ((*(*s).ctx).libctx, (*(*s).ctx).propq()) };
    // SAFETY: `peer_key` is a live key; the context borrows it for this call only.
    let ctx = unsafe { EVP_PKEY_CTX_new_from_pkey(libctx, peer_key.cast::<EvpPkey>(), propq) };
    if ctx.is_null() {
        return None;
    }
    let mut clen = out_share_cap;
    let mut slen = out_secret_cap;
    // SAFETY: `ctx` is live; the output buffers are writable for their capacities; the lengths are
    // this frame's locals.
    let ok = unsafe {
        EVP_PKEY_encapsulate_init(ctx, ptr::null()) > 0
            && EVP_PKEY_encapsulate(ctx, out_share, &mut clen, out_secret, &mut slen) > 0
    };
    // SAFETY: `ctx` is this frame's own context.
    unsafe { EVP_PKEY_CTX_free(ctx) };
    if !ok || clen != info.server_share_len || slen != info.shared_len {
        // SAFETY: `out_secret` is writable for `out_secret_cap` bytes.
        unsafe { crate::ssl::crypto_abi::OPENSSL_cleanse(out_secret.cast(), out_secret_cap) };
        return None;
    }
    Some((clen, slen))
}

/// The initiator's half of a hybrid TLS1.3 exchange: decapsulate the server's `KeyShareEntry`
/// with the client's hybrid private key. A wrong-length share is refused before any KEM call
/// (a decode error), distinct from a correct-length ciphertext the KEM rejects or implicitly
/// rejects.
///
/// # Safety
/// `s` is live; `client_key` is a live hybrid `EVP_PKEY`; `server_share` is readable for its
/// length; `out_secret` is writable for `out_secret_cap` bytes.
pub(crate) unsafe fn tls13_client_decapsulate(
    s: *mut Ssl,
    group: u16,
    client_key: *mut c_void,
    server_share: &[u8],
    out_secret: *mut u8,
    out_secret_cap: usize,
) -> Option<usize> {
    use crate::crypto_abi::{EVP_PKEY_decapsulate, EVP_PKEY_decapsulate_init};

    let info = crate::ssl::t1_lib::tls13_group_info(group)?;
    if info.hybrid.is_none()
        || client_key.is_null()
        || out_secret.is_null()
        || server_share.len() != info.server_share_len
        || out_secret_cap < info.shared_len
    {
        return None;
    }
    // SAFETY: `s` is live.
    let (libctx, propq) = unsafe { ((*(*s).ctx).libctx, (*(*s).ctx).propq()) };
    // SAFETY: `client_key` is a live key; the context borrows it for this call only.
    let ctx = unsafe { EVP_PKEY_CTX_new_from_pkey(libctx, client_key.cast::<EvpPkey>(), propq) };
    if ctx.is_null() {
        return None;
    }
    let mut slen = out_secret_cap;
    // SAFETY: `ctx` is live; `out_secret` is writable for `out_secret_cap`; `server_share` is
    // readable for its length.
    let ok = unsafe {
        EVP_PKEY_decapsulate_init(ctx, ptr::null()) > 0
            && EVP_PKEY_decapsulate(
                ctx,
                out_secret,
                &mut slen,
                server_share.as_ptr(),
                server_share.len(),
            ) > 0
    };
    // SAFETY: `ctx` is this frame's own context.
    unsafe { EVP_PKEY_CTX_free(ctx) };
    if !ok || slen != info.shared_len {
        // SAFETY: `out_secret` is writable for `out_secret_cap` bytes.
        unsafe { crate::ssl::crypto_abi::OPENSSL_cleanse(out_secret.cast(), out_secret_cap) };
        return None;
    }
    Some(slen)
}

/// `int ssl_derive(...)` — `s3_lib.c:5474-5528`, the ECDH half: `shared = derive(privkey,
/// pubkey)`.
///
/// # Safety
/// `s` is live; `privkey`/`pubkey` are live keys; `out` writable for `out_cap`; `out_len`
/// writable.
pub(crate) unsafe fn tls13_derive_shared(
    s: *mut Ssl,
    privkey: *mut c_void,
    pubkey: *mut c_void,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> c_int {
    if privkey.is_null() || pubkey.is_null() {
        return 0;
    }
    // SAFETY: `s` is live.
    let (libctx, propq) = unsafe { ((*(*s).ctx).libctx, (*(*s).ctx).propq()) };
    // SAFETY: `privkey` is live.
    let pctx = unsafe { EVP_PKEY_CTX_new_from_pkey(libctx, privkey.cast::<EvpPkey>(), propq) };
    if pctx.is_null() {
        return 0;
    }
    let mut rv = 0;
    // SAFETY: `pctx` is live; `pubkey` is live.
    unsafe {
        if EVP_PKEY_derive_init(pctx) > 0
            && EVP_PKEY_derive_set_peer(pctx, pubkey.cast::<EvpPkey>()) > 0
        {
            let mut l = out_cap;
            if EVP_PKEY_derive(pctx, out, &mut l) > 0 {
                if !out_len.is_null() {
                    *out_len = l;
                }
                rv = 1;
            }
        }
        EVP_PKEY_CTX_free(pctx);
    }
    rv
}

// --- record protection ---------------------------------------------------------------------

/// `EVP_CTRL_AEAD_SET_IVLEN`/nonce derivation: `nonce = iv XOR seq` over the trailing 8 bytes
/// (`tls13_meth.c`, `tls13_enc`). Returns `None` for an IV length outside 8..=16 rather than
/// indexing with an unchecked offset.
fn make_nonce(iv: &[u8; 16], iv_len: usize, seq: u64) -> Option<[u8; 16]> {
    if !(8..=16).contains(&iv_len) {
        return None;
    }
    let mut nonce = [0u8; 16];
    nonce[..iv_len].copy_from_slice(&iv[..iv_len]);
    let tail = nonce.get_mut(iv_len - 8..iv_len)?;
    for (n, s) in tail.iter_mut().zip(seq.to_be_bytes()) {
        *n ^= s;
    }
    Some(nonce)
}

/// A caller-supplied writable record region.
///
/// The record layer hands this function a raw pointer and a capacity, not an
/// initialised slice. `new` is the one unsafe construction; every subsequent
/// write is bounds-checked against the capacity, so no typed slice is ever formed
/// over memory the caller has not written and no offset can leave the region.
struct OutRegion {
    ptr: *mut u8,
    len: usize,
}

impl OutRegion {
    /// # Safety
    /// `ptr` is writable for `len` bytes (or `len == 0`), and the region does not
    /// overlap any buffer read by the caller of this function.
    unsafe fn new(ptr: *mut u8, len: usize) -> Option<Self> {
        if len != 0 && ptr.is_null() {
            return None;
        }
        Some(Self { ptr, len })
    }

    fn len(&self) -> usize {
        self.len
    }

    /// Copy `bytes` into the checked offset. False is a refusal, never a partial
    /// write.
    fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        // SAFETY: `offset..end` is inside the caller's writable region (`new`'s
        // contract, checked above); `bytes` is a distinct readable slice.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(offset), bytes.len())
        };
        true
    }

    /// The checked start of a `len`-byte writable sub-region, for the AEAD
    /// output. Passing the pointer to an FFI call is safe because the extent was
    /// checked against the caller's capacity.
    fn slot(&self, offset: usize, len: usize) -> Option<*mut u8> {
        let end = offset.checked_add(len)?;
        if end > self.len {
            return None;
        }
        // SAFETY: `offset..end` is inside the caller's writable region.
        Some(unsafe { self.ptr.add(offset) })
    }

    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

/// `tls13_enc` (`ssl/record/methods/tls13_meth.c`): seal `plain || content_type` under the write
/// key. `out` receives the full record (`type || version || length || ciphertext || tag`); the
/// return is its total length, or -1.
///
/// # Safety
/// `s` is live; `plain` readable for `len`; `out` writable for `len + 1 + tag + 5` and distinct
/// from `plain`.
pub(crate) unsafe fn tls13_encrypt_record(
    s: *mut Ssl,
    content_type: u8,
    plain: *const u8,
    len: usize,
    out: *mut u8,
) -> isize {
    // SAFETY: `s` is live; `plain` is readable for `len`; `out` is writable for the computed
    // `out_len`, which is checked before the region is constructed.
    unsafe {
        let tag_len = (*s).cipher_tag_len;
        let iv_len = (*s).cipher_iv_len;
        let key_len = (*s).cipher_key_len;
        let Some(nonce) = make_nonce(&(*s).enc_iv, iv_len, (*s).enc_seq) else {
            return -1;
        };
        // The inner plaintext is `plain || content_type` in a fixed scratch block, and the
        // record length is a two-byte field; both are refusals rather than overflows.
        let inner_len = match len.checked_add(1) {
            Some(n) if n <= TLS13_HS_BUF_LEN + 1 => n,
            _ => return -1,
        };
        let rec_len = match inner_len.checked_add(tag_len) {
            Some(n) if n <= u16::MAX as usize => n,
            _ => return -1,
        };
        let Some(out_len) = 5usize.checked_add(rec_len) else {
            return -1;
        };
        // SAFETY: `out` is the caller's region, writable for `out_len` per the contract.
        let Some(mut out) = OutRegion::new(out, out_len) else {
            return -1;
        };
        let plain: &[u8] = if len == 0 {
            &[]
        } else {
            // SAFETY: `plain` is readable for `len` per the contract, and `len != 0`.
            core::slice::from_raw_parts(plain, len)
        };
        // Header: `type || version || length`, the AEAD AAD (`tls13_enc`). The outer record version
        // is TLS 1.2 (`0x0303`), never TLS 1.3 (`rec_layer_s3.c:395-405`, RFC 8446 §5.1).
        let hdr = [
            SSL3_RT_APPLICATION_DATA,
            (TLS1_2_VERSION >> 8) as u8,
            TLS1_2_VERSION as u8,
            (rec_len >> 8) as u8,
            rec_len as u8,
        ];
        if !out.write(0, &hdr) {
            return -1;
        }
        // Inner plaintext: content then the real content type. The block is heap-allocated through
        // the crate's allocator seam: a record-sized stack array would put a frame larger than
        // radsecproxy's whole 32 KiB accept thread on every handshake/application write. It is a
        // cleansed block, so the plaintext is released through `OPENSSL_clear_free` on every path.
        let Some(inner_block) = OwnedBuf::new_cleansed(inner_len, SeamFile::NULL, 0) else {
            return -1;
        };
        // The block is raw allocator memory. Write it in full before forming the slice the cipher
        // reads, so no reference ever covers an uninitialised byte.
        // SAFETY (outer block): the block is allocated for `inner_len` bytes; `len + 1 == inner_len`.
        if len != 0 {
            core::ptr::copy_nonoverlapping(plain.as_ptr(), inner_block.as_ptr(), len);
        }
        *inner_block.as_ptr().add(len) = content_type;
        // SAFETY (outer block): every byte of the block was just initialised.
        let inner: &[u8] = core::slice::from_raw_parts(inner_block.as_ptr(), inner_len);

        // SAFETY: no preconditions.
        let ctx = EVP_CIPHER_CTX_new();
        if ctx.is_null() {
            return -1;
        }
        let mut ok = false;
        // SAFETY: `ctx` is live; the cipher/key/nonce are the connection's.
        if EVP_EncryptInit_ex(
            ctx,
            (*s).tls13_cipher.cast(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        ) == 1
            && EVP_CIPHER_CTX_ctrl(
                ctx,
                EVP_CTRL_AEAD_SET_IVLEN,
                iv_len as c_int,
                ptr::null_mut(),
            ) == 1
            && EVP_EncryptInit_ex(
                ctx,
                ptr::null(),
                ptr::null_mut(),
                (*s).enc_key.as_ptr(),
                nonce.as_ptr(),
            ) == 1
        {
            let mut l: c_int = 0;
            let aad = EVP_EncryptUpdate(
                ctx,
                ptr::null_mut(),
                &mut l,
                hdr.as_ptr(),
                hdr.len() as c_int,
            );
            let Some(body_ptr) = out.slot(5, inner_len) else {
                // SAFETY (outer block): `ctx` is this frame's.
                EVP_CIPHER_CTX_free(ctx);
                return -1;
            };
            let body = if aad == 1 {
                EVP_EncryptUpdate(ctx, body_ptr, &mut l, inner.as_ptr(), inner_len as c_int)
            } else {
                0
            };
            // `EVP_EncryptUpdate` reports a non-negative byte count; a count past the
            // buffer is refused instead of being used as an offset.
            let mut outl = match usize::try_from(l) {
                Ok(n) if n <= inner_len => n,
                _ => usize::MAX,
            };
            let mut fl: c_int = 0;
            let fin = if body == 1 && outl <= inner_len {
                // SAFETY (outer block): `body_ptr + outl` is within (or one past) the
                // `inner_len`-byte ciphertext slot; the AEAD final writes no plaintext bytes.
                EVP_EncryptFinal_ex(ctx, body_ptr.add(outl), &mut fl)
            } else {
                0
            };
            if fin == 1 && fl > 0 {
                outl = outl.saturating_add(fl as usize);
            }
            // The published record has exactly `inner_len` ciphertext bytes followed by the tag;
            // a shorter update would leave a gap of uninitialised caller memory inside the record.
            let tag = if body == 1 && fin == 1 && outl == inner_len {
                match out.slot(5 + outl, tag_len) {
                    Some(slot) => EVP_CIPHER_CTX_ctrl(
                        ctx,
                        EVP_CTRL_AEAD_GET_TAG,
                        tag_len as c_int,
                        slot.cast(),
                    ),
                    None => 0,
                }
            } else {
                0
            };
            if body == 1 && fin == 1 && outl == inner_len && tag == 1 {
                (*s).enc_seq += 1;
                ok = true;
            }
            let _ = key_len;
        }
        // SAFETY: `ctx` is this frame's.
        EVP_CIPHER_CTX_free(ctx);
        if ok {
            out.len() as isize
        } else {
            -1
        }
    }
}

/// Strip the TLS 1.3 record padding and return `(content_len, inner_content_type)`.
///
/// The inner plaintext is `content || type || zeros*`; the type is the last non-zero byte.
/// Returning `Option` makes both extents structural: an all-zero plaintext has no type, and on
/// success `content_len < plain.len()`, so `plain[content_len]` is the in-range type byte.
fn strip_record_padding(plain: &[u8]) -> Option<(usize, u8)> {
    let mut pos = plain.len();
    while pos > 0 && plain[pos - 1] == 0 {
        pos -= 1;
    }
    if pos == 0 {
        return None;
    }
    Some((pos - 1, plain[pos - 1]))
}

/// `tls13_dec` (`ssl/record/methods/tls13_meth.c`): open the record `hdr || ct` under the read
/// key. `out` receives the inner content; `*content_type` the inner type; the return is the inner
/// content length, or -1.
///
/// # Safety
/// `s` is live; `ct` readable for `ct_len`; `out` writable for `out_cap` and distinct from `ct`;
/// `content_type` writable.
pub(crate) unsafe fn tls13_decrypt_record(
    s: *mut Ssl,
    hdr: &[u8; 5],
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_cap: usize,
    content_type: *mut u8,
) -> isize {
    // SAFETY: `s` is live; `ct` is readable for `ct_len`; `out` is writable for `out_cap`;
    // `content_type` is writable.
    unsafe {
        let tag_len = (*s).cipher_tag_len;
        let iv_len = (*s).cipher_iv_len;
        if ct_len < tag_len {
            return -1;
        }
        let Some(nonce) = make_nonce(&(*s).dec_iv, iv_len, (*s).dec_seq) else {
            return -1;
        };
        let ct_body_len = ct_len - tag_len;
        if ct_body_len > TLS13_HS_BUF_LEN + 1 {
            return -1;
        }
        let ct: &[u8] = if ct_len == 0 {
            &[]
        } else {
            // SAFETY: `ct` is readable for `ct_len` per the contract, and `ct_len != 0`.
            core::slice::from_raw_parts(ct, ct_len)
        };
        let (body_ct, tag) = ct.split_at(ct_body_len);
        // The plaintext block is heap-allocated through the crate's allocator seam; a record-sized
        // stack array would overflow a small accept thread. It is a cleansed block, so the
        // decrypted plaintext (and any partial output on tag failure) is wiped before release.
        let plain_cap = ct_body_len.max(1);
        let Some(plain_block) = OwnedBuf::new_cleansed(plain_cap, SeamFile::NULL, 0) else {
            return -1;
        };
        // The block stays a raw writable region until the AEAD has authenticated it. A typed slice
        // over the whole capacity would cover uninitialised allocator bytes.
        let plain_ptr = plain_block.as_ptr();
        // SAFETY: no preconditions.
        let ctx = EVP_CIPHER_CTX_new();
        if ctx.is_null() {
            return -1;
        }
        let mut ok = false;
        let mut outl: usize = 0;
        // SAFETY: `ctx` is live; the cipher/key/nonce are the connection's.
        if EVP_DecryptInit_ex(
            ctx,
            (*s).tls13_cipher.cast(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        ) == 1
            && EVP_CIPHER_CTX_ctrl(
                ctx,
                EVP_CTRL_AEAD_SET_IVLEN,
                iv_len as c_int,
                ptr::null_mut(),
            ) == 1
            && EVP_DecryptInit_ex(
                ctx,
                ptr::null(),
                ptr::null_mut(),
                (*s).dec_key.as_ptr(),
                nonce.as_ptr(),
            ) == 1
        {
            let mut l: c_int = 0;
            let aad = EVP_DecryptUpdate(
                ctx,
                ptr::null_mut(),
                &mut l,
                hdr.as_ptr(),
                hdr.len() as c_int,
            );
            let body = if aad == 1 {
                EVP_DecryptUpdate(
                    ctx,
                    plain_ptr,
                    &mut l,
                    body_ct.as_ptr(),
                    ct_body_len as c_int,
                )
            } else {
                0
            };
            // A reported length past the plaintext block is refused rather than used as an
            // offset into it or into `out`.
            outl = match usize::try_from(l) {
                Ok(n) if n <= plain_cap => n,
                _ => usize::MAX,
            };
            let tagset = if body == 1 && outl <= plain_cap {
                EVP_CIPHER_CTX_ctrl(
                    ctx,
                    EVP_CTRL_AEAD_SET_TAG,
                    tag_len as c_int,
                    tag.as_ptr().cast_mut().cast(),
                )
            } else {
                0
            };
            let mut fl: c_int = 0;
            let fin = if body == 1 && tagset == 1 && outl <= plain_cap {
                // SAFETY (outer block): `plain_ptr + outl` is within (or one past) the
                // `plain_cap`-byte region; the AEAD final writes no plaintext bytes.
                EVP_DecryptFinal_ex(ctx, plain_ptr.add(outl), &mut fl)
            } else {
                0
            };
            if fin == 1 && fl > 0 {
                outl = outl.saturating_add(fl as usize);
            }
            // An AEAD plaintext is exactly the ciphertext body length; a shorter or longer
            // reported extent is refused before the padding walk reads it.
            if body == 1 && fin == 1 && outl == ct_body_len {
                ok = true;
            }
        }
        // SAFETY: `ctx` is this frame's.
        EVP_CIPHER_CTX_free(ctx);
        if !ok {
            return -1;
        }
        // Only the authenticated prefix is initialised; deriving the slice here keeps every read
        // inside bytes the cipher wrote.
        // SAFETY: the AEAD wrote `outl == ct_body_len <= plain_cap` bytes of the block.
        let plain: &[u8] = core::slice::from_raw_parts(plain_ptr, outl);
        let Some((content_len, inner_type)) = strip_record_padding(plain) else {
            return -1;
        };
        if content_len > out_cap {
            return -1;
        }
        // SAFETY: `content_len <= out_cap` was checked above, so `out` is writable for the whole
        // copy; it need not be initialised and is only written, never read. `plain` is a distinct
        // cleansed allocation.
        if content_len != 0 {
            core::ptr::copy_nonoverlapping(plain.as_ptr(), out, content_len);
        }
        *content_type = inner_type;
        (*s).dec_seq += 1;
        content_len as isize
    }
}

/// Build `mtype || length || body`, write it as one handshake record and append it to the
/// transcript (`ssl3_do_write`/`ssl3_finish_mac`, `statem.c`).
///
/// # Safety
/// `s` is live; `body` readable for `body_len`.
pub(crate) unsafe fn write_handshake_message(
    s: *mut Ssl,
    mtype: u8,
    body: *const u8,
    body_len: usize,
) -> c_int {
    // `SSL3_RT_HANDSHAKE` — `ssl3.h` (22).
    const SSL3_RT_HANDSHAKE: u8 = 22;
    let Some(total) = body_len.checked_add(4) else {
        return 0;
    };
    if total > 17000 {
        return 0;
    }
    // The framed message is heap-allocated through the crate's allocator seam, so a handshake
    // write no longer places a 17000-byte frame on the caller's stack. Its single release is the
    // handle's `Drop` on every return below.
    let Some(msg_block) = OwnedBuf::new(17000, SeamFile::NULL, 0) else {
        return 0;
    };
    // SAFETY: the block is writable for 17000 bytes and `total <= 17000` was checked above.
    let Some(mut msg) = (unsafe { OutRegion::new(msg_block.as_ptr(), 17000) }) else {
        return 0;
    };
    let header = [
        mtype,
        (body_len >> 16) as u8,
        (body_len >> 8) as u8,
        body_len as u8,
    ];
    if !msg.write(0, &header) {
        return 0;
    }
    if body_len != 0 {
        // SAFETY: `body` is readable for `body_len` per the contract.
        let body: &[u8] = unsafe { core::slice::from_raw_parts(body, body_len) };
        if !msg.write(4, body) {
            return 0;
        }
    }
    let msg = msg.as_ptr();
    // SAFETY: `s` is live; `msg` is `total` initialised bytes.
    let r = unsafe {
        crate::ssl::record::rec_layer_s3::ssl3_write_bytes(s, SSL3_RT_HANDSHAKE, msg, total)
    };
    if r > 0 {
        // SAFETY: `s` is live; `msg` is `total` initialised bytes.
        unsafe { transcript_update(s, msg, total) };
        // `ssl3_do_write`'s `msg_callback` (`statem_lib.c:114-118`): the authority reports every
        // handshake message written, with `s->version` and `SSL3_RT_HANDSHAKE`.
        // SAFETY: `s` is live; `msg` is `total` initialised bytes.
        unsafe {
            if let Some(cb) = (*s).msg_callback {
                cb(
                    1,
                    (*s).version,
                    SSL3_RT_HANDSHAKE as c_int,
                    msg.cast(),
                    total,
                    s,
                    (*s).msg_callback_arg,
                );
            }
        }
    }
    r
}

/// `size_t tls13_final_finish_mac(...)` for this side's secret, written as the Finished body
/// (`ssl3_take_mac`, `statem_lib.c:762`; `tls_construct_finished`, `statem_lib.c:618`). The
/// transcript excludes the Finished being sent, which is why the MAC is taken before
/// [`write_handshake_message`] appends it.
///
/// # Safety
/// `s` is live; `secret` readable for the hash length.
pub(crate) unsafe fn tls13_construct_finished(s: *mut Ssl, secret: *const u8) -> c_int {
    // `SSL3_MT_FINISHED` — `ssl3.h` (20).
    const SSL3_MT_FINISHED: u8 = 20;
    // SAFETY: `s` is live; `hs_md_len` is the negotiated hash length.
    let hash_len = unsafe { (*s).hs_md_len };
    if hash_len == 0 || hash_len > HASH_MAX {
        return 0;
    }
    // SAFETY: `secret` is readable for the hash length per the contract.
    let secret: &[u8] = unsafe { core::slice::from_raw_parts(secret, hash_len) };
    let mut out = SecretArray::<HASH_MAX>::new();
    // SAFETY: `s` is live; `out` is the hash-sized writable prefix.
    let n = unsafe { tls13_finished_mac(s, secret, out.as_mut_slice()) };
    let Some(verify_data) = out.as_slice().get(..n).filter(|data| !data.is_empty()) else {
        return 0;
    };
    // Refuse before writing if the verify_data cannot be recorded for `SSL_get_finished`.
    // The binding array is fixed at `EVP_MAX_MD_SIZE`.
    if crate::ssl::ssl_lib::EVP_MAX_MD_SIZE < verify_data.len() {
        return 0;
    }
    // SAFETY: `s` is live; `verify_data` is initialised and bounded by `out`.
    let r = unsafe {
        write_handshake_message(s, SSL3_MT_FINISHED, verify_data.as_ptr(), verify_data.len())
    };
    if r > 0 {
        // SAFETY: `s` is live; the check above established that `finish_md` holds this value.
        unsafe {
            let Some(slot) = (*s).finish_md.get_mut(..verify_data.len()) else {
                return 0;
            };
            slot.copy_from_slice(verify_data);
            (*s).finish_md_len = verify_data.len();
        }
    }
    r
}

/// `tls_process_finished`'s verify half (`statem_lib.c:843`): compare the peer's verify_data with
/// the expected `HMAC(finished_key, transcript)` taken *before* the Finished is appended.
///
/// # Safety
/// `s` is live; `msg` is the full handshake message (`type || length || body`); `secret` readable
/// for the hash length.
pub(crate) unsafe fn tls13_process_finished(s: *mut Ssl, msg: &[u8], secret: *const u8) -> c_int {
    if msg.len() < 4 {
        return 0;
    }
    let blen = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if 4 + blen > msg.len() {
        return 0;
    }
    let body = &msg[4..4 + blen];
    // SAFETY: `s` is live; `hs_md_len` is the negotiated hash length.
    let hash_len = unsafe { (*s).hs_md_len };
    if hash_len == 0 || hash_len > HASH_MAX {
        return 0;
    }
    // SAFETY: `secret` is readable for the hash length per the contract.
    let secret: &[u8] = unsafe { core::slice::from_raw_parts(secret, hash_len) };
    let mut expected = SecretArray::<HASH_MAX>::new();
    // SAFETY: `s` is live; `expected` is the hash-sized writable prefix.
    let n = unsafe { tls13_finished_mac(s, secret, expected.as_mut_slice()) };
    let Some(verify_data) = expected.as_slice().get(..n).filter(|data| !data.is_empty()) else {
        return 0;
    };
    if verify_data.len() != body.len() {
        return 0;
    }
    let mut diff = 0u8;
    for (a, b) in verify_data.iter().zip(body) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return 0;
    }
    // The binding array is fixed at `EVP_MAX_MD_SIZE`.
    if crate::ssl::ssl_lib::EVP_MAX_MD_SIZE < verify_data.len() {
        return 0;
    }
    // SAFETY: `s` is live; the check above established that `peer_finish_md` holds this value;
    // `msg` is the full message.
    unsafe {
        let Some(slot) = (*s).peer_finish_md.get_mut(..verify_data.len()) else {
            return 0;
        };
        slot.copy_from_slice(verify_data);
        (*s).peer_finish_md_len = verify_data.len();
        transcript_update(s, msg.as_ptr(), msg.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssl::crypto_abi::CRYPTO_free;

    fn hdr_of(rec: &[u8]) -> [u8; 5] {
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&rec[..5]);
        hdr
    }

    fn hex(s: &str) -> Vec<u8> {
        assert!(
            s.len().is_multiple_of(2),
            "hex string has an even number of digits"
        );
        (0..s.len())
            .step_by(2)
            .map(|i| {
                let parsed = u8::from_str_radix(&s[i..i + 2], 16);
                assert!(parsed.is_ok(), "hex digit");
                parsed.unwrap_or(0)
            })
            .collect()
    }

    /// Test-only safe wrapper: `EVP_sha256()` is a live static method table and every
    /// buffer is a Rust slice.
    fn expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) -> c_int {
        // SAFETY: `EVP_sha256()` returns a live static method table; the buffers are
        // the caller's slices for their full lengths.
        unsafe { hkdf_expand_label(EVP_sha256(), secret, label, context, out) }
    }

    /// Test-only safe wrapper for Derive-Secret under SHA-256.
    fn derive_secret_sha256(secret: &[u8], label: &[u8], hash: &[u8], out: &mut [u8]) -> c_int {
        // SAFETY: `EVP_sha256()` returns a live static method table; the buffers are
        // the caller's slices for their full lengths.
        unsafe { derive_secret(EVP_sha256(), secret, label, hash, out) }
    }

    /// RFC 8446 §7.1 `Derive-Secret(early_secret, "derived", "")` for SHA-256.
    ///
    /// Vector: `draft-ietf-tls-tls13-vectors-06` §3 "Simple 1-RTT Handshake",
    /// step "server derive secret for handshake `tls13 derived`" (the draft RFC
    /// 8446 Appendix C cites as `[TLS13-TRACES]`). PRK and output are the draft's
    /// `secret`/`output`; the context is SHA-256 of the empty transcript.
    #[test]
    fn derive_secret_matches_tls13_test_vector() {
        let secret = hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        let empty_hash = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let expected = hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
        let mut out = [0u8; 32];
        let r = derive_secret_sha256(&secret, b"derived", &empty_hash, &mut out);
        assert_eq!(r, 1);
        assert_eq!(&out[..], &expected[..]);
    }

    /// RFC 8446 §7.1 `HKDF-Expand-Label(server_hs_secret, "key", "", 16)`.
    ///
    /// Vector: `draft-ietf-tls-tls13-vectors-06` §3, step "server derive write
    /// traffic keys for handshake data"; its `key info` bytes are checked against
    /// `encode_hkdf_label` as well, so the framing (not just the output) is pinned.
    #[test]
    fn hkdf_expand_label_matches_tls13_test_vector() {
        let secret = hex("3b7a839c239ef2bf0b7305a0e0c4e5a8c6c69330a753b308f5e3a83aa2ef6979");
        let expected = hex("c66cb1aec519df44c91e10995511ac8b");
        let mut out = [0u8; 16];
        let r = expand_label(&secret, b"key", &[], &mut out);
        assert_eq!(r, 1);
        assert_eq!(&out[..], &expected[..]);

        let mut info = [0u8; HKDF_LABEL_MAX];
        let encoded = encode_hkdf_label(out.len(), b"key", &[], &mut info);
        assert!(encoded.is_some(), "the fixed key label is encodable");
        let n = encoded.unwrap_or(0);
        assert_eq!(&info[..n], &hex("001009746c733133206b657900")[..]);
    }

    /// The largest fields RFC 8446 §7.1 permits: `"tls13 "` plus a 249-byte label is
    /// exactly 255 bytes (`TLS13_MAX_LABEL_LEN`, `tls13_enc.c:21`), and a 255-byte
    /// context fills the other one-byte length. Together they need 514 bytes of
    /// `HkdfLabel`, which is why the fixed information block is `HKDF_LABEL_MAX` and
    /// not the old 512-byte buffer.
    #[test]
    fn hkdf_expand_label_accepts_maximum_label_and_context() {
        let label = [b'a'; 249];
        let context = [0x5au8; 255];
        let secret = [7u8; 32];
        let mut out = [0u8; 32];
        let r = expand_label(&secret, &label, &context, &mut out);
        assert_eq!(r, 1);
        assert_ne!(out, [0u8; 32]);

        let mut info = [0u8; HKDF_LABEL_MAX];
        let encoded = encode_hkdf_label(32, &label, &context, &mut info);
        assert!(
            encoded.is_some(),
            "the maximum label and context are encodable"
        );
        let n = encoded.unwrap_or(0);
        assert_eq!(n, 2 + 1 + 255 + 1 + 255);
        assert_eq!(&info[..2], &32u16.to_be_bytes());
        assert_eq!(info[2], 255, "label length is prefix + label");
        assert_eq!(&info[3..9], b"tls13 ");
        assert_eq!(info[258], 255, "context length");
        assert_eq!(&info[259..n], &context[..]);
    }

    /// `"tls13 " + label` must fit one byte: 250 label bytes make 256 and are refused
    /// by the encoder before any output is produced.
    #[test]
    fn hkdf_expand_label_refuses_an_over_long_label() {
        let label = [b'a'; 250];
        let secret = [7u8; 32];
        let mut out = [0u8; 32];
        let mut info = [0u8; HKDF_LABEL_MAX];
        assert!(encode_hkdf_label(32, &label, &[], &mut info).is_none());
        let r = expand_label(&secret, &label, &[], &mut out);
        assert_eq!(r, 0);
    }

    /// A short output buffer is a legal HKDF output length; the expansion writes exactly
    /// that many bytes and does not touch any byte after it.
    #[test]
    fn hkdf_expand_label_fills_a_short_output() {
        let secret = hex("3b7a839c239ef2bf0b7305a0e0c4e5a8c6c69330a753b308f5e3a83aa2ef6979");
        let mut buf = [0x5au8; 2];
        let r = expand_label(&secret, b"key", &[], &mut buf[..1]);
        assert_eq!(r, 1);
        assert_eq!(buf[1], 0x5a, "the byte after the short output is untouched");

        let mut empty = [0u8; 0];
        let r = expand_label(&secret, b"key", &[], &mut empty);
        assert_eq!(r, 1, "an empty expansion is legal HKDF");
    }

    /// The `uint16 length` field is two bytes; an output length that does not fit is
    /// refused by the encoder rather than truncated to 16 bits.
    #[test]
    fn hkdf_expand_label_refuses_an_output_length_that_does_not_fit_u16() {
        let secret = [7u8; 32];
        let mut out = vec![0u8; u16::MAX as usize + 1];
        let mut info = [0u8; HKDF_LABEL_MAX];
        assert!(encode_hkdf_label(out.len(), b"key", &[], &mut info).is_none());
        let r = expand_label(&secret, b"key", &[], &mut out);
        assert_eq!(r, 0);
    }

    /// The `HkdfLabel` encoder writes a one-byte context length; a context that does not fit is
    /// refused before either the length truncation or the copy, while the SHA-256 transcript
    /// length the schedule actually uses still expands.
    #[test]
    fn hkdf_expand_label_refuses_a_context_that_does_not_fit_its_length_byte() {
        let secret = [7u8; 32];
        let context = [0u8; 256];
        let mut out = [0u8; 32];
        assert_eq!(
            expand_label(&secret, b"key", &context, &mut out),
            0,
            "a 256-byte context cannot be encoded in the label"
        );
        assert_eq!(
            expand_label(&secret, b"key", &context[..32], &mut out),
            1,
            "the SHA-256 transcript length is accepted"
        );
        assert_ne!(out, [0u8; 32], "the accepted expansion produced output");
    }

    /// The provider `HKDF`/`TLS13-KDF` paths must be byte-identical to the direct
    /// HMAC reference: extract (non-empty and empty salt), expand-label at the
    /// boundary lengths, and Derive-Secret, over both SHA-256 and SHA-384.
    #[test]
    fn provider_hkdf_matches_the_direct_reference() {
        let (sha256, sha384) = (EVP_sha256(), EVP_sha384());
        for (md, hash_len) in [(sha256, 32usize), (sha384, 48usize)] {
            let ikm = [0x5au8; 64];
            let salt = [0xa5u8; 48];
            for s in [&salt[..], &[][..]] {
                let mut got = vec![0u8; hash_len];
                let mut want = vec![0u8; hash_len];
                // SAFETY: `md` is a live method table; buffers are this frame's slices.
                let rg = unsafe { hkdf_extract(md, s, &ikm, &mut got) };
                // SAFETY: as above.
                let rw = unsafe { hkdf_extract_local(md, s, &ikm, &mut want) };
                assert_eq!((rg, rw), (1, 1), "extract success (hash_len {hash_len})");
                assert_eq!(got, want, "extract parity (hash_len {hash_len})");
            }

            let secret = [0x11u8; 48];
            let context = [0x22u8; 32];
            for len in [1usize, hash_len, 2 * hash_len, 255 * hash_len] {
                let mut got = vec![0u8; len];
                let mut want = vec![0u8; len];
                // SAFETY: `md` is a live method table; buffers are this frame's slices.
                let rg =
                    unsafe { hkdf_expand_label(md, &secret, b"c hs traffic", &context, &mut got) };
                // SAFETY: as above.
                let rw = unsafe {
                    hkdf_expand_label_local(md, &secret, b"c hs traffic", &context, &mut want)
                };
                assert_eq!((rg, rw), (1, 1), "expand-label success at {len}");
                assert_eq!(got, want, "expand-label parity at {len}");
            }

            let hash = vec![0x33u8; hash_len];
            let mut got = vec![0u8; hash_len];
            let mut want = vec![0u8; hash_len];
            // SAFETY: `md` is a live method table; buffers are this frame's slices.
            let rg = unsafe { derive_secret(md, &secret, b"derived", &hash, &mut got) };
            // SAFETY: as above.
            let rw = unsafe { hkdf_expand_label_local(md, &secret, b"derived", &hash, &mut want) };
            assert_eq!((rg, rw), (1, 1), "derive-secret success");
            assert_eq!(got, want, "derive-secret parity");
        }
    }

    /// The provider `EVP_MAC` `"HMAC"` path used for Finished verify_data and the PSK
    /// binder must be byte-identical to the direct `HMAC` reference for both SHA-256 and
    /// SHA-384. The key is the digest-sized finished/binder key and the data is the
    /// transcript hash (tested across several transcript lengths).
    #[test]
    fn provider_hmac_matches_the_direct_reference() {
        let (sha256, sha384) = (EVP_sha256(), EVP_sha384());
        for (md, hash_len) in [(sha256, 32usize), (sha384, 48usize)] {
            let key = vec![0x9cu8; hash_len];
            for data_len in [
                0usize,
                1,
                hash_len - 1,
                hash_len,
                hash_len + 1,
                4 * hash_len,
            ] {
                let data = vec![0x3cu8; data_len];
                let mut got = vec![0u8; hash_len];
                let mut want = vec![0u8; hash_len];
                // SAFETY: `md` is a live method table; the buffers are this frame's slices.
                let rg = unsafe { evp_hmac(md, &key, &data, &mut got) };
                let mut l: c_uint = 0;
                // SAFETY: `md` is live; key/data/want are this frame's slices.
                let rw = unsafe {
                    HMAC(
                        md,
                        key.as_ptr().cast(),
                        key.len() as c_int,
                        data.as_ptr(),
                        data.len(),
                        want.as_mut_ptr().cast(),
                        &mut l,
                    )
                };
                assert!(
                    !rw.is_null(),
                    "direct HMAC succeeded (hash_len {hash_len}, data {data_len})"
                );
                assert_eq!(l as usize, hash_len, "direct output length");
                assert_eq!(
                    rg, 1,
                    "provider HMAC succeeded (hash_len {hash_len}, data {data_len})"
                );
                assert_eq!(
                    got, want,
                    "HMAC parity (hash_len {hash_len}, data {data_len})"
                );
            }
        }
    }

    /// One unsafe block owns the zeroed `Ssl`, its digest context and its single release; the
    /// tests below see only slices and byte vectors.
    fn transcript_sha256(before_init: &[u8], after_init: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut points = Vec::new();
        // SAFETY: `s` is a live zeroed `Ssl` owned here; `hs_md_ctx` is created by
        // `tls13_init_transcript` and released before the block; every data pointer is a slice.
        unsafe {
            let s = crate::ssl::adv_alloc::zeroed_ssl();
            assert!(!s.is_null(), "a zeroed Ssl block must be allocatable");
            if !before_init.is_empty() {
                assert_eq!(
                    transcript_update(s, before_init.as_ptr(), before_init.len()),
                    1,
                    "the pre-cipher transcript buffers"
                );
            }
            assert_eq!(tls13_init_transcript(s, 0), 1, "SHA-256 transcript");
            for chunk in after_init {
                if !chunk.is_empty() {
                    assert_eq!(transcript_update(s, chunk.as_ptr(), chunk.len()), 1);
                }
                let mut digest = [0u8; HASH_MAX];
                let mut n = 0usize;
                assert_eq!(
                    transcript_hash(s, digest.as_mut_ptr(), &mut n),
                    1,
                    "the transcript hash is observable at each point"
                );
                assert_eq!(n, 32);
                points.push(digest[..n].to_vec());
            }
            EVP_MD_CTX_free((*s).hs_md_ctx.cast());
            CRYPTO_free(s.cast(), ptr::null(), 0);
        }
        points
    }

    /// SHA-256 at two fixed points: the `"abc"` digest, then the digest of the standard
    /// two-block message after appending its tail. The first point is produced from the
    /// pre-cipher buffer replayed by `tls13_init_transcript`; the second takes the running
    /// `EVP_DigestUpdate` path. Vectors: FIPS 180-4 / RFC 6234 §8.5 SHA-256 test vectors.
    #[test]
    fn transcript_sha256_matches_fips_vectors_at_two_points() {
        let tail = b"dbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let points = transcript_sha256(b"abc", &[&[], tail]);
        assert_eq!(
            points[0],
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            points[1],
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    /// Client application key/IV and the first application-data record of
    /// `draft-ietf-tls-tls13-vectors-06` §3 (record sequence 0).
    const APP_KEY: &str = "88b96ad686c84be55ace18a59cce5c87";
    const APP_IV: &str = "b99dc58cd5ff5ab082fdad19";
    const APP_RECORD: &str = concat!(
        "17030300438c3497da00ae023e53c01b4324b665404c1b49e78fe2bf4d17f6348ae8340551e363a0cd05f2",
        "179c4fef5ad689b5cae0bae94adc63632e571fb79aa91544c6394d28a1"
    );

    fn app_plaintext() -> Vec<u8> {
        (0u8..=0x31).collect()
    }

    fn new_ssl_cipher(key: &[u8], iv: &[u8], seq: u64) -> *mut Ssl {
        // SAFETY: the caller runs this inside its own unsafe block and releases the block.
        unsafe {
            let s = crate::ssl::adv_alloc::zeroed_ssl();
            assert!(!s.is_null());
            (*s).tls13_cipher = crate::crypto_abi::EVP_aes_128_gcm().cast_mut().cast();
            (*s).cipher_key_len = key.len();
            (*s).cipher_iv_len = iv.len();
            (*s).cipher_tag_len = 16;
            (&mut (*s).enc_key)[..key.len()].copy_from_slice(key);
            (&mut (*s).enc_iv)[..iv.len()].copy_from_slice(iv);
            (&mut (*s).dec_key)[..key.len()].copy_from_slice(key);
            (&mut (*s).dec_iv)[..iv.len()].copy_from_slice(iv);
            (*s).enc_seq = seq;
            (*s).dec_seq = seq;
            s
        }
    }

    fn seal_record(key: &[u8], iv: &[u8], seq: u64, plain: &[u8], content_type: u8) -> Vec<u8> {
        let mut rec = vec![0u8; 5 + plain.len() + 1 + 16];
        // SAFETY: `s` is a live fixture; the plaintext and record buffers are this frame's and
        // the record capacity is exactly the sealed extent.
        unsafe {
            let s = new_ssl_cipher(key, iv, seq);
            let n = tls13_encrypt_record(
                s,
                content_type,
                plain.as_ptr(),
                plain.len(),
                rec.as_mut_ptr(),
            );
            assert_eq!(
                (*s).enc_seq,
                seq + 1,
                "a sealed record advances the sequence"
            );
            CRYPTO_free(s.cast(), ptr::null(), 0);
            assert!(n > 0, "seal succeeds");
            rec.truncate(n as usize);
        }
        rec
    }

    struct Opened {
        rc: isize,
        out: Vec<u8>,
        content_type: u8,
        seq: u64,
    }

    fn open_record(
        key: &[u8],
        iv: &[u8],
        seq: u64,
        hdr: &[u8; 5],
        body: &[u8],
        out_cap: usize,
    ) -> Opened {
        let mut out = vec![0u8; out_cap + 1];
        out[out_cap] = 0xAA;
        let mut content_type = 0u8;
        // SAFETY: `s` is a live fixture; `body` and `hdr` are slices; `out` is `out_cap + 1`
        // bytes with the final byte as an overrun canary.
        let (rc, seq_after) = unsafe {
            let s = new_ssl_cipher(key, iv, seq);
            let rc = tls13_decrypt_record(
                s,
                hdr,
                body.as_ptr(),
                body.len(),
                out.as_mut_ptr(),
                out_cap,
                &mut content_type,
            );
            let seq_after = (*s).dec_seq;
            CRYPTO_free(s.cast(), ptr::null(), 0);
            (rc, seq_after)
        };
        assert_eq!(out[out_cap], 0xAA, "no write past out_cap");
        out.truncate(out_cap);
        Opened {
            rc,
            out,
            content_type,
            seq: seq_after,
        }
    }

    /// Exact seal vector: the draft's first client application-data record under the client
    /// application key at sequence 0.
    #[test]
    fn seal_matches_tls13_test_vector_exactly() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let expected = hex(APP_RECORD);
        let rec = seal_record(&key, &iv, 0, &app_plaintext(), SSL3_RT_APPLICATION_DATA);
        assert_eq!(rec, expected);
        assert_eq!(&rec[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(&rec[3..5], &(rec.len() as u16 - 5).to_be_bytes());
    }

    /// Exact open vector: the same record returns the draft's 50-byte payload and type 23.
    #[test]
    fn open_matches_tls13_test_vector() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let rec = hex(APP_RECORD);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 16384);
        assert_eq!(opened.rc, 50);
        assert_eq!(&opened.out[..50], &app_plaintext()[..]);
        assert_eq!(opened.content_type, SSL3_RT_APPLICATION_DATA);
        assert_eq!(opened.seq, 1);
    }

    /// A flipped tag is the single record failure code `-1`; the sequence does not advance and
    /// the caller's output buffer is untouched (the caller maps `-1` to `bad_record_mac`).
    #[test]
    fn open_rejects_a_flipped_tag_without_advancing_the_sequence() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let mut rec = hex(APP_RECORD);
        let last = rec.len() - 1;
        rec[last] ^= 0x01;
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 16384);
        assert_eq!(opened.rc, -1);
        assert_eq!(opened.seq, 0);
        assert!(
            opened.out.iter().all(|b| *b == 0),
            "no plaintext on failure"
        );
    }

    /// Fewer bytes than the tag cannot name a tag; refused before any decryption.
    #[test]
    fn open_rejects_a_truncated_record() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let rec = hex(APP_RECORD);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..5 + 15], 16384);
        assert_eq!(opened.rc, -1);
        assert_eq!(opened.seq, 0);
    }

    /// The largest permitted inner plaintext round-trips at the 16 KiB buffer bound.
    #[test]
    fn seal_open_max_size_record_round_trips() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let plain: Vec<u8> = (0..TLS13_HS_BUF_LEN).map(|i| (i % 251) as u8).collect();
        let rec = seal_record(&key, &iv, 0, &plain, SSL3_RT_APPLICATION_DATA);
        assert_eq!(rec.len(), 5 + TLS13_HS_BUF_LEN + 1 + 16);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], TLS13_HS_BUF_LEN);
        assert_eq!(opened.rc, TLS13_HS_BUF_LEN as isize);
        assert_eq!(opened.out, plain);
        assert_eq!(opened.content_type, SSL3_RT_APPLICATION_DATA);
        assert_eq!(opened.seq, 1);
    }

    /// Zero-length application data still seals `content_type` and opens to length 0.
    #[test]
    fn seal_open_zero_length_plaintext_round_trips() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let rec = seal_record(&key, &iv, 0, &[], SSL3_RT_APPLICATION_DATA);
        assert_eq!(rec.len(), 5 + 1 + 16);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 0);
        assert_eq!(opened.rc, 0);
        assert!(opened.out.is_empty());
        assert_eq!(opened.content_type, SSL3_RT_APPLICATION_DATA);
        assert_eq!(opened.seq, 1);
    }

    /// A caller buffer shorter than the decrypted content is refused without writing or
    /// advancing the sequence.
    #[test]
    fn open_rejects_a_too_small_output_buffer() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let rec = hex(APP_RECORD);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 1);
        assert_eq!(opened.rc, -1);
        assert_eq!(opened.seq, 0);
        assert_eq!(
            opened.out,
            vec![0u8; 1],
            "nothing copied into a short buffer"
        );
    }

    /// A record whose decrypted inner plaintext has no non-zero content type (the
    /// zero-length-content case where `tls13_encrypt_record` sees content type 0) must be
    /// refused: `strip_record_padding` returns `None` and no plaintext is published.
    #[test]
    fn tls13_enc_truncated_inner_plaintext_is_refused() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        // Content type 0 makes the inner plaintext a single zero byte, i.e. entirely padding.
        let rec = seal_record(&key, &iv, 0, &[], 0);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 16384);
        assert_eq!(opened.rc, -1, "an inner plaintext with no type is refused");
        assert_eq!(
            opened.seq, 0,
            "a refused record does not advance the sequence"
        );
        assert!(
            opened.out.iter().all(|b| *b == 0),
            "no plaintext on refusal"
        );
    }

    /// A ciphertext shorter than the mandated tag is refused before decryption.
    #[test]
    fn tls13_enc_truncated_ciphertext_is_refused() {
        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        let rec = hex(APP_RECORD);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..5 + 15], 16384);
        assert_eq!(opened.rc, -1);
        assert_eq!(opened.seq, 0);
    }

    /// Padding removal is a pure checked function: it either answers `None` (all padding) or a
    /// `content_len` strictly inside the plaintext with `plain[content_len]` the content type.
    /// The record path uses those facts, and an output buffer shorter than `content_len` is
    /// refused without writing.
    #[test]
    fn tls13_enc_padding_removal_cannot_yield_an_out_of_range_type_or_length() {
        assert_eq!(strip_record_padding(&[]), None);
        assert_eq!(strip_record_padding(&[0, 0, 0]), None, "all padding");
        assert_eq!(strip_record_padding(&[1, 2, 3, 23]), Some((3, 23)));
        assert_eq!(
            strip_record_padding(&[1, 2, 3, 23, 0, 0]),
            Some((3, 23)),
            "trailing padding is stripped"
        );
        for plain in [
            vec![0xaa],
            vec![0xaa, 0x11, 0, 0],
            vec![0u8; 64],
            (0u8..=255).collect::<Vec<_>>(),
        ] {
            if let Some((content_len, inner_type)) = strip_record_padding(&plain) {
                assert!(content_len < plain.len());
                assert_eq!(plain[content_len], inner_type);
            }
        }

        let key = hex(APP_KEY);
        let iv = hex(APP_IV);
        // `plain` ends with the inner type and `content_type = 0` supplies one padding byte:
        // the record's inner plaintext is `hello || 0x17 || 0x00`.
        let rec = seal_record(&key, &iv, 0, b"hello\x17", 0);
        let hdr = hdr_of(&rec);
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 16384);
        assert_eq!(opened.rc, 5);
        assert_eq!(&opened.out[..5], b"hello");
        assert_eq!(opened.content_type, 0x17, "the in-range type after padding");
        assert_eq!(opened.seq, 1);

        // The same record with a one-byte-short output buffer is refused, and the sequence does
        // not advance: padding removal cannot turn into an out-of-range copy.
        let opened = open_record(&key, &iv, 0, &hdr, &rec[5..], 4);
        assert_eq!(opened.rc, -1);
        assert_eq!(opened.seq, 0);
        assert_eq!(
            opened.out,
            vec![0u8; 4],
            "nothing copied into a short buffer"
        );
    }

    /// The received binder must be exactly the digest size, and that check precedes the
    /// derivation and the compare. The pre-fix signature took a bare `*const u8` and read
    /// `hashsize` bytes unconditionally, so a short binder from a client with a valid ticket was
    /// an out-of-bounds read. The slice parameter and its top-of-function length check are the
    /// repair; this test is the S29 regression control.
    #[test]
    fn tls13_enc_binder_length_must_match_the_digest_size() {
        let md = EVP_sha256();
        let psk = [0x11u8; 32];
        let transcript = [0u8; 4];
        let mut calc = [0u8; 32];
        // Sign a well-formed binder, then verify it: the exact-length path still works.
        assert_eq!(
            // SAFETY: `md` is the live SHA-256 method table; every buffer is a live slice.
            unsafe { tls13_psk_do_binder(md, &transcript, &psk, &mut calc, true, &[]) },
            1
        );
        assert_ne!(calc, [0u8; 32], "the binder derivation produced a value");
        let mut check = [0u8; 32];
        assert_eq!(
            // SAFETY: as above.
            unsafe { tls13_psk_do_binder(md, &transcript, &psk, &mut check, false, &calc) },
            1
        );

        // A short binder is refused before any output is written (the pre-fix read past the
        // 31-byte input is the defect this controls).
        let mut untouched = [0u8; 32];
        let short = [0u8; 31];
        assert_eq!(
            // SAFETY: `md` is live; `short` is a 31-byte slice the callee must not read past.
            unsafe { tls13_psk_do_binder(md, &transcript, &psk, &mut untouched, false, &short) },
            0
        );
        assert_eq!(
            untouched, [0u8; 32],
            "refused before the binder was computed"
        );
        // A long binder is refused too.
        let long = [0u8; 33];
        assert_eq!(
            // SAFETY: as above.
            unsafe { tls13_psk_do_binder(md, &transcript, &psk, &mut check, false, &long) },
            0
        );
        // An empty binder is the shortest invalid case.
        assert_eq!(
            // SAFETY: as above.
            unsafe { tls13_psk_do_binder(md, &transcript, &psk, &mut check, false, &[]) },
            0
        );
    }

    /// The failure path after a finished key has been derived (the transcript context is absent)
    /// still drops every intermediate secret through the cleansing owner. The hook observes the
    /// drops on this test thread, not freed memory.
    #[test]
    fn tls13_enc_failure_path_cleanses_intermediate_secrets() {
        crate::owned_leaf::secret::cleanse_hooks::reset();
        let secret = [0xA5u8; 32];
        let mut out = [0u8; HASH_MAX];
        // SAFETY: `s` is a live zeroed connection owned here; `hs_md_ctx` stays NULL so
        // `transcript_hash` fails after `finsecret` has been derived.
        unsafe {
            let s = crate::ssl::adv_alloc::zeroed_ssl();
            assert!(!s.is_null(), "a zeroed Ssl block must be allocatable");
            (*s).hs_md_len = 32;
            assert_eq!(
                tls13_finished_mac(s, &secret, &mut out),
                0,
                "the missing transcript context fails the finished MAC"
            );
            assert_eq!(out, [0u8; HASH_MAX], "no verify data on failure");
            CRYPTO_free(s.cast(), ptr::null(), 0);
        }
        let (drops, non_zero_drops) = cleanse_events();
        assert!(drops > 0, "the failure path dropped a cleansed block");
        assert!(
            non_zero_drops > 0,
            "an intermediate secret was non-zero when it was cleansed"
        );
        assert!(
            crate::owned_leaf::secret::cleanse_hooks::events()
                .iter()
                .all(|e| e.zero_after),
            "every observed stack wipe actually zeroed its block"
        );
        std::println!(
            "tls13_enc cleanse hook: {drops} block(s) cleansed on the failure path, \
             {non_zero_drops} of them held secret bytes"
        );
    }

    /// Negative control (`#[cfg(test)]` only): the pre-fix binder compare read `hashsize` bytes
    /// from a bare pointer without consulting the received length. The control models that rule
    /// and fails if it does not expose the out-of-bounds read; the same input is then given to
    /// the converted function, which refuses it.
    #[test]
    fn tls13_enc_canary_pre_fix_binder_read_past_input() {
        // Pre-fix: `for (i = 0; i < hashsize; i++) *ptr.add(i)` with no length check.
        fn pre_fix_reads_past_input(hashsize: usize, received_len: usize) -> bool {
            hashsize > received_len
        }
        // Post-fix: any length other than the digest size is refused first.
        fn post_fix_refuses(hashsize: usize, received_len: usize) -> bool {
            hashsize != received_len
        }
        let hashsize = 32;
        let short = 1;
        assert!(
            pre_fix_reads_past_input(hashsize, short),
            "canary fired: the pre-fix binder compare reads {hashsize} bytes from a \
             {short}-byte input"
        );
        assert!(post_fix_refuses(hashsize, short));

        let mut calc = [0u8; 32];
        // SAFETY: `EVP_sha256()` is live; the short input is a live slice.
        let r = unsafe {
            tls13_psk_do_binder(
                EVP_sha256(),
                &[],
                &[0x11u8; 32],
                &mut calc,
                false,
                &[0u8; 1],
            )
        };
        assert_eq!(r, 0, "the converted function refuses the same input");
        std::println!(
            "tls13_enc canary: pre-fix binder compare read {hashsize} bytes from a {short}-byte \
             input (out of bounds); post-fix refuses before any read"
        );
    }
}

/// End-to-end exercises of the RFC 10024 hybrid key exchange through the exact helpers the
/// handshake calls: client key-share generation, responder encapsulation, initiator decapsulation.
/// They need no network and no external tool, and they assert byte-identical secrets on both
/// sides as well as the group's own geometry.
#[cfg(test)]
mod tls13_hybrid_exchange {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::crypto_abi::EVP_PKEY_free;
    use crate::ssl::methods::TLS_method;
    use crate::ssl::ssl_lib::{SSL_CTX_free, SSL_CTX_new, SSL_free, SSL_new};
    use crate::ssl::t1_lib::{
        tls13_group_info, OSSL_TLS_GROUP_ID_x25519, TLS13_MAX_KEY_SHARE, TLS13_MAX_SHARED_SECRET,
    };

    /// Drive one full hybrid exchange and assert both sides derive the same `expected`-byte secret.
    fn exchange(group: u16, expected: usize) {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function; the buffers are this
        // frame's and outlive the calls that write into them.
        unsafe {
            let cctx = SSL_CTX_new(TLS_method());
            let sctx = SSL_CTX_new(TLS_method());
            assert!(!cctx.is_null() && !sctx.is_null());
            let c = SSL_new(cctx);
            let s = SSL_new(sctx);
            assert!(!c.is_null() && !s.is_null());

            let info = tls13_group_info(group).expect("registered hybrid group");
            let mut cshare = [0u8; TLS13_MAX_KEY_SHARE];
            let (cpriv, clen) =
                tls13_generate_key_share(c, group, cshare.as_mut_ptr(), cshare.len())
                    .expect("client key share");
            assert_eq!(clen, info.client_share_len);

            let peer = tls13_hybrid_peer_key(s, group, &cshare[..clen]);
            assert!(
                !peer.is_null(),
                "the client share imports as a hybrid public key"
            );

            let mut sshare = [0u8; TLS13_MAX_KEY_SHARE];
            let mut ssecret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let (slen, sseclen) = tls13_server_encapsulate(
                s,
                group,
                peer,
                sshare.as_mut_ptr(),
                sshare.len(),
                ssecret.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
            )
            .expect("server encapsulation");
            assert_eq!(slen, info.server_share_len);
            assert_eq!(sseclen, expected);
            assert_eq!(sseclen, info.shared_len);

            let mut csecret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let cseclen = tls13_client_decapsulate(
                c,
                group,
                cpriv,
                &sshare[..slen],
                csecret.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
            )
            .expect("client decapsulation");
            assert_eq!(cseclen, expected);
            assert_eq!(
                &csecret.as_slice()[..cseclen],
                &ssecret.as_slice()[..sseclen],
                "both sides must derive byte-identical shared secrets"
            );

            EVP_PKEY_free(peer.cast());
            EVP_PKEY_free(cpriv.cast());
            SSL_free(c);
            SSL_free(s);
            SSL_CTX_free(cctx);
            SSL_CTX_free(sctx);
        }
    }

    #[test]
    fn x25519mlkem768_end_to_end_shared_secret() {
        exchange(crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_X25519MLKEM768, 64);
    }

    #[test]
    fn secp256r1mlkem768_end_to_end_shared_secret() {
        exchange(crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_SecP256r1MLKEM768, 64);
    }

    #[test]
    fn secp384r1mlkem1024_end_to_end_shared_secret() {
        exchange(crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024, 80);
    }

    /// A truncated or over-long server share is refused before any KEM call, and an over-long
    /// client share is not importable.
    #[test]
    fn wrong_length_shares_are_refused() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function.
        unsafe {
            let ctx = SSL_CTX_new(TLS_method());
            assert!(!ctx.is_null());
            let s = SSL_new(ctx);
            assert!(!s.is_null());
            let group = crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_X25519MLKEM768;
            let info = tls13_group_info(group).unwrap();
            let mut share = [0u8; TLS13_MAX_KEY_SHARE];
            let (cpriv, n) = tls13_generate_key_share(s, group, share.as_mut_ptr(), share.len())
                .expect("client share");
            assert_eq!(n, info.client_share_len);

            let mut out = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let short = [0u8; 1];
            assert!(tls13_client_decapsulate(
                s,
                group,
                cpriv,
                &short,
                out.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET
            )
            .is_none());

            let long = vec![0u8; info.server_share_len + 1];
            assert!(tls13_client_decapsulate(
                s,
                group,
                cpriv,
                &long,
                out.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET
            )
            .is_none());

            let overlong = vec![0u8; info.client_share_len + 1];
            assert!(tls13_hybrid_peer_key(s, group, &overlong).is_null());

            EVP_PKEY_free(cpriv.cast());
            SSL_free(s);
            SSL_CTX_free(ctx);
        }
    }

    /// A correct-length ciphertext whose ML-KEM half is zeroed must never reproduce the legitimate
    /// secret. ML-KEM defines *implicit rejection* rather than a failure, so the honest assertion
    /// is "not accepted as the real secret" — either an explicit refusal or a different secret.
    #[test]
    fn zeroed_ml_kem_ciphertext_never_yields_the_real_secret() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function.
        unsafe {
            let cctx = SSL_CTX_new(TLS_method());
            let sctx = SSL_CTX_new(TLS_method());
            assert!(!cctx.is_null() && !sctx.is_null());
            let c = SSL_new(cctx);
            let s = SSL_new(sctx);
            assert!(!c.is_null() && !s.is_null());

            let group = crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024;
            let info = tls13_group_info(group).unwrap();
            let h = info.hybrid.unwrap();
            let mut cshare = [0u8; TLS13_MAX_KEY_SHARE];
            let (cpriv, clen) =
                tls13_generate_key_share(c, group, cshare.as_mut_ptr(), cshare.len()).unwrap();
            let peer = tls13_hybrid_peer_key(s, group, &cshare[..clen]);
            assert!(!peer.is_null());

            let mut sshare = [0u8; TLS13_MAX_KEY_SHARE];
            let mut real = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let (slen, real_len) = tls13_server_encapsulate(
                s,
                group,
                peer,
                sshare.as_mut_ptr(),
                sshare.len(),
                real.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
            )
            .unwrap();

            let mut tampered = sshare[..slen].to_vec();
            let start = if h.ml_kem_first {
                0
            } else {
                h.classical_pub_len
            };
            tampered[start..start + h.mlkem_ctext_len].fill(0);

            let mut got = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            match tls13_client_decapsulate(
                c,
                group,
                cpriv,
                &tampered,
                got.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
            ) {
                None => {}
                Some(n) => assert_ne!(
                    &got.as_slice()[..n],
                    &real.as_slice()[..real_len],
                    "implicit rejection must not reproduce the legitimate secret"
                ),
            }

            EVP_PKEY_free(peer.cast());
            EVP_PKEY_free(cpriv.cast());
            SSL_free(c);
            SSL_free(s);
            SSL_CTX_free(cctx);
            SSL_CTX_free(sctx);
        }
    }

    /// A low-order (all-zero) X25519 public key must not produce a shared secret.
    #[test]
    fn low_order_x25519_share_is_refused() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function.
        unsafe {
            let ctx = SSL_CTX_new(TLS_method());
            assert!(!ctx.is_null());
            let s = SSL_new(ctx);
            assert!(!s.is_null());

            let mut own = [0u8; TLS13_MAX_KEY_SHARE];
            let (own_key, n) =
                tls13_generate_key_share(s, OSSL_TLS_GROUP_ID_x25519, own.as_mut_ptr(), own.len())
                    .expect("client X25519 share");
            assert_eq!(n, 32);

            let zero = [0u8; 32];
            let peer: *mut c_void = crate::ssl::statem::statem_srvr::tls12_peer_key_from_point(
                s,
                OSSL_TLS_GROUP_ID_x25519,
                &zero,
            )
            .cast();
            assert!(!peer.is_null(), "a raw public key still constructs");

            let mut out = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let mut len = 0usize;
            let r = tls13_derive_shared(
                s,
                own_key,
                peer,
                out.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
                &mut len,
            );
            assert_eq!(
                r, 0,
                "an all-zero X25519 peer point must be rejected, not hashed into a secret"
            );

            EVP_PKEY_free(peer.cast());
            EVP_PKEY_free(own_key.cast());
            SSL_free(s);
            SSL_CTX_free(ctx);
        }
    }
}

/// End-to-end exercises of the classical TLS1.3 ECDHE exchange for the NIST curves, through the
/// exact helpers the handshake calls: per-side key-share generation, peer-point import and the
/// ECDH derive that feeds the key schedule. No network or external tool is needed, and both sides
/// must derive byte-identical secrets.
#[cfg(test)]
mod tls13_ecdhe_exchange {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::crypto_abi::EVP_PKEY_free;
    use crate::ssl::methods::TLS_method;
    use crate::ssl::ssl_lib::{SSL_CTX_free, SSL_CTX_new, SSL_free, SSL_new};
    use crate::ssl::t1_lib::{
        tls13_group_info, OSSL_TLS_GROUP_ID_secp256r1, OSSL_TLS_GROUP_ID_secp384r1,
        TLS13_MAX_KEY_SHARE, TLS13_MAX_SHARED_SECRET,
    };

    /// Drive one full ECDHE exchange and assert both sides derive the same `expected`-byte secret.
    fn exchange(group: u16, expected: usize) {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function; the buffers are this
        // frame's and outlive the calls that write into them.
        unsafe {
            let cctx = SSL_CTX_new(TLS_method());
            let sctx = SSL_CTX_new(TLS_method());
            assert!(!cctx.is_null() && !sctx.is_null());
            let c = SSL_new(cctx);
            let s = SSL_new(sctx);
            assert!(!c.is_null() && !s.is_null());

            let info = tls13_group_info(group).expect("registered ECDHE group");

            let mut cshare = [0u8; TLS13_MAX_KEY_SHARE];
            let (cpriv, clen) =
                tls13_generate_key_share(c, group, cshare.as_mut_ptr(), cshare.len())
                    .expect("client key share");
            assert_eq!(clen, info.client_share_len);
            if info.keygen_alg == c"EC" {
                // NIST-curve TLS1.3 shares are uncompressed points, never a compressed form. The
                // raw X25519/X448 rows carry opaque bytes with no prefix byte of their own.
                assert_eq!(cshare[0], 0x04, "client share is an uncompressed point");
            }
            assert!(tls13_ec_share_is_uncompressed(group, &cshare[..clen]));

            let s_peer = crate::ssl::statem::statem_srvr::tls12_peer_key_from_point(
                s,
                group,
                &cshare[..clen],
            );
            assert!(!s_peer.is_null(), "the client share imports on the server");

            let mut sshare = [0u8; TLS13_MAX_KEY_SHARE];
            let (spriv, slen) =
                tls13_generate_key_share(s, group, sshare.as_mut_ptr(), sshare.len())
                    .expect("server key share");
            assert_eq!(slen, info.server_share_len);
            if info.keygen_alg == c"EC" {
                assert_eq!(sshare[0], 0x04, "server share is an uncompressed point");
            }

            let c_peer = crate::ssl::statem::statem_srvr::tls12_peer_key_from_point(
                c,
                group,
                &sshare[..slen],
            );
            assert!(!c_peer.is_null(), "the server share imports on the client");

            let mut ssecret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let mut sl = 0usize;
            assert_eq!(
                tls13_derive_shared(
                    s,
                    spriv,
                    s_peer.cast(),
                    ssecret.as_mut_ptr(),
                    TLS13_MAX_SHARED_SECRET,
                    &mut sl,
                ),
                1,
                "server derives"
            );
            assert_eq!(sl, expected);
            assert_eq!(sl, info.shared_len);

            let mut csecret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let mut cl = 0usize;
            assert_eq!(
                tls13_derive_shared(
                    c,
                    cpriv,
                    c_peer.cast(),
                    csecret.as_mut_ptr(),
                    TLS13_MAX_SHARED_SECRET,
                    &mut cl,
                ),
                1,
                "client derives"
            );
            assert_eq!(cl, expected);
            assert_eq!(
                &csecret.as_slice()[..cl],
                &ssecret.as_slice()[..sl],
                "both sides must derive byte-identical shared secrets"
            );

            EVP_PKEY_free(s_peer.cast());
            EVP_PKEY_free(c_peer.cast());
            EVP_PKEY_free(spriv.cast());
            EVP_PKEY_free(cpriv.cast());
            SSL_free(c);
            SSL_free(s);
            SSL_CTX_free(cctx);
            SSL_CTX_free(sctx);
        }
    }

    #[test]
    fn secp256r1_end_to_end_shared_secret() {
        exchange(OSSL_TLS_GROUP_ID_secp256r1, 32);
    }

    #[test]
    fn secp384r1_end_to_end_shared_secret() {
        exchange(OSSL_TLS_GROUP_ID_secp384r1, 48);
    }

    #[test]
    fn x448_end_to_end_shared_secret() {
        exchange(crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_x448, 56);
    }

    #[test]
    fn secp521r1_end_to_end_shared_secret() {
        exchange(crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_secp521r1, 66);
    }

    /// The group table's wire lengths are not trusted blindly: the provider is asked for a fresh
    /// key's encoded public key and its length must equal the row (1 + 2*66 = 133 for P-521, and
    /// the raw 56-byte X448 key). The same lengths are also the share lengths the exchange needs.
    #[test]
    fn curve_share_lengths_match_the_provider() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every key and block is created, read and released in this function.
        unsafe {
            for (group, expected) in [
                (crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_x448, 56usize),
                (crate::ssl::t1_lib::OSSL_TLS_GROUP_ID_secp521r1, 133usize),
            ] {
                let info = tls13_group_info(group).expect("registered group");
                assert_eq!(info.client_share_len, expected, "group table length");
                assert_eq!(info.server_share_len, expected);

                let (alg, group_name) = crate::ssl::t1_lib::tls1_group_id2kex(group)
                    .expect("provider key-management row");
                let mut params = [crate::evp_leaf::OSSL_PARAM_END; 2];
                if alg == c"EC" {
                    // SAFETY: a static NUL-terminated group name and a two-entry array.
                    params[0] = crate::params::OSSL_PARAM_construct_utf8_string(
                        c"group".as_ptr(),
                        group_name.as_ptr().cast_mut(),
                        0,
                    );
                }
                // SAFETY: the names are static; `params` is terminated; the answer is a fresh key.
                let key = crate::crypto_abi::evp_pkey_keygen(
                    core::ptr::null_mut(),
                    alg.as_ptr(),
                    core::ptr::null(),
                    params.as_mut_ptr(),
                );
                assert!(!key.is_null(), "{group:#06x}: provider keygen");
                let mut raw: *mut u8 = core::ptr::null_mut();
                // SAFETY: `key` is live; `raw` is this frame's writable slot.
                let n = crate::crypto_abi::EVP_PKEY_get1_encoded_public_key(key, &mut raw);
                assert_eq!(
                    n, expected,
                    "{group:#06x}: provider encoded public key length"
                );
                assert!(!raw.is_null());
                // SAFETY: `raw` is the allocator's block from `get1`, owned here.
                crate::ssl::crypto_abi::CRYPTO_free(raw.cast(), core::ptr::null(), 0);
                crate::crypto_abi::EVP_PKEY_free(key);
            }
        }
    }

    /// Malformed NIST-curve shares fail closed: a wrong length, an off-curve point, the infinity
    /// form and a compressed/hybrid form are all refused before any derivation.
    #[test]
    fn malformed_ec_points_are_refused() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function.
        unsafe {
            let ctx = SSL_CTX_new(TLS_method());
            assert!(!ctx.is_null());
            let s = SSL_new(ctx);
            assert!(!s.is_null());
            let group = OSSL_TLS_GROUP_ID_secp256r1;
            let info = tls13_group_info(group).unwrap();

            // One byte short of the group's 65-byte share.
            let short = vec![0x04u8; info.client_share_len - 1];
            assert!(
                crate::ssl::statem::statem_srvr::tls12_peer_key_from_point(s, group, &short)
                    .is_null(),
                "a wrong-length share must be refused"
            );

            // Off-curve: uncompressed form with x = y = 0, which is not on P-256.
            let mut off = vec![0u8; info.client_share_len];
            off[0] = 0x04;
            assert!(
                crate::ssl::statem::statem_srvr::tls12_peer_key_from_point(s, group, &off)
                    .is_null(),
                "an off-curve point must be refused"
            );

            // Point at infinity: the canonical encoding is the single 0x00 octet, which is not the
            // uncompressed form and not the group's length, so both gates refuse it.
            assert!(
                !tls13_ec_share_is_uncompressed(group, &[0x00]),
                "the infinity form is not an uncompressed point"
            );
            assert_ne!(1usize, info.client_share_len);

            // A compressed/hybrid form is not the TLS1.3 uncompressed encoding.
            let mut hybrid = vec![0x02u8; info.client_share_len];
            hybrid[0] = 0x06;
            assert!(!tls13_ec_share_is_uncompressed(group, &hybrid));

            SSL_free(s);
            SSL_CTX_free(ctx);
        }
    }
}

/// Pins the RFC 10024 component order **independently of the provider**.
///
/// `7a3e0b8f5` completed the hybrid exchange against the provider's `ECDH_VINFO`
/// `ml_kem_slot` table. Both endpoints read the same table, so a wrong slot order would still
/// round-trip: the existing exchange tests would pass while the wire format disagreed with
/// RFC 10024. These tests do not round-trip the provider. They build the client `key_share`
/// from a standalone ML-KEM keypair (`ossl_ml_kem_genkey`) and a standalone classical keypair,
/// laid out exactly as RFC 10024 §4.1 says, then:
///
/// * run the responder's encapsulation and read the ML-KEM ciphertext from the §4.2 position;
/// * decapsulate it with the standalone ML-KEM private key;
/// * compare against the ML-KEM half read from the §4.3 position of the combined secret.
///
/// Equality pins the client-share, server-share and shared-secret positions at once. The
/// reversed layout is the negative control: it must not reproduce the real ML-KEM secret.
///
/// Authority: RFC 10024 (August 2026), §4.1-§4.3 and §5, retrieved 2026-12-03 from
/// <https://www.rfc-editor.org/rfc/rfc10024.txt>.
#[cfg(test)]
mod tls13_hybrid_order {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use core::ffi::CStr;

    use crate::crypto_abi::{EVP_PKEY_free, EVP_PKEY_get1_encoded_public_key};

    use crate::crypto_abi::{
        EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_from_name, EVP_PKEY_CTX_set_group_name,
    };
    use crate::crypto_abi::{EVP_PKEY_keygen, EVP_PKEY_keygen_init};
    use crate::evp_leaf::EvpPkey;
    use crate::ml_kem::key::{
        ossl_ml_kem_decap, ossl_ml_kem_genkey, ossl_ml_kem_key_free, ossl_ml_kem_key_new,
    };
    use crate::ml_kem::{EVP_PKEY_ML_KEM_1024, EVP_PKEY_ML_KEM_768, ML_KEM_SHARED_SECRET_BYTES};
    use crate::ssl::crypto_abi::CRYPTO_free;
    use crate::ssl::methods::TLS_method;
    use crate::ssl::ssl_lib::{SSL_CTX_free, SSL_CTX_new, SSL_free, SSL_new};
    use crate::ssl::t1_lib::{
        tls13_group_info, OSSL_TLS_GROUP_ID_SecP256r1MLKEM768,
        OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024, OSSL_TLS_GROUP_ID_X25519MLKEM768,
        TLS13_MAX_KEY_SHARE, TLS13_MAX_SHARED_SECRET,
    };

    /// The RFC 10024 geometry, transcribed from §4.1-§4.3 rather than read back from
    /// `TLS13_GROUPS`, so that editing the table cannot silently move this pin.
    struct RfcLayout {
        group: u16,
        classical_pub_len: usize,
        mlkem_pub_len: usize,
        mlkem_ctext_len: usize,
        shared_len: usize,
        /// §4.1 puts the ML-KEM encapsulation key first for X25519MLKEM768, and the ECDHE share
        /// first for both SecP groups. §4.3 uses the same order for the shared secret; §5 states
        /// the reason ("the ML-KEM shared secret is placed first in X25519MLKEM768, while the
        /// ECDHE shared secret is placed first in SecP256r1MLKEM768 and SecP384r1MLKEM1024").
        ml_kem_first: bool,
        mlkem_variant: c_int,
        classical_alg: &'static CStr,
        classical_group: Option<&'static CStr>,
    }

    const RFC10024: [RfcLayout; 3] = [
        RfcLayout {
            group: OSSL_TLS_GROUP_ID_X25519MLKEM768,
            classical_pub_len: 32,
            mlkem_pub_len: 1184,
            mlkem_ctext_len: 1088,
            shared_len: 64,
            ml_kem_first: true,
            mlkem_variant: EVP_PKEY_ML_KEM_768,
            classical_alg: c"X25519",
            classical_group: None,
        },
        RfcLayout {
            group: OSSL_TLS_GROUP_ID_SecP256r1MLKEM768,
            classical_pub_len: 65,
            mlkem_pub_len: 1184,
            mlkem_ctext_len: 1088,
            shared_len: 64,
            ml_kem_first: false,
            mlkem_variant: EVP_PKEY_ML_KEM_768,
            classical_alg: c"EC",
            classical_group: Some(c"P-256"),
        },
        RfcLayout {
            group: OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024,
            classical_pub_len: 97,
            mlkem_pub_len: 1568,
            mlkem_ctext_len: 1568,
            shared_len: 80,
            ml_kem_first: false,
            mlkem_variant: EVP_PKEY_ML_KEM_1024,
            classical_alg: c"EC",
            classical_group: Some(c"P-384"),
        },
    ];

    /// The encoded public half of a fresh standalone classical key.
    fn classical_public(alg: &CStr, group: Option<&CStr>, expected_len: usize) -> Vec<u8> {
        // SAFETY: every object is created, read and released in this function; `raw` is the
        // helper's own allocation and is freed with the matching `CRYPTO_free`.
        unsafe {
            let ctx = EVP_PKEY_CTX_new_from_name(ptr::null_mut(), alg.as_ptr(), ptr::null());
            assert!(!ctx.is_null(), "{alg:?}: keygen context");
            assert!(EVP_PKEY_keygen_init(ctx) > 0, "{alg:?}: keygen init");
            if let Some(g) = group {
                assert!(
                    EVP_PKEY_CTX_set_group_name(ctx, g.as_ptr()) > 0,
                    "{alg:?}: group {g:?}"
                );
            }
            let mut key: *mut EvpPkey = ptr::null_mut();
            assert!(EVP_PKEY_keygen(ctx, &mut key) > 0, "{alg:?}: keygen");
            EVP_PKEY_CTX_free(ctx);

            let mut raw: *mut u8 = ptr::null_mut();
            let n = EVP_PKEY_get1_encoded_public_key(key, &mut raw);
            assert_eq!(n, expected_len, "{alg:?}: encoded public key length");
            assert!(!raw.is_null());
            let bytes = core::slice::from_raw_parts(raw, n).to_vec();
            CRYPTO_free(raw.cast(), ptr::null(), 0);
            EVP_PKEY_free(key);
            bytes
        }
    }

    /// Drive one hybrid exchange against a client share assembled from independent components.
    fn pin_order(row: &RfcLayout) {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created and released in this function; the buffers are this
        // frame's and outlive every call that writes into them; `mlkem` is released exactly once
        // with `ossl_ml_kem_key_free`.
        unsafe {
            let ctx = SSL_CTX_new(TLS_method());
            assert!(!ctx.is_null());
            let s = SSL_new(ctx);
            assert!(!s.is_null());

            // A standalone ML-KEM keypair: its public half goes into the share at the RFC
            // position; its private half decapsulates the server's ciphertext.
            let mlkem = ossl_ml_kem_key_new(ptr::null_mut(), ptr::null(), row.mlkem_variant);
            assert!(!mlkem.is_null(), "standalone ML-KEM key");
            let mut mlkem_pub = vec![0u8; row.mlkem_pub_len];
            assert_eq!(
                ossl_ml_kem_genkey(mlkem_pub.as_mut_ptr(), mlkem_pub.len(), mlkem),
                1,
                "standalone ML-KEM keygen"
            );

            let classical_pub = classical_public(
                row.classical_alg,
                row.classical_group,
                row.classical_pub_len,
            );

            // RFC 10024 §4.1: classical part and ML-KEM encapsulation key in the stated order.
            let mut share = vec![0u8; row.classical_pub_len + row.mlkem_pub_len];
            let (first, second) = if row.ml_kem_first {
                (mlkem_pub.as_slice(), classical_pub.as_slice())
            } else {
                (classical_pub.as_slice(), mlkem_pub.as_slice())
            };
            share[..first.len()].copy_from_slice(first);
            share[first.len()..].copy_from_slice(second);

            let peer = tls13_hybrid_peer_key(s, row.group, &share);
            assert!(!peer.is_null(), "the RFC 10024 layout must import");

            let mut sshare = [0u8; TLS13_MAX_KEY_SHARE];
            let mut secret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
            let (slen, seclen) = tls13_server_encapsulate(
                s,
                row.group,
                peer,
                sshare.as_mut_ptr(),
                sshare.len(),
                secret.as_mut_ptr(),
                TLS13_MAX_SHARED_SECRET,
            )
            .expect("server encapsulation against the RFC 10024 layout");
            assert_eq!(slen, row.classical_pub_len + row.mlkem_ctext_len);
            assert_eq!(seclen, row.shared_len);

            // RFC 10024 §4.2: the ML-KEM ciphertext is at the same side as the client's ML-KEM
            // public key.
            let ctext_start = if row.ml_kem_first {
                0
            } else {
                row.classical_pub_len
            };
            let ctext = &sshare[ctext_start..ctext_start + row.mlkem_ctext_len];
            let mut mlkem_secret = [0u8; ML_KEM_SHARED_SECRET_BYTES];
            assert_eq!(
                ossl_ml_kem_decap(
                    mlkem_secret.as_mut_ptr(),
                    mlkem_secret.len(),
                    ctext.as_ptr(),
                    ctext.len(),
                    mlkem,
                ),
                1,
                "the §4.2 position must hold the ciphertext for our key"
            );

            // RFC 10024 §4.3: the same side of the combined shared secret.
            let secret_start = if row.ml_kem_first {
                0
            } else {
                row.shared_len - ML_KEM_SHARED_SECRET_BYTES
            };
            assert_eq!(
                &secret.as_slice()[secret_start..secret_start + ML_KEM_SHARED_SECRET_BYTES],
                &mlkem_secret[..],
                "the ML-KEM shared-secret half must occupy the RFC 10024 position; \
                 a swapped component order fails here"
            );

            // Negative control: the reversed layout must not reproduce this ML-KEM secret. The
            // provider may reject it outright (encapsulation-key check or ECDH point check).
            let mut reversed = vec![0u8; share.len()];
            reversed[..second.len()].copy_from_slice(second);
            reversed[second.len()..].copy_from_slice(first);
            let rpeer = tls13_hybrid_peer_key(s, row.group, &reversed);
            if !rpeer.is_null() {
                let mut rshare = [0u8; TLS13_MAX_KEY_SHARE];
                let mut rsecret = SecretArray::<{ TLS13_MAX_SHARED_SECRET }>::new();
                if let Some((_, rlen)) = tls13_server_encapsulate(
                    s,
                    row.group,
                    rpeer,
                    rshare.as_mut_ptr(),
                    rshare.len(),
                    rsecret.as_mut_ptr(),
                    TLS13_MAX_SHARED_SECRET,
                ) {
                    assert_eq!(rlen, row.shared_len);
                    assert_ne!(
                        &rsecret.as_slice()
                            [secret_start..secret_start + ML_KEM_SHARED_SECRET_BYTES],
                        &mlkem_secret[..],
                        "the reversed order must not reproduce the real ML-KEM secret"
                    );
                }
                EVP_PKEY_free(rpeer.cast());
            }

            EVP_PKEY_free(peer.cast());
            ossl_ml_kem_key_free(mlkem);
            SSL_free(s);
            SSL_CTX_free(ctx);
        }
    }

    /// The table itself, against the §4.1-§4.3 lengths and the per-group order.
    #[test]
    fn rfc10024_geometry_and_order_match_the_normative_text() {
        for row in RFC10024 {
            let info = tls13_group_info(row.group).expect("the group is registered");
            let h = info.hybrid.expect("the group is a hybrid row");
            assert_eq!(
                info.client_share_len,
                row.classical_pub_len + row.mlkem_pub_len,
                "§4.1 client share"
            );
            assert_eq!(
                info.server_share_len,
                row.classical_pub_len + row.mlkem_ctext_len,
                "§4.2 server share"
            );
            assert_eq!(info.shared_len, row.shared_len, "§4.3 shared secret");
            assert_eq!(h.ml_kem_first, row.ml_kem_first, "§4.1/§4.3 order");
            assert_eq!(h.classical_pub_len, row.classical_pub_len);
            assert_eq!(h.mlkem_pub_len, row.mlkem_pub_len);
            assert_eq!(h.mlkem_ctext_len, row.mlkem_ctext_len);
            assert_eq!(
                h.classical_secret_len,
                row.shared_len - ML_KEM_SHARED_SECRET_BYTES
            );
        }
    }

    #[test]
    fn rfc10024_x25519mlkem768_places_ml_kem_first() {
        pin_order(&RFC10024[0]);
    }

    #[test]
    fn rfc10024_secp256r1mlkem768_places_ecdh_first() {
        pin_order(&RFC10024[1]);
    }

    #[test]
    fn rfc10024_secp384r1mlkem1024_places_ecdh_first() {
        pin_order(&RFC10024[2]);
    }
}
