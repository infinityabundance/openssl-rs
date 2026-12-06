//! Test-only tripwire for normalising stores on secret-marked values.
//!
//! ctgrind cannot see an *implicit* flow: a length produced by control flow
//! (the `while v.last() == Some(&0) { v.pop() }` trim, or the branchless
//! highest-nonzero-length scan) leaves the stored-length word defined, so later
//! reads of that length are invisible to the instrument. Every implicit flow of
//! this kind starts at a normalising store on secret data, so the source
//! locations can be enumerated without taint analysis: this module records the
//! `#[track_caller]` location of every normalising store that targets a
//! secret-marked `BIGNUM` (`BN_FLG_SECURE` or `BN_FLG_CONSTTIME`, the crate's
//! existing secret markers) and the test below compares that set with the
//! checked-in whitelist.
//!
//! The probe is `#[cfg(test)]`-only: it has no production code path, no runtime
//! cost and no public API. The store functions carry
//! `#[cfg_attr(test, track_caller)]`, so production callers are unchanged.
//!
//! The set is a **lower bound**: it names the sources reachable from the
//! operations the test exercises, not every possible caller, and it does not
//! measure the width of the leak. It is nonetheless stronger than a downstream
//! context count, because the branch inside a branchy normalising store is
//! itself visible to ctgrind.

#[cfg(test)]
pub(crate) mod probe {
    use core::cell::{Cell, RefCell};

    /// One distinct normalising-store call site.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Site {
        /// The source file, as `Location::file` reports it.
        pub(crate) file: &'static str,
        /// The source line of the call site.
        pub(crate) line: u32,
        /// Whether at least one recorded event at this site actually trimmed a limb.
        pub(crate) trimmed: bool,
    }

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static SITES: RefCell<Vec<Site>> = const { RefCell::new(Vec::new()) };
    }

    /// Start a fresh observation on this thread.
    pub(crate) fn arm() {
        ARMED.with(|a| a.set(true));
        SITES.with(|s| s.borrow_mut().clear());
    }

    /// Stop observing and return every distinct site recorded, in first-seen order.
    pub(crate) fn disarm() -> Vec<Site> {
        ARMED.with(|a| a.set(false));
        SITES.with(|s| s.borrow().clone())
    }

    /// Record one normalising store. A no-op unless this thread is armed.
    pub(crate) fn record(location: &'static core::panic::Location<'static>, trimmed: bool) {
        if !ARMED.with(Cell::get) {
            return;
        }
        SITES.with(|s| {
            let mut sites = s.borrow_mut();
            if let Some(existing) = sites
                .iter_mut()
                .find(|site| site.file == location.file() && site.line == location.line())
            {
                existing.trimmed |= trimmed;
            } else {
                sites.push(Site {
                    file: location.file(),
                    line: location.line(),
                    trimmed,
                });
            }
        });
    }
}

/// Test-only tripwire for **value-dependent lengths** read out of secret data.
///
/// The normalising-store ledger above enumerates *where* a store turns a
/// magnitude into a length. A helper that computes the length and hands it
/// straight back as a new allocation or copy extent does not pass through such
/// a store: [`crate::bn::barrett::trim_secret`] is the example — it takes
/// `highest_nonzero_len` of secret limbs and uses the result as
/// `SecretBuf::try_zeroed`'s size and `copy_from_slice`'s count. This ledger
/// records every such site, so a test can require the set to equal an explicit
/// list. A site that appears and is not listed fails that test; so does a listed
/// site the exercised paths no longer reach.
///
/// `shortened` distinguishes "the computed length happened to equal the source's
/// public width" from "it was shorter". Both are value-dependent: the length is
/// computed from secret limbs in either case, so the site is recorded either
/// way.
///
/// `#[cfg(test)]`-only: no production path, no runtime cost, no public API.
#[cfg(test)]
pub(crate) mod length_probe {
    use core::cell::{Cell, RefCell};

    /// One length computed from secret limbs and used as an allocation or copy
    /// extent.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct LengthSite {
        /// The source file, as `Location::file` reports it.
        pub(crate) file: &'static str,
        /// The source line of the computation.
        pub(crate) line: u32,
        /// Whether the computed length was shorter than the source's public
        /// width for at least one recorded event.
        pub(crate) shortened: bool,
    }

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static SITES: RefCell<Vec<LengthSite>> = const { RefCell::new(Vec::new()) };
    }

    /// Start a fresh observation on this thread.
    pub(crate) fn arm() {
        ARMED.with(|a| a.set(true));
        SITES.with(|s| s.borrow_mut().clear());
    }

    /// Stop observing and return every distinct site recorded, in first-seen order.
    pub(crate) fn disarm() -> Vec<LengthSite> {
        ARMED.with(|a| a.set(false));
        SITES.with(|s| s.borrow().clone())
    }

    /// Record one value-dependent length. A no-op unless this thread is armed.
    pub(crate) fn record(location: &'static core::panic::Location<'static>, shortened: bool) {
        if !ARMED.with(Cell::get) {
            return;
        }
        SITES.with(|s| {
            let mut sites = s.borrow_mut();
            if let Some(existing) = sites
                .iter_mut()
                .find(|site| site.file == location.file() && site.line == location.line())
            {
                existing.shortened |= shortened;
            } else {
                sites.push(LengthSite {
                    file: location.file(),
                    line: location.line(),
                    shortened,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::probe;
    use core::ffi::{c_int, c_uint};
    use core::ptr;
    use std::collections::{BTreeMap, BTreeSet};

    type SiteKey = (String, u32);
    /// Operations that reached a site, and whether any of them trimmed.
    type SiteRecord = (BTreeSet<&'static str>, bool);

    /// One line per site: `path:line  reason`. Blank lines and lines starting
    /// with `#` are ignored. Every entry needs a non-empty reason.
    const WHITELIST: &str = include_str!("implicit_flow.sites.whitelist");

    /// The crate fixtures the operations below reuse.
    const DSA_P: &core::ffi::CStr = c"fed9f0e3065a87eb5d8f22dda84343b6b511f03039652b103a794654abb99a9fe4e83f44b2ad3695da689a26ef6204932d1fc347a1bf25c89b5f13efcd7bf9174d4964ef4733ef71cb4312ecc233b45ccab0ddfc1084ff3748b4a6c5721aa86f903b915725732a1f6de561c0ec0b97c00f470a7b2af82a8783406d58bd98fcdb";
    const DSA_Q: &core::ffi::CStr = c"faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4fc9df5279";
    const DSA_G: &core::ffi::CStr = c"b0fb0d1679b56cbcf62709ae4c6891e57acdf1e8ef56f4b3e26da747bc40b8db3efda4a67b200b6fa98c41a0719be52bc2867c44ee72dffc669a87f790146afc4438153bd753991ace262135e899b73a0fd3f4ad3a31199e7f80b842205562d29eef74150883e2d6c8c74b601f37ba2c5aa08a2f4c0b80abee300796dbbda858";
    const DSA_X: &core::ffi::CStr = c"74dc933accd915e4446fdc8cbfe569f984f9dd7976030e1e4c06a8a9";
    const DSA_Y: &core::ffi::CStr = c"0a7ec3f036cc0f20bcd26a68aa2b0bc8c357b48ddf3227a387c97c4f2c3ed07c8a6533d377da1cbd79917c48ba1f85e97a6154d74e7d7db5495cf13e776858ec3bbe41dd75af8e07c253a1627b7532c503edde681d5d404d8775b3e36bb313255d761965c8da4b2250ef2c878d265ca997288c50a32cb45f60aebac16a2b40ed";
    /// `test/sm2_internal_test.c`'s Annex A private key.
    const SM2_PRIV: &core::ffi::CStr =
        c"3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8";

    fn normalised_file(file: &str) -> String {
        match file.rfind("/src/") {
            Some(pos) => file[pos + 1..].to_string(),
            None => file.to_string(),
        }
    }

    // Test-only parser for a checked-in registry; a malformed line is a test
    // failure, and `panic!` is the clearest way to name the offending line.
    #[allow(clippy::panic)]
    fn parse_whitelist(text: &str) -> BTreeMap<(String, u32), String> {
        let mut out = BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.splitn(2, char::is_whitespace);
            let site = fields.next().unwrap_or_default();
            let reason = fields.next().unwrap_or_default().trim();
            assert!(
                !reason.is_empty(),
                "whitelist line {}: a reason is required after the site",
                index + 1
            );
            let (file, line_no) = site
                .rsplit_once(':')
                .unwrap_or_else(|| panic!("whitelist line {}: expected `path:line`", index + 1));
            let line_no: u32 = line_no.parse().unwrap_or_else(|_| {
                panic!(
                    "whitelist line {}: `{}` is not a line number",
                    index + 1,
                    line_no
                )
            });
            out.insert((normalised_file(file), line_no), reason.to_string());
        }
        out
    }

    fn merge_sites(
        map: &mut BTreeMap<SiteKey, SiteRecord>,
        label: &'static str,
        sites: Vec<probe::Site>,
    ) {
        for site in sites {
            let entry = map
                .entry((normalised_file(site.file), site.line))
                .or_insert_with(|| (BTreeSet::new(), false));
            entry.0.insert(label);
            entry.1 |= site.trimmed;
        }
    }

    /// Run RSA CRT sign and decrypt, ECDSA sign, ECDH (P-256 and SM2), DSA
    /// sign, SM2 sign and DH agreement, then require the recorded normalising-store
    /// sites to equal the whitelist.
    ///
    /// A site that normalises a secret-marked value but has no whitelist entry
    /// fails here with its `file:line`; so does a whitelist entry that these
    /// operations no longer reach (a stale reason is not evidence).
    #[test]
    fn secret_bearing_operations_only_normalise_at_whitelisted_sites() {
        // The fixtures below touch the secure heap and the DRBG, which are
        // process-global.
        let _guard = crate::test_support::lock_global_state();

        let mut attribution: BTreeMap<SiteKey, SiteRecord> = BTreeMap::new();

        // SAFETY: every pointer is a fresh object this test owns and null-checks
        // before use; every buffer length is the buffer's own. The key fixtures
        // are the crate's existing ones (generated for RSA/EC/DH, the pinned
        // `courts/phase17` DSA values and the SM2 Annex A vector).
        unsafe {
            use crate::bn::bignum::{BN_free, BN_hex2bn, BN_new, BN_set_word, BigNum};
            use crate::dh::group_params::DH_new_by_nid;
            use crate::dh::key::{DH_compute_key, DH_generate_key};
            use crate::dh::object::{DH_free, DH_get0_key, DH_size};
            use crate::dh::Dh;
            use crate::dsa::object::{DSA_free, DSA_new, DSA_set0_key, DSA_set0_pqg};
            use crate::dsa::sign::{DSA_SIG_free, DSA_do_sign};
            use crate::dsa::Dsa;
            use crate::ec::ecdsa::ECDSA_sign;
            use crate::ec::key::{
                EC_KEY_free, EC_KEY_generate_key, EC_KEY_get0_group, EC_KEY_get0_public_key,
                EC_KEY_new_by_curve_name, EC_KEY_set_private_key, EC_KEY_set_public_key,
            };
            use crate::ec::kmeth::ECDH_compute_key;
            use crate::ec::lib::{EC_POINT_free, EC_POINT_mul, EC_POINT_new};
            use crate::ec::EcKey;
            use crate::evp::pkey_ctx::RSA_NO_PADDING;
            use crate::rsa::gen::RSA_generate_key_ex;
            use crate::rsa::object::{
                RSA_free, RSA_new, RSA_private_decrypt, RSA_private_encrypt, RSA_set_flags,
                RSA_size, RSA_FLAG_NO_BLINDING,
            };
            use crate::rsa::Rsa;
            use crate::runtime::obj::{NID_X9_62_prime256v1, NID_ffdhe2048, NID_sm2};
            use crate::sm2::sign::ossl_sm2_internal_sign;

            // ---- fixtures, built before arming -------------------------------

            let rsa_e = BN_new();
            assert!(!rsa_e.is_null());
            assert_eq!(BN_set_word(rsa_e, 65537), 1);
            let rsa: *mut Rsa = RSA_new();
            assert!(!rsa.is_null());
            assert_eq!(RSA_generate_key_ex(rsa, 1024, rsa_e, ptr::null_mut()), 1);
            // No blinding draw: the site set stays the operation's, not the DRBG's.
            RSA_set_flags(rsa, RSA_FLAG_NO_BLINDING);

            let ecdsa: *mut EcKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ecdsa.is_null());
            assert_eq!(EC_KEY_generate_key(ecdsa), 1);
            let ecdh_peer: *mut EcKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ecdh_peer.is_null());
            assert_eq!(EC_KEY_generate_key(ecdh_peer), 1);

            let dsa: *mut Dsa = DSA_new();
            assert!(!dsa.is_null());
            let (mut p, mut q, mut g, mut x, mut y): (
                *mut BigNum,
                *mut BigNum,
                *mut BigNum,
                *mut BigNum,
                *mut BigNum,
            ) = (
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            assert!(BN_hex2bn(ptr::addr_of_mut!(p), DSA_P.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(q), DSA_Q.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(g), DSA_G.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(x), DSA_X.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(y), DSA_Y.as_ptr()) != 0);
            assert_eq!(DSA_set0_pqg(dsa, p, q, g), 1);
            assert_eq!(DSA_set0_key(dsa, y, x), 1);

            let sm2: *mut EcKey = EC_KEY_new_by_curve_name(NID_sm2);
            assert!(!sm2.is_null());
            let mut sm2_d: *mut BigNum = ptr::null_mut();
            assert!(BN_hex2bn(ptr::addr_of_mut!(sm2_d), SM2_PRIV.as_ptr()) != 0);
            assert_eq!(EC_KEY_set_private_key(sm2, sm2_d), 1);
            let sm2_group = EC_KEY_get0_group(sm2);
            assert!(!sm2_group.is_null());
            let sm2_point = EC_POINT_new(sm2_group);
            assert!(!sm2_point.is_null());
            assert_eq!(
                EC_POINT_mul(
                    sm2_group,
                    sm2_point,
                    sm2_d,
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut()
                ),
                1
            );
            assert_eq!(EC_KEY_set_public_key(sm2, sm2_point), 1);
            EC_POINT_free(sm2_point);
            BN_free(sm2_d);

            // Two freshly generated SM2 keys, for the ECDH agreement below.
            let sm2_ecdh_a: *mut EcKey = EC_KEY_new_by_curve_name(NID_sm2);
            assert!(!sm2_ecdh_a.is_null());
            assert_eq!(EC_KEY_generate_key(sm2_ecdh_a), 1);
            let sm2_ecdh_b: *mut EcKey = EC_KEY_new_by_curve_name(NID_sm2);
            assert!(!sm2_ecdh_b.is_null());
            assert_eq!(EC_KEY_generate_key(sm2_ecdh_b), 1);

            let dh: *mut Dh = DH_new_by_nid(NID_ffdhe2048);
            assert!(!dh.is_null());
            assert_eq!(DH_generate_key(dh), 1);

            let dgst = [0x3cu8; 32];

            // ---- the secret-bearing operations ------------------------------

            // RSA CRT sign.
            let rsa_len = RSA_size(rsa) as usize;
            let mut rsa_pt = vec![0u8; rsa_len];
            rsa_pt[rsa_len - 1] = 0x42;
            let mut rsa_sig = vec![0u8; rsa_len];
            probe::arm();
            assert_eq!(
                RSA_private_encrypt(
                    rsa_len as c_int,
                    rsa_pt.as_ptr(),
                    rsa_sig.as_mut_ptr(),
                    rsa,
                    RSA_NO_PADDING
                ),
                rsa_len as c_int
            );
            merge_sites(&mut attribution, "rsa-crt-sign", probe::disarm());

            // RSA decrypt.
            let mut rsa_out = vec![0u8; rsa_len];
            probe::arm();
            assert!(
                RSA_private_decrypt(
                    rsa_len as c_int,
                    rsa_sig.as_ptr(),
                    rsa_out.as_mut_ptr(),
                    rsa,
                    RSA_NO_PADDING
                ) > 0
            );
            merge_sites(&mut attribution, "rsa-decrypt", probe::disarm());

            // ECDSA sign.
            let mut ecdsa_sig = [0u8; 72];
            let mut ecdsa_sig_len: c_uint = ecdsa_sig.len() as c_uint;
            probe::arm();
            assert_eq!(
                ECDSA_sign(
                    0,
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    ecdsa_sig.as_mut_ptr(),
                    &mut ecdsa_sig_len,
                    ecdsa
                ),
                1
            );
            merge_sites(&mut attribution, "ecdsa-sign", probe::disarm());

            // ECDH agreement against a second generated key.
            let peer_pub = EC_KEY_get0_public_key(ecdh_peer);
            assert!(!peer_pub.is_null());
            let mut ecdh_out = [0u8; 64];
            probe::arm();
            assert!(
                ECDH_compute_key(
                    ecdh_out.as_mut_ptr().cast(),
                    ecdh_out.len(),
                    peer_pub,
                    ecdsa,
                    None
                ) > 0
            );
            merge_sites(&mut attribution, "ecdh", probe::disarm());

            // DSA sign.
            probe::arm();
            let dsa_sig = DSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, dsa);
            assert!(!dsa_sig.is_null());
            DSA_SIG_free(dsa_sig);
            merge_sites(&mut attribution, "dsa-sign", probe::disarm());

            // SM2 sign.
            let mut sm2_sig = [0u8; 128];
            let mut sm2_sig_len: c_uint = sm2_sig.len() as c_uint;
            probe::arm();
            assert_eq!(
                ossl_sm2_internal_sign(
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    sm2_sig.as_mut_ptr(),
                    &mut sm2_sig_len,
                    sm2
                ),
                1
            );
            merge_sites(&mut attribution, "sm2-sign", probe::disarm());

            // SM2 ECDH agreement: each side derives the shared secret from the
            // other's public point, and the two results must agree.
            let sm2_a_pub = EC_KEY_get0_public_key(sm2_ecdh_a);
            assert!(!sm2_a_pub.is_null());
            let sm2_b_pub = EC_KEY_get0_public_key(sm2_ecdh_b);
            assert!(!sm2_b_pub.is_null());
            let mut sm2_ab = [0u8; 32];
            let mut sm2_ba = [0u8; 32];
            probe::arm();
            let sm2_ab_len = ECDH_compute_key(
                sm2_ab.as_mut_ptr().cast(),
                sm2_ab.len(),
                sm2_b_pub,
                sm2_ecdh_a,
                None,
            );
            let sm2_ba_len = ECDH_compute_key(
                sm2_ba.as_mut_ptr().cast(),
                sm2_ba.len(),
                sm2_a_pub,
                sm2_ecdh_b,
                None,
            );
            merge_sites(&mut attribution, "sm2-ecdh", probe::disarm());
            assert!(sm2_ab_len > 0);
            assert_eq!(sm2_ab_len, sm2_ba_len);
            let sm2_ab_len = sm2_ab_len as usize;
            assert_eq!(&sm2_ab[..sm2_ab_len], &sm2_ba[..sm2_ab_len]);

            // DH agreement with the object's own public value (the exponentiation
            // is what matters; the peer is public either way).
            let mut dh_pub: *const BigNum = ptr::null();
            DH_get0_key(dh, &mut dh_pub, ptr::null_mut());
            assert!(!dh_pub.is_null());
            let dh_len = DH_size(dh) as usize;
            let mut dh_out = vec![0u8; dh_len];
            probe::arm();
            assert_eq!(
                DH_compute_key(dh_out.as_mut_ptr(), dh_pub, dh),
                dh_len as c_int
            );
            merge_sites(&mut attribution, "dh-agreement", probe::disarm());

            // ---- release the fixtures ----------------------------------------
            RSA_free(rsa);
            BN_free(rsa_e);
            EC_KEY_free(ecdsa);
            EC_KEY_free(ecdh_peer);
            DSA_free(dsa);
            EC_KEY_free(sm2);
            EC_KEY_free(sm2_ecdh_a);
            EC_KEY_free(sm2_ecdh_b);
            DH_free(dh);
        };

        let whitelist = parse_whitelist(WHITELIST);

        let recorded_keys: BTreeMap<SiteKey, SiteRecord> = attribution;

        // The reviewer's second point: this is the count the harness reports.
        // `normalise-on-secret` events are a LOWER BOUND on the implicit-flow
        // class, because the trim's own branch is visible to ctgrind while a
        // downstream length read is not.
        eprintln!(
            "implicit-flow tripwire: {} distinct normalising-store site(s) on secret-marked values, \
             {} whitelisted (normalise-on-secret is a ctgrind-visible lower bound)",
            recorded_keys.len(),
            whitelist.len()
        );
        for ((file, line), (operations, trimmed)) in &recorded_keys {
            let operations: Vec<&str> = operations.iter().copied().collect();
            eprintln!(
                "  {file}:{line} [{}{}] {}",
                if *trimmed { "trimmed" } else { "no-trim" },
                if operations.len() > 1 { ", shared" } else { "" },
                operations.join(",")
            );
        }

        let unwhitelisted: Vec<String> = recorded_keys
            .keys()
            .filter(|key| !whitelist.contains_key(*key))
            .map(|(file, line)| format!("{file}:{line}"))
            .collect();
        assert!(
            unwhitelisted.is_empty(),
            "normalising store(s) on secret-marked values with no whitelist entry:\n  {}",
            unwhitelisted.join("\n  ")
        );

        let stale: Vec<String> = whitelist
            .keys()
            .filter(|key| !recorded_keys.contains_key(*key))
            .map(|(file, line)| format!("{file}:{line}"))
            .collect();
        assert!(
            stale.is_empty(),
            "whitelist entr(ies) not reached by the representative operations:\n  {}",
            stale.join("\n  ")
        );
    }
}
