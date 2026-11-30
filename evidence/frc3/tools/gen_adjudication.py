#!/usr/bin/env python3
"""Generate evidence/frc3/ADJUDICATION-1d3aac93.json.

Run from the project root. Reads the retained candidate attribution
(court/frc4/canon2/ctgrind) and attaches the adjudication under
evidence/frc3/LEAKAGE-MODEL.md. This script does not touch production source or
rerun any measurement.
"""
import json, os

ROOT = os.getcwd()
ATTR = os.path.join(ROOT, "court/frc4/canon2/ctgrind/attribution.json")
OUT = os.path.join(ROOT, "evidence/frc3/ADJUDICATION-1d3aac93.json")

CANDIDATE = "1d3aac93d289cfbd60d539bc84d3a839fe445158b9a9a3a9f695c388ad2a52fd"
SOURCE = "6834d9e8442df92e1eaa06607d577380054bff93"
DWARF_SHA = "a2efb3af8522c23998795bf73dd12f1cb02154253e5e764eb8ee08fc3a8c9857"
DWARF_PATH = "court/frc4/canon2b/candidate/libcrypto.so.3.debug"
BUILD_ID = "93245d13ccc015d9c03b15e1309cffe9f8284966"

SITES = {}

def site(off, **kw):
    SITES[off] = kw

site(
    4289113,
    mechanism="MECH-05 (typed-vs-generic path selection)",
    function="openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup",
    rel="0xb9",
    instruction="0x417259: je 0x41731a  (conditional branch on the result of adopts_scalar(d) && typed_nonce_admits(group))",
    dwarf_line=439,
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=439,
    source_code="if want_typed && crate::ec::p256::fixed_base::typed_nonce_admits(group) {",
    source_callers=["src/ec/ecdsa_ossl.rs:437  let want_typed = wants_typed && ...::adopts_scalar(priv_key);",
                    "src/ec/ecdsa_ossl.rs:945  ecdsa_sign_setup(group, ctx, ...)"],
    provenance="d (SECRET_DATA). The branch condition includes adopts_scalar(d), which reads d's neg flag, its normalised limb count (stage_limbs) and ct_ge(d, n).",
    dispatch="direct call: ossl_ecdsa_simple_sign_sig -> ecdsa_sign_setup (line 945). adopts_scalar/stage_limbs are inlined at line 437. The public ECDSA_sign_setup entry reaches ossl_ecdsa_simple_sign_setup through the EC_KEY_METHOD table, but the measured sign path is direct.",
    channel=["branch", "length", "address"],
    status="PROHIBITED_OPEN",
    argument=(
        "The branch chooses the typed or the generic signing path from a secret-derived predicate. "
        "For a correctly generated P-256 key the predicate is true and the branch outcome is constant, "
        "but the public API EC_KEY_set_private_key accepts d >= n (it does not enforce d < n) and the "
        "generic path signs with such a d. The non-canonical path is therefore reachable with a secret, "
        "so this is not a public-invalid error path and the domain argument of the model's section 2 "
        "does not apply. The branch is a value-dependent branch, a length read (stage_limbs' "
        "src.len() > LIMBS and the staging index) and an address observation (the d[0]/d[i] load). "
        "It is prohibited and open: d is never public."
    ),
    repair=(
        "Move the canonicality/width admission to the key-management boundary: EC_KEY_set_private_key "
        "(or the key parser) should store d in a fixed-width SecretLimbs4 and record a public "
        "admission state with a branchless check, so the signing path branches on a cached public "
        "flag, not on d. Do not use the generic path for a key the typed path refuses; a d >= n key "
        "is a public-invalid key and should be refused at import, not silently signed on the generic path. "
        "The fixed-width storage also removes the stage_limbs length/address dependency for d."
    ),
)

site(
    4943668,
    mechanism="MECH-06 (nonce-KDF candidate acceptance)",
    function="openssl_rs::bn::rand::ossl_bn_gen_dsa_nonce_fixed_top_be32",
    rel="0x384",
    instruction="0x4b6f34: jne 0x4b7782  (conditional branch on `accepted`, i.e. candidate < n; be32_lt is a full-width borrow chain with no early exit)",
    dwarf_line=1346,
    source_file="src/bn/rand.rs",
    source_line=1346,
    source_code="if accepted {",
    source_callers=["src/bn/rand.rs:1345  let accepted = be32_lt(candidate.as_array(), range_be);",
                    "src/ec/p256/fixed_base.rs:1341  ossl_bn_gen_dsa_nonce_fixed_top_be32(...)"],
    provenance="the KDF candidate (SECRET_DATA): SHA-512(i || d_padded || digest || raw randomness). The digest is public; d and the raw randomness are secret.",
    dispatch="direct call: draw_typed_nonce -> ossl_bn_gen_dsa_nonce_fixed_top_be32 (line 1341), itself called from ecdsa_sign_setup (line 500) on the admitted typed path.",
    channel=["branch"],
    status="PERMITTED_EXCEPTION",
    argument=(
        "The standard's own candidate-range rejection predicate. The candidate is a 256-bit KDF output; "
        "acceptance is candidate < n. P(candidate >= n) = (2^256-n)/2^256 = 2.3283064359965952e-10, "
        "log2 = -32.0000000003. The branch reveals only accept/redraw; a rejected candidate is discarded, "
        "and on acceptance the value is in the intended range [0,n). be32_lt is a full-width 32-iteration "
        "borrow chain with no early exit, so the comparison leaks no magnitude or top-bit position. The "
        "loop trip count up to the public 64-candidate bound is the rejection count, whose nonzero "
        "probability is ~2^-32. Admissible under the named exception; OpenSSL's BN_ucmp accept/redraw is "
        "a compatibility fact, not the reason."
    ),
    repair=None,
)

site(
    4289895,
    mechanism="MECH-05 (k == 0 rejection)",
    function="openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup",
    rel="0x3c7",
    instruction="0x417567: je 0x4175e1  (conditional branch on the all-ones zero mask from P256Scalar::is_zero_mask)",
    dwarf_line=512,
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=512,
    source_code="if k_scalar.is_zero_mask() != 0 {",
    source_callers=["src/ec/ecdsa_ossl.rs:486-537  the typed nonce draw loop",
                    "src/ec/p256.rs:1490  is_zero_mask = ct_is_zero(limbs)"],
    provenance="k (SECRET_DATA), the drawn nonce.",
    dispatch="direct code in ecdsa_sign_setup, after draw_typed_nonce; P256Scalar::is_zero_mask is inlined and branchless, and the branch is on its final all-ones/all-zero mask.",
    channel=["branch"],
    status="PERMITTED_EXCEPTION",
    argument=(
        "The authority's k == 0 redraw. k is uniform in [0,n); P(k=0)=1/n, log2=-256. The branch is on "
        "the final zero mask, not on a magnitude or limb count; on the true path the nonce is discarded "
        "and the loop draws again, and no output depends on the zero value. Admissible under the named "
        "exception: negligible probability and only the predicate is revealed."
    ),
    repair=None,
)

site(
    3531013,
    mechanism="MECH-07 (affine infinity check after k.G)",
    function="openssl_rs::ec::p256::fixed_base::typed_base_mul_x",
    rel="0x355",
    instruction="0x35e105: je 0x35e13a  (conditional branch on affine.infinity)",
    dwarf_line=1171,
    source_file="src/ec/p256/fixed_base.rs",
    source_line=1171,
    source_code="if affine.infinity != 0 {",
    source_callers=["src/ec/p256/fixed_base.rs:1169  let proj = table_mul(...)",
                    "src/ec/ecdsa_ossl.rs:516  let Some(r_typed) = ...::typed_base_mul_x(&k_scalar) else {"],
    provenance="k (SECRET_DATA) via the projective comb; the result is the infinity flag of k.G.",
    dispatch="direct call: ecdsa_sign_setup -> typed_base_mul_x (line 516); the check is in the callee.",
    channel=["branch"],
    status="PERMITTED",
    argument=(
        "The branch is a function of k, but it is false on the entire reachable secret domain: k == 0 "
        "was rejected at line 512, and the P-256 group order is prime, so k.G is finite for every "
        "admitted k in [1,n-1]. There is no taken path to observe and the instruction executes "
        "identically for every admitted k. This is a proof of constant outcome on the reachable domain, "
        "not a probability argument. The permission is conditional on the k != 0 precheck and prime "
        "order; if either is removed, the check becomes a prohibited k-dependent branch."
    ),
    repair=None,
)

site(
    4289997,
    mechanism="MECH-05 (r == 0 rejection)",
    function="openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup",
    rel="0x42d",
    instruction="0x4175cd: jne 0x417f85  (conditional branch on the all-ones zero mask of r_typed, or the test-only forced_zero)",
    dwarf_line=528,
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=528,
    source_code="if r_typed.is_zero_mask() != 0 || forced_zero {",
    source_callers=["src/ec/ecdsa_ossl.rs:516  r_typed from typed_base_mul_x",
                    "src/ec/p256.rs:1490  is_zero_mask = ct_is_zero(limbs)"],
    provenance="r = x(k.G) mod n (nonce-derived; the published first component if the signature returns).",
    dispatch="direct code in ecdsa_sign_setup; is_zero_mask is inlined/branchless and the branch is on its final mask.",
    channel=["branch"],
    status="PERMITTED_EXCEPTION",
    argument=(
        "The authority's r == 0 redraw. r is the x-coordinate of a random group element; P(r=0) <= 4/n, "
        "log2 = -254 (at most four group elements: x=0 or x=n). The branch is on the final zero mask; "
        "on the true "
        "path the nonce is discarded and redrawn, and on the false path r is the published first "
        "component. Admissible under the named exception: negligible probability and only the "
        "predicate is revealed. The subsequent representation length of r is adjudicated separately "
        "(MECH-01); this context is only the zero predicate."
    ),
    repair=None,
)

site(
    4402289,
    mechanism="MECH-05 (s == 0 rejection, iterator short-circuit)",
    function="ossl_ecdsa_simple_sign_sig (inlined <Iter<u64>>::next / limbs::is_zero)",
    rel="0x3b1",
    instruction="0x432c71: je 0x432c83  (Iterator::all bound check; the loop-back is 0x432c7c je 0x432c6e); the number of iterations is the position of the first nonzero limb",
    dwarf_line=None,
    dwarf_note="DWARF resolves the top frame to /rustc/.../library/core/src/slice/iter/macros.rs:180; the inline chain is Iter::next -> Iter::all<limbs::is_zero::{closure#0}> (macros.rs:314/315) -> limbs::is_zero (src/bn/limbs.rs:324) -> BN_is_zero (src/bn/bignum.rs:949). The call site is src/ec/ecdsa_ossl.rs:1118.",
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=1118,
    source_code="if BN_is_zero(s) != 0 {",
    source_callers=["src/bn/bignum.rs:949  Some(b) => c_int::from(limbs::is_zero(&b.d)),",
                    "src/bn/limbs.rs:324  v.iter().all(|&l| l == 0)"],
    provenance="s = k^-1(m + r.d) mod n. P2 taints k^-1; P1/P2b taint d; P3 taints the digest that seeds k. s is the published second component on s != 0.",
    dispatch="direct call BN_is_zero(s) from ossl_ecdsa_simple_sign_sig; limbs::is_zero and Iterator::all are inlined. No method table.",
    channel=["branch", "length", "instruction-count"],
    status="PERMITTED",
    argument=(
        "s is the operation's second output component. The predicate is the named s == 0 rejection "
        "(P(s=0) <= 2/n). On every path that reaches the check with s != 0, s is returned unchanged; the "
        "only non-return path is the named s == 0 predicate. The iterator short-circuit leaks the "
        "position of the least-significant nonzero limb, i.e. a function of s's representation length, "
        "but s is PUBLIC_DATA at the output boundary and the observation occurs on the value that is "
        "returned. This is a public-output observation under sections 4/5.3 of the model, not a "
        "blanket 'the authority does the same'. The permission is conditional on the signature being "
        "the operation's public output; if the consumer treats the signature as secret until it "
        "publishes it, this context becomes PROHIBITED_OPEN."
    ),
    repair=None,
)

site(
    4402300,
    mechanism="MECH-05 (s == 0 rejection, Iterator::all)",
    function="ossl_ecdsa_simple_sign_sig (inlined Iterator::all<limbs::is_zero::{closure#0}>)",
    rel="0x3bc",
    instruction="0x432c7c: je 0x432c6e  (loop back while the current limb is zero; short-circuits on the first nonzero limb)",
    dwarf_line=None,
    dwarf_note="DWARF resolves the top frame to /rustc/.../library/core/src/slice/iter/macros.rs:315; the inline chain is Iter::all -> limbs::is_zero (src/bn/limbs.rs:324) -> BN_is_zero (src/bn/bignum.rs:949). The call site is src/ec/ecdsa_ossl.rs:1118.",
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=1118,
    source_code="if BN_is_zero(s) != 0 {",
    source_callers=["src/bn/bignum.rs:949  Some(b) => c_int::from(limbs::is_zero(&b.d)),",
                    "src/bn/limbs.rs:324  v.iter().all(|&l| l == 0)"],
    provenance="s (as in the 0x432c71 context).",
    dispatch="as in the 0x432c71 context; this is the second inlined half of the same is_zero iterator.",
    channel=["branch", "length", "instruction-count"],
    status="PERMITTED",
    argument=(
        "Same observation as 0x432c71: the second Valgrind context is the other inlined half of "
        "limbs::is_zero. s is the public output component on s != 0; the s == 0 case is the named "
        "exception (P(s=0) <= 2/n); the short-circuit length is public metadata of s. Permitted under model sections "
        "4/5.3, conditional on the signature being the operation's public output."
    ),
    repair=None,
)

site(
    4401944,
    mechanism="MECH-05 (typed-vs-generic path selection)",
    function="ossl_ecdsa_simple_sign_sig",
    rel="0x258",
    instruction="0x432b18: je 0x432baf  (conditional branch on adopts_scalar(priv_key))",
    dwarf_line=1027,
    source_file="src/ec/ecdsa_ossl.rs",
    source_line=1027,
    source_code="None if crate::ec::p256::fixed_base::adopts_scalar(priv_key) => {",
    source_callers=["src/ec/ecdsa_ossl.rs:1028  crate::ec::p256::fixed_base::try_sign_scalar(...)"],
    provenance="d (SECRET_DATA) via adopts_scalar -> stage_limbs.",
    dispatch="direct code in ossl_ecdsa_simple_sign_sig; the arm selects try_sign_scalar directly. No method table.",
    channel=["branch", "length", "address"],
    status="PROHIBITED_OPEN",
    argument=(
        "The same typed-vs-generic selection as the setup context at 439, now in the final signing "
        "arm. The branch condition is adopts_scalar(d): d's neg flag, normalised limb count "
        "(stage_limbs) and ct_ge(d,n). EC_KEY_set_private_key accepts d >= n and the generic sequence "
        "signs with it, so the non-canonical branch is reachable with a secret; it is not a "
        "public-invalid error path. Prohibited and open: d is never public. The length and "
        "address components are the same stage_limbs obligations recorded at 439."
    ),
    repair=(
        "Same as 439: fixed-width adoption at key import and a cached public admission flag; refuse "
        "d >= n at key import rather than branching on it during signing. This removes the branch, the "
        "length read and the address dependency for d from the signing call."
    ),
)

site(
    1455382,
    mechanism="MECH-02 (public digest reduction) / MECH-01-key-import (d construction)",
    function="openssl_rs::bn::bignum::from_bytes (inlined limbs::normalise)",
    rel="0x226",
    instruction="0x163516: jne 0x16351f  (the while v.last()==0 trim loop over the input's limbs)",
    dwarf_line=42,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=42,
    source_code="while v.last() == Some(&0) {",
    source_callers=["src/bn/bignum.rs:1390  if !unsafe { as_mut(fresh) }.is_some_and(|d| from_bytes(bytes, Some(d), false)) {",
                    "src/bn/bignum.rs:1397  if from_bytes(bytes, dst, false) {"],
    provenance="P3: the public message digest (PUBLIC_DATA). P1b: d (SECRET_DATA) passed to BN_bin2bn during key construction.",
    dispatch="direct call BN_bin2bn -> from_bytes; normalise is inlined. P3: from ossl_ecdsa_simple_sign_sig:898. P1b: harness -> BN_bin2bn during key construction.",
    channel=["branch", "length"],
    status="__SPLIT__",
    argument=(
        "P3 (digest): the loop depends only on the public digest's limbs; public-data observation, "
        "permitted. P1b (construction): the same loop runs on d during BN_bin2bn; it is a "
        "secret-dependent length branch. P1 suppresses construction reporting; P1b counts it. It is "
        "outside the signing call but inside key construction, and is prohibited in that scope."
    ),
    repair=(
        "P1b: adopt d through a fixed-width SecretLimbs4 at key import and install the normalised "
        "length only at the public key boundary (or keep the key's private scalar fixed-width), so "
        "BN_bin2bn of a secret scalar does not branch on its length. P3 needs no change."
    ),
)

site(
    4953942,
    mechanism="MECH-01-key-import (d construction)",
    function="openssl_rs::bn::bignum::try_new_owned (inlined limbs::normalise)",
    rel="0x26",
    instruction="0x4b9756: normalise's while v.last()==0 loop on the duplicate's limbs",
    dwarf_line=42,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=42,
    source_code="while v.last() == Some(&0) {",
    source_callers=["src/bn/bignum.rs:827  .and_then(|d| try_new_owned(d, b.neg))",
                    "src/ec/key.rs:1412  let tmp_key = BN_dup(priv_key);"],
    provenance="d (SECRET_DATA) duplicated by EC_KEY_set_private_key during key construction; also the qualification probe's own BN_dup of d.",
    dispatch="direct call EC_KEY_set_private_key -> BN_dup -> try_new_owned; normalise is inlined.",
    channel=["branch", "length"],
    status="PROHIBITED_OPEN",
    argument=(
        "The trim loop's trip count is a function of d's limb values: a secret-derived length branch "
        "during key import. The key is then expanded to a fixed top, but the BN_dup normalise already "
        "observed the value's width. P1 suppresses this construction reporting; P1b counts it. It is "
        "outside the signing call, but it is still an observation of d and the model has no "
        "key-import exception."
    ),
    repair=(
        "Store the key's private scalar in a fixed-width representation at EC_KEY_set_private_key and "
        "avoid BN_dup/normalise on the secret magnitude; if a BIGNUM copy is required for the public "
        "ABI, construct it with a public-width fixed-top representation and do not trim by value. "
        "This is the same fixed-width adoption the signing ingress needs."
    ),
)

site(
    1924319,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined limbs::cmp)",
    rel="0x3f",
    instruction="0x1d5cdf: je 0x1d5cd0  (cmp's trailing-zero trim loop on the dividend)",
    dwarf_line=331,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=331,
    source_code="while let Some(&0) = a.last() {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/bn/limbs.rs:781  divide_fallible(a, m, false).map(|(_, r)| r)",
                    "src/bn/arith.rs:590  c_int::from(store(...))",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m (PUBLIC_DATA) reduced modulo the group order.",
    dispatch="direct call BN_nnmod -> rem_fallible -> divide_fallible -> cmp; cmp is inlined in divide_fallible. No method table.",
    channel=["branch", "length", "instruction-count"],
    status="PERMITTED",
    argument=(
        "The division trims and compares the public digest's limbs. Every input is the public digest "
        "or the public group order. The timing/instruction count is a function of the message, which "
        "is known to the observer; it is a public-data channel. The nonce KDF also consumes the "
        "digest, but that does not make the digest reduction a secret observation. Permitted under "
        "model section 4."
    ),
    repair=None,
)

site(
    1924356,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined limbs::cmp)",
    rel="0x64",
    instruction="0x1d5d04: jne 0x1d5d22  (cmp's length comparison after both trims)",
    dwarf_line=337,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=337,
    source_code="if a.len() != b.len() {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/bn/arith.rs:590  c_int::from(store(...))",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m.",
    dispatch="as 0x1d5cdf.",
    channel=["branch", "length"],
    status="PERMITTED",
    argument="The length comparison is on the public digest's normalised limb count. Public-data observation; permitted.",
    repair=None,
)

site(
    1924372,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined limbs::cmp / Range::next_back)",
    rel="0x74",
    instruction="0x1d5d14: jb 0x1d5d61  (the reverse-range bound check for the limb comparison loop)",
    dwarf_line=340,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=340,
    source_code="for i in (0..a.len()).rev() {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m.",
    dispatch="as 0x1d5cdf.",
    channel=["branch", "length", "instruction-count"],
    status="PERMITTED",
    argument="The loop bound is the public digest's limb count. Public-data observation; permitted.",
    repair=None,
)

site(
    1924374,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined <u64 as Ord>::cmp)",
    rel="0x76",
    instruction="0x1d5d16: mov 0x0(%rbp,%rax,8),%rcx  (Valgrind reports 'Use of uninitialised value of size 8' at the tainted load; address and/or value)",
    dwarf_line=341,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=341,
    source_code="match a[i].cmp(&b[i]) {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m; the load address depends on the tainted public length/index.",
    dispatch="as 0x1d5cdf.",
    channel=["address", "branch", "instruction-count"],
    status="PERMITTED",
    argument=(
        "The address and comparison depend only on the public digest's limbs and length. Valgrind "
        "reports the tainted use (address and/or value) because the digest is deliberately tainted; "
        "the value is public. This is an example of a tainted load/compare ctgrind can see when the "
        "taint is not barriered, and it is permitted because the data is public."
    ),
    repair=None,
)

site(
    1924379,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined limbs::cmp)",
    rel="0x7b",
    instruction="0x1d5d1b: cmp %rcx,0x0(%r13,%rax,8)  (Valgrind reports 'Use of uninitialised value of size 8' at the tainted compare; address and/or value)",
    dwarf_line=341,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=341,
    source_code="match a[i].cmp(&b[i]) {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m.",
    dispatch="as 0x1d5cdf.",
    channel=["address", "branch"],
    status="PERMITTED",
    argument="As 0x1d5d16: the address and compare are functions of the public digest. Permitted.",
    repair=None,
)

site(
    1924384,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible (inlined limbs::cmp)",
    rel="0x80",
    instruction="0x1d5d20: je 0x1d5d10  (loop back while the two limbs are equal)",
    dwarf_line=341,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=341,
    source_code="match a[i].cmp(&b[i]) {",
    source_callers=["src/bn/limbs.rs:812  if cmp(a, b) == core::cmp::Ordering::Less {",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m.",
    dispatch="as 0x1d5cdf.",
    channel=["branch", "instruction-count"],
    status="PERMITTED",
    argument="The loop-back is on the public digest's limb equality; the iteration count is public-data-dependent. Permitted.",
    repair=None,
)

site(
    1924386,
    mechanism="MECH-02 (public digest reduction)",
    function="openssl_rs::bn::limbs::divide_fallible",
    rel="0x82",
    instruction="0x1d5d22: jae 0x1d5d61  (the cmp result selects the Less/else arm)",
    dwarf_line=812,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=812,
    source_code="if cmp(a, b) == core::cmp::Ordering::Less {",
    source_callers=["src/bn/limbs.rs:781  divide_fallible(a, m, false).map(|(_, r)| r)",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest m vs. the public group order.",
    dispatch="as 0x1d5cdf.",
    channel=["branch"],
    status="PERMITTED",
    argument="The branch is the public digest's comparison with the public order. Permitted.",
    repair=None,
)

site(
    4670645,
    mechanism="MECH-02 (public digest reduction)",
    function="BN_nnmod (inlined limbs::normalise via bignum::store)",
    rel="0x155",
    instruction="0x4744b5: jne 0x4744bf  (normalise's while v.last()==0 loop on the remainder)",
    dwarf_line=42,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=42,
    source_code="while v.last() == Some(&0) {",
    source_callers=["src/bn/bignum.rs:447  limbs::normalise(&mut d);",
                    "src/bn/arith.rs:590  c_int::from(store(...))",
                    "src/ec/ecdsa_ossl.rs:926  if BN_nnmod(m, m, order, ctx) == 0 {"],
    provenance="the public message digest's remainder modulo the order (PUBLIC_DATA).",
    dispatch="direct BN_nnmod -> store -> normalise; normalise is inlined.",
    channel=["branch", "length"],
    status="PERMITTED",
    argument="The remainder's trim is on the public digest reduction. Public-data observation; permitted.",
    repair=None,
)

site(
    4850601,
    mechanism="qualification-probe (BN_bn2binpad of d)",
    function="BN_bn2binpad (inlined <Iter<u64>>::rposition<limbs::bit_len::{closure#0}>)",
    rel="0x69",
    instruction="the rposition scan that finds d's top nonzero limb",
    dwarf_line=407,
    dwarf_note="DWARF resolves the top frame to /rustc/.../library/core/src/slice/iter/macros.rs:407 (the rposition closure); the inline chain is rposition -> limbs::bit_len (src/bn/limbs.rs:351).",
    source_file="src/bn/limbs.rs",
    source_line=351,
    source_code="match v.iter().rposition(|&l| l != 0) {",
    source_callers=["src/bn/bignum.rs:1554  if limbs::bit_len(&b.d).div_ceil(8) > tolen as usize {"],
    provenance="d (SECRET_DATA) in the qualification probe's own BN_bn2binpad serialization.",
    dispatch="probe -> BN_bn2binpad -> padded_bytes -> bit_len; rposition is inlined.",
    channel=["branch", "length", "instruction-count"],
    status="OUT_OF_SCOPE_INSTRUMENTATION",
    argument=("The probe's own serialization of d: it finds the top nonzero limb to check the buffer length. "
              "It demonstrates the MECH-06 length oracle on d but is instrumentation, not the signing call; "
              "it is retained for completeness and is not used to clear or condemn a production site."),
    repair=None,
)

site(
    4850646,
    mechanism="qualification-probe (BN_bn2binpad of d)",
    function="BN_bn2binpad (inlined limbs::bit_len)",
    rel="0x96",
    instruction="the bit_len result computation from the top nonzero limb index/leading zeros",
    dwarf_line=353,
    dwarf_file="src/bn/limbs.rs",
    source_file="src/bn/limbs.rs",
    source_line=353,
    source_code="Some(i) => i * 64 + (64 - v[i].leading_zeros() as usize),",
    source_callers=["src/bn/bignum.rs:1554  if limbs::bit_len(&b.d).div_ceil(8) > tolen as usize {"],
    provenance="d (SECRET_DATA) in the qualification probe's own BN_bn2binpad serialization.",
    dispatch="probe -> BN_bn2binpad -> padded_bytes -> bit_len; bit_len is inlined.",
    channel=["branch", "length"],
    status="OUT_OF_SCOPE_INSTRUMENTATION",
    argument="The probe's own bit-length computation on d; instrumentation, not the signing call.",
    repair=None,
)

site(
    4850676,
    mechanism="qualification-probe (BN_bn2binpad of d)",
    function="BN_bn2binpad (inlined bignum::padded_bytes)",
    rel="0xb4",
    instruction="the padded_bytes length check bit_len(d).div_ceil(8) > tolen",
    dwarf_line=1554,
    dwarf_file="src/bn/bignum.rs",
    source_file="src/bn/bignum.rs",
    source_line=1554,
    source_code="if limbs::bit_len(&b.d).div_ceil(8) > tolen as usize {",
    source_callers=["src/ec/key.rs:1412  the probe's EC_KEY_set_private_key / BN_dup path"],
    provenance="d (SECRET_DATA) in the qualification probe's own BN_bn2binpad serialization.",
    dispatch="probe -> BN_bn2binpad -> padded_bytes; padded_bytes is inlined.",
    channel=["branch", "length"],
    status="OUT_OF_SCOPE_INSTRUMENTATION",
    argument="The probe's own padded-length check on d; instrumentation, not the signing call.",
    repair=None,
)

POP_ORDER = [
    "P1-sign-tainted-d",
    "P1b-sign-with-setup",
    "P2-ex-tainted-kinv",
    "P2b-ex-tainted-kinv-and-d",
    "P3-tainted-digest",
    "qualification-probe",
    "control-positive-cmpnaive",
]

STATUS_OVERRIDE = {
    ("P1b-sign-with-setup", 1455382): ("PROHIBITED_OPEN", "MECH-01-key-import (d construction)",
        "The BN_bin2bn trim runs on d during key construction. The loop's trip count is a function "
        "of d's limb values; P1 suppresses this construction reporting and P1b counts it. It is "
        "outside the signing call but inside key construction and has no model exception.",
        "Adopt d through a fixed-width SecretLimbs4 at key import and install a normalised length "
        "only at the public key boundary; do not trim a secret magnitude by value."),
    ("P1b-sign-with-setup", 4953942): ("PROHIBITED_OPEN", "MECH-01-key-import (d construction)",
        SITES[4953942]["argument"], SITES[4953942]["repair"]),
    ("qualification-probe", 4953942): ("OUT_OF_SCOPE_INSTRUMENTATION", "qualification-probe (BN_dup of d)",
        ("The probe's own BN_dup of d during EC_KEY_set_private_key. It demonstrates the key-import "
         "normalise trim on a tainted scalar, but it is instrumentation, not the signing call, and is "
         "not used to clear or condemn a production site."), None),
}

def load_attr():
    with open(ATTR, encoding="utf-8") as f:
        return json.load(f)

def population_entries(attr):
    entries = []
    for pop in POP_ORDER:
        for idx, ctx in enumerate(attr["populations"].get(pop, [])):
            top = ctx.get("top") or {}
            off = top.get("off")
            if off is None:
                entries.append({
                    "id": f"{pop}-{idx}",
                    "population": pop,
                    "unique_contexts": 1,
                    "weighted_errors": ctx.get("count"),
                    "kind": ctx.get("kind"),
                    "harness_top": ctx.get("harness_top"),
                    "mechanism": "control",
                    "status": "OUT_OF_SCOPE_INSTRUMENTATION",
                    "argument": "The positive control (early-exit comparison) is the instrument's must-fire case; it is not a production signing context.",
                    "candidate_repair": None,
                })
                continue
            s = SITES[off]
            override = STATUS_OVERRIDE.get((pop, off))
            if override:
                status, mech, arg, rep = override
            elif off == 1455382 and pop == "P3-tainted-digest":
                status, mech, arg, rep = "PERMITTED", "MECH-02 (public digest reduction)", s["argument"], None
            elif off == 1455382 and pop == "qualification-probe":
                status, mech, arg, rep = "OUT_OF_SCOPE_INSTRUMENTATION", "qualification-probe (BN_bin2bn of d)", \
                    ("The probe's own BN_bin2bn of d. It serialises the tainted scalar to qualify "
                     "taint propagation; it is instrumentation, not the signing call, and is not "
                     "used to clear or condemn a production site."), None
            else:
                status, mech, arg, rep = s["status"], s["mechanism"], s["argument"], s["repair"]
            entry = {
                "id": f"{pop}-{idx}",
                "population": pop,
                "unique_contexts": 1,
                "weighted_errors": ctx.get("count"),
                "kind": ctx.get("kind"),
                "cases": ctx.get("cases"),
                "offset": f"0x{off:x}",
                "function": s["function"],
                "function_relative_offset": s["rel"],
                "instruction": s["instruction"],
                "dwarf": {
                    "file": DWARF_PATH,
                    "sha256": DWARF_SHA,
                    "resolved": True,
                    "line": s.get("dwarf_line"),
                    "note": s.get("dwarf_note"),
                },
                "source": {
                    "file": s["source_file"],
                    "line": s["source_line"],
                    "code": s["source_code"],
                    "callers": s.get("source_callers", []),
                },
                "provenance": s["provenance"],
                "dispatch": s["dispatch"],
                "channel": s["channel"],
                "mechanism": mech,
                "status": status,
                "argument": arg,
                "candidate_repair": rep,
            }
            entries.append(entry)
    return entries

MECH01_DEBUG = [
    {
        "id": "55c2287488751250",
        "phase": "sign-setup",
        "top": "openssl_rs::bn::limbs::normalise_branchless",
        "function_relative_offset": "0xfe",
        "runs": {"sign": {"contexts": 4, "errors": 64}, "control": {"contexts": 4, "errors": 64}},
        "debug_only": False,
        "value": "r = x(k.G) mod n, the first signature component, written by ecdsa_sign_setup's declassify_coordinate",
        "source": {"file": "src/ec/ecdsa_ossl.rs", "line": 659,
                   "code": "if !crate::ec::smpl::declassify_coordinate(r, &r_typed.to_canonical()) {"},
        "length_site": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "publication": "BECOMES_PUBLIC_LATER: r is written during setup; a later s==0 retry calls setup again and computes a fresh r from a fresh nonce, so the first r is discarded; a later allocation failure returns an error. The first r is then NEVER_PUBLIC.",
        "status": "PROHIBITED_OPEN",
        "argument": ("The observed length is a function of r, which is nonce-derived. At the observation r is "
                     "not yet the operation's output: it can be discarded by the s==0 retry or by a later "
                     "allocation failure. The model's section 5.2 therefore does not admit the early-publication "
                     "argument. The probability is small (P(s==0) <= 2/n ~ 2^-255, plus environmental allocation "
                     "failure) but the model has no negligible-non-publication exception. The observation is "
                     "prohibited-open, not permitted."),
        "candidate_repair": ("Keep the published r in a fixed-width SecretLimbs4/Canonical4 until the ABI return, "
                             "and install a value-derived Vec::len only after the output is irrevocably committed; "
                             "or write a fixed-width representation whose length is public geometry (four limbs) and "
                             "let only the public serialization trim. The current normalise_branchless installs a "
                             "value-derived length before the publication decision."),
    },
    {
        "id": "abce8969d95addbd",
        "phase": "sign-final",
        "top": "openssl_rs::bn::limbs::normalise_branchless",
        "function_relative_offset": "0xfe",
        "runs": {"sign": {"contexts": 4, "errors": 64}, "control": {"contexts": 4, "errors": 64}},
        "debug_only": False,
        "value": "s = k^-1(m + r.d) mod n, the second signature component, written by sign_adopted's declassify_coordinate",
        "source": {"file": "src/ec/p256/fixed_base.rs", "line": 1546,
                   "code": "if !declassify_coordinate(s_out, &canonical) {"},
        "length_site": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "publication": "BECOMES_PUBLIC_LATER with an admissible exception: if s != 0 the operation returns s unchanged; the only non-return path is the named s == 0 predicate.",
        "status": "PERMITTED",
        "argument": ("s is the operation's second output component. The write happens after the final arithmetic; "
                     "on every path that reaches it with s != 0, s is returned unchanged; the only non-return path is "
                     "the named s == 0 rejection. The observed length is therefore a function of the output value or "
                     "of the named exception, and the early observation is admissible under model sections 4/5.3. "
                     "The permission is conditional on the signature being the operation's public output; if the "
                     "consumer treats it as secret until publication, this context becomes prohibited-open."),
        "candidate_repair": None,
    },
    {
        "id": "c084aece5406e481",
        "phase": "sign-setup",
        "top": "<alloc::vec::Vec<_, _>>::set_len::precondition_check",
        "function_relative_offset": "0x8",
        "runs": {"sign": {"contexts": 1, "errors": 8}, "control": {"contexts": 1, "errors": 8}},
        "debug_only": True,
        "value": "the same r length in normalise_branchless, observed by the debug-only Vec::set_len precondition check",
        "source": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "length_site": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "publication": "BECOMES_PUBLIC_LATER, and not guaranteed: the same r-before-publication issue as 55c2287488751250.",
        "status": "PROHIBITED_OPEN",
        "argument": ("This is the debug-only UB check on the same value-derived length as 55c2287488751250. The "
                     "check is compiled out in release, but the length it checks is still produced; the debug "
                     "context is a witness to the producer, not a release-only artifact. Because the r value can "
                     "be discarded before publication, the early length observation is prohibited-open for the "
                     "same reason as 55c2287488751250."),
        "candidate_repair": ("The same fixed-width publication repair as 55c2287488751250; the debug check disappears "
                             "only when the value-derived length is not installed before publication."),
    },
    {
        "id": "c4e58b44088c96af",
        "phase": "sign-final",
        "top": "openssl_rs::bn::limbs::normalise_branchless",
        "function_relative_offset": "0xfe",
        "runs": {"ex": {"contexts": 4, "errors": 64}},
        "debug_only": False,
        "value": "s written by sign_adopted on the caller-supplied (kinv, r) arm",
        "source": {"file": "src/ec/p256/fixed_base.rs", "line": 1546,
                   "code": "if !declassify_coordinate(s_out, &canonical) {"},
        "length_site": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "publication": "BECOMES_PUBLIC_LATER with an admissible exception: if s != 0 the operation returns s; the only non-return path is s == 0.",
        "status": "PERMITTED",
        "argument": ("Same as abce8969d95addbd, on the _ex arm. s is the operation's public second component; "
                     "s != 0 is returned unchanged and s == 0 is the named exception. The representation length "
                     "of s is public metadata of the output. Permitted under model sections 4/5.3, conditional on "
                     "the signature being the operation's public output."),
        "candidate_repair": None,
    },
    {
        "id": "ff3e6131f1d9ee2b",
        "phase": "sign-final",
        "top": "<alloc::vec::Vec<_, _>>::set_len::precondition_check",
        "function_relative_offset": "0x8",
        "runs": {"ex": {"contexts": 1, "errors": 4}},
        "debug_only": True,
        "value": "the same s length in normalise_branchless, observed by the debug-only Vec::set_len precondition check",
        "source": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "length_site": {"file": "src/bn/limbs.rs", "line": 76, "code": "unsafe { v.set_len(keep) }"},
        "publication": "BECOMES_PUBLIC_LATER with an admissible exception (s != 0 returned; s == 0 named).",
        "status": "PERMITTED",
        "argument": ("The debug-only UB check on the s length written by c4e58b44088c96af. s is the public output "
                     "component on s != 0 and s == 0 is the named exception; the check is on the same public-output "
                     "length. Permitted under model sections 4/5.3, conditional on the signature being public output."),
        "candidate_repair": None,
    },
]

ADDRESS = {
    "id": "MECH-01-INGRESS-ADDRESS",
    "mechanism": "MECH-01 ingress / MECH-03 residual (length-dependent load address)",
    "source": {
        "file": "src/ec/p256/fixed_base.rs",
        "lines": "966-967",
        "code": ("let index = i & (present as usize);\n"
                 "let limb = src.get(index).copied().unwrap_or(0);"),
        "doc_lines": "898-920",
        "doc_quote": ("The selected *address* still depends on the presence mask, hence on the operand's "
                      "length: an absent limb reads d[0] instead of a fixed offset. ... This is recorded "
                      "as a retained memory-access obligation, not claimed as a fully address-independent "
                      "ingress."),
    },
    "machine": {
        "disassembly_subject": "court/frc4/canon2b/candidate/libcrypto.so.3 (unstripped companion, sha256 9100818d345b96aeeffb663dccff594932e450e2e762fcd61a111f873458c8a0); its .text is byte-identical to the stripped measurement subject 1d3aac93 (candidate receipt section 4)",
        "function": "openssl_rs::ec::p256::fixed_base::stage_limbs",
        "symbol_offset": "0x35b590",
        "loads": [
            {"function_relative_offset": "0x3b", "instruction": "0x35b5cb: and (%rax),%rdx  (i = 0 / empty magnitude path)"},
            {"function_relative_offset": "0x6c", "instruction": "0x35b5fc: and (%rax,%r9,8),%r8  (index = i & present; absent limbs read d[0])"},
            {"function_relative_offset": "0x9f", "instruction": "0x35b62f: and (%rax,%r10,8),%r9"},
            {"function_relative_offset": "0xd2", "instruction": "0x35b662: and (%rax,%r11,8),%r10"},
        ],
        "bounds_checks": [
            "0x35b5f7: cmp %rcx,%r9 / 0x35b5fa: jae 0x35b603",
            "0x35b62a: cmp %rcx,%r10 / 0x35b62d: jae 0x35b636",
            "0x35b65d: cmp %rcx,%r11 / 0x35b660: jae 0x35b669",
        ],
        "note": ("The bounds checks are not taken for a non-empty magnitude (index < n), so the branch "
                 "direction is constant for n > 0. The *load address* still depends on n through the "
                 "present mask/index. The n == 0 path is the empty (public-invalid zero) magnitude."),
    },
    "provenance": "d (SECRET_DATA) at the signing ingress; the same stage_limbs is on kinv (SECRET_DATA) in the caller-supplied _ex arm and on r (pending public output) in the mixed arm. m is PUBLIC_DATA.",
    "dispatch": "admit_private_scalar / adopts_scalar / import_scalar -> stage_limbs; called directly from ecdsa_sign_setup (line 437/440) and ossl_ecdsa_simple_sign_sig (line 1027). stage_limbs is a retained non-inlined symbol in the candidate.",
    "channel": ["address", "length"],
    "status": "PROHIBITED_OPEN",
    "argument": ("This is an address-channel observation of d's normalised limb count. The source-level "
                 "residual is documented by the function itself: an absent limb loads d[0] rather than a "
                 "fixed offset, so the sequence of load addresses is a function of the operand's length. "
                 "The candidate's ctgrind runs did not report it. That is not evidence of absence: one "
                 "plausible explanation is that the value_barrier/core::hint::black_box on the presence "
                 "bit is also a memcheck taint barrier, and memcheck does not report a tainted load address "
                 "unless the loaded value or the address is subsequently used in a reported context. The "
                 "exact reason the run was quiet is not established. The disassembly of stage_limbs in "
                 "the candidate shows the variable-index loads at +0x6c/+0x9f/+0xd2. The observation is "
                 "open, not permitted; the model's address prohibition applies and no named exception "
                 "covers it."),
    "candidate_repair": ("Make the signing ingress read a fixed-width owner: store d (and kinv) in a "
                         "SecretLimbs4/Canonical4 at key import or at the _ex entry, and have stage_limbs read "
                         "all four limbs at fixed offsets from that owner. Do not index a variable-length slice "
                         "by a secret-derived index. A literal four-limb read of an externally produced BIGNUM's "
                         "spare capacity is not sound unless every producer zero-initialises the spare limbs "
                         "(AGENTS.md section 2); the fixed-width owner is the sound route. Until then this is a "
                         "retained memory-access obligation and a PROHIBITED_OPEN item."),
}

def summarize(entries):
    by_status = {}
    by_mech = {}
    for e in entries:
        by_status.setdefault(e["status"], {"contexts": 0, "weighted_errors": 0})
        by_status[e["status"]]["contexts"] += 1
        by_status[e["status"]]["weighted_errors"] += e.get("weighted_errors") or 0
        m = e["mechanism"]
        by_mech.setdefault(m, {}).setdefault(e["status"], {"contexts": 0, "weighted_errors": 0})
        by_mech[m][e["status"]]["contexts"] += 1
        by_mech[m][e["status"]]["weighted_errors"] += e.get("weighted_errors") or 0
    return by_status, by_mech

def main():
    attr = load_attr()
    entries = population_entries(attr)
    by_status, by_mech = summarize(entries)

    mech01_by_status = {}
    for e in MECH01_DEBUG:
        mech01_by_status.setdefault(e["status"], {"contexts": 0, "sign_errors": 0, "ex_errors": 0})
        mech01_by_status[e["status"]]["contexts"] += 1
        mech01_by_status[e["status"]]["sign_errors"] += e["runs"].get("sign", {}).get("errors", 0)
        mech01_by_status[e["status"]]["ex_errors"] += e["runs"].get("ex", {}).get("errors", 0)

    doc = {
        "schema": "openssl-rs/frc3/adjudication/1",
        "candidate": {
            "stripped_dso_sha256": CANDIDATE,
            "source_commit": SOURCE,
            "build_id": BUILD_ID,
            "detached_dwarf": {"path": DWARF_PATH, "sha256": DWARF_SHA},
            "measurement_subject": "stripped DSO 1d3aac93 loaded from court/frc4/canon2b/lib; ctgrind base 0x4852000; all runs rc=0",
        },
        "model": "evidence/frc3/LEAKAGE-MODEL.md",
        "scope": "P-256 ECDSA signing on the candidate; contexts from the deployment-DSO ctgrind populations and the MECH-01 debug-binary publication contexts.",
        "status_vocabulary": [
            "PERMITTED", "PERMITTED_EXCEPTION", "PROHIBITED_OPEN",
            "UNDETERMINED", "OUT_OF_SCOPE_INSTRUMENTATION"
        ],
        "population_contexts": entries,
        "status_counts": by_status,
        "mechanism_status_counts": by_mech,
        "mech01_publication_boundary": {
            "subject_warning": ("The 136 occurrences are from the debug test binary "
                                "court/frc3/typednonce-guard-binary/openssl_rs-f7189eb519a6b0ec "
                                "(sha256 9374d2ac...), not from the stripped DSO 1d3aac93. The "
                                "debug binary has no .debug_info/.debug_line; the candidate's detached "
                                "DWARF is a different artifact and does not resolve these addresses. "
                                "The source coordinates are the candidate's analogous lines; the "
                                "debug contexts' function-relative offsets are from the classification."),
            "contexts": MECH01_DEBUG,
            "status_counts": mech01_by_status,
            "weighted_conclusion": {
                "sign_total": 136,
                "sign_r_before_publication": 72,
                "sign_s_public_output": 64,
                "ex_total": 68,
                "ex_public_output": 68,
                "claim_tested": ("The earlier claim that all 136 sign occurrences are the public r/s "
                                 "publication writes is false. The 64 s occurrences are public-output "
                                 "lengths (permitted); the 64 r occurrences and the 8 r set_len debug "
                                 "occurrences (72 total) are r-before-publication and are prohibited-open "
                                 "because a retry or later failure can discard that r."),
            },
            "release_analog": ("On 1d3aac93 no MECH-01 context is reported in any secret population. That "
                               "is a detector-coverage result, not a clean length result: release compiles "
                               "out the debug Vec::set_len precondition check, normalise_branchless has no "
                               "branch on a limb, and the returned r/s are declassified and suppressed by "
                               "the harness before serialization. The value-derived length is still "
                               "installed. The first release consumer of that length is UNDETERMINED."),
        },
        "address_dependency": ADDRESS,
        "prohibited_open_items": [
            {"id": "P1-0 / P1b-2 / P2b-0 (offsets 4289113, 4401944)",
             "item": "typed-vs-generic path selection on d",
             "repair": "fixed-width adoption at key import; cached public admission flag; refuse d >= n at import"},
            {"id": "P1b-0, P1b-1 (offsets 1455382, 4953942) in the construction scope",
             "item": "BN_bin2bn/BN_dup normalise trim on d during key construction",
             "repair": "fixed-width private-scalar storage at key import; no value-trim on the secret magnitude"},
            {"id": "55c2287488751250, c084aece5406e481",
             "item": "r representation length before publication (MECH-01)",
             "repair": "fixed-width publication representation; value-derived len only after irrevocable output"},
            {"id": "MECH-01-INGRESS-ADDRESS",
             "item": "stage_limbs length-dependent load address on d (and kinv/r)",
             "repair": "read a fixed-width SecretLimbs4/Canonical4 owner at fixed offsets"},
        ],
        "undetermined": [
            {"item": "the first release consumer of the tainted r/s Vec::len",
             "why": "normalise_branchless is branchless in release; the debug set_len check is compiled out; the returned signature is declassified and suppressed by the harness. A retired DSO attribution of the serialization path, or a release binary with a reported check on the length, would resolve it."},
            {"item": "the magnitude of the stage_limbs address channel",
             "why": "ctgrind does not report it (black_box taint barrier); callgrind counts instructions, dudect times classes but was not run on a length-class population with the address held fixed. A cache/address-trace instrument (e.g. a model or a pinned address-trace run) would resolve it."},
            {"item": "the exact address-vs-value nature of the two P3 UninitValue contexts",
             "why": "memcheck's 'Use of uninitialised value of size 8' does not distinguish a tainted load address from the tainted loaded value; the disassembly shows both the index and the loaded limb are tainted. Both are functions of the public digest, so the adjudication (PERMITTED) is unchanged; a taint-granularity trace would resolve the channel."},
            {"item": "the exact per-case r/s publication outcome of the debug MECH-01 contexts",
             "why": "the debug binary has no DWARF and the classification does not record whether the case's signature returned; the source argument is path-based, not a per-case observation."},
            {"item": "the s == 0 iterator's exact instruction count in the release DSO",
             "why": "the DWARF top resolves to inlined core macros; the call site is known (1118), but the exact iteration count was not isolated per case. A line-resolved release trace or a callgrind per-case count would resolve it."},
            {"item": "the key-import construction contexts' production reachability outside the harness",
             "why": "P1 suppresses construction; P1b counts it in the same process. Whether a real caller's EC_KEY_set_private_key sees the same trim was not measured separately."},
        ],
        "identity_note": (
            "The attribution JSON is court/frc4/canon2/ctgrind/attribution.json; its DWARF file is "
            "court/frc4/canon2b/candidate/libcrypto.so.3.debug (sha256 "
            + DWARF_SHA + "). The measurement subject is the stripped DSO with sha256 "
            + CANDIDATE + " (base 0x4852000). The source line numbers are the candidate source "
            "6834d9e8; the DWARF paths are remapped /build/src/... and the project paths are src/..."
        ),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=False)
        f.write("\n")
    print("wrote", OUT)
    print("entries", len(entries))
    print("status_counts", by_status)
    print("mech01_status_counts", mech01_by_status)

if __name__ == "__main__":
    main()
