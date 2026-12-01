/*
 * What does OpenSSL 3.6.4 do when the ECDSA private scalar BIGNUM carries the
 * negative flag?
 *
 * The question is not whether a negative d is a valid key (it is not; a
 * private scalar is an element of [1, n-1]). The question is which observable
 * the authority produces, because that decides whether a crate may refuse it
 * or must reproduce it:
 *
 *   1. does EC_KEY_set_private_key accept it, and does it store the sign?
 *   2. does ECDSA_do_sign_ex sign, and with which value?
 *   3. is the resulting s equal to the one for the positive magnitude?
 *   4. what is in the error queue after import and after signing?
 *   5. does ECDSA_verify accept the signature, for a public key derived from
 *      the signed d and for one derived from the magnitude?
 *
 * Each case is run twice: once with the magnitude (control) and once with the
 * same magnitude plus BN_set_negative. The fixed nonce (k = 0x11..11,
 * m = 0x5a..5a, r = x(kG) mod n, kinv = k^-1 mod n) is the one used by the
 * earlier authority measurements, so the s values are directly comparable
 * with evidence/frc3/fivelimb/authority-transcript.txt.
 */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

#include <stdio.h>
#include <string.h>

static char *hex(const BIGNUM *b)
{
    return BN_bn2hex(b);
}

static void print_errors(const char *label)
{
    const char *file = NULL, *func = NULL, *data = NULL;
    int line = 0, flags = 0, i = 0;
    unsigned long e;

    printf("  %s error queue (oldest first):\n", label);
    while ((e = ERR_get_error_all(&file, &line, &func, &data, &flags)) != 0) {
        printf("    [%d] code=0x%08lx lib=%d reason=%d file=%s line=%d func=%s data=%s flags=0x%x\n",
               i++, e, ERR_GET_LIB(e), ERR_GET_REASON(e),
               file == NULL ? "(null)" : file, line,
               func == NULL ? "(null)" : func,
               data == NULL ? "(null)" : data, flags);
    }
    if (i == 0)
        printf("    (empty)\n");
    printf("  %s records=%d, ERR_peek_error after drain=0x%08lx\n",
           label, i, ERR_peek_error());
}

static void print_bn_line(const char *label, const BIGNUM *b)
{
    char *h = hex(b);
    printf("  %-28s %s\n", label, h == NULL ? "(null)" : h);
    OPENSSL_free(h);
}

static void print_point_line(const char *label, const EC_GROUP *group,
                             const EC_POINT *p, BN_CTX *ctx)
{
    BIGNUM *x = BN_new(), *y = BN_new();
    char *hx = NULL, *hy = NULL;

    printf("  %-28s ", label);
    if (EC_POINT_is_at_infinity(group, p)) {
        printf("(infinity)");
    } else if (EC_POINT_get_affine_coordinates(group, p, x, y, ctx) != 1) {
        printf("(affine failed)");
    } else {
        hx = BN_bn2hex(x);
        hy = BN_bn2hex(y);
        printf("x=%s y=%s", hx == NULL ? "(null)" : hx, hy == NULL ? "(null)" : hy);
    }
    printf("\n");
    OPENSSL_free(hx);
    OPENSSL_free(hy);
    BN_free(x);
    BN_free(y);
}

/* Magnitude of the scalar, as an unsigned value. */
static BIGNUM *magnitude(const BIGNUM *d)
{
    BIGNUM *m = BN_dup(d);
    if (m != NULL)
        BN_set_negative(m, 0);
    return m;
}

static void run_case(const char *label, const BIGNUM *d, int negate)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BN_CTX *ctx = BN_CTX_new();
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const BIGNUM *order = EC_GROUP_get0_order(group);
    BIGNUM *mag = magnitude(d);
    BIGNUM *signed_d = BN_dup(mag);

    unsigned char kbytes[32];
    memset(kbytes, 0x11, sizeof(kbytes));
    BIGNUM *k = BN_bin2bn(kbytes, sizeof(kbytes), NULL);
    EC_POINT *R = EC_POINT_new(group);
    BIGNUM *r = BN_new();
    EC_POINT_mul(group, R, k, NULL, NULL, ctx);
    EC_POINT_get_affine_coordinates(group, R, r, NULL, ctx);
    BN_nnmod(r, r, order, ctx);
    BIGNUM *kinv = BN_mod_inverse(NULL, k, order, ctx);

    unsigned char dgst[32];
    memset(dgst, 0x5a, sizeof(dgst));

    if (negate)
        BN_set_negative(signed_d, 1);

    printf("\n=== %s ===\n", label);
    print_bn_line("d (caller)", signed_d);
    printf("  negative=%d bits=%d limbs=%d\n",
           BN_is_negative(signed_d),
           BN_num_bits(signed_d),
           BN_num_bits(signed_d) / BN_BITS2 + (BN_num_bits(signed_d) % BN_BITS2 != 0));

    ERR_clear_error();
    int set = EC_KEY_set_private_key(key, signed_d);
    printf("  EC_KEY_set_private_key => %d\n", set);
    print_errors("import");
    if (set)
        print_bn_line("stored private", EC_KEY_get0_private_key(key));

    /* Public keys: one from the signed d (point arithmetic), one from |d|. */
    EC_POINT *Q_signed = EC_POINT_new(group);
    EC_POINT *Q_mag = EC_POINT_new(group);
    EC_POINT_mul(group, Q_signed, signed_d, NULL, NULL, ctx);
    EC_POINT_mul(group, Q_mag, mag, NULL, NULL, ctx);
    print_point_line("Q from signed d", group, Q_signed, ctx);
    print_point_line("Q from |d|", group, Q_mag, ctx);
    printf("  Q(signed) == Q(|d|) : %d\n", EC_POINT_cmp(group, Q_signed, Q_mag, ctx) == 0);

    /* --- sign once with the key as imported (stored scalar) --- */
    ERR_clear_error();
    ECDSA_SIG *sig = ECDSA_do_sign_ex(dgst, sizeof(dgst), kinv, r, key);
    printf("  ECDSA_do_sign_ex(key as imported) => %s\n", sig == NULL ? "NULL" : "signature");
    print_errors("do_sign_ex");
    BIGNUM *s_imported = NULL;
    if (sig != NULL) {
        print_bn_line("s", ECDSA_SIG_get0_s(sig));
        s_imported = BN_dup(ECDSA_SIG_get0_s(sig));
    }

    /* --- verify against Q derived from |d|, with Q from signed d installed --- */
    EC_KEY_set_public_key(key, Q_signed);
    int v_signed = ECDSA_do_verify(dgst, sizeof(dgst), sig, key);
    printf("  ECDSA_do_verify vs Q(signed d) => %d\n", v_signed);
    print_errors("verify Q(signed)");

    EC_KEY_set_public_key(key, Q_mag);
    int v_mag = ECDSA_do_verify(dgst, sizeof(dgst), sig, key);
    printf("  ECDSA_do_verify vs Q(|d|)      => %d\n", v_mag);
    print_errors("verify Q(|d|)");

    /* The DER entry point, on the same signature. */
    unsigned char *der = NULL;
    int derlen = sig == NULL ? 0 : i2d_ECDSA_SIG(sig, &der);
    printf("  i2d_ECDSA_SIG => %d\n", derlen);

    EC_KEY_set_public_key(key, Q_signed);
    ERR_clear_error();
    int ev_signed = derlen > 0 ? ECDSA_verify(0, dgst, sizeof(dgst), der, derlen, key) : -2;
    printf("  ECDSA_verify vs Q(signed d)   => %d\n", ev_signed);
    print_errors("ECDSA_verify Q(signed)");

    EC_KEY_set_public_key(key, Q_mag);
    ERR_clear_error();
    int ev_mag = derlen > 0 ? ECDSA_verify(0, dgst, sizeof(dgst), der, derlen, key) : -2;
    printf("  ECDSA_verify vs Q(|d|)        => %d\n", ev_mag);
    print_errors("ECDSA_verify Q(|d|)");
    OPENSSL_free(der);

    /* --- repeat import of the magnitude, sign, compare s --- */
    ERR_clear_error();
    int set_mag = EC_KEY_set_private_key(key, mag);
    printf("  EC_KEY_set_private_key(|d|) => %d\n", set_mag);
    print_errors("import |d|");

    ERR_clear_error();
    ECDSA_SIG *sig_mag = ECDSA_do_sign_ex(dgst, sizeof(dgst), kinv, r, key);
    printf("  ECDSA_do_sign_ex(|d|) => %s\n", sig_mag == NULL ? "NULL" : "signature");
    print_errors("do_sign_ex |d|");
    int same_s = 0, same_r = 0;
    if (sig != NULL && sig_mag != NULL) {
        print_bn_line("s (signed import)", s_imported);
        print_bn_line("s (|d| import)", ECDSA_SIG_get0_s(sig_mag));
        same_s = BN_cmp(ECDSA_SIG_get0_s(sig), ECDSA_SIG_get0_s(sig_mag)) == 0;
        same_r = BN_cmp(ECDSA_SIG_get0_r(sig), ECDSA_SIG_get0_r(sig_mag)) == 0;
    }
    printf("  signed-import signature == |d|-import signature : r=%d s=%d\n",
           same_r, same_s);

    /* --- does the stored object preserve the sign across the second import? --- */
    if (set)
        print_bn_line("stored after |d| import", EC_KEY_get0_private_key(key));

    BN_free(s_imported);
    ECDSA_SIG_free(sig);
    ECDSA_SIG_free(sig_mag);
    EC_POINT_free(Q_signed);
    EC_POINT_free(Q_mag);
    BN_free(kinv);
    BN_free(r);
    BN_free(k);
    EC_POINT_free(R);
    BN_free(signed_d);
    BN_free(mag);
    BN_CTX_free(ctx);
    EC_KEY_free(key);
}

/* The KDF input: BN_bn2binpad, on the signed value and on its magnitude. */
static void bn2binpad_case(const char *label, const BIGNUM *d, int negate)
{
    BIGNUM *v = BN_dup(d);
    BIGNUM *m = BN_dup(d);
    unsigned char a[96], b[96];

    if (negate)
        BN_set_negative(v, 1);
    BN_set_negative(m, 0);
    memset(a, 0xaa, sizeof(a));
    memset(b, 0xbb, sizeof(b));

    int la = BN_bn2binpad(v, a, sizeof(a));
    int lb = BN_bn2binpad(m, b, sizeof(b));
    printf("  %-18s negative=%d len=%d magnitude_len=%d bytes_equal=%d\n",
           label, BN_is_negative(v), la, lb,
           la == lb && la >= 0 && memcmp(a, b, sizeof(a)) == 0);

    BN_free(v);
    BN_free(m);
}

int main(void)
{
    printf("OpenSSL authority: %s\n", OpenSSL_version(OPENSSL_VERSION));
    ERR_clear_error();

    EC_KEY *probe = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const BIGNUM *n = EC_GROUP_get0_order(EC_KEY_get0_group(probe));

    BIGNUM *one = BN_new();
    BN_one(one);
    BIGNUM *n_minus_1 = BN_dup(n);
    BN_sub_word(n_minus_1, 1);
    BIGNUM *just_n = BN_dup(n);
    BIGNUM *n_plus_1 = BN_dup(n);
    BN_add_word(n_plus_1, 1);
    BIGNUM *wide = BN_new();
    BN_one(wide);
    BN_lshift(wide, wide, 255);
    BN_add_word(wide, 7);

    /* Controls first: the positive magnitude, then the same value negated. */
    run_case("d = +1 (control)", one, 0);
    run_case("d = -1", one, 1);
    run_case("d = +(n - 1) (control)", n_minus_1, 0);
    run_case("d = -(n - 1)", n_minus_1, 1);
    run_case("d = +n (control)", just_n, 0);
    run_case("d = -n", just_n, 1);
    run_case("d = +(n + 1) (control)", n_plus_1, 0);
    run_case("d = -(n + 1)", n_plus_1, 1);
    run_case("d = +2^255 + 7 (control)", wide, 0);
    run_case("d = -(2^255 + 7)", wide, 1);

    printf("\n=== BN_bn2binpad (the nonce-KDF input, authority §3.7) ===\n");
    bn2binpad_case("+1", one, 0);
    bn2binpad_case("-1", one, 1);
    bn2binpad_case("+(n - 1)", n_minus_1, 0);
    bn2binpad_case("-(n - 1)", n_minus_1, 1);
    bn2binpad_case("+(2^255 + 7)", wide, 0);
    bn2binpad_case("-(2^255 + 7)", wide, 1);

    BN_free(one);
    BN_free(n_minus_1);
    BN_free(just_n);
    BN_free(n_plus_1);
    BN_free(wide);
    EC_KEY_free(probe);
    return 0;
}
