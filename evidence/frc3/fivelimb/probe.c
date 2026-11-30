/*
 * What exactly does OpenSSL 3.6.4 do when the ECDSA private scalar has more
 * limbs than the group order (five limbs for P-256, whose n is four)?
 *
 * The earlier measurement (`court/authority-dsign-measure`) established that a
 * five-limb `d` is refused and a four-limb `d >= n` is accepted. This probe
 * records the refusal as a *transcript*: the return value, every error record
 * in queue order (lib, reason, file, line, function, data), whether the
 * caller's objects are left untouched, and whether anything is left behind.
 *
 * Two controls are included: `d = n - 1` (canonical) and `d = n` (four-limb
 * non-canonical) must still sign.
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

static int hex_same(const BIGNUM *a, const char *reference)
{
    char *h = hex(a);
    int same = (h != NULL && reference != NULL && strcmp(h, reference) == 0);
    OPENSSL_free(h);
    return same;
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

static void run_case(const char *label, const BIGNUM *d)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BN_CTX *ctx = BN_CTX_new();
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const BIGNUM *order = EC_GROUP_get0_order(group);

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

    printf("\n=== d = %s ===\n", label);
    print_bn_line("d", d);
    printf("  bits=%d limbs=%d  d>=n=%d\n",
           BN_num_bits(d),
           BN_num_bits(d) / BN_BITS2 + (BN_num_bits(d) % BN_BITS2 != 0),
           BN_ucmp(d, order) >= 0);

    ERR_clear_error();
    int set = EC_KEY_set_private_key(key, d);
    printf("  EC_KEY_set_private_key => %d\n", set);
    print_errors("import");

    EC_POINT *Q = EC_POINT_new(group);
    EC_POINT_mul(group, Q, d, NULL, NULL, ctx);
    int setpub = EC_KEY_set_public_key(key, Q);
    EC_POINT_free(Q);
    printf("  EC_KEY_set_public_key => %d\n", setpub);

    /* Snapshot every caller-visible input before the sign attempts. */
    const BIGNUM *priv_before = EC_KEY_get0_private_key(key);
    const EC_POINT *pub_before = EC_KEY_get0_public_key(key);
    char *priv_ref = hex(priv_before);
    char *r_ref = hex(r);
    char *kinv_ref = hex(kinv);

    /* --- ECDSA_do_sign_ex with caller-supplied (kinv, r) --- */
    ERR_clear_error();
    ECDSA_SIG *sig = ECDSA_do_sign_ex(dgst, sizeof(dgst), kinv, r, key);
    printf("  ECDSA_do_sign_ex => %s\n", sig == NULL ? "NULL" : "signature");
    print_errors("do_sign_ex");
    if (sig != NULL) {
        print_bn_line("s", ECDSA_SIG_get0_s(sig));
        ECDSA_SIG_free(sig);
    }
    printf("  inputs untouched: in_r=%d in_kinv=%d priv_ptr=%d priv_hex=%d pub=%d\n",
           hex_same(r, r_ref), hex_same(kinv, kinv_ref),
           EC_KEY_get0_private_key(key) == priv_before,
           hex_same(EC_KEY_get0_private_key(key), priv_ref),
           EC_KEY_get0_public_key(key) == pub_before);

    /* --- ECDSA_do_sign with an internally drawn nonce --- */
    ERR_clear_error();
    ECDSA_SIG *sig2 = ECDSA_do_sign(dgst, sizeof(dgst), key);
    printf("  ECDSA_do_sign => %s\n", sig2 == NULL ? "NULL" : "signature");
    print_errors("do_sign");
    if (sig2 != NULL) {
        print_bn_line("s", ECDSA_SIG_get0_s(sig2));
        ECDSA_SIG_free(sig2);
    }

    /* --- ECDSA_sign into a caller buffer: is it touched on refusal? --- */
    unsigned char out[144];
    unsigned int outlen = 0xdeadbeefu;
    memset(out, 0xa5, sizeof(out));
    ERR_clear_error();
    int signret = ECDSA_sign(0, dgst, sizeof(dgst), out, &outlen, key);
    int untouched = 1;
    for (size_t i = 0; i < sizeof(out); i++) {
        if (out[i] != 0xa5) {
            untouched = 0;
            break;
        }
    }
    printf("  ECDSA_sign => %d outlen=0x%x buffer_all_0xa5=%d\n",
           signret, outlen, untouched);
    print_errors("sign");

    /* --- Repeat the failing call: is anything left behind that changes it? --- */
    ERR_clear_error();
    ECDSA_SIG *sig3 = ECDSA_do_sign_ex(dgst, sizeof(dgst), kinv, r, key);
    printf("  repeat ECDSA_do_sign_ex => %s\n", sig3 == NULL ? "NULL" : "signature");
    print_errors("repeat");
    ECDSA_SIG_free(sig3);

    OPENSSL_free(priv_ref);
    OPENSSL_free(r_ref);
    OPENSSL_free(kinv_ref);
    BN_free(kinv);
    BN_free(r);
    BN_free(k);
    EC_POINT_free(R);
    BN_CTX_free(ctx);
    EC_KEY_free(key);
}

int main(void)
{
    printf("OpenSSL authority: %s\n", OpenSSL_version(OPENSSL_VERSION));
    ERR_clear_error();

    EC_KEY *probe = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const BIGNUM *n = EC_GROUP_get0_order(EC_KEY_get0_group(probe));
    printf("order n limbs=%d\n",
           BN_num_bits(n) / BN_BITS2 + (BN_num_bits(n) % BN_BITS2 != 0));

    BIGNUM *n_minus_1 = BN_dup(n);
    BN_sub_word(n_minus_1, 1);
    BIGNUM *just_n = BN_dup(n);
    BIGNUM *two_n = BN_dup(n);
    BN_lshift1(two_n, two_n);
    BIGNUM *two_n_plus_1 = BN_dup(two_n);
    BN_add_word(two_n_plus_1, 1);
    BIGNUM *two_256 = BN_new();
    BN_one(two_256);
    BN_lshift(two_256, two_256, 256);
    BIGNUM *two_320 = BN_new();
    BN_one(two_320);
    BN_lshift(two_320, two_320, 320);

    run_case("n - 1 (four-limb control)", n_minus_1);
    run_case("n (four-limb non-canonical)", just_n);
    run_case("2n (five limbs)", two_n);
    run_case("2n + 1 (five limbs)", two_n_plus_1);
    run_case("2^256 (five limbs)", two_256);
    run_case("2^320 (six limbs)", two_320);

    BN_free(n_minus_1);
    BN_free(just_n);
    BN_free(two_n);
    BN_free(two_n_plus_1);
    BN_free(two_256);
    BN_free(two_320);
    EC_KEY_free(probe);
    return 0;
}
