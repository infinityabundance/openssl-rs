/*
 * keyclass_paired.c — paired ABBA key-class timing harness (FRC-3 / Safe-33)
 *
 * WHY. The unpaired dudect harness (evidence/frc3/dso/keyclass/harness/
 * keyclass_dudect.c) measures one class per sample with i.i.d. random class
 * assignment. A single whole-run environmental transient therefore corrupts a
 * whole run (the record already has one: `objctl`, raw t = -7.36, max|t| 98.31,
 * with *identical* key values in both classes). This harness removes that
 * confound by measuring the two classes back to back inside one trial and
 * analysing the paired difference.
 *
 * DESIGN (pre-stated in evidence/frc3/dso/KEYCLASS-OUTLIER.md §2.2).
 *   - Palindrome per trial: even trials A,B,B,A and odd trials B,A,A,B, where
 *     A = class 0 and B = class 1. The two classes therefore have the same mean
 *     position, which cancels linear drift; the even/odd alternation cancels a
 *     systematic first/last-position effect across trials.
 *   - Per-trial statistic d_i = (a1 + a2) - (b1 + b2). Positive = class 0
 *     (longer private scalar) slower.
 *   - Timing region is the same as the unpaired harness: one
 *     ECDSA_do_sign_ex with the caller-supplied fixed (kinv, r), and
 *     ECDSA_SIG_free inside the region.
 *   - A warm-up batch of the same shape is executed and discarded, so both key
 *     objects and both sign paths are warm before the reported batch.
 *
 * The harness is compiled ONCE and never modified between classes or DSOs.
 * The DSO is selected at run time with LD_LIBRARY_PATH.
 *
 * Usage: keyclass_paired EXP TRIALS CSV
 *   EXP in { limb2, negctl, objctl }   (fixed nonce only)
 *
 * CSV: header `trial,a1,b1,b2,a2` (TSC ticks, class0/class1 in the positions
 * named by the pre-stated order). No rows are dropped.
 *
 * Exit: 0 ok, 2 usage/setup, 3 an in-region sign failed (run rejected).
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#if defined(__x86_64__) || defined(__i386__)
#include <emmintrin.h>
#include <x86intrin.h>
static inline int64_t cpucycles(void)
{
    /* Same fence/rdtsc discipline as the dudect harness's cpucycles(). */
    _mm_mfence();
    return (int64_t)__rdtsc();
}
#else
#error "keyclass_paired requires x86 rdtsc"
#endif

enum keyexp { EXP_LIMB2, EXP_NEGCTL, EXP_OBJCTL };

static enum keyexp g_exp;
static EC_KEY *g_keys[2];
static BIGNUM *g_kinv;
static BIGNUM *g_r;
static BIGNUM *g_k; /* fixed test nonce, kept only to witness/free */
static unsigned char g_msg[32];
static unsigned long g_failures;

/* ---- fixed scalar classes (identical to keyclass_dudect.c) -------------- */
static void scalar_full(unsigned char d[32]) /* 2^255 + 1 : 256 bits, 4 limbs */
{
    memset(d, 0, 32);
    d[0] = 0x80;
    d[31] = 0x01;
}

static void scalar_two_limb(unsigned char d[32]) /* 2^127 + 1 : 128 bits, 2 limbs */
{
    memset(d, 0, 32);
    d[16] = 0x80;
    d[31] = 0x01;
}

static void scalar_nonce(unsigned char k[32]) /* 0x5A5A...5A < n */
{
    memset(k, 0x5A, 32);
}

static int bit_length(const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i]) {
            int b = 0;
            unsigned char v = p[i];
            while (v) {
                b++;
                v >>= 1;
            }
            return (int)((n - i - 1) * 8 + b);
        }
    }
    return 0;
}

static unsigned popcount_bytes(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char v = p[i];
        while (v) {
            c += v & 1u;
            v >>= 1;
        }
    }
    return c;
}

static void hex(const char *tag, const unsigned char *p, size_t n)
{
    size_t i;
    printf("%s=", tag);
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

/* Build an EC_KEY from a big-endian 32-byte private scalar, deriving Q = d*G. */
static EC_KEY *key_from_be(const unsigned char dbe[32])
{
    EC_KEY *k = NULL;
    BIGNUM *d = NULL;
    EC_POINT *p = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    int ok = 0;

    k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (k == NULL)
        goto out;
    d = BN_bin2bn(dbe, 32, NULL);
    if (d == NULL || !EC_KEY_set_private_key(k, d))
        goto out;
    g = EC_KEY_get0_group(k);
    p = EC_POINT_new(g);
    ctx = BN_CTX_new();
    if (p == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(g, p, d, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(k, p))
        goto out;
    ok = 1;
out:
    BN_clear_free(d);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(k);
        return NULL;
    }
    return k;
}

static int setup_keys(enum keyexp exp)
{
    unsigned char a[32], b[32];

    switch (exp) {
    case EXP_LIMB2:
        scalar_full(a);
        scalar_two_limb(b);
        break;
    case EXP_NEGCTL:
        scalar_full(a);
        memcpy(b, a, 32);
        break;
    case EXP_OBJCTL:
        /* Same scalar value in two separately allocated objects. */
        scalar_full(a);
        memcpy(b, a, 32);
        break;
    default:
        return 0;
    }

    g_keys[0] = key_from_be(a);
    if (g_keys[0] == NULL)
        return 0;

    if (exp == EXP_NEGCTL) {
        /* Strongest negative control: the same object in both classes. */
        g_keys[1] = g_keys[0];
        printf("keyclass.class0.d=");
        hex("", a, 32);
        return 1;
    }

    g_keys[1] = key_from_be(b);
    if (g_keys[1] == NULL)
        return 0;

    printf("keyclass.class0.d=");
    hex("", a, 32);
    printf("keyclass.class1.d=");
    hex("", b, 32);
    printf("keyclass.class0.bits=%d weight=%u\n", bit_length(a, 32),
           popcount_bytes(a, 32));
    printf("keyclass.class1.bits=%d weight=%u\n", bit_length(b, 32),
           popcount_bytes(b, 32));
    return 1;
}

/* Compute the deterministic (kinv, r) pair for the fixed test nonce. */
static int setup_fixed_nonce(void)
{
    const EC_GROUP *g = EC_KEY_get0_group(g_keys[0]);
    const BIGNUM *order = EC_GROUP_get0_order(g);
    BN_CTX *ctx = NULL;
    BIGNUM *x = NULL;
    EC_POINT *p = NULL;
    unsigned char kbe[32];
    int ok = 0;

    ctx = BN_CTX_new();
    x = BN_new();
    p = EC_POINT_new(g);
    g_k = BN_new();
    if (ctx == NULL || x == NULL || p == NULL || g_k == NULL || order == NULL)
        goto out;

    scalar_nonce(kbe);
    if (BN_bin2bn(kbe, 32, g_k) == NULL)
        goto out;
    if (BN_cmp(g_k, order) >= 0)
        goto out;

    g_kinv = BN_mod_inverse(NULL, g_k, order, ctx);
    if (g_kinv == NULL)
        goto out;
    if (!EC_POINT_mul(g, p, g_k, NULL, NULL, ctx))
        goto out;
    if (!EC_POINT_get_affine_coordinates(g, p, x, NULL, ctx))
        goto out;
    g_r = BN_new();
    if (g_r == NULL)
        goto out;
    if (BN_nnmod(g_r, x, order, ctx) == 0)
        goto out;

    hex("keyclass.nonce.k", kbe, 32);
    printf("keyclass.nonce.r=");
    BN_print_fp(stdout, g_r);
    printf("\n");
    ok = 1;
out:
    BN_clear_free(x);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    return ok;
}

/* One timed sign + free. Returns TSC ticks; counts in-region failures. */
static inline int64_t one(int cls)
{
    int64_t t0, t1;
    ECDSA_SIG *s;

    t0 = cpucycles();
    s = ECDSA_do_sign_ex(g_msg, 32, g_kinv, g_r, g_keys[cls]);
    if (s == NULL)
        g_failures++;
    else
        ECDSA_SIG_free(s);
    t1 = cpucycles();
    return t1 - t0;
}

/* One palindromic trial. Returns the four measurements in the caller's slots;
 * a1/a2 are class 0, b1/b2 are class 1, regardless of order. */
static inline void trial_palindrome(size_t t, int64_t *a1, int64_t *b1,
                                    int64_t *b2, int64_t *a2)
{
    if ((t & 1u) == 0) {
        /* A B B A */
        *a1 = one(0);
        *b1 = one(1);
        *b2 = one(1);
        *a2 = one(0);
    } else {
        /* B A A B */
        *b1 = one(1);
        *a1 = one(0);
        *a2 = one(0);
        *b2 = one(1);
    }
}

static int parse_exp(const char *s, enum keyexp *out)
{
    if (strcmp(s, "limb2") == 0) { *out = EXP_LIMB2; return 1; }
    if (strcmp(s, "negctl") == 0) { *out = EXP_NEGCTL; return 1; }
    if (strcmp(s, "objctl") == 0) { *out = EXP_OBJCTL; return 1; }
    return 0;
}

static void free_everything(void)
{
    if (g_exp == EXP_NEGCTL) {
        EC_KEY_free(g_keys[0]);
    } else {
        EC_KEY_free(g_keys[0]);
        EC_KEY_free(g_keys[1]);
    }
    BN_clear_free(g_kinv);
    BN_free(g_r);
    BN_clear_free(g_k);
}

int main(int argc, char **argv)
{
    const char *exp_s;
    size_t trials = 0;
    const char *csv_path;
    size_t i;
    FILE *csv;
    int v0, v1;

    if (argc != 4) {
        fprintf(stderr, "usage: %s {limb2|negctl|objctl} TRIALS CSV\n", argv[0]);
        return 2;
    }
    exp_s = argv[1];
    trials = (size_t)strtoul(argv[2], NULL, 10);
    csv_path = argv[3];

    if (!parse_exp(exp_s, &g_exp)) {
        fprintf(stderr, "keyclass_paired: bad EXP\n");
        return 2;
    }
    if (trials < 10000) {
        fprintf(stderr, "keyclass_paired: TRIALS below floor 10000\n");
        return 2;
    }

    for (i = 0; i < 32; i++)
        g_msg[i] = (unsigned char)((i * 7u + 3u) & 0xffu);

    if (!setup_keys(g_exp)) {
        fprintf(stderr, "keyclass_paired: key setup failed\n");
        return 2;
    }
    if (!setup_fixed_nonce()) {
        fprintf(stderr, "keyclass_paired: fixed nonce setup failed\n");
        free_everything();
        return 2;
    }

    /* Validate both classes with sign+verify outside the timing region. */
    {
        ECDSA_SIG *s0 = ECDSA_do_sign_ex(g_msg, 32, g_kinv, g_r, g_keys[0]);
        ECDSA_SIG *s1 = ECDSA_do_sign_ex(g_msg, 32, g_kinv, g_r, g_keys[1]);
        v0 = s0 != NULL && ECDSA_do_verify(g_msg, 32, s0, g_keys[0]) == 1;
        v1 = s1 != NULL && ECDSA_do_verify(g_msg, 32, s1, g_keys[1]) == 1;
        ECDSA_SIG_free(s0);
        ECDSA_SIG_free(s1);
        printf("keyclass.validate.run class0=%d class1=%d\n", v0, v1);
        if (!v0 || !v1) {
            fprintf(stderr, "keyclass_paired: sign/verify sanity failed\n");
            free_everything();
            return 2;
        }
    }

    /* Warm-up: same shape as the reported trials, discarded. */
    {
        size_t warm = 10000;
        for (i = 0; i < warm; i++) {
            int64_t a1, b1, b2, a2;
            trial_palindrome(i, &a1, &b1, &b2, &a2);
        }
    }
    if (g_failures != 0) {
        fprintf(stderr, "keyclass_paired: %lu sign failure(s) in warm-up\n",
                g_failures);
        free_everything();
        return 3;
    }

    csv = fopen(csv_path, "w");
    if (csv == NULL) {
        fprintf(stderr, "keyclass_paired: cannot open %s: %s\n", csv_path,
                strerror(errno));
        free_everything();
        return 2;
    }
    fprintf(csv, "trial,a1,b1,b2,a2\n");

    for (i = 0; i < trials; i++) {
        int64_t a1, b1, b2, a2;
        trial_palindrome(i, &a1, &b1, &b2, &a2);
        fprintf(csv, "%zu,%lld,%lld,%lld,%lld\n", i, (long long)a1,
                (long long)b1, (long long)b2, (long long)a2);
    }
    fclose(csv);

    fprintf(stderr,
            "paired.done exp=%s trials=%zu signs=%zu failures=%lu\n", exp_s,
            trials, 4 * trials, g_failures);

    if (g_failures != 0) {
        fprintf(stderr,
                "keyclass_paired: %lu in-region failure(s); sample rejected\n",
                g_failures);
        free_everything();
        return 3;
    }

    free_everything();
    return 0;
}
