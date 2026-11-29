/*
 * FRC-3 deployment-subject KEY-CLASS dudect harness.
 *
 * Subject: the retained stripped libcrypto.so.3
 *   606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
 *   GNU build-id a01fb20392f806b7bfbf99931d03db9b919bb428
 * linked with -l:libcrypto.so.3 and loaded from the retained file.
 *
 * The earlier dudect runs varied the *public message digest*.  This harness
 * holds the message digest fixed and varies the *private key* between the two
 * dudect classes.  It asks whether signing time depends on a property of the
 * secret scalar (bit length / Hamming weight), the Minerva / TPM-Fail shape.
 *
 *   EXP  = len    class0: d_full  (bit length 256, Hamming weight 2)
 *                 class1: d_short (bit length 160, Hamming weight 2)
 *                 -> weight matched, length differs: length-dependence probe.
 *
 *   EXP  = wt     class0: d_full  (bit length 256, Hamming weight 2)
 *                 class1: d_wt    (bit length 256, Hamming weight 129)
 *                 -> length matched, weight differs: weight-dependence probe.
 *
 *   EXP  = limb2  class0: d_full  (256 bits, four 64-bit limbs)
 *                 class1: d_2limb (128 bits, two 64-bit limbs)
 *                 -> limb-count contrast; the len probe is 4 vs 3 limbs.
 *
 *   EXP  = objctl class0 and class1 are two *separately allocated* EC_KEY
 *                 objects wrapping the same d_full value.  This separates a
 *                 length effect from heap layout/alignment/object identity.
 *
 *   EXP  = negctl class0 and class1 both use the *same* EC_KEY object with
 *                 d_full.  This is the negative control: the two classes
 *                 execute the identical operation on identical operands, so a
 *                 reported difference means the harness/dudect pipeline is
 *                 producing a false positive and every other result is void.
 *
 *   MODE = fixed  ECDSA_do_sign_ex(msg, 32, kinv, r, key[cls]) with one
 *                 deterministic (kinv, r) pair computed once at startup and
 *                 supplied together to every call.  The nonce is therefore
 *                 identical for every sample and both classes; only d differs.
 *                 This is the stronger key-dependence experiment.
 *         rand  ECDSA_do_sign(msg, 32, key[cls]) with fresh randomness each
 *                 call: the realistic production call, dominated by nonce noise.
 *         cmpcmp   fixed-time calibration (CRYPTO_memcmp): MUST NOT fire.
 *         cmpnaive variable-time calibration (naive memcmp): MUST fire.
 *
 * Nonce note: this implementation (like upstream ossl_ecdsa_simple_sign_sig)
 * only consumes a caller nonce when *both* in_kinv and in_r are non-NULL
 * (src/ec/ecdsa_ossl.rs:942).  Supplying only kinv would silently redraw a fresh
 * nonce.  We therefore compute k (fixed, public test nonce), kinv = k^-1 mod n
 * and r = x(k*G) mod n, and supply the pair.
 *
 * Validation is outside the timing region: one sign+verify per class before the
 * warm-up batch, using the same mode.  Any in-region sign failure increments
 * g_failures and makes the run exit non-zero (a measured failure path is not a
 * measurement of signing).
 *
 * usage:
 *   keyclass_dudect EXP MODE N CSV
 *   keyclass_dudect selfcheck EXP MODE
 *   keyclass_dudect bench EXP MODE CLASS K
 * EXP  = len | wt | negctl | objctl | limb2
 * MODE = fixed | rand | cmpcmp | cmpnaive
 * bench performs K signs of one class (CLASS = 0|1) inside a Callgrind
 * instrumentation region; under valgrind --tool=callgrind it attributes
 * instruction counts to functions.  It is not a timing measurement.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include <valgrind/callgrind.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

enum keyexp { EXP_LEN, EXP_WT, EXP_NEGCTL, EXP_OBJCTL, EXP_LIMB2 };
enum mode { M_FIXED, M_RAND, M_CMPCMP, M_CMPNAIVE };

static enum keyexp g_exp;
static enum mode g_mode;

static EC_KEY *g_keys[2];
static BIGNUM *g_kinv;
static BIGNUM *g_r;
static BIGNUM *g_k;   /* fixed test nonce, kept only to free/witness */
static unsigned char g_msg[32];
static unsigned long g_failures;

/* ---- control buffers ---------------------------------------------------- */
#define CTL_REPS 32
#define CTL_LEN 4096
static unsigned char *g_a_buf, *g_first, *g_last;

/* ---- fixed scalar classes ---------------------------------------------- */
/* d_full = 2^255 + 1 : bit length 256, Hamming weight 2. */
static void scalar_full(unsigned char d[32])
{
    memset(d, 0, 32);
    d[0] = 0x80;
    d[31] = 0x01;
}

/* d_short = 2^159 + 1 : bit length 160, Hamming weight 2.
 * 159 = 8*19 + 7, so bit 7 of byte (32-1-19)=12. */
static void scalar_short(unsigned char d[32])
{
    memset(d, 0, 32);
    d[12] = 0x80;
    d[31] = 0x01;
}

/* d_wt = 0xD555...5555 : bit length 256, Hamming weight 129.
 * Top byte 0xD5 < 0xFF = the curve order's top byte, so d_wt < n. */
static void scalar_weight(unsigned char d[32])
{
    int i;
    d[0] = 0xD5;
    for (i = 1; i < 32; i++)
        d[i] = 0x55;
}

/* fixed public test nonce k = 0x5A5A...5A (< n, 32 bytes). */
static void scalar_nonce(unsigned char k[32])
{
    memset(k, 0x5A, 32);
}

/* d_2limb = 2^127 + 1 : bit length 128, Hamming weight 2, two 64-bit limbs. */
static void scalar_two_limb(unsigned char d[32])
{
    memset(d, 0, 32);
    d[16] = 0x80;
    d[31] = 0x01;
}

static unsigned popcount_bytes(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char v = p[i];
        while (v) { c += v & 1u; v >>= 1; }
    }
    return c;
}

static int bit_length(const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i]) {
            int b = 0;
            unsigned char v = p[i];
            while (v) { b++; v >>= 1; }
            return (int)((n - i - 1) * 8 + b);
        }
    }
    return 0;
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
    case EXP_LEN:
        scalar_full(a);
        scalar_short(b);
        break;
    case EXP_WT:
        scalar_full(a);
        scalar_weight(b);
        break;
    case EXP_NEGCTL:
        scalar_full(a);
        memcpy(b, a, 32);
        break;
    case EXP_OBJCTL:
        /* Same scalar value in two separately allocated EC_KEY objects: separates
         * a length effect from object/heap layout and alignment. */
        scalar_full(a);
        memcpy(b, a, 32);
        break;
    case EXP_LIMB2:
        scalar_full(a);
        scalar_two_limb(b);
        break;
    default:
        return 0;
    }

    g_keys[0] = key_from_be(a);
    if (g_keys[0] == NULL)
        return 0;

    if (exp == EXP_NEGCTL) {
        /* The same object for both classes: strongest possible negative
         * control.  Do not free g_keys[1] separately. */
        g_keys[1] = g_keys[0];
        return 1;
    }

    g_keys[1] = key_from_be(b);
    if (g_keys[1] == NULL)
        return 0;

    printf("keyclass.class0.d="); { size_t i; for (i = 0; i < 32; i++) printf("%02x", a[i]); } printf("\n");
    printf("keyclass.class1.d="); { size_t i; for (i = 0; i < 32; i++) printf("%02x", b[i]); } printf("\n");
    printf("keyclass.class0.bits=%d weight=%u\n", bit_length(a, 32), popcount_bytes(a, 32));
    printf("keyclass.class1.bits=%d weight=%u\n", bit_length(b, 32), popcount_bytes(b, 32));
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
    if (BN_cmp(g_k, order) >= 0)  /* cannot happen for 0x5A..; keep the check */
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

static int setup_ctl(void)
{
    if (posix_memalign((void **)&g_a_buf, 64, CTL_LEN) != 0 ||
        posix_memalign((void **)&g_first, 64, CTL_LEN) != 0 ||
        posix_memalign((void **)&g_last, 64, CTL_LEN) != 0)
        return 0;
    memset(g_a_buf, 0x5a, CTL_LEN);
    memset(g_first, 0x5a, CTL_LEN);
    memset(g_last, 0x5a, CTL_LEN);
    g_first[0] ^= 1;
    g_last[CTL_LEN - 1] ^= 1;
    return 1;
}

__attribute__((noinline))
static int naive_cmp(const unsigned char *a, const unsigned char *b, size_t n)
{
    volatile unsigned char acc = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            acc = (unsigned char)(acc + 1);
            break;
        }
        acc = (unsigned char)(acc * 3u + b[i]);
    }
    return acc;
}

static ECDSA_SIG *sign_with(int cls)
{
    if (g_mode == M_FIXED)
        return ECDSA_do_sign_ex(g_msg, 32, g_kinv, g_r, g_keys[cls]);
    return ECDSA_do_sign(g_msg, 32, g_keys[cls]);
}

uint8_t do_one_computation(uint8_t *data)
{
    int cls = data[0] & 1;
    int i, r = 0;

    switch (g_mode) {
    case M_FIXED:
    case M_RAND: {
        ECDSA_SIG *s = sign_with(cls);
        if (s == NULL)
            g_failures++;
        else
            ECDSA_SIG_free(s);
        return 0;
    }
    case M_CMPCMP:
        for (i = 0; i < CTL_REPS; i++)
            r |= CRYPTO_memcmp(g_a_buf, cls ? g_last : g_first, CTL_LEN);
        return (uint8_t)r;
    case M_CMPNAIVE:
        for (i = 0; i < CTL_REPS; i++)
            r |= naive_cmp(g_a_buf, cls ? g_last : g_first, CTL_LEN);
        return (uint8_t)r;
    }
    return 0;
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes)
{
    size_t i;

    for (i = 0; i < c->number_measurements; i++) {
        classes[i] = randombit();
        input_data[i * c->chunk_size] = classes[i];
    }
}

/* Validate one class representative outside the timing region. */
static int verify_class(int cls)
{
    ECDSA_SIG *s = sign_with(cls);
    int ok = 0;

    if (s != NULL) {
        ok = (ECDSA_do_verify(g_msg, 32, s, g_keys[cls]) == 1);
        ECDSA_SIG_free(s);
    }
    return ok;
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

static int parse_exp(const char *s)
{
    if (strcmp(s, "len") == 0)    { g_exp = EXP_LEN; return 1; }
    if (strcmp(s, "wt") == 0)     { g_exp = EXP_WT; return 1; }
    if (strcmp(s, "negctl") == 0) { g_exp = EXP_NEGCTL; return 1; }
    if (strcmp(s, "objctl") == 0) { g_exp = EXP_OBJCTL; return 1; }
    if (strcmp(s, "limb2") == 0)  { g_exp = EXP_LIMB2; return 1; }
    return 0;
}

static int parse_mode(const char *s)
{
    if (strcmp(s, "fixed") == 0)    { g_mode = M_FIXED; return 1; }
    if (strcmp(s, "rand") == 0)     { g_mode = M_RAND; return 1; }
    if (strcmp(s, "cmpcmp") == 0)   { g_mode = M_CMPCMP; return 1; }
    if (strcmp(s, "cmpnaive") == 0) { g_mode = M_CMPNAIVE; return 1; }
    return 0;
}

int main(int argc, char **argv)
{
    const char *exp_s, *mode_s;
    const char *csv_path = NULL;
    size_t n = 0;
    int selfcheck = 0;
    int bench = 0, bench_cls = 0;
    size_t bench_k = 0;
    dudect_config_t config;
    dudect_ctx_t ctx;
    dudect_state_t state;
    FILE *csv = NULL;
    size_t i;

    if (argc < 3) {
        fprintf(stderr,
                "usage: %s EXP MODE [N CSV]\n"
                "       %s selfcheck EXP MODE\n"
                "       %s bench EXP MODE CLASS K\n",
                argv[0], argv[0], argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "selfcheck") == 0) {
        selfcheck = 1;
        if (argc < 4) {
            fprintf(stderr, "selfcheck needs EXP MODE\n");
            return 2;
        }
        exp_s = argv[2];
        mode_s = argv[3];
    } else if (strcmp(argv[1], "bench") == 0) {
        bench = 1;
        if (argc < 6) {
            fprintf(stderr, "bench needs EXP MODE CLASS K\n");
            return 2;
        }
        exp_s = argv[2];
        mode_s = argv[3];
        bench_cls = (int)strtol(argv[4], NULL, 10);
        bench_k = (size_t)strtoul(argv[5], NULL, 10);
        if ((bench_cls != 0 && bench_cls != 1) || bench_k == 0) {
            fprintf(stderr, "bench CLASS must be 0|1 and K > 0\n");
            return 2;
        }
    } else {
        exp_s = argv[1];
        mode_s = argv[2];
        if (argc < 5) {
            fprintf(stderr, "need EXP MODE N CSV\n");
            return 2;
        }
        n = (size_t)strtoul(argv[3], NULL, 10);
        csv_path = argv[4];
        if (n < 10000) {
            fprintf(stderr, "n=%zu below dudect's 10000 measurement floor\n", n);
            return 2;
        }
    }

    if (!parse_exp(exp_s) || !parse_mode(mode_s)) {
        fprintf(stderr, "bad EXP or MODE\n");
        return 2;
    }
    if (bench && (g_mode == M_CMPCMP || g_mode == M_CMPNAIVE)) {
        fprintf(stderr, "bench only supports fixed|rand\n");
        return 2;
    }

    /* Fixed public message digest: identical for both classes. */
    for (i = 0; i < 32; i++)
        g_msg[i] = (unsigned char)((i * 7u + 3u) & 0xffu);

    if (g_mode == M_CMPCMP || g_mode == M_CMPNAIVE) {
        if (!setup_ctl()) {
            fprintf(stderr, "keyclass: control setup failed\n");
            return 2;
        }
    } else {
        if (!setup_keys(g_exp)) {
            fprintf(stderr, "keyclass: key setup failed\n");
            return 2;
        }
        if (g_mode == M_FIXED && !setup_fixed_nonce()) {
            fprintf(stderr, "keyclass: fixed nonce setup failed\n");
            return 2;
        }
        hex("keyclass.msg", g_msg, 32);
        /* Validate both class representatives outside the timing region. */
        {
            int v0 = verify_class(0);
            int v1 = verify_class(1);
            printf("keyclass.validate.run class0=%d class1=%d exit_code=%s\n",
                   v0, v1, (v0 && v1) ? "1" : "0");
            if (!v0 || !v1) {
                fprintf(stderr, "keyclass: sign/verify sanity failed\n");
                free_everything();
                return 2;
            }
        }
    }

    if (selfcheck) {
        free_everything();
        return 0;
    }

    if (bench) {
        size_t j;

        CALLGRIND_ZERO_STATS;
        CALLGRIND_START_INSTRUMENTATION;
        for (j = 0; j < bench_k; j++) {
            ECDSA_SIG *s = sign_with(bench_cls);
            if (s == NULL)
                g_failures++;
            else
                ECDSA_SIG_free(s);
        }
        CALLGRIND_STOP_INSTRUMENTATION;
        CALLGRIND_DUMP_STATS;
        fprintf(stderr,
                "keyclass.bench exp=%s mode=%s class=%d k=%zu failures=%lu\n",
                exp_s, mode_s, bench_cls, bench_k, g_failures);
        free_everything();
        return g_failures == 0 ? 0 : 3;
    }

    config.chunk_size = 1;
    config.number_measurements = n;

    csv = fopen(csv_path, "w");
    if (csv == NULL) {
        fprintf(stderr, "keyclass: cannot open %s\n", csv_path);
        free_everything();
        return 2;
    }
    fprintf(csv, "i,class,cycles\n");

    dudect_init(&ctx, &config);

    /* Batch 1: dudect warm-up (sorts exec_times for percentiles; discarded). */
    prepare_inputs(ctx.config, ctx.input_data, ctx.classes);
    measure(&ctx);
    prepare_percentiles(&ctx);

    /* Batch 2: reported measurement; retain raw pairs before any sort. */
    prepare_inputs(ctx.config, ctx.input_data, ctx.classes);
    measure(&ctx);
    for (i = 0; i + 1 < config.number_measurements; i++)
        fprintf(csv, "%zu,%u,%lld\n", i, (unsigned)ctx.classes[i],
                (long long)ctx.exec_times[i]);
    fclose(csv);

    update_statistics(&ctx);
    state = report(&ctx);

    fprintf(stderr,
            "dudect.raw exp=%s mode=%s n0=%.0f n1=%.0f t=%+.4f\n", exp_s,
            mode_s, ctx.ttest_ctxs[0]->n[0], ctx.ttest_ctxs[0]->n[1],
            t_compute(ctx.ttest_ctxs[0]));
    fprintf(stderr,
            "dudect.executed exp=%s mode=%s per_batch=%zu batches_run=2 "
            "total_measurements=%zu\n",
            exp_s, mode_s, config.number_measurements, 2 * config.number_measurements);
    fprintf(stderr, "dudect.done exp=%s mode=%s state=%d\n", exp_s, mode_s,
            (int)state);

    if (g_mode == M_FIXED || g_mode == M_RAND) {
        fprintf(stderr, "dudect.ops exp=%s mode=%s failures=%lu\n", exp_s,
                mode_s, g_failures);
        if (g_failures != 0) {
            fprintf(stderr,
                    "keyclass.rejected exp=%s mode=%s: %lu sign(s) failed in "
                    "the timed region; the sample measures a failure path\n",
                    exp_s, mode_s, g_failures);
            free_everything();
            dudect_free(&ctx);
            return 3;
        }
    } else {
        free(g_a_buf);
        free(g_first);
        free(g_last);
    }

    free_everything();
    dudect_free(&ctx);
    return (int)state;
}
