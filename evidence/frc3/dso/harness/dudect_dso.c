/*
 * FRC-4 deployment-subject dudect harness (raw samples retained).
 *
 * Subject: the retained stripped `libcrypto.so.3` (606b63c3..., build-id
 * a01fb203...), linked via `-l:libcrypto.so.3` and run with the retained file
 * first on LD_LIBRARY_PATH.  Production signing; no crate test seam.
 *
 * Population: two fixed 32-byte message digests (class 0 = 0x00..00, class 1 =
 * 0xff..ff); the key is fixed.  The two classes differ in every bit, so any
 * timing difference is attributable to the message-dependent nonce/scalar
 * arithmetic.  Outputs are *not* verified inside the timing region: each
 * measurement only signs and frees.  After the measurement, one signature per
 * class is signed and verified outside the region, and the in-region rejection
 * count must be zero for the sample to be accepted.
 *
 * This harness uses dudect's own measurement and Welch t-test code (vendored
 * commit dc269651, courts/phase18/timing/third_party/dudect) but retains the
 * raw (class, cycles) pairs before dudect sorts exec_times for its cropped
 * tests.  The first 10 measurements are discarded by dudect's update pass and
 * by the analysis; they are still written to the CSV.
 *
 * Modes: ecdsa | cmpcmp (negative/fixed-time calibration) | cmpnaive
 * (positive/variable-time calibration; MUST be detected).
 *
 * usage: dudect_dso MODE [MEASUREMENTS] [CSV_PATH]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

enum mode { M_ECDSA, M_CMPCMP, M_CMPNAIVE };
static enum mode g_mode;

static EC_KEY *g_eck;
static unsigned char g_msg[2][32];
static unsigned long g_failures;

#define CTL_REPS 32
#define CTL_LEN 4096
static unsigned char *g_a_buf, *g_first, *g_last;

static EC_KEY *make_key(void)
{
    unsigned char priv[32];
    EC_KEY *k = NULL;
    BIGNUM *d = NULL;
    EC_POINT *p = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    int i, ok = 0;

    for (i = 0; i < 32; i++)
        priv[i] = (unsigned char)(i + 1);

    k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (k == NULL)
        goto out;
    d = BN_bin2bn(priv, 32, NULL);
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
    BN_free(d);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(k);
        k = NULL;
    }
    return k;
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

uint8_t do_one_computation(uint8_t *data)
{
    int cls = data[0] & 1;
    int i, r = 0;

    switch (g_mode) {
    case M_ECDSA: {
        ECDSA_SIG *s = ECDSA_do_sign(g_msg[cls], 32, g_eck);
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

static int verify_one(const unsigned char *msg, EC_KEY *k)
{
    ECDSA_SIG *s = ECDSA_do_sign(msg, 32, k);
    int ok = 0;

    if (s != NULL) {
        ok = (ECDSA_do_verify(msg, 32, s, k) == 1);
        ECDSA_SIG_free(s);
    }
    return ok;
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    size_t n = argc > 2 ? (size_t)strtoul(argv[2], NULL, 10) : 200000;
    const char *csv_path = argc > 3 ? argv[3] : NULL;
    dudect_config_t config = { .chunk_size = 1, .number_measurements = n };
    dudect_ctx_t ctx;
    dudect_state_t state;
    FILE *csv = NULL;
    size_t i;

    if (strcmp(m, "ecdsa") == 0)
        g_mode = M_ECDSA;
    else if (strcmp(m, "cmpcmp") == 0)
        g_mode = M_CMPCMP;
    else if (strcmp(m, "cmpnaive") == 0)
        g_mode = M_CMPNAIVE;
    else {
        fprintf(stderr,
                "usage: %s ecdsa|cmpcmp|cmpnaive [measurements] [csv]\n",
                argv[0]);
        return 2;
    }

    if (g_mode == M_ECDSA) {
        memset(g_msg[0], 0x00, 32);
        memset(g_msg[1], 0xff, 32);
        g_eck = make_key();
        if (g_eck == NULL) {
            fprintf(stderr, "dudect_dso: key setup failed\n");
            return 2;
        }
        /* Validate both class representatives outside the timing region. */
        if (!verify_one(g_msg[0], g_eck) || !verify_one(g_msg[1], g_eck)) {
            fprintf(stderr, "dudect_dso: sign/verify sanity failed\n");
            return 2;
        }
    } else {
        if (!setup_ctl()) {
            fprintf(stderr, "dudect_dso: control setup failed\n");
            return 2;
        }
    }

    if (csv_path != NULL) {
        csv = fopen(csv_path, "w");
        if (csv == NULL) {
            fprintf(stderr, "dudect_dso: cannot open %s\n", csv_path);
            return 2;
        }
        fprintf(csv, "i,class,cycles\n");
    }

    dudect_init(&ctx, &config);

    /* Batch 1 is dudect's warm-up: it measures and prepares percentiles only,
     * and dudect discards those measurements. */
    prepare_inputs(ctx.config, ctx.input_data, ctx.classes);
    measure(&ctx);
    prepare_percentiles(&ctx);

    /* Batch 2 is the reported measurement.  Retain the raw pairs before
     * prepare_percentiles would sort exec_times (we do not sort this batch). */
    prepare_inputs(ctx.config, ctx.input_data, ctx.classes);
    measure(&ctx);
    if (csv != NULL) {
        for (i = 0; i + 1 < config.number_measurements; i++)
            fprintf(csv, "%zu,%u,%lld\n", i, (unsigned)ctx.classes[i],
                    (long long)ctx.exec_times[i]);
        fclose(csv);
    }

    update_statistics(&ctx);
    state = report(&ctx);

    fprintf(stderr,
            "dudect.raw mode=%s n0=%.0f n1=%.0f t=%+.4f\n", m,
            ctx.ttest_ctxs[0]->n[0], ctx.ttest_ctxs[0]->n[1],
            t_compute(ctx.ttest_ctxs[0]));
    fprintf(stderr,
            "dudect.executed mode=%s per_batch=%zu batches_run=2 "
            "total_measurements=%zu\n",
            m, config.number_measurements, 2 * config.number_measurements);
    fprintf(stderr, "dudect.done mode=%s state=%d\n", m, (int)state);

    if (g_mode == M_ECDSA) {
        fprintf(stderr, "dudect.ops mode=%s failures=%lu\n", m, g_failures);
        if (g_failures != 0) {
            fprintf(stderr,
                    "dudect.rejected mode=%s: %lu sign(s) failed in the "
                    "timed region; the sample measures a failure path\n",
                    m, g_failures);
            EC_KEY_free(g_eck);
            dudect_free(&ctx);
            return 3;
        }
        EC_KEY_free(g_eck);
    } else {
        free(g_a_buf);
        free(g_first);
        free(g_last);
    }
    dudect_free(&ctx);
    return (int)state;
}
