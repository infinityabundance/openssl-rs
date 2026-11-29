/*
 * FRC-3 dudect harness: P-256 ECDSA signing, two contrasting message classes.
 *
 * Two fixed message digests of 32 bytes each — class 0 = 0x00…, class 1 = 0xff…
 * — differing in every bit.  The key is fixed.  The only thing that varies
 * between the two classes is the message, hence the RFC 6979 nonce k and the
 * scalar-multiplication / inversion inputs derived from it.
 *
 * Controls (same as dudect_bn.c): cmpcmp (CRYPTO_memcmp; negative control, must
 * NOT leak) and cmpnaive (early-exit comparison; positive control, MUST leak).
 * A run where cmpnaive does not leak is not evidence.
 *
 * Built against the vendored dudect commit
 * dc269651fb2567e46755cfb2a13d3875592968b5 (courts/phase18/timing/third_party/dudect).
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
#include "third_party/dudect/dudect.h"

enum mode { M_ECDSA, M_CMPCMP, M_CMPNAIVE };
static enum mode g_mode;

static EC_KEY *g_eck;
static unsigned char g_msg[2][32];
static unsigned long g_successes, g_failures;

#define CTL_REPS 32
#define CTL_LEN 4096
static unsigned char *g_a_buf, *g_first, *g_last;

static int setup_key(void)
{
    unsigned char priv_bytes[32];
    BIGNUM *priv = NULL;
    EC_POINT *pub = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *grp;
    int i, ok = 0;

    for (i = 0; i < 32; i++)
        priv_bytes[i] = (unsigned char)(i + 1);

    g_eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (g_eck == NULL)
        goto out;
    priv = BN_bin2bn(priv_bytes, sizeof(priv_bytes), NULL);
    if (priv == NULL || !EC_KEY_set_private_key(g_eck, priv))
        goto out;
    grp = EC_KEY_get0_group(g_eck);
    if (grp == NULL)
        goto out;
    pub = EC_POINT_new(grp);
    ctx = BN_CTX_new();
    if (pub == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(grp, pub, priv, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(g_eck, pub))
        goto out;
    ok = 1;

out:
    BN_free(priv);
    EC_POINT_free(pub);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(g_eck);
        g_eck = NULL;
    }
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

uint8_t do_one_computation(uint8_t *data)
{
    int cls = data[0] & 1;
    int i, r = 0;

    switch (g_mode) {
    case M_ECDSA: {
        ECDSA_SIG *s = ECDSA_do_sign(g_msg[cls], 32, g_eck);
        if (s == NULL)
            g_failures++;
        else {
            g_successes++;
            ECDSA_SIG_free(s);
        }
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

int main(int argc, char **argv)
{
    dudect_config_t config = { .chunk_size = 1, .number_measurements = 20000 };
    dudect_ctx_t ctx;
    dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
    const char *m = argc > 1 ? argv[1] : "";
    int batches = 0;
    ECDSA_SIG *sanity;

    if (strcmp(m, "ecdsa") == 0) g_mode = M_ECDSA;
    else if (strcmp(m, "cmpcmp") == 0) g_mode = M_CMPCMP;
    else if (strcmp(m, "cmpnaive") == 0) g_mode = M_CMPNAIVE;
    else {
        fprintf(stderr,
                "usage: %s ecdsa|cmpcmp|cmpnaive [measurements]\n", argv[0]);
        return 2;
    }

    if (g_mode == M_ECDSA) {
        memset(g_msg[0], 0x00, 32);
        memset(g_msg[1], 0xff, 32);
        if (!setup_key()) { fprintf(stderr, "setup_key failed\n"); return 2; }
        /* Sanity: sign + verify a defined message, outside the measurement. */
        sanity = ECDSA_do_sign(g_msg[0], 32, g_eck);
        if (sanity == NULL ||
            ECDSA_do_verify(g_msg[0], 32, sanity, g_eck) != 1) {
            fprintf(stderr, "ecdsa sanity sign/verify failed\n");
            return 2;
        }
        ECDSA_SIG_free(sanity);
    } else {
        if (!setup_ctl()) { fprintf(stderr, "setup_ctl failed\n"); return 2; }
    }
    if (argc > 2)
        config.number_measurements = (size_t)strtoul(argv[2], NULL, 10);

    dudect_init(&ctx, &config);
    while (state == DUDECT_NO_LEAKAGE_EVIDENCE_YET && batches < 3) {
        state = dudect_main(&ctx);
        batches++;
        fflush(stdout);
    }
    dudect_free(&ctx);

    fprintf(stderr,
            "dudect.executed mode=%s per_batch=%zu batches_run=%d total_measurements=%zu\n",
            m, config.number_measurements, batches,
            (size_t)batches * config.number_measurements);
    fprintf(stderr, "dudect.done mode=%s batches=%d state=%d\n",
            m, batches, (int)state);
    if (g_mode == M_ECDSA) {
        fprintf(stderr, "dudect.ops mode=%s successes=%lu failures=%lu\n",
                m, g_successes, g_failures);
        if (g_failures != 0) {
            fprintf(stderr,
                    "dudect.rejected mode=%s: %lu sign(s) failed; these timings "
                    "measure a failure path and are not accepted\n", m, g_failures);
            return 3;
        }
        EC_KEY_free(g_eck);
    } else {
        free(g_a_buf); free(g_first); free(g_last);
    }
    return (int)state;
}
