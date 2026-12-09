/* timing-dh.c — bounded wall-clock smoke for DH_compute_key_padded.
 *
 * One warm DH object (Montgomery context already built), a fixed peer public
 * key and a fixed owner exponent, so the loop measures the agreement plus the
 * export only. This is a latency smoke, not a constant-time measurement.
 */
#define _GNU_SOURCE
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static BIGNUM *fixed_bn(const unsigned char *bytes, int len) {
    return BN_bin2bn(bytes, len, NULL);
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 2000;
    int reps = argc > 2 ? atoi(argv[2]) : 5;
    /* 32-byte owner exponent; peer exponent starts with a zero byte so the
     * padded export has a leading zero, the case the fixed-width path must
     * reproduce. */
    unsigned char a_bytes[32], b_bytes[32];
    int i;
    for (i = 0; i < 32; i++) {
        a_bytes[i] = (unsigned char)(0x11u + (unsigned)(i * 7u));
        b_bytes[i] = (unsigned char)(0x2bu + (unsigned)(i * 5u));
    }
    b_bytes[0] = 0;

    DH *dh = DH_new_by_nid(NID_ffdhe2048);
    DH *peer = DH_new_by_nid(NID_ffdhe2048);
    BIGNUM *a = fixed_bn(a_bytes, 32), *b = fixed_bn(b_bytes, 32);
    if (dh == NULL || peer == NULL || a == NULL || b == NULL) {
        fprintf(stderr, "setup failed\n");
        return 2;
    }
    if (DH_set0_key(dh, NULL, a) != 1 || DH_set0_key(peer, NULL, b) != 1 ||
        DH_generate_key(peer) != 1) {
        fprintf(stderr, "key setup failed\n");
        return 2;
    }
    const BIGNUM *peer_pub = NULL;
    DH_get0_key(peer, &peer_pub, NULL);
    int len = DH_size(dh);
    if (peer_pub == NULL || len <= 0) {
        fprintf(stderr, "no peer key\n");
        return 2;
    }
    unsigned char *out = malloc((size_t)len);
    if (out == NULL)
        return 2;

    if (DH_compute_key_padded(out, peer_pub, dh) != len) {
        fprintf(stderr, "warmup failed\n");
        return 2;
    }

    double *samples = calloc((size_t)reps, sizeof(double));
    if (samples == NULL)
        return 2;
    volatile unsigned sink = 0;
    for (int r = 0; r < reps; r++) {
        double t0 = now_us();
        for (int k = 0; k < iters; k++) {
            if (DH_compute_key_padded(out, peer_pub, dh) != len) {
                fprintf(stderr, "iteration failed\n");
                return 3;
            }
            sink ^= out[0];
        }
        double t1 = now_us();
        samples[r] = (t1 - t0) / (double)iters;
    }
    qsort(samples, (size_t)reps, sizeof(double), cmp_double);
    printf("padded_us_median %.3f padded_us_min %.3f padded_us_max %.3f sink %u\n",
           samples[reps / 2], samples[0], samples[reps - 1], (unsigned)sink);
    free(samples);
    free(out);
    DH_free(dh);
    DH_free(peer);
    return 0;
}
