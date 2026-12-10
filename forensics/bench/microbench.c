/*
 * Portable EVP-API microbenchmark for comparing an OpenSSL 3.x build's
 * libcrypto against a reference/authority libcrypto.
 *
 * TIMING ONLY. No cryptographic-correctness claims are made or implied; the
 * return values are checked so a broken build fails loudly instead of being
 * timed, but the outputs are not validated against vectors.
 *
 * Public API only: openssl/evp.h + openssl/rand.h. Links against -lcrypto.
 *
 * Measured operations (one "op" = one full unit below):
 *   sha256_8k          : one SHA-256 digest of an 8 KiB buffer
 *   aes256gcm_8k       : one AES-256-GCM seal + one open of an 8 KiB buffer
 *   ecdsa_p256_sv      : one P-256 SHA-256 sign + verify of a 64-byte message
 *   rsa2048_sv         : one RSA-2048 SHA-256 sign + verify of a 64-byte message
 *
 * Keys/contexts are created once, outside the timed region. Buffers are
 * allocated once. Each iteration reinitialises the per-op context the same
 * way for every linked implementation, so the comparison is like-for-like.
 *
 * Usage: ./microbench [sha_iter] [aes_iter] [ecdsa_iter] [rsa_iter]
 *   Defaults: 20000 20000 2000 500
 *   Compile with -DMB_NO_OPENSSL3 when linking BoringSSL/AWS-LC libcrypto.
 * Output: "name iters ops_per_sec elapsed_ns" per line.
 */

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DATA_LEN 8192
#define MSG_LEN 64

/*
 * Key generation and the version banner differ between OpenSSL 3 and the
 * BoringSSL/AWS-LC lineage. The default path is the OpenSSL-3 API, unchanged.
 * Compile with -DMB_NO_OPENSSL3 when linking BoringSSL or AWS-LC libcrypto,
 * which do not provide EVP_PKEY_Q_keygen() or OpenSSL_version().
 */
#if defined(MB_NO_OPENSSL3)
#include <openssl/ec.h>
#include <openssl/rsa.h>
#include <openssl/obj_mac.h>
static EVP_PKEY *gen_ec_p256(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *k = NULL;
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0
        || EVP_PKEY_keygen(ctx, &k) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return k;
}
static EVP_PKEY *gen_rsa2048(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *k = NULL;
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0
        || EVP_PKEY_keygen(ctx, &k) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return k;
}
#define MICROBENCH_VERSION() "boringSSL/aws-lc lineage (no OpenSSL_version)"
/* BoringSSL/AWS-LC declare EVP_PKEY_size, not the OpenSSL-3 EVP_PKEY_get_size. */
#define PKEY_SIG_SIZE(pkey) EVP_PKEY_size(pkey)
#else
static EVP_PKEY *gen_ec_p256(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
}
static EVP_PKEY *gen_rsa2048(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
}
#define MICROBENCH_VERSION() OpenSSL_version(OPENSSL_VERSION)
#define PKEY_SIG_SIZE(pkey) EVP_PKEY_get_size(pkey)
#endif

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void die(const char *what)
{
    fprintf(stderr, "microbench: %s failed\n", what);
    exit(1);
}

static long parse_iter(const char *s, long dflt)
{
    if (s == NULL)
        return dflt;
    long v = strtol(s, NULL, 10);
    return v > 0 ? v : dflt;
}

static void report(const char *name, long iters, double elapsed_ns)
{
    double ops = iters / (elapsed_ns / 1e9);
    printf("%s %ld %.2f %.0f\n", name, iters, ops, elapsed_ns);
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* SHA-256 over 8 KiB                                                  */
/* ------------------------------------------------------------------ */
static void bench_sha256(EVP_MD_CTX *mctx, const unsigned char *data, long iters)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen;
    long i, warm;
    double t0, t1;

    warm = iters < 10 ? iters : iters / 10;
    for (i = 0; i < warm; i++) {
        if (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1
            || EVP_DigestUpdate(mctx, data, DATA_LEN) != 1
            || EVP_DigestFinal_ex(mctx, md, &mdlen) != 1)
            die("sha256 warmup");
    }

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        if (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1
            || EVP_DigestUpdate(mctx, data, DATA_LEN) != 1
            || EVP_DigestFinal_ex(mctx, md, &mdlen) != 1)
            die("sha256");
    }
    t1 = now_ns();
    report("sha256_8k", iters, t1 - t0);
}

/* ------------------------------------------------------------------ */
/* AES-256-GCM seal + open over 8 KiB                                  */
/* ------------------------------------------------------------------ */
static void bench_aesgcm(EVP_CIPHER_CTX *ectx, EVP_CIPHER_CTX *dctx,
                         const unsigned char *key, const unsigned char *iv,
                         const unsigned char *data, long iters)
{
    unsigned char out[DATA_LEN + 32];
    unsigned char dec[DATA_LEN + 32];
    unsigned char tag[16];
    int len = 0, outl = 0, decl = 0, fin = 0;
    long i, warm;
    double t0, t1;

    warm = iters < 10 ? iters : iters / 10;

    for (i = 0; i < warm; i++) {
        if (EVP_EncryptInit_ex(ectx, NULL, NULL, key, iv) != 1
            || EVP_EncryptUpdate(ectx, out, &len, data, DATA_LEN) != 1)
            die("gcm warmup seal");
        outl = len;
        if (EVP_EncryptFinal_ex(ectx, out + outl, &len) != 1)
            die("gcm warmup seal final");
        outl += len;
        if (EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
            die("gcm warmup tag");
        if (EVP_DecryptInit_ex(dctx, NULL, NULL, key, iv) != 1
            || EVP_DecryptUpdate(dctx, dec, &decl, out, outl) != 1)
            die("gcm warmup open");
        if (EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1
            || EVP_DecryptFinal_ex(dctx, dec + decl, &fin) != 1)
            die("gcm warmup open final");
    }

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        if (EVP_EncryptInit_ex(ectx, NULL, NULL, key, iv) != 1
            || EVP_EncryptUpdate(ectx, out, &len, data, DATA_LEN) != 1)
            die("gcm seal");
        outl = len;
        if (EVP_EncryptFinal_ex(ectx, out + outl, &len) != 1)
            die("gcm seal final");
        outl += len;
        if (EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
            die("gcm tag");
        if (EVP_DecryptInit_ex(dctx, NULL, NULL, key, iv) != 1
            || EVP_DecryptUpdate(dctx, dec, &decl, out, outl) != 1)
            die("gcm open");
        if (EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1
            || EVP_DecryptFinal_ex(dctx, dec + decl, &fin) != 1)
            die("gcm open final");
    }
    t1 = now_ns();
    report("aes256gcm_8k", iters, t1 - t0);
}

/* ------------------------------------------------------------------ */
/* ECDSA P-256 sign + verify                                           */
/* ------------------------------------------------------------------ */
static void bench_ecdsa(EVP_PKEY *pkey, EVP_MD_CTX *mctx,
                        const unsigned char *msg, long iters)
{
    unsigned char *sig;
    size_t sigcap, siglen;
    long i, warm;
    double t0, t1;

    sigcap = (size_t)PKEY_SIG_SIZE(pkey);
    if (sigcap == 0)
        sigcap = 512;
    sig = malloc(sigcap);
    if (sig == NULL)
        die("ecdsa malloc");

    warm = iters < 10 ? iters : iters / 10;
    for (i = 0; i < warm; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("ecdsa warmup sign");
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("ecdsa warmup verify");
    }

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("ecdsa sign");
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("ecdsa verify");
    }
    t1 = now_ns();
    free(sig);
    report("ecdsa_p256_sv", iters, t1 - t0);
}

/* ------------------------------------------------------------------ */
/* RSA-2048 sign + verify                                              */
/* ------------------------------------------------------------------ */
static void bench_rsa(EVP_PKEY *pkey, EVP_MD_CTX *mctx,
                      const unsigned char *msg, long iters)
{
    unsigned char *sig;
    size_t sigcap, siglen;
    long i, warm;
    double t0, t1;

    sigcap = (size_t)PKEY_SIG_SIZE(pkey);
    if (sigcap == 0)
        sigcap = 512;
    sig = malloc(sigcap);
    if (sig == NULL)
        die("rsa malloc");

    warm = iters < 10 ? iters : iters / 10;
    for (i = 0; i < warm; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("rsa warmup sign");
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("rsa warmup verify");
    }

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("rsa sign");
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("rsa verify");
    }
    t1 = now_ns();
    free(sig);
    report("rsa2048_sv", iters, t1 - t0);
}

int main(int argc, char **argv)
{
    long sha_it = parse_iter(argc > 1 ? argv[1] : NULL, 20000);
    long aes_it = parse_iter(argc > 2 ? argv[2] : NULL, 20000);
    long ecc_it = parse_iter(argc > 3 ? argv[3] : NULL, 2000);
    long rsa_it = parse_iter(argc > 4 ? argv[4] : NULL, 500);

    unsigned char *data = NULL;
    unsigned char *msg = NULL;
    unsigned char key[32], iv[12];
    EVP_MD_CTX *mctx = NULL;
    EVP_CIPHER_CTX *ectx = NULL, *dctx = NULL;
    EVP_PKEY *ec = NULL, *rsa = NULL;
    int rc = 0;

    data = malloc(DATA_LEN);
    msg = malloc(MSG_LEN);
    if (data == NULL || msg == NULL)
        die("buffer malloc");
    memset(data, 0xA5, DATA_LEN);
    memset(msg, 0x5C, MSG_LEN);

    if (RAND_bytes(key, (int)sizeof(key)) != 1
        || RAND_bytes(iv, (int)sizeof(iv)) != 1)
        die("RAND_bytes");

    if (EVP_DigestInit_ex((mctx = EVP_MD_CTX_new()), EVP_sha256(), NULL) != 1)
        die("md ctx");

    /* AES-GCM contexts: cipher + IV length set once; per-iter key/iv reset. */
    if ((ectx = EVP_CIPHER_CTX_new()) == NULL || (dctx = EVP_CIPHER_CTX_new()) == NULL)
        die("gcm ctx new");
    if (EVP_EncryptInit_ex(ectx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1)
        die("gcm enc init");
    if (EVP_DecryptInit_ex(dctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1)
        die("gcm dec init");

    /* Key generation is outside the timed region. */
    if ((ec = gen_ec_p256()) == NULL)
        die("P-256 keygen");
    if ((rsa = gen_rsa2048()) == NULL)
        die("RSA-2048 keygen");

    printf("# microbench%s%s\n", "", "");
    printf("# openssl=%s\n", MICROBENCH_VERSION());

    bench_sha256(mctx, data, sha_it);
    bench_aesgcm(ectx, dctx, key, iv, data, aes_it);
    bench_ecdsa(ec, mctx, msg, ecc_it);
    bench_rsa(rsa, mctx, msg, rsa_it);

    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    EVP_CIPHER_CTX_free(ectx);
    EVP_CIPHER_CTX_free(dctx);
    EVP_MD_CTX_free(mctx);
    free(data);
    free(msg);
    return rc;
}
