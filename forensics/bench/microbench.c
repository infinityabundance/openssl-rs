/*
 * Portable EVP-API microbenchmark for comparing an OpenSSL 3.x build's
 * libcrypto against a reference/authority libcrypto.
 *
 * TIMING ONLY. No cryptographic-correctness claims are made or implied; return
 * values are checked and a SHA-256 known-answer test runs before timing, so a
 * broken build fails loudly instead of being timed.
 *
 * Public API only: openssl/evp.h + openssl/rand.h. Links against -lcrypto.
 *
 * Measured operations (each "op" is one full unit below):
 *   sha256_8k           : one SHA-256 digest of an 8 KiB buffer
 *   aes256gcm_8k        : one AES-256-GCM seal + one open of an 8 KiB buffer
 *   ecdsa_p256_sign     : one P-256 SHA-256 signature
 *   ecdsa_p256_verify   : one P-256 SHA-256 verification
 *   rsa2048_sign        : one RSA-2048 SHA-256 signature
 *   rsa2048_verify      : one RSA-2048 SHA-256 verification
 *
 * Correctness guards:
 *   - a SHA-256 KAT (FIPS 180 "abc") must pass before any timing;
 *   - every signature line carries keytype=<id> siglen=<bytes>; the harness
 *     refuses an RSA signature that is not EVP_PKEY_size() bytes (256 for RSA-2048)
 *     and a P-256 signature outside 1..72 bytes. This catches the classic
 *     "shared MD_CTX leaves the previous key bound" bench bug;
 *   - each benchmark owns a fresh EVP_MD_CTX (never shared across keys).
 *
 * Keys/contexts are created once, outside the timed region. Buffers are
 * allocated once. Each iteration reinitialises the per-op context identically
 * for every linked implementation, so the comparison is like-for-like.
 *
 * Usage: ./microbench [sha_iter] [aes_iter] [ecdsa_iter] [rsa_iter]
 *   Defaults: 20000 20000 2000 500
 *   Compile with -DMB_NO_OPENSSL3 when linking BoringSSL/AWS-LC libcrypto.
 * Output: "name iters ops_per_sec elapsed_ns [keytype=<id> siglen=<bytes>]" per line.
 */

#define _GNU_SOURCE  /* Dl_info / dladdr */

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
#include <sched.h>
#include <unistd.h>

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

/* Peak resident set size observed so far, in KiB. */
static long read_vm_hwm_kb(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long kb = -1;

    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            kb = strtol(line + 6, NULL, 10);
            break;
        }
    }
    fclose(f);
    return kb;
}

/*
 * Per-operation peak RSS. VmHWM and ru_maxrss are monotonic high-water marks,
 * so this is the process peak reached up to and including the named operation,
 * not that operation's incremental footprint. The single final process peak is
 * also reported at exit as `# rss_max_kb=`.
 */
static void report_rss(const char *name)
{
    struct rusage ru;
    long hwm = read_vm_hwm_kb();
    long rss = -1;

    if (getrusage(RUSAGE_SELF, &ru) == 0)
        rss = (long)ru.ru_maxrss;
    printf("# op_rss op=%s vm_hwm_kb=%ld ru_maxrss_kb=%ld\n", name, hwm, rss);
    fflush(stdout);
}

static void report_op(const char *name, long iters, double elapsed_ns)
{
    double ops = iters / (elapsed_ns / 1e9);
    printf("%s %ld %.2f %.0f\n", name, iters, ops, elapsed_ns);
    fflush(stdout);
    report_rss(name);
}

static void report_sig(const char *name, long iters, double elapsed_ns,
                       int keytype, size_t siglen)
{
    double ops = iters / (elapsed_ns / 1e9);
    printf("%s %ld %.2f %.0f keytype=%d siglen=%zu\n",
           name, iters, ops, elapsed_ns, keytype, siglen);
    fflush(stdout);
    report_rss(name);
}

/*
 * Record the CPU identity from /proc/cpuinfo (model string, vendor and the
 * number of logical CPUs) so a measurement record can name the machine class
 * it was taken on. The AES-GCM ratio is CPU-class dependent: a host with
 * AVX-512 + VAES applies wide kernels that an AVX2-only host cannot, and a
 * bare `aes=1 ... avx2=1` feature line cannot tell those hosts apart.
 */
static void report_cpu_identity(void)
{
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[512];
    char vendor[192] = "unknown";
    char model[256] = "unknown";
    int logical = 0;
    int have_vendor = 0, have_model = 0;

    if (f != NULL) {
        while (fgets(line, sizeof line, f) != NULL) {
            if (strncmp(line, "processor", 9) == 0) {
                logical++;
            } else if (!have_vendor && strncmp(line, "vendor_id", 9) == 0) {
                char *p = strchr(line, ':');
                if (p != NULL) {
                    size_t n;
                    p++;
                    while (*p == ' ' || *p == '\t')
                        p++;
                    n = strlen(p);
                    while (n > 0 && (p[n - 1] == '\n' || p[n - 1] == '\r'
                                     || p[n - 1] == ' ' || p[n - 1] == '\t'))
                        n--;
                    if (n >= sizeof vendor)
                        n = sizeof vendor - 1;
                    memcpy(vendor, p, n);
                    vendor[n] = '\0';
                    have_vendor = 1;
                }
            } else if (!have_model && strncmp(line, "model name", 10) == 0) {
                char *p = strchr(line, ':');
                if (p != NULL) {
                    size_t n;
                    p++;
                    while (*p == ' ' || *p == '\t')
                        p++;
                    n = strlen(p);
                    while (n > 0 && (p[n - 1] == '\n' || p[n - 1] == '\r'
                                     || p[n - 1] == ' ' || p[n - 1] == '\t'))
                        n--;
                    if (n >= sizeof model)
                        n = sizeof model - 1;
                    memcpy(model, p, n);
                    model[n] = '\0';
                    have_model = 1;
                }
            }
        }
        fclose(f);
    }
    printf("# cpu_model=%s\n", model);
    printf("# cpu_vendor=%s\n", vendor);
    printf("# cpu_logical=%d\n", logical);
    printf("# cpu_nproc=%ld\n", sysconf(_SC_NPROCESSORS_ONLN));
}

/*
 * SHA-256 known-answer test (FIPS 180): SHA-256("abc") =
 * ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
 * Refuses a build whose SHA-256 is wrong before any timing.
 */
static void kat_sha256(void)
{
    static const unsigned char abc[3] = {'a', 'b', 'c'};
    static const unsigned char want[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (c == NULL)
        die("kat ctx");
    if (EVP_DigestInit_ex(c, EVP_sha256(), NULL) != 1
        || EVP_DigestUpdate(c, abc, sizeof(abc)) != 1
        || EVP_DigestFinal_ex(c, md, &mdlen) != 1)
        die("kat digest");
    EVP_MD_CTX_free(c);
    if (mdlen != 32 || memcmp(md, want, 32) != 0)
        die("sha256 known-answer test");
}

/* ------------------------------------------------------------------ */
/* SHA-256 over 8 KiB (own context)                                    */
/* ------------------------------------------------------------------ */
static void bench_sha256(const unsigned char *data, long iters)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    long i, warm;
    double t0, t1;

    if (mctx == NULL)
        die("sha256 ctx");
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
    EVP_MD_CTX_free(mctx);
    report_op("sha256_8k", iters, t1 - t0);
}

/* ------------------------------------------------------------------ */
/* AES-256-GCM seal + open over 8 KiB                                  */
/* ------------------------------------------------------------------ */
static void bench_aesgcm(const unsigned char *key, const unsigned char *iv,
                         const unsigned char *data, long iters)
{
    unsigned char out[DATA_LEN + 32];
    unsigned char dec[DATA_LEN + 32];
    unsigned char tag[16];
    int len = 0, outl = 0, decl = 0, fin = 0;
    long i, warm;
    double t0, t1;
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();

    if (ectx == NULL || dctx == NULL)
        die("gcm ctx new");
    if (EVP_EncryptInit_ex(ectx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1)
        die("gcm enc init");
    if (EVP_DecryptInit_ex(dctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1)
        die("gcm dec init");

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
    EVP_CIPHER_CTX_free(ectx);
    EVP_CIPHER_CTX_free(dctx);
    report_op("aes256gcm_8k", iters, t1 - t0);
}

/*
 * One signature benchmark (sign then verify), with its OWN EVP_MD_CTX.
 * `is_rsa` selects the signature-length self-check: RSA-2048 must produce
 * EVP_PKEY_size() bytes (256); P-256 must be in [1,72].
 */
static void bench_sig(const char *sign_name, const char *verify_name,
                      EVP_PKEY *pkey, const unsigned char *msg, long iters,
                      int is_rsa)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();   /* never shared across keys */
    unsigned char *sig;
    size_t sigcap, siglen = 0;
    long i, warm;
    double t0, t1;
    int keytype;

    if (mctx == NULL)
        die("sig ctx");
    keytype = EVP_PKEY_id(pkey);
    sigcap = (size_t)PKEY_SIG_SIZE(pkey);
    if (sigcap == 0 || sigcap > 16384)
        die("sig cap");
    sig = malloc(sigcap);
    if (sig == NULL)
        die("sig malloc");

    warm = iters < 10 ? iters : iters / 10;
    for (i = 0; i < warm; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("sig warmup sign");
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("sig warmup verify");
    }

    /* Refuse a signature of the wrong size for the labelled algorithm. */
    if (is_rsa) {
        if (siglen != (size_t)PKEY_SIG_SIZE(pkey))
            die("rsa signature length self-check");
    } else {
        if (siglen == 0 || siglen > 72)
            die("ecdsa signature length self-check");
    }

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        siglen = sigcap;
        if (EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestSign(mctx, sig, &siglen, msg, MSG_LEN) != 1)
            die("sig sign");
    }
    t1 = now_ns();
    report_sig(sign_name, iters, t1 - t0, keytype, siglen);

    t0 = now_ns();
    for (i = 0; i < iters; i++) {
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
            || EVP_DigestVerify(mctx, sig, siglen, msg, MSG_LEN) != 1)
            die("sig verify");
    }
    t1 = now_ns();
    report_sig(verify_name, iters, t1 - t0, keytype, siglen);

    EVP_MD_CTX_free(mctx);
    free(sig);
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
    EVP_PKEY *ec = NULL, *rsa = NULL;
    Dl_info info;

    data = malloc(DATA_LEN);
    msg = malloc(MSG_LEN);
    if (data == NULL || msg == NULL)
        die("buffer malloc");
    memset(data, 0xA5, DATA_LEN);
    memset(msg, 0x5C, MSG_LEN);

    if (RAND_bytes(key, (int)sizeof(key)) != 1
        || RAND_bytes(iv, (int)sizeof(iv)) != 1)
        die("RAND_bytes");

    /* Pin to one CPU to reduce scheduling variance, and record which one. The
     * allowed cpuset is not guaranteed to contain CPU 0 (containers and CI
     * runners routinely restrict it), so pick the first allowed CPU from
     * sched_getaffinity rather than assuming CPU 0. If pinning is unavailable or
     * fails, say so honestly (`affinity=null`) instead of claiming a pin that
     * did not happen. */
    {
        cpu_set_t allowed, one;
        int aff_cpu = -1;

        if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0) {
            int c;
            for (c = 0; c < CPU_SETSIZE; c++) {
                if (CPU_ISSET(c, &allowed)) {
                    aff_cpu = c;
                    break;
                }
            }
        }
        if (aff_cpu >= 0) {
            CPU_ZERO(&one);
            CPU_SET(aff_cpu, &one);
            if (sched_setaffinity(0, sizeof(one), &one) == 0)
                printf("# affinity=cpu%d\n# affinity_cpu=%d\n", aff_cpu, aff_cpu);
            else
                printf("# affinity=null\n");
        } else {
            printf("# affinity=null\n");
        }
    }
    report_cpu_identity();
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();
    {
        int aes = __builtin_cpu_supports("aes") ? 1 : 0;
        int pclmul = __builtin_cpu_supports("pclmul") ? 1 : 0;
        int sha = __builtin_cpu_supports("sha") ? 1 : 0;
        int avx2 = __builtin_cpu_supports("avx2") ? 1 : 0;
        int bmi2 = __builtin_cpu_supports("bmi2") ? 1 : 0;
        int vaes = __builtin_cpu_supports("vaes") ? 1 : 0;
        int vpclmul = __builtin_cpu_supports("vpclmulqdq") ? 1 : 0;
        int avx512f = __builtin_cpu_supports("avx512f") ? 1 : 0;
        int avx512vl = __builtin_cpu_supports("avx512vl") ? 1 : 0;
        int avx512bw = __builtin_cpu_supports("avx512bw") ? 1 : 0;
        const char *cpu_class;

        /* cpu_class names the widest kernel family this host can apply. The
         * AES-GCM ratio is only comparable between hosts of the same class. */
        if (avx512f && vaes)
            cpu_class = "avx512-vaes";
        else if (vaes && avx2)
            cpu_class = "avx2-vaes";
        else if (aes)
            cpu_class = "aesni-baseline";
        else
            cpu_class = "generic";

        printf("# cpu_features aes=%d pclmulqdq=%d sha_ni=%d avx2=%d bmi2=%d "
               "vaes=%d vpclmulqdq=%d avx512f=%d avx512vl=%d avx512bw=%d\n",
               aes, pclmul, sha, avx2, bmi2, vaes, vpclmul, avx512f, avx512vl,
               avx512bw);
        printf("# cpu_class=%s\n", cpu_class);
    }
#endif

    /* Known-answer test before any measurement. */
    kat_sha256();

    /* Loaded-library identity: the DSO that actually provides the crypto. */
    if (dladdr((void *)&EVP_sha256, &info) != 0 && info.dli_fname != NULL) {
        char rp[4096];
        if (realpath(info.dli_fname, rp) != NULL)
            printf("# loaded=%s\n", rp);
        else
            printf("# loaded=%s\n", info.dli_fname);
    }

    printf("# microbench\n");
    printf("# openssl=%s\n", MICROBENCH_VERSION());

    /* Key generation is outside the timed region. */
    if ((ec = gen_ec_p256()) == NULL)
        die("P-256 keygen");
    if ((rsa = gen_rsa2048()) == NULL)
        die("RSA-2048 keygen");
    printf("# key ec id=%d size=%d bits=%d\n",
           EVP_PKEY_id(ec), EVP_PKEY_size(ec), EVP_PKEY_bits(ec));
    printf("# key rsa id=%d size=%d bits=%d\n",
           EVP_PKEY_id(rsa), EVP_PKEY_size(rsa), EVP_PKEY_bits(rsa));

    bench_sha256(data, sha_it);
    bench_aesgcm(key, iv, data, aes_it);
    bench_sig("ecdsa_p256_sign", "ecdsa_p256_verify", ec, msg, ecc_it, 0);
    bench_sig("rsa2048_sign", "rsa2048_verify", rsa, msg, rsa_it, 1);

    {
        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) == 0)
            printf("# rss_max_kb=%ld\n", (long)ru.ru_maxrss);
    }

    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    free(data);
    free(msg);
    return 0;
}
