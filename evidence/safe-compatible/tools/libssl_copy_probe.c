/*
 * libssl_copy_probe.c — measure the consumer-visible consequences of the
 * candidate libssl.so.3 carrying its own crypto implementation.
 *
 * Build once against the candidate prefix and once against the authority
 * prefix, exactly as curl links them (-lssl -lcrypto). Everything the program
 * calls that libssl does not export (ERR_*, CRYPTO_*, RAND_*, X509_*) binds to
 * libcrypto.so.3; everything libssl owns (SSL_*) binds to libssl.so.3.
 *
 * Modes:
 *   (none)     all in-process tests
 *   cleanup    OPENSSL_init_ssl twice, OPENSSL_cleanup, init again
 *
 * Read-only against the install; writes nothing. Exit status is 0 even when a
 * divergence is observed: the divergence is the output, not a failure.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>

/* ------------------------------------------------------------------ */
/* A pointer set used only to detect a free of a block the hook never  */
/* handed out. Plain malloc/free, never the OpenSSL seam, so it cannot */
/* recurse through the hook.                                           */
/* ------------------------------------------------------------------ */
#define TSIZE (1u << 17)
static void *tset[TSIZE];

static size_t thash(void *p)
{
    uintptr_t x = (uintptr_t)p >> 4;
    x *= 0x9E3779B97F4A7C15ULL;
    x ^= x >> 29;
    return (size_t)(x & (TSIZE - 1));
}

static void tadd(void *p)
{
    size_t i, first = (size_t)-1, n;
    if (p == NULL)
        return;
    i = thash(p);
    for (n = 0; n < TSIZE; n++) {
        void *e = tset[i];
        if (e == p)
            return;
        if (e == (void *)1) {
            if (first == (size_t)-1)
                first = i;
        } else if (e == NULL) {
            tset[first != (size_t)-1 ? first : i] = p;
            return;
        }
        i = (i + 1) & (TSIZE - 1);
    }
    if (first != (size_t)-1)
        tset[first] = p;
}

static int tdel(void *p)
{
    size_t i, n;
    if (p == NULL)
        return 1;
    i = thash(p);
    for (n = 0; n < TSIZE; n++) {
        void *e = tset[i];
        if (e == NULL)
            return 0;
        if (e == p) {
            tset[i] = (void *)1;
            return 1;
        }
        i = (i + 1) & (TSIZE - 1);
    }
    return 0;
}

static size_t hook_mallocs, hook_reallocs, hook_frees, foreign_frees;
static int hook_installed;

static void *h_malloc(size_t n, const char *f, int l)
{
    void *p;
    (void)f;
    (void)l;
    hook_mallocs++;
    p = malloc(n ? n : 1);
    tadd(p);
    return p;
}

static void *h_realloc(void *p, size_t n, const char *f, int l)
{
    void *q;
    (void)f;
    (void)l;
    hook_reallocs++;
    if (n == 0) {
        if (p != NULL) {
            tdel(p);
            free(p);
        }
        return NULL;
    }
    q = realloc(p, n);
    if (p != NULL)
        tdel(p);
    tadd(q);
    return q;
}

static void h_free(void *p, const char *f, int l)
{
    (void)f;
    (void)l;
    if (p == NULL)
        return;
    hook_frees++;
    if (!tdel(p))
        foreign_frees++;
    free(p);
}

static void install_hook(void)
{
    hook_installed = CRYPTO_set_mem_functions(h_malloc, h_realloc, h_free);
}

/* ------------------------------------------------------------------ */

static void drain(const char *tag)
{
    unsigned long e;
    int n = 0;
    while ((e = ERR_get_error()) != 0) {
        const char *r = ERR_reason_error_string(e);
        printf("  drain[%s %d] 0x%lx lib=%d reason=%s\n", tag, n++, e,
               ERR_GET_LIB(e), r ? r : "(null)");
    }
    if (n == 0)
        printf("  drain[%s] EMPTY\n", tag);
}

/* libssl raises, libcrypto's ERR_* reads. This is curl's direction. */
static void test_error(void)
{
    SSL_CTX *ctx;
    int r;
    unsigned long e;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        printf("ERRTEST: SSL_CTX_new failed\n");
        drain("ctxnew");
        return;
    }
    r = SSL_CTX_set_cipher_list(ctx, "THIS-IS-NOT-A-CIPHER");
    e = ERR_peek_error();
    printf("ERRTEST: set_cipher_list=%d peek=0x%lx lib=%d reason=%s\n",
           r, e, e ? ERR_GET_LIB(e) : -1,
           e ? (ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(null)")
             : "(none)");
    drain("ssl-raised");
    SSL_CTX_free(ctx);
}

/* libcrypto raises, libssl raises, one queue: do both records appear, in  */
/* order, through libcrypto's reader?                                    */
static void test_mixed(void)
{
    SSL_CTX *ctx;
    BIO *b;
    int r;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    b = BIO_new_file("/nonexistent/libssl-copy-probe.pem", "r");
    r = ctx ? SSL_CTX_set_cipher_list(ctx, "NOPE") : -1;
    printf("MIXED: bio_new_file=%p ssl_set_cipher=%d\n", (void *)b, r);
    drain("mixed");
    BIO_free(b);
    SSL_CTX_free(ctx);
}

/* Does an application's CRYPTO_set_mem_functions see libssl's own    */
/* allocations? On the authority it must.                             */
static void test_alloc(void)
{
    size_t m0, m1, m2;
    SSL_CTX *ctx;
    SSL *s;

    m0 = hook_mallocs;
    ctx = SSL_CTX_new(TLS_client_method());
    m1 = hook_mallocs;
    s = ctx ? SSL_new(ctx) : NULL;
    m2 = hook_mallocs;
    printf("ALLOC: installed=%d mallocs ctx_new=%zu ssl_new=%zu total=%zu "
           "reallocs=%zu frees=%zu foreign=%zu\n",
           hook_installed, m1 - m0, m2 - m1, hook_mallocs, hook_reallocs,
           hook_frees, foreign_frees);
    SSL_free(s);
    SSL_CTX_free(ctx);
}

/* An X509 parsed inside libssl, released through libcrypto's X509_free. */
/* The authority allocates it through libcrypto (same allocator table);   */
/* a self-contained libssl allocates it through its own table and the    */
/* free then crosses allocators.                                         */
static void test_x509(const char *cert)
{
    SSL_CTX *ctx;
    X509 *c;
    int u;
    size_t f0, ff0;

    if (cert == NULL) {
        printf("X509: no certificate path supplied; skipped\n");
        return;
    }
    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        printf("X509: SSL_CTX_new failed\n");
        return;
    }
    u = SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM);
    c = (u == 1) ? SSL_CTX_get0_certificate(ctx) : NULL;
    f0 = hook_frees;
    ff0 = foreign_frees;
    /* X509_up_ref/X509_free are libcrypto exports; the block was made in
     * libssl's certificate parse. Up-ref, drop libssl's reference, then let
     * libcrypto release the last one. */
    if (c != NULL)
        X509_up_ref(c);
    SSL_CTX_free(ctx);
    if (c != NULL)
        X509_free(c);
    printf("X509: use=%d cert=%p frees_during=%zu foreign_during=%zu "
           "foreign_total=%zu\n",
           u, (void *)c, hook_frees - f0, foreign_frees - ff0, foreign_frees);
}

/* A raise that really goes through the crate's error machinery: the
 * certificate parser fails, raise_ssl(ERR_R_PEM_LIB). Unlike the cipher-list
 * path this is not a silent return. */
static void test_raise(const char *junk)
{
    SSL_CTX *ctx;
    int u;
    unsigned long e;

    if (junk == NULL) {
        printf("RAISE: no junk path supplied; skipped\n");
        return;
    }
    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    u = ctx ? SSL_CTX_use_certificate_file(ctx, junk, SSL_FILETYPE_PEM) : -1;
    e = ERR_peek_error();
    printf("RAISE: use_certificate_file(junk)=%d peek=0x%lx lib=%d reason=%s\n",
           u, e, e ? ERR_GET_LIB(e) : -1,
           e ? (ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(null)")
             : "(none)");
    drain("ssl-raise");
    SSL_CTX_free(ctx);
}

static void test_rand(void)
{
    unsigned char a[32], b[32];
    int s0, r1, r2, s1;

    s0 = RAND_status();
    r1 = RAND_bytes(a, 32);
    r2 = RAND_bytes(b, 32);
    s1 = RAND_status();
    printf("RAND: status_before=%d bytes=%d,%d differ=%d status_after=%d\n",
           s0, r1, r2, memcmp(a, b, sizeof a) != 0, s1);
}

static void test_init(void)
{
    int a = OPENSSL_init_ssl(0, NULL);
    int b = OPENSSL_init_ssl(0, NULL);
    printf("INIT: init_ssl=%d,%d\n", a, b);
}

static int mode_cleanup(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int r;
    SSL_CTX_free(ctx);
    OPENSSL_cleanup();
    r = OPENSSL_init_ssl(0, NULL);
    printf("CLEANUP: init_ssl_after_cleanup=%d\n", r);
    return 0;
}

/* After OPENSSL_cleanup the authority refuses re-init and safe callers must
 * treat the library as dead. Does the candidate?
 */
static int mode_reinit(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *ctx2;
    int r;
    SSL_CTX_free(ctx);
    OPENSSL_cleanup();
    r = OPENSSL_init_ssl(0, NULL);
    printf("REINIT: init_ssl_after_cleanup=%d\n", r);
    ctx2 = SSL_CTX_new(TLS_client_method());
    printf("REINIT: SSL_CTX_new_after_cleanup=%p\n", (void *)ctx2);
    if (ctx2 != NULL)
        SSL_CTX_free(ctx2);
    printf("REINIT: survived\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "cleanup") == 0)
        return mode_cleanup();
    if (argc > 1 && strcmp(argv[1], "reinit") == 0)
        return mode_reinit();

    install_hook();
    printf("BUILD: %s\n", OpenSSL_version(OPENSSL_VERSION));
    test_error();
    test_mixed();
    test_raise(argc > 2 ? argv[2] : NULL);
    test_alloc();
    test_x509(argc > 1 ? argv[1] : NULL);
    test_rand();
    test_init();
    return 0;
}
