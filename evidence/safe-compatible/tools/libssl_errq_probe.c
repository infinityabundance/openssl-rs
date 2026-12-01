/*
 * libssl_errq_probe.c — reviewer checks for the frozen libssl pair.
 *
 * Linked exactly as curl links: `-lssl -lcrypto` with the prefix's rpath, so
 * both DSOs are loaded and the application's ERR_* calls resolve to libcrypto.
 * Question: when libssl fails and raises, does the application's
 * ERR_get_error() (libcrypto) observe it?
 *
 * Cases:
 *   MISSING_CTX   reviewer's example: SSL_CTX_use_certificate_file on a missing
 *                 path (context-loading API).
 *   MISSING_SSL   same failure through an SSL object.
 *   REVERSE       libcrypto raises (BIO_new_file), then two SSL calls, then read
 *                 from the application side (reverse direction).
 *   HANDSHAKE_ALERT  a fatal TLS alert received *inside* the handshake; the
 *                 record layer raises while processing it.
 *   HANDSHAKE_PAIR   two SSL objects over an in-memory BIO pair with disjoint
 *                 protocol versions; the handshake itself raises.
 *   HANDSHAKE_EARLY_CERT  a Certificate handshake message sent as the first
 *                 server message (documents the observed classification:
 *                 the authority raises "unexpected message", the candidate
 *                 returns WANT_READ with nothing raised).
 *   RAISE_POS     positive control: a raise libssl does perform (malformed PEM),
 *                 to show the reader can see libssl-origin records at all.
 *
 * Writes nothing; prints to stdout.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>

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

static void peek(const char *tag)
{
    unsigned long e = ERR_peek_error();
    printf("  peek[%s] 0x%lx lib=%d reason=%s\n", tag, e, e ? ERR_GET_LIB(e) : -1,
           e ? (ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(null)")
             : "(none)");
}

static void t_missing_ctx(const char *missing)
{
    SSL_CTX *ctx;
    int r;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    r = ctx ? SSL_CTX_use_certificate_file(ctx, missing, SSL_FILETYPE_PEM) : -1;
    printf("MISSING_CTX: use_certificate_file=%d ctx=%p\n", r, (void *)ctx);
    peek("missing_ctx");
    drain("missing_ctx_ssl");
    if (ctx)
        SSL_CTX_free(ctx);
}

static void t_missing_ssl(const char *missing)
{
    SSL_CTX *ctx;
    SSL *s;
    int r;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    s = ctx ? SSL_new(ctx) : NULL;
    r = s ? SSL_use_certificate_file(s, missing, SSL_FILETYPE_PEM) : -1;
    printf("MISSING_SSL: use_certificate_file=%d ssl=%p\n", r, (void *)s);
    peek("missing_ssl");
    drain("missing_ssl_ssl");
    SSL_free(s);
    if (ctx)
        SSL_CTX_free(ctx);
}

/* reverse: libcrypto raises, then successful SSL calls, then read. */
static void t_reverse(const char *missing)
{
    BIO *b;
    SSL_CTX *ctx;
    int r;

    ERR_clear_error();
    b = BIO_new_file(missing, "r"); /* libcrypto-side failure */
    ctx = SSL_CTX_new(TLS_client_method());
    r = ctx ? SSL_CTX_set_cipher_list(ctx, "DEFAULT") : -1; /* SSL call */
    printf("REVERSE: bio=%p ctx=%p set_cipher=%d\n", (void *)b, (void *)ctx, r);
    peek("reverse_after_ssl");
    drain("reverse_after_ssl");
    BIO_free(b);
    if (ctx)
        SSL_CTX_free(ctx);
}

/* Feed one complete record to a client SSL and drive the handshake.
 * Returns the final SSL_get_error value; caller drains. */
static int feed_client(const unsigned char *rec, int len, int *ret_out)
{
    SSL_CTX *ctx;
    SSL *s;
    BIO *rb, *wb;
    int i, ret = 0, err = 0;

    ctx = SSL_CTX_new(TLS_client_method());
    s = ctx ? SSL_new(ctx) : NULL;
    if (s == NULL) {
        if (ctx)
            SSL_CTX_free(ctx);
        *ret_out = -2;
        return -2;
    }
    rb = BIO_new(BIO_s_mem());
    wb = BIO_new(BIO_s_mem());
    BIO_write(rb, rec, len);
    SSL_set_bio(s, rb, wb); /* s owns both BIOs */
    SSL_set_connect_state(s);
    for (i = 0; i < 4; i++) {
        ret = SSL_connect(s);
        if (ret > 0)
            break;
        err = SSL_get_error(s, ret);
        if (err != SSL_ERROR_WANT_READ)
            break;
    }
    *ret_out = ret;
    SSL_free(s);
    SSL_CTX_free(ctx);
    return err;
}

/* Fatal alert (level 2, handshake_failure) received during the handshake. */
static void t_handshake_alert(void)
{
    unsigned char rec[] = {21, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28};
    int ret = 0, err;
    ERR_clear_error();
    err = feed_client(rec, sizeof rec, &ret);
    printf("HANDSHAKE_ALERT: SSL_connect=%d ssl_err=%d\n", ret, err);
    peek("handshake_alert");
    drain("handshake_alert_ssl");
}

/* A Certificate handshake message as the first server message. */
static void t_handshake_early_cert(void)
{
    /* type=handshake(22) ver=0x0303 len=5; HS type 11 (certificate), len 3 */
    unsigned char rec[] = {22, 0x03, 0x03, 0x00, 0x05, 0x0b, 0x00, 0x00, 0x03, 0x00};
    int ret = 0, err;
    ERR_clear_error();
    err = feed_client(rec, sizeof rec, &ret);
    printf("HANDSHAKE_EARLY_CERT: SSL_connect=%d ssl_err=%d\n", ret, err);
    peek("handshake_early_cert");
    drain("handshake_early_cert_ssl");
}

/* Two SSL objects over an in-memory BIO pair with disjoint protocol versions:
 * the handshake itself raises on both sides. */
static void t_handshake_pair(int cli_ver, int srv_ver)
{
    SSL_CTX *cc = SSL_CTX_new(TLS_method());
    SSL_CTX *sc = SSL_CTX_new(TLS_method());
    SSL *c, *sv;
    BIO *ba = NULL, *bb = NULL;
    int i, rc = 0, rs = 0, ec = 0, es = 0;

    SSL_CTX_set_min_proto_version(cc, cli_ver);
    SSL_CTX_set_max_proto_version(cc, cli_ver);
    SSL_CTX_set_min_proto_version(sc, srv_ver);
    SSL_CTX_set_max_proto_version(sc, srv_ver);
    SSL_CTX_set_security_level(cc, 0);
    SSL_CTX_set_security_level(sc, 0);

    BIO_new_bio_pair(&ba, 0, &bb, 0);
    c = SSL_new(cc);
    sv = SSL_new(sc);
    SSL_set_bio(c, ba, ba);  /* client owns ba (rbio == wbio: one ref) */
    SSL_set_bio(sv, bb, bb); /* server owns bb */
    SSL_set_connect_state(c);
    SSL_set_accept_state(sv);
    ERR_clear_error();
    for (i = 0; i < 12; i++) {
        rc = SSL_do_handshake(c);
        ec = rc > 0 ? 0 : SSL_get_error(c, rc);
        rs = SSL_do_handshake(sv);
        es = rs > 0 ? 0 : SSL_get_error(sv, rs);
        if ((rc > 0 || (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)) &&
            (rs > 0 || (es != SSL_ERROR_WANT_READ && es != SSL_ERROR_WANT_WRITE)))
            break;
    }
    printf("HANDSHAKE_PAIR: client ret=%d err=%d | server ret=%d err=%d\n",
           rc, ec, rs, es);
    printf("  client_min/max=%d/%d server_min/max=%d/%d\n", cli_ver, cli_ver,
           srv_ver, srv_ver);
    peek("handshake_pair");
    drain("handshake_pair_ssl");
    SSL_free(c);
    SSL_free(sv);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
}

/* positive control: a raise libssl does perform (malformed PEM). */
static void t_raise(const char *junk)
{
    SSL_CTX *ctx;
    int r;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    r = ctx ? SSL_CTX_use_certificate_file(ctx, junk, SSL_FILETYPE_PEM) : -1;
    printf("RAISE_POS: use=%d\n", r);
    peek("raise_pos");
    drain("raise_pos_ssl");
    if (ctx)
        SSL_CTX_free(ctx);
}

int main(int argc, char **argv)
{
    const char *missing = argc > 1 ? argv[1] : "/nonexistent/definitely-missing.pem";
    const char *junk = argc > 2 ? argv[2] : NULL;

    printf("BUILD: %s\n", OpenSSL_version(OPENSSL_VERSION));
    t_missing_ctx(missing);
    t_missing_ssl(missing);
    t_reverse(missing);
    t_handshake_alert();
    t_handshake_pair(TLS1_3_VERSION, TLS1_2_VERSION);
    t_handshake_early_cert();
    if (junk)
        t_raise(junk);
    return 0;
}
