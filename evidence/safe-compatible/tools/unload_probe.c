/*
 * unload_probe.c — is unloading symmetric?
 *
 * Links libcrypto.so.3 only, dlopens libssl.so.3, raises an error through
 * libssl (which the shared queue must store with libssl's own file string),
 * then dlcloses libssl while the record is still queued and formats it.
 *
 * If libssl is unloaded (no DF_1_NODELETE), the queued record's file pointer
 * names unmapped storage and ERR_print_errors_fp reads it. The authority's
 * libssl carries DF_1_NODELETE, so the control must survive.
 *
 * Usage: unload_probe <libssl.so.3> <label>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef SSL_CTX *(*ctx_new_fn)(const SSL_METHOD *);
typedef const SSL_METHOD *(*method_fn)(void);
typedef int (*set_cipher_fn)(SSL_CTX *, const char *);
typedef int (*use_cert_fn)(SSL_CTX *, const char *, int);
typedef void (*ctx_free_fn)(SSL_CTX *);

static int libssl_is_mapped(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int found = 0;
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        if (strstr(line, "libssl.so") != NULL) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int main(int argc, char **argv)
{
    void *h;
    method_fn method;
    ctx_new_fn ctx_new;
    set_cipher_fn set_cipher;
    use_cert_fn use_cert;
    ctx_free_fn ctx_free;
    SSL_CTX *ctx;
    unsigned long e;
    int r;
    char buf[256];
    int verdict = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <libssl.so.3> [label]\n", argv[0]);
        return 2;
    }
    h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) {
        printf("UNLOAD: dlopen failed: %s\n", dlerror());
        return 2;
    }
    method = (method_fn)dlsym(h, "TLS_client_method");
    ctx_new = (ctx_new_fn)dlsym(h, "SSL_CTX_new");
    set_cipher = (set_cipher_fn)dlsym(h, "SSL_CTX_set_cipher_list");
    use_cert = (use_cert_fn)dlsym(h, "SSL_CTX_use_certificate_file");
    ctx_free = (ctx_free_fn)dlsym(h, "SSL_CTX_free");
    if (!method || !ctx_new || !set_cipher || !use_cert || !ctx_free) {
        printf("UNLOAD: dlsym failed\n");
        return 2;
    }
    ERR_clear_error();
    ctx = ctx_new(method());
    /* A real raise through libssl (set_cipher_list returns silently in the
     * candidate, so it leaves nothing to test): the junk certificate fails
     * to parse and the crate's raise_ssl queues two records. */
    r = (ctx && argc > 2) ? use_cert(ctx, argv[2], 1 /* SSL_FILETYPE_PEM */) : -1;
    e = ERR_peek_error();
    printf("UNLOAD: use_cert_file(junk)=%d peek=0x%lx reason=%s mapped_before=%d\n",
           r, e, e ? ERR_reason_error_string(e) : "(none)", libssl_is_mapped());
    if (e != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("UNLOAD: error_string_before=%s\n", buf);
    }
    if (ctx)
        ctx_free(ctx);
    printf("UNLOAD: dlclose -> %d\n", dlclose(h));
    printf("UNLOAD: mapped_after=%d\n", libssl_is_mapped());
    /* The record is still queued (peek is non-destructive). Formatting it
     * reads the slot's file/line, which names libssl's storage. */
    fflush(stdout);
    ERR_print_errors_fp(stdout);
    printf("UNLOAD: survived\n");
    verdict = 0;
    return verdict;
}
