/*
 * crypto-interposer.c — an LD_PRELOAD shim that interposes the allocator entry
 * points a consumer would realistically provide: CRYPTO_malloc, CRYPTO_free,
 * CRYPTO_realloc and OPENSSL_cleanse.
 *
 * Build (inside the court, no Rust build):
 *   gcc -shared -fPIC -O0 -g -o /tmp/crypto-shim.so crypto-interposer.c -ldl
 *
 * The shim forwards each entry to the real implementation obtained through
 * dlsym(RTLD_NEXT, ...), and records whether it was entered.  A consumer can
 * read the counters through shim_get_counts(), found with
 * dlsym(RTLD_DEFAULT, "shim_get_counts").  If RTLD_NEXT cannot see libcrypto
 * (it was loaded RTLD_LOCAL), the shim falls back to the already-loaded
 * libcrypto.so.3 handle so it never frees a block through the wrong table;
 * the rtl_next_missing counter records that this happened.
 *
 * This is a diagnostic instrument only.  It is not part of the crate.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void *(*crypto_malloc_fn)(size_t, const char *, int);
typedef void *(*crypto_realloc_fn)(void *, size_t, const char *, int);
typedef void  (*crypto_free_fn)(void *, const char *, int);
typedef void  (*openssl_cleanse_fn)(void *, size_t);

struct shim_counts {
    unsigned long long malloc_calls;
    unsigned long long realloc_calls;
    unsigned long long free_calls;
    unsigned long long cleanse_calls;
    unsigned long long rtl_next_missing;
};

/* Zero-initialised; single-threaded probes are assumed (counters use atomics). */
static struct shim_counts g_counts;
static int g_resolved;
static crypto_malloc_fn   g_real_malloc;
static crypto_realloc_fn  g_real_realloc;
static crypto_free_fn     g_real_free;
static openssl_cleanse_fn g_real_cleanse;

static void shim_log(const char *msg)
{
    ssize_t r = write(2, msg, strlen(msg));
    (void)r;
}

static void log_entry(const char *name)
{
    static unsigned g_budget = 24;
    if (g_budget == 0)
        return;
    g_budget--;
    shim_log("shim entered: ");
    shim_log(name);
    shim_log("\n");
}

static void resolve_once(void)
{
    if (g_resolved)
        return;
    g_resolved = 1; /* before dlsym, which must not re-enter this path */

    g_real_malloc  = (crypto_malloc_fn)dlsym(RTLD_NEXT, "CRYPTO_malloc");
    g_real_realloc = (crypto_realloc_fn)dlsym(RTLD_NEXT, "CRYPTO_realloc");
    g_real_free    = (crypto_free_fn)dlsym(RTLD_NEXT, "CRYPTO_free");
    g_real_cleanse = (openssl_cleanse_fn)dlsym(RTLD_NEXT, "OPENSSL_cleanse");

    if (g_real_malloc == NULL || g_real_realloc == NULL || g_real_free == NULL) {
        /* RTLD_LOCAL libcrypto is invisible to RTLD_NEXT; use its own handle. */
        __sync_fetch_and_add(&g_counts.rtl_next_missing, 1);
        void *h = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_NOLOAD);
        if (h != NULL) {
            if (g_real_malloc  == NULL) g_real_malloc  = (crypto_malloc_fn)dlsym(h, "CRYPTO_malloc");
            if (g_real_realloc == NULL) g_real_realloc = (crypto_realloc_fn)dlsym(h, "CRYPTO_realloc");
            if (g_real_free    == NULL) g_real_free    = (crypto_free_fn)dlsym(h, "CRYPTO_free");
            if (g_real_cleanse == NULL) g_real_cleanse = (openssl_cleanse_fn)dlsym(h, "OPENSSL_cleanse");
        }
    }
}

void *CRYPTO_malloc(size_t num, const char *file, int line)
{
    __sync_fetch_and_add(&g_counts.malloc_calls, 1);
    log_entry("CRYPTO_malloc");
    resolve_once();
    if (g_real_malloc != NULL)
        return g_real_malloc(num, file, line);
    return malloc(num);
}

void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line)
{
    __sync_fetch_and_add(&g_counts.realloc_calls, 1);
    log_entry("CRYPTO_realloc");
    resolve_once();
    if (g_real_realloc != NULL)
        return g_real_realloc(addr, num, file, line);
    return realloc(addr, num);
}

void CRYPTO_free(void *ptr, const char *file, int line)
{
    __sync_fetch_and_add(&g_counts.free_calls, 1);
    log_entry("CRYPTO_free");
    resolve_once();
    if (g_real_free != NULL) {
        g_real_free(ptr, file, line);
        return;
    }
    free(ptr);
}

void OPENSSL_cleanse(void *ptr, size_t len)
{
    __sync_fetch_and_add(&g_counts.cleanse_calls, 1);
    log_entry("OPENSSL_cleanse");
    resolve_once();
    if (g_real_cleanse != NULL) {
        g_real_cleanse(ptr, len);
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0)
        *p++ = 0;
}

/* Probe-facing accessors (exported; found via dlsym(RTLD_DEFAULT, ...)). */
void shim_get_counts(struct shim_counts *out)
{
    if (out != NULL)
        *out = g_counts;
}

const char *shim_identity(void)
{
    return "rt-split CRYPTO_* interposer v1";
}
