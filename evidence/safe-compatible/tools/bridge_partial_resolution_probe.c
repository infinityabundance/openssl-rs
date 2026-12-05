/*
 * bridge_partial_resolution_probe.c — witnesses the allocator-triple ownership
 * hazard, and its fix, against the cross-DSO allocator bridge.
 *
 * The bridge admits `CRYPTO_malloc`/`CRYPTO_realloc`/`CRYPTO_free` only when each
 * name resolves to the *sibling* artifact's own definition. If the three resolve
 * independently, an interposer that captures only one of them (here:
 * `CRYPTO_free`, via libbridge_free_only.so) can leave `malloc` resolved to the
 * sibling while `free` falls back locally. Then a block is allocated by one table
 * and freed by another — the exact defect the bridge exists to prevent.
 *
 * The probe installs a *private-arena* allocator through `CRYPTO_set_mem_functions`:
 * every block is a private `mmap` region, tracked in a registry. Two witnesses:
 *
 *   - a pointer freed through the hook that the hook never allocated is recorded
 *     as a foreign free and aborts;
 *   - a block the hook allocated but that some other table frees is `free()`ed on
 *     an `mmap` address, which glibc rejects (`free(): invalid pointer`) and
 *     aborts on.
 *
 * The hook records every block it hands out, so either direction of a cross-table
 * release is a hard failure, not a silent one.
 *
 * With the fixed bridge the triple is all-or-nothing: the free-only interposer
 * forces the *whole* triple local, so libssl allocates and frees with one table
 * and no invalid free occurs (the private arena is simply not used for those
 * blocks). `--canary` deliberately frees an arena block with libc `free`; it MUST
 * abort, which is the negative control proving the instrument fires (§16).
 *
 * Build against a prefix (-lssl -lcrypto, rpath). A normal run exits 0 when no
 * block crossed tables.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define PAGE 4096UL
#define HDR 32UL

/* Registry of live arena blocks (libc realloc/free, never the CRYPTO table). */
static void **reg;
static size_t reg_len;
static size_t reg_cap;

static unsigned long hook_allocs;
static unsigned long hook_frees;
static unsigned long hook_foreign_frees;

static int reg_add(void *p)
{
    if (reg_len == reg_cap) {
        size_t nc = reg_cap == 0 ? 1024 : reg_cap * 2;
        void **nr = realloc(reg, nc * sizeof(void *));
        if (nr == NULL)
            return 0;
        reg = nr;
        reg_cap = nc;
    }
    reg[reg_len++] = p;
    return 1;
}

static int reg_take(void *p)
{
    for (size_t i = 0; i < reg_len; i++) {
        if (reg[i] == p) {
            reg[i] = reg[--reg_len];
            return 1;
        }
    }
    return 0;
}

static void *arena_alloc(size_t n)
{
    size_t need = n + HDR;
    size_t pg = (need + PAGE - 1) & ~(PAGE - 1);
    unsigned char *base = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return NULL;
    ((size_t *)base)[0] = pg;
    return base + HDR;
}

static void arena_free(void *p)
{
    unsigned char *base = (unsigned char *)p - HDR;
    size_t pg = ((size_t *)base)[0];
    munmap(base, pg);
}

static void *hook_malloc(size_t n, const char *f, int l)
{
    (void)f;
    (void)l;
    void *p = arena_alloc(n);
    if (p == NULL)
        return NULL;
    if (!reg_add(p)) {
        arena_free(p);
        return NULL;
    }
    hook_allocs++;
    return p;
}

static void hook_free(void *p, const char *f, int l)
{
    (void)f;
    (void)l;
    if (p == NULL)
        return;
    if (!reg_take(p)) {
        hook_foreign_frees++;
        fprintf(stderr,
                "PROBE: INVALID FREE — this table was asked to release a block it "
                "never allocated (cross-table release)\n");
        abort();
    }
    hook_frees++;
    arena_free(p);
}

static void *hook_realloc(void *p, size_t n, const char *f, int l)
{
    (void)f;
    (void)l;
    if (p == NULL)
        return hook_malloc(n, f, l);
    if (!reg_take(p)) {
        hook_foreign_frees++;
        fprintf(stderr, "PROBE: INVALID REALLOC — block not owned by this table\n");
        abort();
    }
    arena_free(p);
    hook_frees++;
    return hook_malloc(n, f, l);
}

int main(int argc, char **argv)
{
    if (!CRYPTO_set_mem_functions(hook_malloc, hook_realloc, hook_free)) {
        fprintf(stderr, "PROBE: could not install the arena allocator\n");
        return 2;
    }

    if (argc > 1 && strcmp(argv[1], "--canary") == 0) {
        /* Negative control: an arena block freed by libc MUST abort. */
        void *p = CRYPTO_malloc(64, __FILE__, __LINE__);
        if (p == NULL)
            return 2;
        fprintf(stderr, "PROBE(canary): freeing an arena block with libc free ...\n");
        free(p); /* wrong table: must be an invalid free */
        fprintf(stderr, "PROBE(canary): NO ABORT — the instrument did not fire\n");
        return 1;
    }

    /* Drive libssl's own allocation funnel (the bridge), then release it. */
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        fprintf(stderr, "PROBE: SSL_CTX_new failed; the probe did not exercise the bridge\n");
        return 3;
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl != NULL)
        SSL_free(ssl);
    SSL_CTX_free(ctx);
    ERR_clear_error();

    fprintf(stderr,
            "PROBE: hook_allocs=%lu hook_frees=%lu hook_foreign_frees=%lu\n",
            hook_allocs, hook_frees, hook_foreign_frees);
    return hook_foreign_frees == 0 ? 0 : 1;
}
