/*
 * bridge_interpose_shim.c — an LD_PRELOAD interposer for the allocator symbols
 * the cross-DSO bridge resolves with dlsym(RTLD_DEFAULT, ...).
 *
 * It is the third-party case the bridge's `foreign_symbol` cannot distinguish
 * from libcrypto: it defines CRYPTO_malloc/realloc/free and forwards through
 * RTLD_NEXT to the real definition, i.e. a wrapping/observing allocator.
 *
 * A wrapping interposer is legal for the authority: libcrypto's own
 * `CRYPTO_malloc` checks `malloc_impl != CRYPTO_malloc` and, with the default
 * table, calls libc's malloc directly, so forwarding into it does not re-enter
 * the interposer.
 *
 * The candidate's `malloc_request` instead re-runs dlsym(RTLD_DEFAULT,
 * "CRYPTO_malloc") on every allocation; with this shim installed that lookup
 * answers the shim, which forwards to libcrypto, whose funnel looks it up
 * again. `depth` detects that cycle. On detection it falls back to libc's
 * malloc so the experiment unwinds instead of exhausting the stack; the
 * `recursed` counter is the witness.
 *
 * Build with: cc -shared -fPIC -ldl -o libbridge_shim.so bridge_interpose_shim.c
 * Run with:   LD_PRELOAD=/path/libbridge_shim.so <probe>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

typedef void *(*crypto_malloc_fn)(size_t, const char *, int);
typedef void *(*crypto_realloc_fn)(void *, size_t, const char *, int);
typedef void (*crypto_free_fn)(void *, const char *, int);

static __thread int depth;

static int calls;
static int frees;
static int recursed;

static crypto_malloc_fn get_malloc(void)
{
    return (crypto_malloc_fn)dlsym(RTLD_NEXT, "CRYPTO_malloc");
}

static crypto_realloc_fn get_realloc(void)
{
    return (crypto_realloc_fn)dlsym(RTLD_NEXT, "CRYPTO_realloc");
}

static crypto_free_fn get_free(void)
{
    return (crypto_free_fn)dlsym(RTLD_NEXT, "CRYPTO_free");
}

void *CRYPTO_malloc(size_t num, const char *file, int line)
{
    crypto_malloc_fn real;
    void *p;

    calls++;
    if (depth) {
        recursed = 1;
        return malloc(num); /* break the cycle; libc, never CRYPTO_malloc */
    }
    depth = 1;
    real = get_malloc();
    p = real != NULL ? real(num, file, line) : malloc(num);
    depth = 0;
    return p;
}

void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line)
{
    crypto_realloc_fn real;
    void *p;

    if (depth) {
        recursed = 1;
        return realloc(addr, num);
    }
    depth = 1;
    real = get_realloc();
    p = real != NULL ? real(addr, num, file, line) : realloc(addr, num);
    depth = 0;
    return p;
}

void CRYPTO_free(void *ptr, const char *file, int line)
{
    crypto_free_fn real;

    frees++;
    if (depth) {
        recursed = 1;
        return;
    }
    depth = 1;
    real = get_free();
    if (real != NULL)
        real(ptr, file, line);
    else
        free(ptr);
    depth = 0;
}

__attribute__((destructor)) static void bridge_shim_report(void)
{
    fprintf(stderr, "BRIDGE_SHIM calls=%d frees=%d recursed=%d\n",
            calls, frees, recursed);
}
