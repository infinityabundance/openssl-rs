/*
 * bridge_free_only_shim.c — an LD_PRELOAD interposer for exactly one member of
 * the allocator triple.
 *
 * It defines `CRYPTO_free` (forwarding through RTLD_NEXT to the real definition)
 * and nothing else, so `dlsym(RTLD_DEFAULT, "CRYPTO_malloc")` and
 * `dlsym(RTLD_DEFAULT, "CRYPTO_realloc")` still answer the sibling's own
 * definitions while `dlsym(RTLD_DEFAULT, "CRYPTO_free")` answers this shim. That
 * is the partial-resolution condition: a per-symbol resolution could admit two
 * members and reject the third.
 *
 * Used only by bridge_partial_resolution_probe.c. Build:
 *   cc -shared -fPIC -o libbridge_free_only.so bridge_free_only_shim.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>

typedef void (*crypto_free_fn)(void *, const char *, int);

void CRYPTO_free(void *ptr, const char *file, int line)
{
    crypto_free_fn real = (crypto_free_fn)dlsym(RTLD_NEXT, "CRYPTO_free");
    if (real != NULL)
        real(ptr, file, line);
}
