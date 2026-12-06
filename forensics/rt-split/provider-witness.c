/*
 * provider-witness.c -- is the provider store emitted in both DSOs *effectively*
 * one object or two at runtime?  Companion to RNG-WITNESS.md and OBJ-WITNESS.md.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/provw /work/forensics/rt-split/provider-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
 *   OPENSSL_MODULES=/work/artifacts/phase2/install/lib/ossl-modules /tmp/provw
 *
 * The artefacts are used as-is.  Digests (sha256):
 *   libcrypto.so.3 9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6
 *   libssl.so.3    6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921
 *
 * libssl.so.3 does NOT export the OSSL_PROVIDER_* family: readelf -sW shows it
 * LOCAL, so dlsym(ssl_handle, ...) falls through the NEEDED libcrypto.so.3 and
 * returns libcrypto's GLOBAL copy.  libssl's LOCAL copies are reached at
 * dladdr(SSL_new)->dli_fbase + st_value.  Offsets below are bound to the
 * digests above and must be re-read for any other pair.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void *(*libctx_default_t)(void);
typedef void *(*get_store_t)(void *libctx);
typedef int   (*provider_available_t)(void *libctx, const char *name);
typedef void *(*provider_load_t)(void *libctx, const char *name);
typedef int   (*provider_unload_t)(void *prov);

/* libcrypto LOCAL st_value (readelf -sW), sha256 9d0a1a6c... */
#define C_OFF_GET_PROVIDER_STORE 0x3cf730UL

/* libssl LOCAL st_value (readelf -sW), sha256 6a307d42... */
#define S_OFF_LIBCTX_DEFAULT     0x2c1c10UL
#define S_OFF_AVAILABLE          0x379e90UL
#define S_OFF_LOAD               0x37a6f0UL
#define S_OFF_UNLOAD             0x37ad50UL
#define S_OFF_GET_PROVIDER_STORE 0x388720UL

static void *must_dlopen(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL)
        fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
    return h;
}

static void *must_dlsym(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p == NULL)
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
    return p;
}

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    (void)sz; (void)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0')
        printf("LOADED: %s\n", info->dlpi_name);
    return 0;
}

static void show(const char *what, const char *btxt, const char *stxt)
{
    printf("  %-14s %s %s\n", what,
           strcmp(btxt, stxt) == 0 ? "EQUAL " : "DIFFER", btxt);
}

int main(void)
{
    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

    void *ch = must_dlopen(pc);
    void *sh = must_dlopen(ps);
    if (ch == NULL || sh == NULL)
        return 1;
    printf("handle libcrypto = %p\n", ch);
    printf("handle libssl   = %p\n", sh);
    printf("-- objects the loader actually mapped --\n");
    dl_iterate_phdr(phdr_cb, NULL);

    /* libcrypto: exported GLOBAL symbols. */
    libctx_default_t     c_default = (libctx_default_t)must_dlsym(ch, "OSSL_LIB_CTX_get0_global_default");
    provider_available_t c_avail   = (provider_available_t)must_dlsym(ch, "OSSL_PROVIDER_available");
    provider_load_t      c_load    = (provider_load_t)must_dlsym(ch, "OSSL_PROVIDER_load");
    provider_unload_t    c_unload  = (provider_unload_t)must_dlsym(ch, "OSSL_PROVIDER_unload");

    /* dlsym on libssl falls through its NEEDED libcrypto for these names;
     * prove it returns libcrypto's address rather than libssl's local copy. */
    void *avail_via_s = dlsym(sh, "OSSL_PROVIDER_available");
    void *load_via_s  = dlsym(sh, "OSSL_PROVIDER_load");
    printf("dlsym(libcrypto,\"OSSL_PROVIDER_available\") = %p\n", (void *)c_avail);
    printf("dlsym(libssl,   \"OSSL_PROVIDER_available\") = %p\n", avail_via_s);
    printf("dlsym(libcrypto,\"OSSL_PROVIDER_load\")      = %p\n", (void *)c_load);
    printf("dlsym(libssl,   \"OSSL_PROVIDER_load\")      = %p\n", load_via_s);

    /* Derive mapping bases. */
    Dl_info ci, si;
    if (dladdr((void *)c_avail, &ci) == 0 || dladdr((void *)must_dlsym(sh, "SSL_new"), &si) == 0) {
        fprintf(stderr, "dladdr failed\n");
        return 1;
    }
    uintptr_t cbase = (uintptr_t)ci.dli_fbase;
    uintptr_t sbase = (uintptr_t)si.dli_fbase;
    printf("libcrypto base = %p (%s)\n", (void *)cbase, ci.dli_fname);
    printf("libssl   base = %p (%s)\n", (void *)sbase, si.dli_fname);

    /* libcrypto LOCAL provider store accessor. */
    get_store_t c_store = (get_store_t)(cbase + C_OFF_GET_PROVIDER_STORE);

    /* libssl LOCAL copies. */
    libctx_default_t     s_default = (libctx_default_t)(sbase + S_OFF_LIBCTX_DEFAULT);
    provider_available_t s_avail   = (provider_available_t)(sbase + S_OFF_AVAILABLE);
    provider_load_t      s_load    = (provider_load_t)(sbase + S_OFF_LOAD);
    provider_unload_t    s_unload  = (provider_unload_t)(sbase + S_OFF_UNLOAD);
    get_store_t          s_store   = (get_store_t)(sbase + S_OFF_GET_PROVIDER_STORE);

    printf("LOCAL get_provider_store: libcrypto %p (st_value 0x%lx), "
           "libssl %p (st_value 0x%lx)\n",
           (void *)c_store, C_OFF_GET_PROVIDER_STORE,
           (void *)s_store, S_OFF_GET_PROVIDER_STORE);
    printf("LOCAL OSSL_PROVIDER_available libssl = %p (st_value 0x%lx)\n",
           (void *)s_avail, S_OFF_AVAILABLE);
    printf("LOCAL OSSL_PROVIDER_load      libssl = %p (st_value 0x%lx)\n",
           (void *)s_load, S_OFF_LOAD);
    printf("LOCAL OSSL_PROVIDER_unload    libssl = %p (st_value 0x%lx)\n",
           (void *)s_unload, S_OFF_UNLOAD);
    printf("LOCAL OSSL_LIB_CTX_get0_global_default libssl = %p (st_value 0x%lx)\n",
           (void *)s_default, S_OFF_LIBCTX_DEFAULT);

    /* (a) default libctx and provider store identity. */
    void *cd = c_default();
    void *sd = s_default();
    printf("-- (a) default libctx --\n");
    printf("OSSL_LIB_CTX_get0_global_default via libcrypto    = %p\n", cd);
    printf("OSSL_LIB_CTX_get0_global_default via libssl LOCAL = %p\n", sd);
    printf("  default ctx %s\n", cd == sd ? "EQUAL" : "DIFFER");

    void *cs = c_store(cd);
    void *ss = s_store(sd);
    void *cs_null = c_store(NULL);
    void *ss_null = s_store(NULL);
    printf("-- (a) provider store accessor --\n");
    printf("get_provider_store(default) via libcrypto    = %p\n", cs);
    printf("get_provider_store(default) via libssl LOCAL = %p\n", ss);
    printf("  provider store(default) %s\n", cs == ss ? "EQUAL" : "DIFFER");
    printf("get_provider_store(NULL) via libcrypto       = %p\n", cs_null);
    printf("get_provider_store(NULL) via libssl LOCAL    = %p\n", ss_null);
    printf("  provider store(NULL) %s\n", cs_null == ss_null ? "EQUAL" : "DIFFER");

    /* (b) load through libcrypto, observe through libssl LOCAL. */
    printf("-- (b) load visibility (legacy provider) --\n");
    int ca0 = c_avail(NULL, "legacy");
    int sa0 = s_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (before) = %d\n", ca0);
    printf("available(legacy) via libssl LOCAL (before) = %d\n", sa0);

    void *pcp = c_load(NULL, "legacy");
    printf("load(legacy) via libcrypto = %p\n", pcp);
    int ca1 = c_avail(NULL, "legacy");
    int sa1 = s_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (after load) = %d\n", ca1);
    printf("available(legacy) via libssl LOCAL (after load) = %d\n", sa1);

    /* Second load through libssl LOCAL: same OSSL_PROVIDER object if shared. */
    void *psp = s_load(NULL, "legacy");
    printf("load(legacy) via libssl LOCAL = %p (%s the libcrypto handle)\n",
           psp, psp == pcp ? "SAME as" : "DIFFERENT from");

    if (psp != NULL)
        s_unload(psp);
    if (pcp != NULL)
        c_unload(pcp);
    int ca2 = c_avail(NULL, "legacy");
    int sa2 = s_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (after unload) = %d\n", ca2);
    printf("available(legacy) via libssl LOCAL (after unload) = %d\n", sa2);

    /* Reverse direction: load through libssl LOCAL, check through libcrypto. */
    void *ps2 = s_load(NULL, "legacy");
    printf("load(legacy) via libssl LOCAL only = %p\n", ps2);
    int ca3 = c_avail(NULL, "legacy");
    int sa3 = s_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (after ssl load) = %d\n", ca3);
    printf("available(legacy) via libssl LOCAL (after ssl load) = %d\n", sa3);
    if (ps2 != NULL)
        s_unload(ps2);

    printf("-- verdict inputs --\n");
    printf("default_ctx_equal=%d store_equal=%d store_null_equal=%d\n",
           cd == sd, cs == ss, cs_null == ss_null);
    printf("seed_before=%d/%d after_crypto_load=%d/%d after_unload=%d/%d "
           "after_ssl_load=%d/%d\n", ca0, sa0, ca1, sa1, ca2, sa2, ca3, sa3);
    printf("second_load_same_object=%d\n", psp == pcp);

    if (cd == sd && cs == ss && psp == pcp && sa1 == 1 && sa2 == 0 && ca3 == 1)
        printf("VERDICT: shared -- one provider store across libcrypto and "
               "libssl via the dso_shared default-libctx bridge\n");
    else if (cd == sd && cs != ss)
        printf("VERDICT: split -- separate provider stores despite a shared "
               "default libctx\n");
    else
        printf("VERDICT: conditional/indeterminate\n");

    dlclose(sh);
    dlclose(ch);
    return 0;
}
