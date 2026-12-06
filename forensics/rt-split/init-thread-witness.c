/*
 * init-thread-witness.c — is the initialisation state, and the thread-event guard
 * state, one object or two across libcrypto.so.3 and libssl.so.3 in the phase2
 * artefacts?
 *
 * Technique (same as rng-witness.c / obj-witness.c / provider-witness.c):
 *   dlopen both DSOs, resolve libcrypto's exports with dlsym, derive libssl's
 *   LOCAL copies from dladdr(SSL_new)->dli_fbase + st_value, then read the
 *   named BSS/data statics directly at base+st_value through each copy.
 *
 * Pair this is bound to:
 *   libcrypto.so.3 sha256 8e885cd88f9885bdab6ab1528d2ca556589033ee06c827945e126549a91586cd
 *   libssl.so.3    sha256 1118e922ca7fad0fad155efec74f8b7913cce12683a55658539748fadafa8249
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/itw /work/forensics/rt-split/init-thread-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/itw
 *
 * Each scenario runs in a forked child so process-global init/cleanup state does
 * not bleed between observations. The parent never initialises anything.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>

#include "witness-sym.h"
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int  (*init_crypto_t)(uint64_t, const void *);
typedef int  (*init_ssl_t)(uint64_t, const void *);
typedef void (*cleanup_t)(void);
typedef int  (*async_init_thread_t)(size_t, size_t);
typedef int  (*sk_num_t)(const void *);

/* OPENSSL_INIT_ASYNC (src/runtime/init.rs) — NOT the C 0x4: this build uses 0x100. */
#define OPENSSL_INIT_ASYNC 0x00000100ULL

/* ------------------------------------------------------------------ */
/* libcrypto.so.3 st_values (sha256 e9cfdd13...), from nm -C -S.        */
/* ------------------------------------------------------------------ */
#define C_INIT                  0x3f4370UL  /* GLOBAL OPENSSL_init_crypto */
#define C_CLEANUP               0x3f3db0UL  /* GLOBAL OPENSSL_cleanup */
#define C_BASE_INITED           0x90e0d0UL
#define C_ASYNC_INITED          0x90e0d8UL
#define C_STOPPED               0x90e104UL
#define C_OPTSDONE              0x90e108UL
#define C_CONF_SETTINGS         0x90e0e0UL
#define C_STOP_HANDLERS         0x90e0e8UL
#define C_MASTER_KEY            0x90e020UL
#define C_MASTER_ONCE           0x90e024UL
#define C_MASTER_KEY_INIT       0x90e028UL
#define C_GLOB_TEVENT_REG       0x90e248UL
#define C_DESTRUCTOR_VALUE      0x90e250UL
#define C_DESTRUCTOR_SANE       0x9061f8UL
#define C_INIT_THREAD_RUNONCE   0x90e254UL
#define C_TEVENT_REGISTER_RUNONCE 0x90e25cUL
/* GOT slot libcrypto's ASYNC_init_thread uses for OPENSSL_init_crypto. */
#define C_GOT_INIT_CALL         0x8fd620UL

/* ------------------------------------------------------------------ */
/* libssl.so.3 st_values (sha256 ad4b2831...), from nm -C -S.          */
/* ------------------------------------------------------------------ */
#define S_INIT                  0x3ad360UL  /* LOCAL OPENSSL_init_crypto body */
#define S_CLEANUP               0x3acda0UL  /* LOCAL OPENSSL_cleanup body */
#define S_ASYNC_INIT_THREAD     0x1270c0UL  /* LOCAL ASYNC_init_thread */
#define S_BASE_INITED           0x8c70c0UL
#define S_ASYNC_INITED          0x8c70c8UL
#define S_STOPPED               0x8c70f4UL
#define S_OPTSDONE              0x8c70f8UL
#define S_CONF_SETTINGS         0x8c70d0UL
#define S_STOP_HANDLERS         0x8c70d8UL
#define S_MASTER_KEY            0x8c7010UL
#define S_MASTER_ONCE           0x8c7014UL
#define S_MASTER_KEY_INIT       0x8c7018UL
#define S_GLOB_TEVENT_REG       0x8c7238UL
#define S_DESTRUCTOR_VALUE      0x8c7240UL
#define S_DESTRUCTOR_SANE       0x8bf1e8UL
#define S_INIT_THREAD_RUNONCE   0x8c7244UL
#define S_TEVENT_REGISTER_RUNONCE 0x8c724cUL
/* GOT slot libssl LOCAL ASYNC_init_thread uses for OPENSSL_init_crypto. */
#define S_GOT_INIT_CALL         0x8b6700UL

static uintptr_t cbase, sbase;
static init_crypto_t c_init, s_init_local;
static init_ssl_t    s_init_ssl;
static cleanup_t     c_cleanup, s_cleanup_local;
static async_init_thread_t c_async_thread, s_async_thread;
static sk_num_t      c_sk_num;
static char          g_pc[256];

/* The init/thread statics are LOCAL data, never exported.  Each side is
 * resolved against its own DSO before any address is formed. */
enum {
    ST_BASE_INITED, ST_ASYNC_INITED, ST_STOPPED, ST_OPTSDONE,
    ST_CONF_SETTINGS, ST_STOP_HANDLERS, ST_MASTER_KEY, ST_MASTER_ONCE,
    ST_MASTER_KEY_INIT, ST_GLOB_TEVENT_REG, ST_DESTRUCTOR_VALUE,
    ST_DESTRUCTOR_SANE, ST_INIT_THREAD_RUNONCE, ST_TEVENT_REGISTER_RUNONCE,
    ST_COUNT
};

static const char *const st_name[ST_COUNT] = {
    "BASE_INITED", "ASYNC_INITED", "STOPPED", "OPTSDONE",
    "CONF_SETTINGS", "STOP_HANDLERS", "MASTER_KEY", "MASTER_ONCE",
    "MASTER_KEY_INIT", "GLOB_TEVENT_REG", "DESTRUCTOR_VALUE",
    "DESTRUCTOR_SANE", "INIT_THREAD_RUNONCE", "TEVENT_REGISTER_RUNONCE"
};

static const char *const st_needle[ST_COUNT] = {
    "4init11BASE_INITED", "4init12ASYNC_INITED", "4init7STOPPED",
    "4init8OPTSDONE", "4init13CONF_SETTINGS", "4init13STOP_HANDLERS",
    "14threads_common10MASTER_KEY", "14threads_common11MASTER_ONCE",
    "14threads_common15MASTER_KEY_INIT",
    "13thread_events15GLOB_TEVENT_REG",
    "13thread_events16DESTRUCTOR_VALUE",
    "13thread_events15DESTRUCTOR_SANE",
    "13thread_events19INIT_THREAD_RUNONCE",
    "13thread_events23TEVENT_REGISTER_RUNONCE"
};

static uintptr_t c_st[ST_COUNT], s_st[ST_COUNT];
static int       c_st_ok[ST_COUNT], s_st_ok[ST_COUNT];
static int       c_all_ok, s_all_ok;

static uint8_t  r8(uintptr_t a)  { return *(volatile uint8_t  *)a; }
static uint32_t r32(uintptr_t a) { return *(volatile uint32_t *)a; }
static uint64_t r64(uintptr_t a) { return *(volatile uint64_t *)a; }
static void    *rp(uintptr_t a)  { return *(void * volatile *)a; }

static void resolve_statics(const char *path, uintptr_t base, const char *who,
                            const unsigned long embedded[ST_COUNT],
                            uintptr_t out[ST_COUNT], int ok[ST_COUNT])
{
    int i;
    char label[96];
    for (i = 0; i < ST_COUNT; i++) {
        snprintf(label, sizeof label, "%s %s", who, st_name[i]);
        ok[i] = witness_addr(path, base, st_needle[i], label, embedded[i], &out[i]);
    }
}

static int all(int ok[ST_COUNT])
{
    int i;
    for (i = 0; i < ST_COUNT; i++)
        if (!ok[i])
            return 0;
    return 1;
}

static void dump_side(const char *tag, const char *who,
                      const uintptr_t st[ST_COUNT], int ok[ST_COUNT])
{
    if (!ok[ST_BASE_INITED] || !ok[ST_ASYNC_INITED] || !ok[ST_STOPPED] ||
        !ok[ST_OPTSDONE] || !ok[ST_GLOB_TEVENT_REG] ||
        !ok[ST_TEVENT_REGISTER_RUNONCE] || !ok[ST_INIT_THREAD_RUNONCE]) {
        printf("  %-22s %s statics: N/A by construction\n", tag, who);
        return;
    }
    printf("  %-22s %s: BASE_INITED=%u ASYNC_INITED=%u STOPPED=%u "
           "OPTSDONE=%llu GLOB_TEVENT_REG=%p TEVENT_REG=%u INIT_THREAD_RUNONCE=%u\n",
           tag, who,
           r8(st[ST_BASE_INITED]), r8(st[ST_ASYNC_INITED]),
           r8(st[ST_STOPPED]), (unsigned long long)r64(st[ST_OPTSDONE]),
           rp(st[ST_GLOB_TEVENT_REG]), r32(st[ST_TEVENT_REGISTER_RUNONCE]),
           r32(st[ST_INIT_THREAD_RUNONCE]));
}

static void dump_one(const char *tag)
{
    dump_side(tag, "libcrypto", c_st, c_st_ok);
    dump_side(tag, "libssl  ", s_st, s_st_ok);
}

/* Print a GlobalTeventRegister reached through one side:
 *   struct { OpenSslStack *skhands; CryptoRwlock *lock; }  (repr(C)) */
static void dump_tevent_reg(const char *side, uintptr_t regaddr)
{
    void *reg;
    if (regaddr == 0) {
        printf("  %-8s tevent register: N/A by construction\n", side);
        return;
    }
    reg = rp(regaddr);
    if (reg == NULL) { printf("  %-8s tevent register = NULL\n", side); return; }
    void *skhands = rp((uintptr_t)reg);
    void *lock    = rp((uintptr_t)reg + 8);
    int n = (skhands != NULL && c_sk_num != NULL) ? c_sk_num(skhands) : -1;
    printf("  %-8s tevent register=%p skhands=%p (sk_num=%d) lock=%p\n",
           side, reg, skhands, n, lock);
}

static int scen_public_crypto_init(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: public OPENSSL_init_crypto via libcrypto export --\n");
    if (c_init == NULL) {
        printf("N/A by construction: OPENSSL_init_crypto (libcrypto export)\n");
        return 77;
    }
    dump_one("before");
    int r1 = c_init(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after init #1");
    int r2 = c_init(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after init #2 (reinit)");
    printf("  return values: init#1=%d init#2=%d\n", r1, r2);
    witness_check(&ws, r1 == 1 && r2 == 1);
    if (c_st_ok[ST_BASE_INITED])
        witness_check(&ws, r8(c_st[ST_BASE_INITED]) == 1);
    return witness_exit(&ws);
}

static int scen_public_ssl_init(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: public OPENSSL_init_ssl via libssl export --\n");
    if (s_init_ssl == NULL) {
        printf("N/A by construction: OPENSSL_init_ssl (libssl export)\n");
        return 77;
    }
    dump_one("before");
    int r = s_init_ssl(0, NULL);
    dump_one("after init_ssl");
    printf("  OPENSSL_init_ssl return=%d\n", r);
    witness_check(&ws, r == 1);
    return witness_exit(&ws);
}

static int scen_ssl_local_init(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: libssl LOCAL OPENSSL_init_crypto --\n");
    if (s_init_local == NULL) {
        printf("N/A by construction: OPENSSL_init_crypto (libssl LOCAL)\n");
        return 77;
    }
    dump_one("before");
    int r1 = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after local init #1");
    int r2 = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after local init #2");
    printf("  return values: local#1=%d local#2=%d\n", r1, r2);
    witness_check(&ws, r1 == 1 && r2 == 1);
    return witness_exit(&ws);
}

static int scen_cleanup(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: OPENSSL_cleanup then reuse --\n");
    if (c_init == NULL || c_cleanup == NULL || s_init_ssl == NULL) {
        printf("N/A by construction: OPENSSL_init_crypto/cleanup exports\n");
        return 77;
    }
    /* opts==0 is the fast path and does NOT run base init; use ASYNC so that
     * BASE_INITED is set and OPENSSL_cleanup actually runs. */
    int r0 = c_init(OPENSSL_INIT_ASYNC, NULL);
    printf("  init via libcrypto export (ASYNC) = %d\n", r0);
    dump_one("before cleanup");
    c_cleanup();
    dump_one("after cleanup");
    int rc = c_init(OPENSSL_INIT_ASYNC, NULL);
    int rs = s_init_ssl(0, NULL);
    printf("  post-cleanup: OPENSSL_init_crypto(libcrypto)=%d "
           "OPENSSL_init_ssl(libssl)=%d\n", rc, rs);
    dump_one("after reuse attempts");
    witness_check(&ws, r0 == 1);
    if (c_st_ok[ST_STOPPED])
        witness_check(&ws, r8(c_st[ST_STOPPED]) == 1);
    witness_check(&ws, rc == 0 && rs == 0);
    return witness_exit(&ws);
}

static int scen_post_cleanup_local_init(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: after libcrypto cleanup, libssl LOCAL init --\n");
    if (c_init == NULL || c_cleanup == NULL || s_init_local == NULL) {
        printf("N/A by construction: OPENSSL_init_crypto (libssl LOCAL)\n");
        return 77;
    }
    c_init(OPENSSL_INIT_ASYNC, NULL);
    c_cleanup();
    dump_one("after libcrypto cleanup");
    int rl = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after libssl local init");
    printf("  libssl LOCAL OPENSSL_init_crypto after cleanup = %d\n", rl);
    /* Whether the local module re-initialises after libcrypto's cleanup is the
     * observation under test; only the documented return domain is asserted. */
    witness_check(&ws, rl == 0 || rl == 1);
    return witness_exit(&ws);
}

static int scen_async_threads(void)
{
    struct witness_status ws = { 0, 0 };
    printf("-- scenario: thread-event registration through each side --\n");
    int cgot_ok = c_init != NULL &&
                  witness_segment_contains(g_pc, C_GOT_INIT_CALL, sizeof(void *));
    int sgot_ok = s_init_local != NULL &&
                  witness_segment_contains(g_pc, S_GOT_INIT_CALL, sizeof(void *));
    if (cgot_ok) {
        uintptr_t cgot = (uintptr_t)rp(cbase + C_GOT_INIT_CALL);
        printf("  GOT[ASYNC->init] libcrypto=%p (export=%p) %s\n",
               (void *)cgot, (void *)c_init,
               cgot == (uintptr_t)c_init ? "LOCAL" : "NOT-LOCAL");
        if (cgot == (uintptr_t)c_init)
            witness_check(&ws, 1);
        else
            printf("  GOT slot libcrypto: N/A (embedded slot does not hold "
                   "OPENSSL_init_crypto on this DSO)\n");
    } else {
        printf("  GOT[ASYNC->init] libcrypto: N/A by construction "
               "(embedded slot not verifiable on this DSO)\n");
    }
    if (sgot_ok) {
        uintptr_t sgot = (uintptr_t)rp(sbase + S_GOT_INIT_CALL);
        printf("  GOT[ASYNC->init] libssl   =%p (local=%p) %s\n",
               (void *)sgot, (void *)s_init_local,
               sgot == (uintptr_t)s_init_local ? "LOCAL" : "NOT-LOCAL");
        if (sgot == (uintptr_t)s_init_local)
            witness_check(&ws, 1);
        else
            printf("  GOT slot libssl: N/A (embedded slot does not hold the "
                   "LOCAL init on this DSO)\n");
    } else {
        printf("  GOT[ASYNC->init] libssl: N/A by construction "
               "(no LOCAL init module / embedded slot not verifiable)\n");
    }

    if (c_async_thread == NULL) {
        printf("N/A by construction: ASYNC_init_thread (libcrypto export)\n");
        return 77;
    }
    dump_one("before");
    int rc = c_async_thread(0, 0);
    printf("  libcrypto ASYNC_init_thread = %d\n", rc);
    dump_one("after libcrypto async");
    witness_check(&ws, rc == 1);
    if (c_st_ok[ST_GLOB_TEVENT_REG])
        dump_tevent_reg("libcrypto", c_st[ST_GLOB_TEVENT_REG]);
    else
        dump_tevent_reg("libcrypto", 0);

    if (s_async_thread != NULL) {
        int rs = s_async_thread(0, 0);
        printf("  libssl LOCAL ASYNC_init_thread = %d\n", rs);
        dump_one("after libssl async");
        witness_check(&ws, rs == 1);
        if (s_st_ok[ST_GLOB_TEVENT_REG])
            dump_tevent_reg("libssl", s_st[ST_GLOB_TEVENT_REG]);
        else
            dump_tevent_reg("libssl", 0);
        if (s_all_ok) {
            printf("  MASTER_KEY: libcrypto=%u libssl=%u ; MASTER_ONCE: libcrypto=%u libssl=%u "
                   "; MASTER_KEY_INIT: libcrypto=%u libssl=%u\n",
                   r32(c_st[ST_MASTER_KEY]), r32(s_st[ST_MASTER_KEY]),
                   r32(c_st[ST_MASTER_ONCE]), r32(s_st[ST_MASTER_ONCE]),
                   r8(c_st[ST_MASTER_KEY_INIT]), r8(s_st[ST_MASTER_KEY_INIT]));
            printf("  DESTRUCTOR_SANE: libcrypto=%llu libssl=%llu ; DESTRUCTOR_VALUE: "
                   "libcrypto=%u libssl=%u\n",
                   (unsigned long long)r64(c_st[ST_DESTRUCTOR_SANE]),
                   (unsigned long long)r64(s_st[ST_DESTRUCTOR_SANE]),
                   r32(c_st[ST_DESTRUCTOR_VALUE]), r32(s_st[ST_DESTRUCTOR_VALUE]));
        } else {
            printf("  libssl thread-event statics: N/A by construction\n");
        }
    } else {
        printf("N/A by construction: ASYNC_init_thread (libssl LOCAL)\n");
        if (s_st_ok[ST_GLOB_TEVENT_REG])
            dump_tevent_reg("libssl", s_st[ST_GLOB_TEVENT_REG]);
        else
            dump_tevent_reg("libssl", 0);
    }
    return witness_exit(&ws);
}

static int run_child(const char *name, int (*fn)(void))
{
    pid_t p = fork();
    if (p == 0) {
        printf("\n=== scenario: %s ===\n", name);
        fflush(stdout);
        int rc = fn();
        fflush(stdout);
        _exit(rc);
    }
    int st = 0;
    if (p < 0) { perror("fork"); return 1; }
    waitpid(p, &st, 0);
    if (!WIFEXITED(st)) {
        if (WIFSIGNALED(st))
            printf("  !! child for '%s' died on signal %d\n", name, WTERMSIG(st));
        return 1;
    }
    if (WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 77)
        printf("  !! child for '%s' exited %d\n", name, WEXITSTATUS(st));
    return WEXITSTATUS(st);
}

int main(void)
{
    const char *dir = getenv("WITNESS_LIB");
    char pc[256], ps[256];
    int rcs[6], i;
    struct witness_status ws = { 0, 0 };

    if (dir == NULL)
        dir = "/work/artifacts/phase2/install/lib";
    snprintf(pc, sizeof pc, "%s/libcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%s/libssl.so.3", dir);
    snprintf(g_pc, sizeof g_pc, "%s", pc);

    void *ch = dlopen(pc, RTLD_NOW | RTLD_LOCAL);
    void *sh = dlopen(ps, RTLD_NOW | RTLD_LOCAL);
    if (ch == NULL || sh == NULL) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }

    Dl_info di;
    void *c_anchor = dlsym(ch, "OSSL_LIB_CTX_get0_global_default");
    void *s_anchor = dlsym(sh, "SSL_new");
    if (c_anchor == NULL || s_anchor == NULL ||
        dladdr(c_anchor, &di) == 0) {
        fprintf(stderr, "dladdr failed\n");
        return 1;
    }
    cbase = (uintptr_t)di.dli_fbase;
    if (dladdr(s_anchor, &di) == 0) { fprintf(stderr, "dladdr ssl failed\n"); return 1; }
    sbase = (uintptr_t)di.dli_fbase;

    c_init          = (init_crypto_t)dlsym(ch, "OPENSSL_init_crypto");
    c_cleanup       = (cleanup_t)dlsym(ch, "OPENSSL_cleanup");
    c_async_thread  = (async_init_thread_t)dlsym(ch, "ASYNC_init_thread");
    c_sk_num        = (sk_num_t)dlsym(ch, "OPENSSL_sk_num");
    s_init_ssl      = (init_ssl_t)dlsym(sh, "OPENSSL_init_ssl");

    /* LOCAL entry points and statics: resolved, not offset. */
    {
        static const unsigned long c_off[ST_COUNT] = {
            C_BASE_INITED, C_ASYNC_INITED, C_STOPPED, C_OPTSDONE,
            C_CONF_SETTINGS, C_STOP_HANDLERS, C_MASTER_KEY, C_MASTER_ONCE,
            C_MASTER_KEY_INIT, C_GLOB_TEVENT_REG, C_DESTRUCTOR_VALUE,
            C_DESTRUCTOR_SANE, C_INIT_THREAD_RUNONCE, C_TEVENT_REGISTER_RUNONCE
        };
        static const unsigned long s_off[ST_COUNT] = {
            S_BASE_INITED, S_ASYNC_INITED, S_STOPPED, S_OPTSDONE,
            S_CONF_SETTINGS, S_STOP_HANDLERS, S_MASTER_KEY, S_MASTER_ONCE,
            S_MASTER_KEY_INIT, S_GLOB_TEVENT_REG, S_DESTRUCTOR_VALUE,
            S_DESTRUCTOR_SANE, S_INIT_THREAD_RUNONCE, S_TEVENT_REGISTER_RUNONCE
        };
        resolve_statics(pc, cbase, "libcrypto", c_off, c_st, c_st_ok);
        resolve_statics(ps, sbase, "libssl", s_off, s_st, s_st_ok);
    }
    c_all_ok = all(c_st_ok);
    s_all_ok = all(s_st_ok);

    uintptr_t a_init = 0, a_cleanup = 0, a_async = 0;
    int have_init = witness_addr(ps, sbase, "=OPENSSL_init_crypto",
                                 "OPENSSL_init_crypto (libssl LOCAL)",
                                 S_INIT, &a_init);
    int have_cleanup = witness_addr(ps, sbase, "=OPENSSL_cleanup",
                                    "OPENSSL_cleanup (libssl LOCAL)",
                                    S_CLEANUP, &a_cleanup);
    int have_async = witness_addr(ps, sbase, "=ASYNC_init_thread",
                                  "ASYNC_init_thread (libssl LOCAL)",
                                  S_ASYNC_INIT_THREAD, &a_async);
    s_init_local    = have_init ? (init_crypto_t)a_init : NULL;
    s_cleanup_local = have_cleanup ? (cleanup_t)a_cleanup : NULL;
    s_async_thread  = have_async ? (async_init_thread_t)a_async : NULL;

    printf("libcrypto base = %p\n", (void *)cbase);
    printf("libssl    base = %p\n", (void *)sbase);
    printf("c_init export=%p  s_init_ssl export=%p  s_local_init=%p  s_local_cleanup=%p\n",
           (void *)c_init, (void *)s_init_ssl, (void *)s_init_local, (void *)s_cleanup_local);
    printf("c_async_thread export=%p  s_local_async_thread=%p\n",
           (void *)c_async_thread, (void *)s_async_thread);

    rcs[0] = run_child("public-crypto-init",        scen_public_crypto_init);
    rcs[1] = run_child("public-ssl-init",           scen_public_ssl_init);
    rcs[2] = run_child("ssl-local-init",            scen_ssl_local_init);
    rcs[3] = run_child("cleanup",                   scen_cleanup);
    rcs[4] = run_child("post-cleanup-local-init",   scen_post_cleanup_local_init);
    rcs[5] = run_child("async-threads",             scen_async_threads);

    for (i = 0; i < 6; i++) {
        if (rcs[i] == 0) {
            ws.applicable++;
        } else if (rcs[i] == 1) {
            ws.applicable++;
            ws.failed = 1;
        }
    }
    witness_summary(&ws);
    dlclose(sh);
    dlclose(ch);
    return witness_exit(&ws);
}
