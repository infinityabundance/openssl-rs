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
 *   libcrypto.so.3 sha256 9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6
 *   libssl.so.3    sha256 6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921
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
#include <stdint.h>
#include <stdio.h>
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
/* libcrypto.so.3 st_values (sha256 9d0a1a6c...), from nm -C -S.        */
/* ------------------------------------------------------------------ */
#define C_INIT                  0x3bb100UL  /* GLOBAL OPENSSL_init_crypto */
#define C_CLEANUP               0x3ba980UL  /* GLOBAL OPENSSL_cleanup */
#define C_BASE_INITED           0x90b2fcUL
#define C_ASYNC_INITED          0x90b304UL
#define C_STOPPED               0x90b334UL
#define C_OPTSDONE              0x90b338UL
#define C_CONF_SETTINGS         0x90b310UL
#define C_STOP_HANDLERS         0x90b318UL
#define C_MASTER_KEY            0x90b640UL
#define C_MASTER_ONCE           0x90b644UL
#define C_MASTER_KEY_INIT       0x90b648UL
#define C_GLOB_TEVENT_REG       0x90b660UL
#define C_DESTRUCTOR_VALUE      0x90b668UL
#define C_DESTRUCTOR_SANE       0x907cf8UL
#define C_INIT_THREAD_RUNONCE   0x90b66cUL
#define C_TEVENT_REGISTER_RUNONCE 0x90b670UL
/* GOT slot libcrypto's ASYNC_init_thread uses for OPENSSL_init_crypto. */
#define C_GOT_INIT_CALL         0x8f9638UL

/* ------------------------------------------------------------------ */
/* libssl.so.3 st_values (sha256 6a307d42...), from nm -C -S.          */
/* ------------------------------------------------------------------ */
#define S_INIT                  0x3740f0UL  /* LOCAL OPENSSL_init_crypto body */
#define S_CLEANUP               0x373970UL  /* LOCAL OPENSSL_cleanup body */
#define S_ASYNC_INIT_THREAD     0x3f3e00UL  /* LOCAL ASYNC_init_thread */
#define S_BASE_INITED           0x8c42ecUL
#define S_ASYNC_INITED          0x8c42f4UL
#define S_STOPPED               0x8c4324UL
#define S_OPTSDONE              0x8c4328UL
#define S_CONF_SETTINGS         0x8c4300UL
#define S_STOP_HANDLERS         0x8c4308UL
#define S_MASTER_KEY            0x8c4630UL
#define S_MASTER_ONCE           0x8c4634UL
#define S_MASTER_KEY_INIT       0x8c4638UL
#define S_GLOB_TEVENT_REG       0x8c4650UL
#define S_DESTRUCTOR_VALUE      0x8c4658UL
#define S_DESTRUCTOR_SANE       0x8c0ce8UL
#define S_INIT_THREAD_RUNONCE   0x8c465cUL
#define S_TEVENT_REGISTER_RUNONCE 0x8c4660UL
/* GOT slot libssl LOCAL ASYNC_init_thread uses for OPENSSL_init_crypto. */
#define S_GOT_INIT_CALL         0x8b2710UL

static uintptr_t cbase, sbase;
static init_crypto_t c_init, s_init_local;
static init_ssl_t    s_init_ssl;
static cleanup_t     c_cleanup, s_cleanup_local;
static async_init_thread_t c_async_thread, s_async_thread;
static sk_num_t      c_sk_num;

static uint8_t  r8(uintptr_t a)  { return *(volatile uint8_t  *)a; }
static uint32_t r32(uintptr_t a) { return *(volatile uint32_t *)a; }
static uint64_t r64(uintptr_t a) { return *(volatile uint64_t *)a; }
static void    *rp(uintptr_t a)  { return *(void * volatile *)a; }

static void dump_one(const char *tag)
{
    printf("  %-22s libcrypto: BASE_INITED=%u ASYNC_INITED=%u STOPPED=%u "
           "OPTSDONE=%llu GLOB_TEVENT_REG=%p TEVENT_REG=%u INIT_THREAD_RUNONCE=%u\n",
           tag,
           r8(cbase + C_BASE_INITED), r8(cbase + C_ASYNC_INITED),
           r8(cbase + C_STOPPED), (unsigned long long)r64(cbase + C_OPTSDONE),
           rp(cbase + C_GLOB_TEVENT_REG), r32(cbase + C_TEVENT_REGISTER_RUNONCE),
           r32(cbase + C_INIT_THREAD_RUNONCE));
    printf("  %-22s libssl   : BASE_INITED=%u ASYNC_INITED=%u STOPPED=%u "
           "OPTSDONE=%llu GLOB_TEVENT_REG=%p TEVENT_REG=%u INIT_THREAD_RUNONCE=%u\n",
           tag,
           r8(sbase + S_BASE_INITED), r8(sbase + S_ASYNC_INITED),
           r8(sbase + S_STOPPED), (unsigned long long)r64(sbase + S_OPTSDONE),
           rp(sbase + S_GLOB_TEVENT_REG), r32(sbase + S_TEVENT_REGISTER_RUNONCE),
           r32(sbase + S_INIT_THREAD_RUNONCE));
}

/* Print a GlobalTeventRegister reached through one side:
 *   struct { OpenSslStack *skhands; CryptoRwlock *lock; }  (repr(C)) */
static void dump_tevent_reg(const char *side, uintptr_t regaddr)
{
    void *reg = rp(regaddr);
    if (reg == NULL) { printf("  %-8s tevent register = NULL\n", side); return; }
    void *skhands = rp((uintptr_t)reg);
    void *lock    = rp((uintptr_t)reg + 8);
    int n = (skhands != NULL && c_sk_num != NULL) ? c_sk_num(skhands) : -1;
    printf("  %-8s tevent register=%p skhands=%p (sk_num=%d) lock=%p\n",
           side, reg, skhands, n, lock);
}

static void scen_public_crypto_init(void)
{
    printf("-- scenario: public OPENSSL_init_crypto via libcrypto export --\n");
    dump_one("before");
    int r1 = c_init(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after init #1");
    int r2 = c_init(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after init #2 (reinit)");
    printf("  return values: init#1=%d init#2=%d\n", r1, r2);
}

static void scen_public_ssl_init(void)
{
    printf("-- scenario: public OPENSSL_init_ssl via libssl export --\n");
    dump_one("before");
    int r = s_init_ssl(0, NULL);
    dump_one("after init_ssl");
    printf("  OPENSSL_init_ssl return=%d\n", r);
}

static void scen_ssl_local_init(void)
{
    printf("-- scenario: libssl LOCAL OPENSSL_init_crypto (0x%lx) --\n",
           (unsigned long)S_INIT);
    dump_one("before");
    int r1 = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after local init #1");
    int r2 = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after local init #2");
    printf("  return values: local#1=%d local#2=%d\n", r1, r2);
}

static void scen_cleanup(void)
{
    printf("-- scenario: OPENSSL_cleanup then reuse --\n");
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
}

static void scen_post_cleanup_local_init(void)
{
    printf("-- scenario: after libcrypto cleanup, libssl LOCAL init --\n");
    c_init(OPENSSL_INIT_ASYNC, NULL);
    c_cleanup();
    dump_one("after libcrypto cleanup");
    int rl = s_init_local(OPENSSL_INIT_ASYNC, NULL);
    dump_one("after libssl local init");
    printf("  libssl LOCAL OPENSSL_init_crypto after cleanup = %d\n", rl);
}

static void scen_async_threads(void)
{
    printf("-- scenario: thread-event registration through each side --\n");
    uintptr_t cgot = (uintptr_t)rp(cbase + C_GOT_INIT_CALL);
    uintptr_t sgot = (uintptr_t)rp(sbase + S_GOT_INIT_CALL);
    printf("  GOT[ASYNC->init] libcrypto=%p (local C_INIT=%p) %s\n",
           (void *)cgot, (void *)(cbase + C_INIT),
           cgot == cbase + C_INIT ? "LOCAL" : "NOT-LOCAL");
    printf("  GOT[ASYNC->init] libssl   =%p (local S_INIT=%p) %s\n",
           (void *)sgot, (void *)(sbase + S_INIT),
           sgot == sbase + S_INIT ? "LOCAL" : "NOT-LOCAL");
    dump_one("before");
    int rc = c_async_thread(0, 0);
    printf("  libcrypto ASYNC_init_thread = %d\n", rc);
    dump_one("after libcrypto async");
    dump_tevent_reg("libcrypto", cbase + C_GLOB_TEVENT_REG);
    dump_tevent_reg("libssl",   sbase + S_GLOB_TEVENT_REG);

    int rs = s_async_thread(0, 0);
    printf("  libssl LOCAL ASYNC_init_thread = %d\n", rs);
    dump_one("after libssl async");
    dump_tevent_reg("libcrypto", cbase + C_GLOB_TEVENT_REG);
    dump_tevent_reg("libssl",   sbase + S_GLOB_TEVENT_REG);
    printf("  MASTER_KEY: libcrypto=%u libssl=%u ; MASTER_ONCE: libcrypto=%u libssl=%u "
           "; MASTER_KEY_INIT: libcrypto=%u libssl=%u\n",
           r32(cbase + C_MASTER_KEY), r32(sbase + S_MASTER_KEY),
           r32(cbase + C_MASTER_ONCE), r32(sbase + S_MASTER_ONCE),
           r8(cbase + C_MASTER_KEY_INIT), r8(sbase + S_MASTER_KEY_INIT));
    printf("  DESTRUCTOR_SANE: libcrypto=%llu libssl=%llu ; DESTRUCTOR_VALUE: "
           "libcrypto=%u libssl=%u\n",
           (unsigned long long)r64(cbase + C_DESTRUCTOR_SANE),
           (unsigned long long)r64(sbase + S_DESTRUCTOR_SANE),
           r32(cbase + C_DESTRUCTOR_VALUE), r32(sbase + S_DESTRUCTOR_VALUE));
}

static void run_child(const char *name, void (*fn)(void))
{
    pid_t p = fork();
    if (p == 0) {
        printf("\n=== scenario: %s ===\n", name);
        fflush(stdout);
        fn();
        fflush(stdout);
        _exit(0);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        if (WIFSIGNALED(st))
            printf("  !! child for '%s' died on signal %d\n", name, WTERMSIG(st));
        else
            printf("  !! child for '%s' exited %d\n", name, WEXITSTATUS(st));
    }
}

int main(void)
{
    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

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
    s_init_local    = (init_crypto_t)(sbase + S_INIT);
    s_cleanup_local = (cleanup_t)(sbase + S_CLEANUP);
    s_async_thread  = (async_init_thread_t)(sbase + S_ASYNC_INIT_THREAD);

    printf("libcrypto base = %p\n", (void *)cbase);
    printf("libssl    base = %p\n", (void *)sbase);
    printf("c_init export=%p  s_init_ssl export=%p  s_local_init=%p  s_local_cleanup=%p\n",
           (void *)c_init, (void *)s_init_ssl, (void *)s_init_local, (void *)s_cleanup_local);
    printf("c_async_thread export=%p  s_local_async_thread=%p\n",
           (void *)c_async_thread, (void *)s_async_thread);

    run_child("public-crypto-init",        scen_public_crypto_init);
    run_child("public-ssl-init",           scen_public_ssl_init);
    run_child("ssl-local-init",            scen_ssl_local_init);
    run_child("cleanup",                   scen_cleanup);
    run_child("post-cleanup-local-init",   scen_post_cleanup_local_init);
    run_child("async-threads",             scen_async_threads);

    return 0;
}
