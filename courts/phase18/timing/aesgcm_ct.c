/*
 * FRC-3 ctgrind harness: AES-256-GCM encryption through the shipped DSO.
 *
 * Technique — the project's ctgrind (stock Valgrind plus client requests, per
 * courts/phase18/timing/README.md; the legacy patched fork is not used): build a
 * fixed 256-bit key, a fixed 96-bit IV and a fixed 256-byte plaintext, then
 * mark the key undefined with VALGRIND_MAKE_MEM_UNDEFINED and run the EVP
 * AES-256-GCM encryption (key schedule expansion, GHASH and the CTR bulk).  Any
 * branch or address that depends on the key — including a data-dependent S-box
 * or T-table access in the portable AES arm — is reported by memcheck as
 * "Conditional jump or move depends on uninitialised value(s)" or "Use of
 * uninitialised value".  The plaintext and IV are public here; only the key is
 * the secret, and only the key is tainted.
 *
 * Fallback mode — the dispatch in src/aes.rs selects the fused VAES kernel, the
 * four-way AES-NI kernel, or the per-block portable arm from
 * `crate::runtime::cpu`'s capability model, which honours `OPENSSL_ia32cap`
 * (src/runtime/cpu.rs).  `gcm-portable` requires that the environment has
 * already cleared the AES-NI bit (logical vector 0, bit 57 — CPUID.(EAX=1).ECX
 * bit 25) AND that the shipped library's own AES-NI predicate is actually off.
 * The literal alone is not proof: the driver asks the same DSO through
 * `EVP_aes_128_cbc_hmac_sha1()`, which this crate answers NULL from exactly
 * when `has_aes()` is false (the predicate `AES_encrypt` and the GCM CTR
 * carrier both dispatch on).  A non-NULL answer — before or after the
 * measurement — fails closed with `portable_path_not_proven` (exit 2) instead
 * of recording the hardware arm under the portable row's name.  Clearing the
 * AES bit also disables the VAES arm: the dispatcher gates VAES on `has_aes()`
 * as well, so the whole hardware path is off.
 *
 * The shipped portable arm is the constant-pattern fixed-slice circuit
 * (src/aes/portable.rs), so a *genuine* portable run is also expected to be
 * memcheck-silent.  Silence therefore does not distinguish the arms; the
 * selected-path proof below does.
 *
 * Modes: gcm | gcm-portable
 */
/* dladdr and Dl_info need the GNU extensions; asking here keeps the driver
 * buildable regardless of whether the caller passes -D_GNU_SOURCE. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#define AESGCM_KEYLEN 32
#define AESGCM_IVLEN  12
#define AESGCM_TAGLEN 16
/* 256 bytes = 16 AES blocks: the VAES kernel needs eight blocks in flight,
 * AES-NI four, and the tail exercises the per-block arm. */
#define AESGCM_PT_LEN 256

static volatile int g_sink;
static unsigned char g_key[AESGCM_KEYLEN];
static unsigned char g_iv[AESGCM_IVLEN];
static unsigned char g_pt[AESGCM_PT_LEN];

static void setup(void)
{
    int i;

    for (i = 0; i < AESGCM_KEYLEN; i++)
        g_key[i] = (unsigned char)(0x80 + i);
    for (i = 0; i < AESGCM_IVLEN; i++)
        g_iv[i] = (unsigned char)(0x40 + i);
    for (i = 0; i < AESGCM_PT_LEN; i++)
        g_pt[i] = (unsigned char)(i & 0xff);
}

/* One complete AES-256-GCM encryption.  The key's definedness is the caller's
 * concern: the measured call passes the tainted g_key, so the expanded schedule
 * and every operation derived from it stay tainted. */
static int encrypt_once(const unsigned char *key,
                        unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = NULL;
    int outl = 0, tmpl = 0, ok = 0;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AESGCM_IVLEN,
                            NULL) != 1)
        goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, g_iv) != 1)
        goto out;
    if (EVP_EncryptUpdate(ctx, ct, &outl, g_pt, AESGCM_PT_LEN) != 1)
        goto out;
    if (EVP_EncryptFinal_ex(ctx, ct + outl, &tmpl) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AESGCM_TAGLEN,
                            tag) != 1)
        goto out;
    ok = outl + tmpl;

out:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int do_gcm(void)
{
    unsigned char sanity_ct[AESGCM_PT_LEN + 16];
    unsigned char sanity_tag[AESGCM_TAGLEN];
    unsigned char ct[AESGCM_PT_LEN + 16];
    unsigned char tag[AESGCM_TAGLEN];
    int n;

    /* Defined-key sanity run first, outside the taint region. */
    n = encrypt_once(g_key, sanity_ct, sanity_tag);
    if (n != AESGCM_PT_LEN)
        return 0;

    /* The key is the sole secret.  Mark it undefined before the schedule is
     * expanded, then restore its definedness afterwards; the taint survives in
     * the context's expanded schedule, which is what the measured calls use. */
    VALGRIND_MAKE_MEM_UNDEFINED(g_key, AESGCM_KEYLEN);
    n = encrypt_once(g_key, ct, tag);
    VALGRIND_MAKE_MEM_DEFINED(g_key, AESGCM_KEYLEN);
    if (n != AESGCM_PT_LEN)
        return 0;

    /* Touch the outputs so the measurement is not optimised away.  The values
     * are defined (derived from a tainted input but written to defined memory);
     * reading them here is not itself a secret-dependent event. */
    g_sink = ct[0] ^ tag[0] ^ sanity_ct[0] ^ sanity_tag[0];
    return 1;
}

/* Mirror `src/runtime/cpu.rs::has_aes()` for logical vector 0 (bit 57), so the
 * fallback row can prove the override actually disables the hardware arm before
 * it measures anything.  Returns 1 when AES-NI may still be selected. */
static int aes_bit_permitted(const char *spec)
{
    unsigned long long v = 0;
    const char *p;
    int base = 10, clear;

    if (spec == NULL || spec[0] == '\0')
        return 1;                /* no override: the CPU decides */
    if (spec[0] == ':')
        return 1;                /* `:` defers to the CPU value */
    clear = (spec[0] == '~');
    p = spec + (clear ? 1 : 0);
    if (p[0] == '0') {
        base = 8;
        p++;
        if (p[0] == 'x' || p[0] == 'X') {
            base = 16;
            p++;
        }
    }
    for (; *p != '\0'; p++) {
        int d;
        if (*p >= '0' && *p <= '9')
            d = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F')
            d = *p - 'A' + 10;
        else
            break;
        if (d >= base)
            break;
        v = v * (unsigned long long)base + (unsigned long long)d;
    }
    if (clear)
        return (v & (1ULL << 57)) == 0;   /* Clear: bit set means cleared */
    return (v & (1ULL << 57)) != 0;       /* Set: only a set bit survives */
}

/* Library-observable selected-path proof.
 *
 * The string check above proves only that the *literal* clears bit 57; it
 * cannot prove the shipped DSO honoured it.  `AES_encrypt` and the GCM CTR
 * carrier (`aes_ctr32_encrypt_blocks`) both dispatch on
 * `crate::runtime::cpu::has_aes()`.  This DSO answers NULL from
 * `EVP_aes_128_cbc_hmac_sha1()` exactly when `has_aes()` is false — the
 * authority's own `AESNI_CAPABLE` observable (`src/evp/e_aes_cbc_hmac_sha1.rs`).
 * A non-NULL return therefore means the hardware arm is still selectable and
 * the portable row would be measuring the wrong path.  Returns 1 when AES-NI /
 * VAES may still be selected. */
static int aes_hardware_still_selectable(void)
{
    return EVP_aes_128_cbc_hmac_sha1() != NULL;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int ok;

    {
        Dl_info di;
        if (dladdr((void *)EVP_aes_256_gcm, &di) != 0)
            fprintf(stderr, "aesgcm_ct.base=%p aes_256_gcm=%p off=%#lx\n",
                    di.dli_fbase, (void *)EVP_aes_256_gcm,
                    (unsigned long)((char *)EVP_aes_256_gcm -
                                    (char *)di.dli_fbase));
        if (dladdr((void *)main, &di) != 0)
            fprintf(stderr, "aesgcm_ct.exe_base=%p\n", di.dli_fbase);
    }

    if (strcmp(mode, "gcm") == 0) {
        setup();
        ok = do_gcm();
    } else if (strcmp(mode, "gcm-portable") == 0) {
        const char *cap = getenv("OPENSSL_ia32cap");
        if (cap == NULL) {
            fprintf(stderr, "aesgcm_ct.gcm-portable.override_missing\n");
            return 2;
        }
        if (aes_bit_permitted(cap)) {
            fprintf(stderr,
                    "aesgcm_ct.gcm-portable.aes_bit_not_cleared=%s\n", cap);
            return 2;
        }
        /* The literal is not proof.  Ask the shipped library which arm it
         * selected: if its own AES-NI predicate is still true, fail closed
         * rather than measure the hardware path under the portable row. */
        if (aes_hardware_still_selectable()) {
            fprintf(stderr,
                    "aesgcm_ct.gcm-portable.portable_path_not_proven "
                    "reason=library_aesni_predicate_still_true ia32cap=%s\n",
                    cap);
            return 2;
        }
        setup();
        ok = do_gcm();
        if (ok && aes_hardware_still_selectable()) {
            fprintf(stderr,
                    "aesgcm_ct.gcm-portable.portable_path_not_proven "
                    "reason=library_aesni_predicate_reenabled ia32cap=%s\n",
                    cap);
            return 2;
        }
    } else {
        fprintf(stderr, "usage: %s gcm|gcm-portable\n", argv[0]);
        return 2;
    }
    if (strcmp(mode, "gcm-portable") == 0)
        fprintf(stderr,
                "aesgcm_ct.%s.returned=%d path=portable aes_ni=0\n",
                mode, ok);
    else
        fprintf(stderr, "aesgcm_ct.%s.returned=%d\n", mode, ok);
    return ok ? 0 : 1;
}
