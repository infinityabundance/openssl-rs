/*
 * FRC-3 ctgrind harness: P-256 ECDSA signing through the shipped DSO.
 *
 * Technique — the project's ctgrind (stock Valgrind plus client requests, per
 * courts/phase18/timing/README.md; the legacy patched fork is not used): build a
 * fixed P-256 key, then mark the 32-byte message digest undefined with
 * VALGRIND_MAKE_MEM_UNDEFINED and call ECDSA_do_sign under memcheck.  Any branch
 * or address that depends on the message — and therefore on the derived nonce k
 * — is reported as "Conditional jump or move depends on uninitialised value(s)".
 *
 * Controls (same as ct_bn.c): cmpcmp (CRYPTO_memcmp; must NOT fire) and
 * cmpnaive (early-exit comparison; MUST fire).  A run where cmpnaive does not
 * fire is not evidence.
 *
 * P-256 fused-CIOS subject.  ECDSA signing multiplies scalar-derived field
 * coordinates, so it is the public entry point through which the fused
 * 4-limb CIOS kernel (`Domain::FUSED_CIOS`) is measured.  `ecdsa-fused`
 * requires that the fused predicate is selectable and fails closed otherwise;
 * `ecdsa-generic` requires `OPENSSL_ia32cap` to clear BMI2 and ADX (logical
 * vector 1, bits 8 and 19) so the generic Montgomery schedule runs, and fails
 * closed if the override is not in force.  The driver mirrors the crate's
 * `src/runtime/cpu.rs` predicate; it never fabricates a capability.
 *
 * Modes: ecdsa | ecdsa-fused | ecdsa-generic | cmpcmp | cmpnaive
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

static volatile int g_sink;
static EC_KEY *g_eck;
static unsigned char g_msg[32];

/* Fixed P-256 private key, deterministic: priv_bytes = {1..32}, big-endian,
 * which is a valid scalar (well below the group order n). */
static int setup_key(void)
{
    unsigned char priv_bytes[32];
    BIGNUM *priv = NULL;
    EC_POINT *pub = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *grp;
    int i, ok = 0;

    for (i = 0; i < 32; i++)
        priv_bytes[i] = (unsigned char)(i + 1);

    g_eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (g_eck == NULL)
        goto out;
    priv = BN_bin2bn(priv_bytes, sizeof(priv_bytes), NULL);
    if (priv == NULL || !EC_KEY_set_private_key(g_eck, priv))
        goto out;
    grp = EC_KEY_get0_group(g_eck);
    if (grp == NULL)
        goto out;
    pub = EC_POINT_new(grp);
    ctx = BN_CTX_new();
    if (pub == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(grp, pub, priv, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(g_eck, pub))
        goto out;
    ok = 1;

out:
    BN_free(priv);
    EC_POINT_free(pub);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(g_eck);
        g_eck = NULL;
    }
    return ok;
}

/* The measurement.  The message digest is the only secret (the key is fixed);
 * tainting it taints the RFC 6979 nonce k and everything derived from it. */
static int do_ecdsa(void)
{
    ECDSA_SIG *s;

    /* Sanity, outside the taint region: sign + verify a defined message. */
    memset(g_msg, 0, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    if (s == NULL)
        return 0;
    if (ECDSA_do_verify(g_msg, (int)sizeof(g_msg), s, g_eck) != 1) {
        ECDSA_SIG_free(s);
        return 0;
    }
    ECDSA_SIG_free(s);

    VALGRIND_MAKE_MEM_UNDEFINED(g_msg, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    VALGRIND_MAKE_MEM_DEFINED(g_msg, sizeof(g_msg));
    if (s == NULL)
        return 0;
    ECDSA_SIG_free(s);
    return 1;
}

/* Negative control: the library's constant-time comparison. */
static int do_cmpcmp(void)
{
    unsigned char *a = NULL, *b = NULL;
    int r;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    r = CRYPTO_memcmp(a, b, 4096);
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r;
    free(a);
    free(b);
    return 1;
}

/* Parse the ASCII prefix of `OPENSSL_ia32cap` exactly as
 * `src/runtime/cpu.rs::parse_u64` does: `0x`/`0X` hexadecimal, a leading `0`
 * octal, otherwise decimal, stopping at the first non-digit. */
static unsigned long long cap_parse_u64(const char *p)
{
    unsigned long long v = 0;
    int base = 10;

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
    return v;
}

/* Mirror `src/runtime/cpu.rs`'s decision for one bit of logical vector 1
 * (CPUID.(EAX=7,ECX=0).EBX).  `NULL` means the CPU decides; a missing LV1
 * field is the authority's zeroing rule; an empty field leaves the CPU value;
 * `~mask` clears; anything else is a value-set. */
static int lv1_permits(const char *spec, int bit)
{
    const char *p;
    unsigned long long v;
    int clear;

    if (spec == NULL)
        return 1;
    p = strchr(spec, ':');
    if (p == NULL)
        return 0;                /* no LV1 field: the authority zeroes it */
    p++;
    if (*p == '\0')
        return 0;                /* value ended: LV1 zeroed */
    if (*p == ':')
        return 1;                /* empty field: leave LV1 at the CPU value */
    clear = (*p == '~');
    v = cap_parse_u64(p + (clear ? 1 : 0));
    return clear ? (v & (1ULL << bit)) == 0 : (v & (1ULL << bit)) != 0;
}

/* `cios::supported()`: BMI2 and ADX, each intersected with the override in the
 * same way `has_bmi2()` / `has_adx()` do.  Returns 1 only when the fused
 * kernel would actually be selected. */
static int cios_active(void)
{
#if defined(__GNUC__) || defined(__clang__)
    const char *cap = getenv("OPENSSL_ia32cap");

    return __builtin_cpu_supports("bmi2") && lv1_permits(cap, 8)
        && __builtin_cpu_supports("adx") && lv1_permits(cap, 19);
#else
    return 0;
#endif
}

/* Positive control: deliberately leaky comparison, early exit on the first
 * mismatching byte.  memcheck must report a conditional jump on the secret. */
static int do_cmpnaive(void)
{
    unsigned char *a = NULL, *b = NULL;
    volatile unsigned char acc = 0;
    int i, r = 0;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    for (i = 0; i < 4096; i++) {
        if (a[i] != b[i]) {
            r = 1;
            break;
        }
        acc = (unsigned char)(acc * 3u + b[i]);
    }
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r + acc;
    free(a);
    free(b);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int ok;

    {
        Dl_info di;
        if (dladdr((void *)ECDSA_do_sign, &di) != 0)
            fprintf(stderr, "ecdsa_ct.base=%p ecdsa_do_sign=%p off=%#lx\n",
                    di.dli_fbase, (void *)ECDSA_do_sign,
                    (unsigned long)((char *)ECDSA_do_sign -
                                    (char *)di.dli_fbase));
        if (dladdr((void *)main, &di) != 0)
            fprintf(stderr, "ecdsa_ct.exe_base=%p\n", di.dli_fbase);
    }

    if (strcmp(mode, "ecdsa") == 0) {
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_ct.setup_key failed\n");
            return 2;
        }
        ok = do_ecdsa();
        EC_KEY_free(g_eck);
    } else if (strcmp(mode, "ecdsa-fused") == 0) {
        if (!cios_active()) {
            fprintf(stderr,
                    "ecdsa_ct.ecdsa-fused.cios_unavailable "
                    "(BMI2/ADX not selectable; OPENSSL_ia32cap=%s)\n",
                    getenv("OPENSSL_ia32cap") ? getenv("OPENSSL_ia32cap")
                                              : "(unset)");
            return 2;
        }
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_ct.setup_key failed\n");
            return 2;
        }
        ok = do_ecdsa();
        EC_KEY_free(g_eck);
        fprintf(stderr, "ecdsa_ct.ecdsa-fused.returned=%d cios=1\n", ok);
        return ok ? 0 : 1;
    } else if (strcmp(mode, "ecdsa-generic") == 0) {
        const char *cap = getenv("OPENSSL_ia32cap");

        if (cap == NULL || lv1_permits(cap, 8) || lv1_permits(cap, 19)) {
            fprintf(stderr,
                    "ecdsa_ct.ecdsa-generic.override_not_in_force="
                    "%s\n", cap ? cap : "(unset)");
            return 2;
        }
        if (cios_active()) {
            fprintf(stderr,
                    "ecdsa_ct.ecdsa-generic.cios_still_active=%s\n", cap);
            return 2;
        }
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_ct.setup_key failed\n");
            return 2;
        }
        ok = do_ecdsa();
        EC_KEY_free(g_eck);
        fprintf(stderr, "ecdsa_ct.ecdsa-generic.returned=%d cios=0\n", ok);
        return ok ? 0 : 1;
    } else if (strcmp(mode, "cmpcmp") == 0) {
        ok = do_cmpcmp();
    } else if (strcmp(mode, "cmpnaive") == 0) {
        ok = do_cmpnaive();
    } else {
        fprintf(stderr,
                "usage: %s ecdsa|ecdsa-fused|ecdsa-generic|cmpcmp|cmpnaive\n",
                argv[0]);
        return 2;
    }
    fprintf(stderr, "ecdsa_ct.%s.returned=%d\n", mode, ok);
    return ok ? 0 : 1;
}
