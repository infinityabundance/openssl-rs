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
 * P-256 fused-CIOS subject (public operands only).  Under the operand-class
 * policy the fused 4-limb CIOS kernel (`Domain::FUSED_CIOS`) is selected only
 * for *public* operands: ECDSA verification's `u1*G + u2*Q` double-scalar
 * multiply (`try_double_scalar_mul`, the only production caller that passes
 * `OperandClass::Public`).  Signing, key generation and ECDH are classified
 * Secret and take the generic Montgomery schedule, so `ecdsa-fused` now drives
 * ECDSA **verification**, not signing.  `ecdsa-generic` remains the secret
 * signing workload with `OPENSSL_ia32cap` clearing BMI2 and ADX (logical vector
 * 1, bits 8 and 19) so the generic schedule runs.  The driver mirrors the
 * crate's `src/runtime/cpu.rs` predicate (`cios::supported()`); it never
 * fabricates a capability.
 *
 * Because the fused row's operands are public, the row is a *selection* proof,
 * not a secret-dependence measurement: no secret is tainted and no
 * constant-time requirement attaches to it while the policy holds.  On an
 * instrument that can expose the arm, `ecdsa-fused` must print the
 * verification-workload selection line
 * (`returned=1 cios=1 public_operands_only=1 workload=verify`); the gate
 * refuses a signing-driven line.
 *
 * Instrument capability versus host capability.  The predicate is evaluated
 * against the *instrument's* CPUID.  valgrind 3.19 models neither BMI2 nor
 * ADX (`coregrind/m_machine.c::VG_(machine_get_hwcaps)` knows BMI1 and AVX2
 * only), so under ctgrind memcheck both bits read 0 even on a capable host and
 * the fused arm cannot be selected or executed.  `ecdsa-fused` therefore exits
 * 77 with a named marker whose reason records **both** facts:
 * `reason=public_operands_only+instrument_cpu_lacks_bmi2_adx` -- the subject is
 * public-only by policy, and the instrument cannot run the arm regardless.  It
 * is a declared, recorded SKIP, not a CT result and not a pass.  It still exits
 * 2 (fail closed) if the CPU has both bits but the inherited `OPENSSL_ia32cap`
 * clears one, so a stray override can never silently downgrade the row.
 *
 * Exit codes: 0 measured-ok | 1 measurement failed | 2 fail closed |
 * 77 named capability skip (the gate records SKIP; it is not a pass).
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

/* Verification workload: fixed key and message, signature produced once and
 * then checked through ECDSA_do_verify.  Verification reaches the double-scalar
 * multiply (`try_double_scalar_mul`) with public operands, so on a capable
 * instrument this is the workload that selects the fused CIOS arm.  Nothing is
 * tainted: the operands are public by construction and the row proves
 * selection, not secret-dependence. */
static int do_ecdsa_verify(void)
{
    ECDSA_SIG *s;
    int ok;

    memset(g_msg, 0, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    if (s == NULL)
        return 0;
    ok = (ECDSA_do_verify(g_msg, (int)sizeof(g_msg), s, g_eck) == 1);
    ECDSA_SIG_free(s);
    return ok;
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

/* The two CPUID bits `has_bmi2()` / `has_adx()` consult.  These read the
 * instrument's virtual CPU: under valgrind 3.19 they are both 0 regardless of
 * the physical host, which is why a skip must be reported rather than a
 * failure. */
#if defined(__GNUC__) || defined(__clang__)
static int cpu_bmi2(void) { return __builtin_cpu_supports("bmi2"); }
static int cpu_adx(void)  { return __builtin_cpu_supports("adx"); }
#else
static int cpu_bmi2(void) { return 0; }
static int cpu_adx(void)  { return 0; }
#endif

/* `cios::supported()`: BMI2 and ADX, each intersected with the override in the
 * same way `has_bmi2()` / `has_adx()` do.  Returns 1 only when the fused
 * kernel would actually be selected. */
static int cios_active(void)
{
    const char *cap = getenv("OPENSSL_ia32cap");

    return cpu_bmi2() && lv1_permits(cap, 8)
        && cpu_adx() && lv1_permits(cap, 19);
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
        const char *cap = getenv("OPENSSL_ia32cap");
        int bmi2 = cpu_bmi2();
        int adx = cpu_adx();
        int env_bmi2 = lv1_permits(cap, 8);
        int env_adx = lv1_permits(cap, 19);
        int vg = RUNNING_ON_VALGRIND;

        if (!(bmi2 && adx && env_bmi2 && env_adx)) {
            if (bmi2 && adx) {
                /* Both features are present, so the only reason the fused arm
                 * is not selectable is that the inherited override cleared one
                 * of them.  The fused row must not run under a clearing
                 * override: fail closed. */
                fprintf(stderr,
                        "ecdsa_ct.ecdsa-fused.override_clears_capability "
                        "policy=public_operands_only "
                        "bmi2=%d adx=%d env_bmi2=%d env_adx=%d ia32cap=%s "
                        "valgrind=%d\n",
                        bmi2, adx, env_bmi2, env_adx,
                        cap ? cap : "(unset)", vg);
                return 2;
            }
            /* The instrument's virtual CPU does not expose BMI2 and ADX
             * (valgrind 3.19 models neither).  The subject is also public-only
             * by policy, so no secret-dependence result is possible for it in
             * any case.  Record both facts in the named skip; the gate records
             * SKIP, never PASS. */
            fprintf(stderr,
                    "ecdsa_ct.ecdsa-fused.cios_unavailable "
                    "reason=public_operands_only+instrument_cpu_lacks_bmi2_adx "
                    "bmi2=%d adx=%d env_bmi2=%d env_adx=%d ia32cap=%s "
                    "valgrind=%d\n",
                    bmi2, adx, env_bmi2, env_adx,
                    cap ? cap : "(unset)", vg);
            return 77;
        }
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_ct.setup_key failed\n");
            return 2;
        }
        ok = do_ecdsa_verify();
        EC_KEY_free(g_eck);
        fprintf(stderr,
                "ecdsa_ct.ecdsa-fused.returned=%d cios=1 "
                "public_operands_only=1 workload=verify\n", ok);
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
