/*
 * FRC-3: resolve the signer that a fresh P-256 EC_KEY dispatches through.
 *
 * ECDSA_do_sign is an indirect thunk over the EC_KEY method table, so the
 * executed signer cannot be named by a direct-call search.  This harness asks
 * the shipped DSO for the method attached to a P-256 key, extracts the three
 * sign callbacks with EC_KEY_METHOD_get_sign, and resolves each through
 * dladdr.  It prints pointers and symbol names only; it does not execute a
 * signing operation.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

typedef int (*ec_sign_fn)(int type, const unsigned char *dgst, int dlen,
                          unsigned char *sig, unsigned int *siglen,
                          const BIGNUM *kinv, const BIGNUM *r, EC_KEY *eckey);
typedef int (*ec_sign_setup_fn)(EC_KEY *eckey, BN_CTX *ctx_in,
                                BIGNUM **kinvp, BIGNUM **rp);
typedef ECDSA_SIG *(*ec_sign_sig_fn)(const unsigned char *dgst, int dgst_len,
                                     const BIGNUM *in_kinv, const BIGNUM *in_r,
                                     EC_KEY *eckey);

static void report(const char *label, void *p)
{
    Dl_info info;

    printf("%s=%p", label, p);
    if (p != NULL && dladdr(p, &info) != 0) {
        printf(" dli_sname=%s dli_fname=%s dli_fbase=%p",
               info.dli_sname != NULL ? info.dli_sname : "(null)",
               info.dli_fname != NULL ? info.dli_fname : "(null)",
               info.dli_fbase);
    } else {
        printf(" dladdr=failed");
    }
    putchar('\n');
}

int main(void)
{
    EC_KEY *key;
    const EC_KEY_METHOD *meth;
    ec_sign_fn sign = NULL;
    ec_sign_setup_fn sign_setup = NULL;
    ec_sign_sig_fn sign_sig = NULL;

    key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (key == NULL) {
        fprintf(stderr, "EC_KEY_new_by_curve_name failed\n");
        return 2;
    }
    meth = EC_KEY_get_method(key);
    printf("method=%p\n", (const void *)meth);
    if (meth != NULL) {
        EC_KEY_METHOD_get_sign(meth, &sign, &sign_setup, &sign_sig);
        report("sign", (void *)sign);
        report("sign_setup", (void *)sign_setup);
        report("sign_sig", (void *)sign_sig);
        /* Observation only: the ECDSA_do_sign thunk loads [method+0x60]. */
        printf("method+0x60=%p\n",
               *(void **)((const unsigned char *)meth + 0x60));
    }
    EC_KEY_free(key);
    return 0;
}
