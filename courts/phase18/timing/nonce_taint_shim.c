/*
 * FRC-3: taint the *nonce*, not the message digest.
 *
 * The message-taint experiment showed the signing path branches on a public
 * value.  This asks the question that matters: does it branch on the secret?
 *
 * OpenSSL's BIGNUM is opaque, so the nonce cannot be tainted after the fact from
 * outside.  Instead this shim interposes on the randomness the signer draws: it
 * calls the real RAND_bytes / RAND_priv_bytes and then marks the returned bytes
 * undefined, so every value derived from the nonce — the inverse k^-1, the
 * product r*d, the final s — carries the taint into memcheck.
 *
 * Interposition only works if libcrypto calls these through the PLT; the run
 * prints whether the shim was entered, so a silent no-op cannot be mistaken for
 * a clean result.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

typedef int (*rand_fn)(unsigned char *, int);

static int taint(unsigned char *buf, int num, const char *sym)
{
    rand_fn real = (rand_fn)dlsym(RTLD_NEXT, sym);
    int rc;
    if (real == NULL)
        return 0;
    rc = real(buf, num);
    if (rc == 1 && buf != NULL && num > 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(buf, (size_t)num);
        fprintf(stderr, "nonce_shim.tainted=%s bytes=%d\n", sym, num);
    }
    return rc;
}

int RAND_bytes(unsigned char *buf, int num) { return taint(buf, num, "RAND_bytes"); }
int RAND_priv_bytes(unsigned char *buf, int num) { return taint(buf, num, "RAND_priv_bytes"); }
