/*
 * bridge_alloc_probe.c — drive one allocation and one release through the
 * public CRYPTO_* seam. With the interpose shim preloaded, this exercises the
 * exact path the bridge's `foreign_symbol` takes.
 *
 * Build against a prefix (-lcrypto, rpath). Writes nothing.
 */
#include <stdio.h>
#include <openssl/crypto.h>

int main(void)
{
    void *p = CRYPTO_malloc(64, "bridge_alloc_probe", __LINE__);
    printf("malloc=%p\n", p);
    CRYPTO_free(p, "bridge_alloc_probe", __LINE__);
    printf("freed\n");
    return 0;
}
