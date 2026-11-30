/*
 * Minimal witness for the key-setup leak observed in the sweep's valgrind
 * baseline: create and free N P-256 EC_KEYs and exit.  Used to tell a
 * per-call leak from a one-time cache.  Nothing here touches the allocator
 * seam: it is a plain program under valgrind --leak-check=full.
 *
 *   cc -O1 -g -I <subject-include> leak_probe.c -L <subject-lib> \
 *      -l:libcrypto.so.3 -o leak_probe.<subject>
 */
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    int n = (argc > 1) ? atoi(argv[1]) : 1;
    int i;

    for (i = 0; i < n; i++) {
        EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);

        if (k == NULL)
            return 1;
        EC_KEY_free(k);
    }
    return 0;
}
