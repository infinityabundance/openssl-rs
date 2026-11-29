/* Throwaway instrument probe #2: force deterministic reuse of a freed block
 * and check whether its definedness survives reallocation. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "malloc";
    const int n = 64;
    char *a = malloc(32);
    if (a == NULL) return 2;
    memset(a, 0xAA, 32);
    VALGRIND_MAKE_MEM_DEFINED(a + 16, 8);
    free(a);

    /* Allocate n blocks, looking for one at the old address. */
    char *keep[64];
    int hit = -1;
    for (int i = 0; i < n; i++) {
        keep[i] = malloc(32);
        if (keep[i] == NULL) return 3;
        if (keep[i] == a) { hit = i; break; }
    }
    fprintf(stderr, "mode=%s old=%p hit=%d\n", mode, (void *)a, hit);

    if (hit >= 0) {
        char *b = keep[hit];
        if (strcmp(mode, "calloc") == 0) {
            /* not reached in this mode */
        }
        if (b[16] == 0x42) {
            fprintf(stderr, "branch: taken\n");
        } else {
            fprintf(stderr, "branch: not taken\n");
        }
    }
    for (int i = 0; i < n; i++) {
        if (keep[i] != NULL) free(keep[i]);
    }
    return 0;
}
