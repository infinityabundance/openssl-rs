/* Throwaway instrument probe: does definedness marked on a heap block outlive
 * free() and a same-size reallocation?  This is not evidence; it decides how
 * the contamination negative control can be expressed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "malloc";
    char *a = malloc(32);
    if (a == NULL) return 2;
    memset(a, 0xAA, 32);
    /* Declassify the "length word" at offset 16 of the 24-byte header. */
    VALGRIND_MAKE_MEM_DEFINED(a + 16, 8);
    free(a);

    char *b = NULL;
    if (strcmp(mode, "calloc") == 0) {
        b = calloc(1, 32);
    } else {
        b = malloc(32);
        if (b != NULL && strcmp(mode, "malloc-zero") == 0) {
            memset(b, 0, 32);
        }
    }
    if (b == NULL) return 3;
    fprintf(stderr, "mode=%s a=%p b=%p reused=%d\n", mode, (void *)a, (void *)b, a == b);

    /* Branch on the byte whose definedness came from the previous occupant. */
    if (b[16] == 0x42) {
        fprintf(stderr, "branch: taken\n");
    } else {
        fprintf(stderr, "branch: not taken\n");
    }

    free(b);
    return 0;
}
