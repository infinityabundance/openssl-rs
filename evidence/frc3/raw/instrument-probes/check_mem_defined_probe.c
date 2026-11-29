/* Throwaway probe #3: does VALGRIND_CHECK_MEM_IS_DEFINED give a usable
 * in-test verdict (return value) and does it also emit an error record? */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

int main(void)
{
    fprintf(stderr, "on_valgrind=%d\n", RUNNING_ON_VALGRIND);
    char *b = malloc(32);
    if (b == NULL) return 2;
    memset(b, 0x11, 32);
    unsigned long def = VALGRIND_CHECK_MEM_IS_DEFINED(b + 16, 8);
    fprintf(stderr, "defined_range_bad=%d\n", def != 0);

    VALGRIND_MAKE_MEM_UNDEFINED(b + 16, 8);
    unsigned long undef = VALGRIND_CHECK_MEM_IS_DEFINED(b + 16, 8);
    fprintf(stderr, "undefined_range_bad=%d\n", undef != 0);
    free(b);
    return 0;
}
