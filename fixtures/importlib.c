/* Shared library whose JUMP_SLOT imports differ from the loop fixture. */
#include <stdlib.h>
#include <unistd.h>

long oliver_import_probe(void)
{
    usleep(1);
    void *p = malloc(16);
    free(p);
    return 1;
}
