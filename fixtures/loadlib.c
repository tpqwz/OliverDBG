/* Host that maps one shared library and then waits. The debugger stops at
   oliver_loadlib_ready after dlopen returns. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline, used, visibility("default")))
void oliver_loadlib_ready(void)
{
    __asm__ volatile ("" ::: "memory");
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] == '\0') {
        fprintf(stderr, "loadlib: missing library path\n");
        return 1;
    }
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 2;
    }
    oliver_loadlib_ready();
    for (;;)
        pause();
}
