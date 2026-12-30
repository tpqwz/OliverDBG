/* Calls and a data load through GLOB_DAT slots, with no PLT stubs. */
#include <stdio.h>
#include <unistd.h>

volatile void *keep;

int main(void) {
    keep = (void *)stdout;
    return getpid() == 0;
}
