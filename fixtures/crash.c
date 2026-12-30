#include <stdint.h>

volatile uint32_t marker = 0;

__attribute__((noinline)) int crash_here(void) {
    marker = 0xa1b2c3d4u;
    volatile int *p = (volatile int *)0;
    return *p;
}

int main(void) {
    return crash_here();
}
