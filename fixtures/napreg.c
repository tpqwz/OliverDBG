/* Register calls through a GOT-loaded import, and one call through a local function. */
#include <unistd.h>

/* Keep the pointer in rax so the listing is mov rax, [usleep@GOT]; call rax. */
__attribute__((noinline)) void nap_reg(void) {
    register int (*fn)(unsigned int) asm("rax");
    fn = usleep;
    fn(0x1234);
}

/* gcc -O0 spills that pointer to a local and reloads it before the call. */
__attribute__((noinline)) void nap_ptr(void) {
    int (*fn)(unsigned int) = usleep;
    fn(0x1234);
}

__attribute__((noinline)) int other(int x) { return x + 1; }

__attribute__((noinline)) int call_other(int x) {
    int (*fn)(int) = other;
    return fn(x);
}

int main(void) {
    nap_reg();
    nap_ptr();
    (void)call_other(1);
    return usleep(0);
}
