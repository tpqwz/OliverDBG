#include <unistd.h>

volatile int box = 1;

__attribute__((noinline)) void hit(void) { box += 1; }

void *dlopen(const char *name, int flags);

__attribute__((noinline, used)) void load_extra(void) {
    dlopen("libm.so.6", 2);
}

int main(void) {
    for (;;) {
        hit();
        usleep(20000);
    }
}
