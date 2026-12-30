#include <unistd.h>

volatile int after_box = 3;

__attribute__((noinline, used)) void after_hit(void) {
    after_box += 1;
    for (;;)
        pause();
}

int main(void) {
    after_hit();
    return 0;
}
