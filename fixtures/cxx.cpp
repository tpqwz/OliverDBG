#include <unistd.h>

__attribute__((noinline)) int oliver_add(int a, int b) {
    return a + b;
}

int main() {
    volatile int result = oliver_add(2, 3);
    for (;;) {
        pause();
    }
    return result;
}
