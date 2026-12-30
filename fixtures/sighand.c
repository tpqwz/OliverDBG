#include <signal.h>
#include <unistd.h>

volatile int hits = 0;

__attribute__((noinline)) void on_usr1(int sig) {
    hits += sig;
}

__attribute__((noinline)) void park(void) {
    for (;;)
        pause();
}

int main(void) {
    signal(SIGUSR1, on_usr1);
    park();
    return 0;
}
