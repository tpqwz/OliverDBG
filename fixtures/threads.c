#include <pthread.h>
#include <stdint.h>

volatile uint32_t counter;

static void *work(void *p) {
    (void)p;
    counter += 1;
    return 0;
}

__attribute__((noinline)) void done(void) { counter += 1; }

int main(void) {
    for (int i = 0; i < 20; i++) {
        pthread_t t;
        if (pthread_create(&t, 0, work, 0) != 0)
            return 1;
        pthread_join(t, 0);
    }
    done();
    return 0;
}
