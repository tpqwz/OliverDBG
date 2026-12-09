#include <pthread.h>
#include <stdint.h>
#include <unistd.h>

volatile uint32_t box = 0x11223344;
volatile uint64_t marker = 0x1122334455667788ULL;
uint32_t *volatile slot = 0;
const char tag[] = "oliverdbg-unique-string";
volatile const char *keep_tag = 0;

__attribute__((noinline)) void hit(void) { box += 1; }

__attribute__((noinline)) uint64_t leaf(uint64_t x) { return x + (uint64_t)box; }

__attribute__((noinline)) uint64_t parent(uint64_t x) { return leaf(x); }

static void *worker(void *p) {
    (void)p;
    for (;;)
        usleep(200000);
    return 0;
}

int main(void) {
    pthread_t t;
    keep_tag = tag;
    slot = (uint32_t *)&box;
    pthread_create(&t, 0, worker, 0);
    (void)parent(1);
    for (;;) {
        hit();
        usleep(20000);
    }
}
