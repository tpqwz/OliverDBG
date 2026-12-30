#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { MANY = 450 };

void *volatile kept;
void *volatile freed;
void *volatile large;
void *volatile thread_block;
void *volatile many[MANY];
volatile int thread_ready;

static void *worker(void *arg) {
    (void)arg;
    thread_block = malloc(2000);
    memset(thread_block, 0x11, 2000);
    thread_ready = 1;
    for (;;)
        pause();
    return 0;
}

/* A 2000-byte free leaves tcache, so the next chunk clears previous-in-use.
   The 32-byte block after it keeps that free from joining the top chunk. */
__attribute__((noinline, used)) void hold_blocks(void) {
    pthread_t thread;
    int i;
    kept = malloc(1000);
    memset(kept, 0x5a, 1000);
    for (i = 0; i < MANY; i++) {
        many[i] = malloc(24);
        memset(many[i], 0x55, 24);
    }
    large = malloc(512 * 1024);
    memset(large, 0x44, 16);
    pthread_create(&thread, 0, worker, 0);
    while (!thread_ready)
        usleep(1000);
    /* Free last. pthread_create allocates on this heap, and a free made
       before that call can be reused. The guard keeps the free off the top. */
    freed = malloc(2000);
    memset(freed, 0x22, 2000);
    {
        void *guard = malloc(32);
        memset(guard, 0x33, 32);
    }
    free(freed);
}

__attribute__((noinline, used)) void after_blocks(void) {
    for (;;)
        pause();
}

int main(void) {
    hold_blocks();
    after_blocks();
}
