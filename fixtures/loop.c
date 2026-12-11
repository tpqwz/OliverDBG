#include <pthread.h>
#include <stdint.h>
#include <unistd.h>

volatile uint32_t box = 0x11223344;
volatile uint64_t marker = 0x1122334455667788ULL;
uint32_t *volatile slot = 0;
const char tag[] = "oliverdbg-unique-string";
volatile const char *keep_tag = 0;

__attribute__((noinline)) void hit(void) { box += 1; }

__attribute__((noinline)) void wide(void) {
    __asm__ volatile(
        "movabs $0x1122334455667788, %%rax\n\t"
        "movq %%rax, %%xmm0\n\t"
        "movabs $0x99aabbccddeeff00, %%rax\n\t"
        "pinsrq $1, %%rax, %%xmm0\n\t"
        ::: "rax", "xmm0");
}

__attribute__((noinline, optimize("O1"))) int sw(unsigned n) {
    switch (n) {
    case 0: return 10;
    case 1: return 11;
    case 2: return 12;
    case 3: return 13;
    case 4: return 14;
    case 5: return 15;
    default: return 99;
    }
}

__attribute__((noinline)) uint64_t leaf(uint64_t x) { return x + (uint64_t)box; }

__attribute__((noinline, optimize("O1"), optimize("omit-frame-pointer"))) int nfp(int x) {
    return x + 7;
}

__attribute__((noinline)) uint64_t parent(uint64_t x) {
    uint64_t y = leaf(x);
    (void)nfp((int)x);
    return y;
}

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
    wide();
    (void)sw(3);
    for (;;) {
        hit();
        usleep(20000);
    }
}

/* xor/jz is always taken. The skipped byte is not an instruction.
   A sweep that does not fold the zero sees a call there. */
__attribute__((noinline)) int trick(int x) {
    __asm__ volatile(
        "xor %%eax, %%eax\n\t"
        "jz 1f\n\t"
        ".byte 0xe8\n\t"
        "1:\n\t"
        "addl $1, %0\n\t"
        : "+r"(x)
        :
        : "eax", "cc");
    return x;
}
