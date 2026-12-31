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
        "movq %%rax, %%xmm0\n\tmovq %%rax, %%xmm1\n\t"
        "movabs $0x99aabbccddeeff00, %%rax\n\t"
        "pinsrq $1, %%rax, %%xmm0\n\t"
        ::: "rax", "xmm0", "xmm1");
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
    __asm__ volatile("nop\n\tmovl %0, %%eax\n\taddl $7, %%eax\n\tmovl %%eax, %0" : "+r"(x) : : "eax", "cc"); return x;
}

int nfp_stack(int x);

__attribute__((noinline)) uint64_t parent(uint64_t x) {
    uint64_t y = leaf(x);
    (void)nfp((int)x);
    (void)nfp_stack((int)x);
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

/* A backward conditional branch. `used` keeps it without shifting main's lines. */
__attribute__((noinline, used)) void spin_back(void) {
    __asm__ volatile(
        "1:\n\t"
        "dec %%ecx\n\t"
        "jne 1b\n\t"
        ::: "ecx", "cc");
}

void *dlopen(const char *name, int flags);
int dlclose(void *handle);
__attribute__((noinline, used)) void load_extra(void) {
    dlopen("libm.so.6", 2);
}
__attribute__((noinline, used)) void cycle_extra(void) {
    void *handle = dlopen("libm.so.6", 2);
    dlclose(handle);
}

#ifndef CTOR_SO
#define CTOR_SO "ctor.so"
#endif
__attribute__((noinline, used)) void load_ctor(void) {
    dlopen(CTOR_SO, 2);
}

/* The fork syscall itself. libc fork is clone and would not be this stop. */
__attribute__((noinline, used)) void do_fork(void) {
    __asm__ volatile(
        "mov $57, %%eax\n\t"
        "syscall\n\t"
        ::: "rax", "rcx", "r11", "memory");
    for (;;)
        pause();
}

void *malloc(unsigned long n);
void *memset(void *s, int c, unsigned long n);
unsigned char *volatile kept;

__attribute__((noinline, used)) void hold_alloc(void) {
    kept = malloc(1000);
    memset(kept, 0x5a, 1000);
}

__attribute__((noinline, used)) unsigned long take7(
    unsigned long a, unsigned long b, unsigned long c, unsigned long d,
    unsigned long e, unsigned long f, unsigned long g) {
    return a + b + c + d + e + f + g;
}

__attribute__((noinline, used)) unsigned long pass7(void) {
    return take7(1, 2, 3, 4, 5, 6, 7);
}

/* Two different homes for x, so DWARF emits a location list. */
__attribute__((noinline, used, optimize("O1"))) int loclist(int n) {
    int x = n + 5;
    if (n > 0) {
        x += 2;
        __asm__ volatile("" : "+r"(x));
    } else {
        x += 9;
        __asm__ volatile("" : "+m"(x));
    }
    return x;
}

uint32_t **volatile hold;
uint32_t ***volatile grip;

__attribute__((noinline, used)) void link_box(void) {
    hold = (uint32_t **)&slot;
    grip = (uint32_t ***)&hold;
}

__attribute__((noinline, used)) void nap(void) {
    usleep(20000);
}

/* Two forward successors. -O0 keeps the compare and the branch. */
__attribute__((noinline, used)) int recur(int n) {
    if (n <= 0)
        return 0;
    return n + recur(n - 1);
}

__attribute__((noinline, used)) void use_hit(void) {
    __asm__ volatile("movabs $hit, %%rax" ::: "rax");
}

/* Relative byte jump table: not the dword or qword forms. */
__attribute__((noinline, used)) int swbyte(unsigned n) {
    __asm__ volatile(
        "cmp $2, %%edi\n\t"
        "ja 1f\n\t"
        "lea 2f(%%rip), %%rdx\n\t"
        "movzbl (%%rdx,%%rdi,1), %%eax\n\t"
        "add %%rdx, %%rax\n\t"
        "jmp *%%rax\n\t"
        "1:\n\t"
        "ret\n\t"
        "2:\n\t"
        ".byte 0, 1, 2\n\t"
        ::: "rax", "rdx", "memory");
    return (int)n;
}

__attribute__((noinline, used)) int pick(int n) {
    int v;
    if (n > 0)
        v = 11;
    else
        v = 22;
    return v;
}

__attribute__((noinline, used)) long long take_clock(void) {
    struct timespec tick;
    clock_gettime(CLOCK_MONOTONIC, &tick);
    return (long long)tick.tv_sec * 1000000000LL + tick.tv_nsec;
}

/* Two raw forks. Each child stops in the pause loop. The parent pauses last. */
__attribute__((noinline, used)) void two_forks(void) {
    __asm__ volatile(
        "mov $57, %%eax\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jz 1f\n\t"
        "mov $57, %%eax\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jz 1f\n\t"
        "2:\n\t"
        "pause\n\t"
        "jmp 2b\n\t"
        "1:\n\t"
        "3:\n\t"
        "pause\n\t"
        "jmp 3b\n\t"
        ::: "rax", "rcx", "r11", "cc", "memory");
}

/* Larger than the red zone, and no frame pointer, so [rsp] is not the return address. */
__attribute__((noinline, used, optimize("O1"), optimize("omit-frame-pointer"))) int nfp_stack(int x) {
    volatile int cells[48];
    cells[0] = x;
    cells[47] = cells[0] + 3;
    return cells[47];
}

/* Cascaded compares against one register. Bodies sit after the dispatcher. */
__attribute__((noinline, used)) int cascade(int n) {
    int out = 0;
    __asm__ volatile(
        "cmpl $1, %[n]\n\t"
        "je 1f\n\t"
        "cmpl $2, %[n]\n\t"
        "je 2f\n\t"
        "cmpl $3, %[n]\n\t"
        "je 3f\n\t"
        "movl $99, %[out]\n\t"
        "jmp 4f\n\t"
        "1:\n\t"
        "movl $11, %[out]\n\t"
        "jmp 4f\n\t"
        "2:\n\t"
        "movl $22, %[out]\n\t"
        "jmp 4f\n\t"
        "3:\n\t"
        "movl $33, %[out]\n\t"
        "4:"
        : [out] "=r"(out)
        : [n] "r"(n)
        : "cc");
    return out;
}

/* gcc -O0 turns this if-else chain into cmp/jne with the bodies in between. */
__attribute__((noinline, used)) int chainif(int n) {
    if (n == 4)
        return 44;
    else if (n == 5)
        return 55;
    else if (n == 6)
        return 66;
    else
        return 77;
}

/* Eight bytes, copied by one repeated string instruction. A single step
   finishes one byte and stays on that instruction. Kept at the end so the
   source lines the tests name do not move. */
char rep_src[8] = "ABCDEFG";
char rep_dst[8];

/* The vfork syscall. Both tasks pause. The child must not return: the stack is shared. */
__attribute__((noinline, used)) void do_vfork(void) {
    __asm__ volatile(
        "mov $58, %%eax\n\t"
        "syscall\n\t"
        "1:\n\t"
        "pause\n\t"
        "jmp 1b\n\t"
        ::: "rax", "rcx", "r11", "memory");
}

/* vfork, and the child exits at once so the parent can run again. */
__attribute__((noinline, used)) void vfork_exit(void) {
    __asm__ volatile(
        "mov $58, %%eax\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "mov $60, %%eax\n\t"
        "xor %%edi, %%edi\n\t"
        "syscall\n\t"
        "1:\n\t"
        "pause\n\t"
        "jmp 1b\n\t"
        ::: "rax", "rcx", "rdi", "r11", "cc", "memory");
}

#ifndef AFTER_PATH
#define AFTER_PATH "after"
#endif
char after_path[] = AFTER_PATH;
char *after_argv[] = { after_path, 0 };
char *after_env[] = { 0 };
char self_path[] = "/proc/self/exe";
char *self_argv[] = { self_path, 0 };

/* execve of another program. The path pointers are relocated, so call this after main. */
__attribute__((noinline, used)) void do_exec_after(void) {
    __asm__ volatile(
        "mov $59, %%eax\n\t"
        "syscall\n\t"
        "1:\n\t"
        "pause\n\t"
        "jmp 1b\n\t"
        :
        : "D"(after_path), "S"(after_argv), "d"(after_env)
        : "rax", "rcx", "r11", "memory");
}

/* execve of this same executable. */
__attribute__((noinline, used)) void do_exec_self(void) {
    __asm__ volatile(
        "mov $59, %%eax\n\t"
        "syscall\n\t"
        "1:\n\t"
        "pause\n\t"
        "jmp 1b\n\t"
        :
        : "D"(self_path), "S"(self_argv), "d"(after_env)
        : "rax", "rcx", "r11", "memory");
}

/* Writes `marker` and leaves `box` alone. A range watch on one must ignore the other. */
__attribute__((noinline, used)) void touch_marker(void) {
    marker += 1;
}

__attribute__((noinline, used)) void rep_copy(void) {
    rep_dst[0] = 0;
    __asm__ volatile(
        "lea rep_src(%%rip), %%rsi\n\t"
        "lea rep_dst(%%rip), %%rdi\n\t"
        "movl $8, %%ecx\n\t"
        "rep movsb"
        :
        :
        : "rsi", "rdi", "rcx", "memory");
}

/* Known argument registers, then a library call. 0x1234 is not the live
   value at main. Kept at the end so the source lines the tests name do not move. */
__attribute__((noinline, used)) void predict_nap(void) {
    usleep(0x1234);
}

/* Two paths write different values. The join leaves that register unknown. */
__attribute__((noinline, used)) int predict_join(int n) {
    int v;
    if (n > 0)
        v = 11;
    else
        v = 22;
    return v;
}

/* Two nested counted loops. The outer register steps by 2 and the inner by 1.
   Kept at the end so the source lines the tests name do not move. */
__attribute__((noinline, used)) void nest_loops(void) {
    __asm__ volatile(
        "xor %%ecx, %%ecx\n\t"
        "1:\n\t"
        "xor %%edx, %%edx\n\t"
        "2:\n\t"
        "add $1, %%edx\n\t"
        "cmp $3, %%edx\n\t"
        "jl 2b\n\t"
        "add $2, %%ecx\n\t"
        "cmp $6, %%ecx\n\t"
        "jl 1b\n\t"
        :
        :
        : "ecx", "edx", "cc");
}

/* Guessed argument meaning. Kept at the end so the source lines the tests name do not move. */
const char guess_text[] = "oliverdbg-guess-string";

int printf(const char *fmt, ...);
int puts(const char *s);

__attribute__((noinline, used)) void show_text(const char *s) {
    (void)s;
}

__attribute__((noinline, used)) void pass_string(void) {
    show_text(guess_text);
}

__attribute__((noinline, used)) void log_like(const char *fmt, int n) {
    printf(fmt, n);
}

__attribute__((noinline, used)) void pass_log(void) {
    log_like("count %d", 3);
}

__attribute__((noinline, used)) void say(void) {
    puts(guess_text);
}
