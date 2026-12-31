/* Copies of short C library wrappers. Built without libc and stripped,
   so a name has to come from a signature. */

__attribute__((naked, noinline, used)) void copy_getpid(void) {
    __asm__ volatile(
        "endbr64\n\t"
        "mov $39, %eax\n\t"
        "syscall\n\t"
        "ret\n\t");
}

__attribute__((naked, noinline, used)) void copy_gettid(void) {
    __asm__ volatile(
        "endbr64\n\t"
        "mov $186, %eax\n\t"
        "syscall\n\t"
        "ret\n\t");
}

__attribute__((naked, noinline, used)) void copy_pause(void) {
    __asm__ volatile(
        "endbr64\n\t"
        "cmpb $0, 0x1234(%rip)\n\t"
        "je 1f\n\t"
        "mov $34, %eax\n\t"
        "syscall\n\t"
        "ret\n\t"
        "1:\n\t"
        "ret\n\t");
}

void _start(void) {
    copy_getpid();
    copy_gettid();
    /* Keep the pause copy in the image without calling it. */
    void (*keep)(void) = copy_pause;
    (void)keep;
    for (;;) {
        __asm__ volatile("pause");
    }
}
