/* .text larger than the old 2 MiB analyze window. The tail sits past 2 MiB. */
void wide_text(void);

__asm__(
    ".text\n"
    ".globl wide_text\n"
    ".type wide_text, @function\n"
    "wide_text:\n"
    ".fill 2293760, 1, 0x90\n"
    ".globl wide_tail\n"
    ".type wide_tail, @function\n"
    "wide_tail:\n"
    "bswap %eax\n"
    "mov $0x1badf00d, %edi\n"
    "ret\n"
);

int main(void) {
    wide_text();
    return 0;
}
