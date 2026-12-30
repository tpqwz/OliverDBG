#include <uchar.h>
#include <unistd.h>

volatile unsigned xref_word = 0x51a7c0de;
const char xref_ascii[] = "oliverdbg-xref-ascii";
const char xref_utf8[] = "oliverdbg-xref-utf8-caf\xc3\xa9";
const char16_t xref_utf16[] = u"oliverdbg-xref-utf16-caf\u00e9";
volatile const char *keep_ascii = 0;
volatile const char *keep_utf8 = 0;
volatile const char16_t *keep_utf16 = 0;
volatile unsigned keep_word = 0;

__attribute__((noinline, used)) unsigned load_word(void) {
    unsigned v;
    __asm__ volatile("movl xref_word(%%rip), %0" : "=r"(v)::"memory");
    return v;
}

__attribute__((noinline, used)) const char *load_ascii(void) {
    const char *p;
    __asm__ volatile("leaq xref_ascii(%%rip), %0" : "=r"(p));
    return p;
}

__attribute__((noinline, used)) const char *load_utf8(void) {
    const char *p;
    __asm__ volatile("leaq xref_utf8(%%rip), %0" : "=r"(p));
    return p;
}

__attribute__((noinline, used)) const char16_t *load_utf16(void) {
    const char16_t *p;
    __asm__ volatile("leaq xref_utf16(%%rip), %0" : "=r"(p));
    return p;
}

int main(void) {
    keep_ascii = load_ascii();
    keep_utf8 = load_utf8();
    keep_utf16 = load_utf16();
    keep_word = load_word();
    for (;;)
        pause();
}
