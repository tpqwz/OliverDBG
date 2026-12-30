static int large_mark = 3;

__attribute__((noinline, used)) static int large_note(void) {
    return large_mark;
}

__attribute__((noinline, used)) int large_export(void) {
    return large_note();
}

int main(void) {
    return large_export();
}
