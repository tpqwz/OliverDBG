static int debug_mark = 7;

static int debug_note(void) {
    return debug_mark;
}

int main(void) {
    return debug_note();
}
