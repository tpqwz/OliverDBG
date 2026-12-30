static int buildid_mark = 11;

static int buildid_note(void) {
    return buildid_mark;
}

int main(void) {
    return buildid_note();
}
