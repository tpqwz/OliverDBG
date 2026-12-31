/* Loads argv[1] with dlopen. The library constructor runs during that call. */
void *dlopen(const char *path, int flags);

__attribute__((noinline, used)) void before_load(void) {}

int main(int argc, char **argv) {
    before_load();
    if (argc > 1) {
        dlopen(argv[1], 2);
    }
    return 0;
}
