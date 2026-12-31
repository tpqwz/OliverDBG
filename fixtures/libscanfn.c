/* Functions the object-file scan should recognize after the linked copy is stripped. */

volatile int libscan_box;

__attribute__((noinline)) int libscan_mark(int x) {
    libscan_box += x + 0x13579bdf;
    return libscan_box;
}

__attribute__((noinline)) int libscan_peer(int x) {
    return libscan_mark(x) + 3;
}
