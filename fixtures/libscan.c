/* Linked with libscanfn.c, then stripped, so names have to come from the object. */

extern int libscan_mark(int);
extern int libscan_peer(int);

int main(void) {
    return libscan_peer(4) + libscan_mark(1);
}
