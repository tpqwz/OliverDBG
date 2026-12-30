#include <unistd.h>

int srcpeer_mark(void);

int main(void) {
    for (;;) {
        srcpeer_mark();
        usleep(20000);
    }
}
