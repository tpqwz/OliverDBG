/* Opens known descriptors, then forks twice with a different table each time. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

static void place(int fd, int at, int cloexec) {
    if (fd < 0) _exit(2);
    if (fd != at) {
        if (dup3(fd, at, cloexec ? O_CLOEXEC : 0) < 0) _exit(3);
        close(fd);
    }
}

static long raw_fork(void) {
    long pid;
    __asm__ volatile("syscall" : "=a"(pid) : "a"(57L) : "rcx", "r11", "memory");
    return pid;
}

__attribute__((noinline)) void ready(void) { __asm__ volatile(""); }
__attribute__((noinline)) void settled(void) { __asm__ volatile(""); }

int main(int argc, char **argv) {
    int pair[2];
    if (argc < 2) return 1;
    for (int fd = 3; fd < 1024; fd++) close(fd);

    place(open(argv[1], O_RDWR | O_CLOEXEC), 20, 1);
    lseek(20, 1234, SEEK_SET);
    place(open(argv[1], O_WRONLY | O_APPEND), 21, 0);
    place(open("/", O_RDONLY | O_DIRECTORY), 22, 0);
    place(open("/dev/null", O_RDONLY), 23, 0);
    if (pipe2(pair, O_NONBLOCK) < 0) return 4;
    place(pair[0], 24, 0);
    place(pair[1], 25, 0);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) return 5;
    place(pair[0], 26, 0);
    close(pair[1]);
    place(eventfd(0, 0), 27, 0);
    ready();

    if (raw_fork() == 0) goto idle;
    close(20);
    place(open("/dev/zero", O_RDONLY), 30, 0);
    if (raw_fork() == 0) goto idle;
    close(30);
    place(open("/dev/full", O_RDONLY), 31, 0);
    settled();
idle:
    close(23);
    settled();
    for (;;) pause();
}
